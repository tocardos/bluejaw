#!/usr/bin/env python3
import subprocess
import re
import threading
import sqlite3
import time
import csv
import io
import serial
from contextlib import contextmanager
from flask import Flask, render_template, jsonify, request, Response, stream_with_context
from flask_socketio import SocketIO
import config
import analyzer

app = Flask(__name__)
socketio = SocketIO(app, cors_allowed_origins="*")

# ─── DATABASE ─────────────────────────────────────────────────────────────────

def init_db():
    with get_db() as db:

        db.execute("""
            CREATE TABLE IF NOT EXISTS devices (
                lap         TEXT PRIMARY KEY,
                uap         TEXT    DEFAULT '--',
                role        TEXT    DEFAULT '--',
                rssi        INTEGER DEFAULT -100,
                ch          INTEGER DEFAULT 0,
                cfo         INTEGER DEFAULT 0,
                packets     INTEGER DEFAULT 0,
                alias       TEXT    DEFAULT '',
                location    TEXT    DEFAULT '',
                whitelisted INTEGER DEFAULT 0,
                first_seen  TEXT,
                last_seen   TEXT
            )""")
        for col in ['location TEXT DEFAULT ""', 'alias TEXT DEFAULT ""']:
            try: db.execute(f"ALTER TABLE devices ADD COLUMN {col}")
            except Exception: pass

        db.execute("""
            CREATE TABLE IF NOT EXISTS channel_rssi (
                ch INTEGER PRIMARY KEY, rssi REAL DEFAULT -100, updated_at REAL DEFAULT 0)""")
        db.execute("""
            CREATE TABLE IF NOT EXISTS channel_packets (
                ch INTEGER PRIMARY KEY, count INTEGER DEFAULT 0, rssi REAL DEFAULT -100)""")

        db.execute("""
            CREATE TABLE IF NOT EXISTS sensors (
                name TEXT PRIMARY KEY, manual_lat REAL, manual_lon REAL,
                gps_lat REAL, gps_lon REAL, gps_fix INTEGER DEFAULT 0,
                gps_ts TEXT, updated_at TEXT,
                ubertooth_restart_hours REAL DEFAULT 0,
                scan_interval_hours     REAL DEFAULT 0)""")
        for col in [
            "ubertooth_restart_hours REAL DEFAULT 0",
            "scan_interval_hours     REAL DEFAULT 0",
        ]:
            try: db.execute(f"ALTER TABLE sensors ADD COLUMN {col}")
            except Exception: pass

        # BT scan results
        db.execute("""
            CREATE TABLE IF NOT EXISTS scan_results (
                mac         TEXT PRIMARY KEY,
                name        TEXT DEFAULT '',
                uap         TEXT DEFAULT '',
                lap         TEXT DEFAULT '',
                nap         TEXT DEFAULT '',
                rssi        INTEGER DEFAULT -100,
                alias       TEXT DEFAULT '',
                location    TEXT DEFAULT '',
                whitelisted INTEGER DEFAULT 0,
                sensor_name TEXT DEFAULT '',
                sensor_lat  REAL,
                sensor_lon  REAL,
                first_seen  TEXT,
                last_seen   TEXT,
                scan_count  INTEGER DEFAULT 1
            )""")
        for col in ["alias TEXT DEFAULT ''", "location TEXT DEFAULT ''"]:
            try: db.execute(f"ALTER TABLE scan_results ADD COLUMN {col}")
            except Exception: pass

        # Unified alert/event log
        db.execute("""
            CREATE TABLE IF NOT EXISTS alerts (
                id         INTEGER PRIMARY KEY AUTOINCREMENT,
                ts         TEXT,
                severity   TEXT,   -- info / warning / critical
                source     TEXT,   -- sniff / scan / xref
                lap        TEXT DEFAULT '',
                uap        TEXT DEFAULT '',
                mac        TEXT DEFAULT '',
                message    TEXT,
                dismissed  INTEGER DEFAULT 0
            )""")

        db.executemany("INSERT OR IGNORE INTO channel_rssi    (ch) VALUES (?)", [(i,) for i in range(79)])
        db.executemany("INSERT OR IGNORE INTO channel_packets (ch) VALUES (?)", [(i,) for i in range(79)])
        db.execute("""INSERT OR IGNORE INTO sensors
            (name, manual_lat, manual_lon, ubertooth_restart_hours, scan_interval_hours)
            VALUES (?,?,?,?,?)""",
            (config.SENSOR_NAME, config.MANUAL_LAT, config.MANUAL_LON,
             config.UBERTOOTH_RESTART_HOURS, config.SCAN_INTERVAL_HOURS))
        db.commit()

@contextmanager
def get_db():
    conn = sqlite3.connect(config.DB_PATH)
    conn.row_factory = sqlite3.Row
    try:
        yield conn
    finally:
        conn.close()

def add_alert(severity, source, message, lap='', uap='', mac=''):
    now = time.strftime("%Y-%m-%d %H:%M:%S")
    with get_db() as db:
        db.execute(
            "INSERT INTO alerts (ts,severity,source,lap,uap,mac,message) VALUES (?,?,?,?,?,?,?)",
            (now, severity, source, lap, uap, mac, message))
        db.commit()
    socketio.emit('new_alert', {'ts': now, 'severity': severity, 'source': source,
                                'lap': lap, 'uap': uap, 'mac': mac, 'message': message})

# ─── GPS ──────────────────────────────────────────────────────────────────────

def _parse_nmea_gga(sentence):
    try:
        parts = sentence.split(',')
        if len(parts) < 6 or parts[2] == '' or parts[4] == '': return None
        if not (int(parts[6]) if parts[6] else 0): return None
        def dm(v, h):
            v = float(v); d = int(v/100); m = v - d*100; dd = d + m/60
            return -dd if h in ('S','W') else dd
        return dm(parts[2], parts[3]), dm(parts[4], parts[5])
    except Exception: return None

def gps_worker():
    if not config.GPS_PORT: return
    while True:
        try:
            with serial.Serial(config.GPS_PORT, config.GPS_BAUDRATE, timeout=config.GPS_TIMEOUT) as ser:
                for raw_line in ser:
                    line = raw_line.decode('ascii', errors='ignore').strip()
                    if not (line.startswith('$GPGGA') or line.startswith('$GNGGA')): continue
                    result = _parse_nmea_gga(line)
                    if result:
                        lat, lon = result
                        now = time.strftime("%Y-%m-%d %H:%M:%S")
                        with get_db() as db:
                            db.execute("UPDATE sensors SET gps_lat=?,gps_lon=?,gps_fix=1,gps_ts=?,updated_at=? WHERE name=?",
                                       (lat, lon, now, now, config.SENSOR_NAME))
                            db.commit()
        except Exception as e:
            print(f"[GPS] {e} — retry 10s"); time.sleep(10)

# ─── UBERTOOTH PROCESS CONTROL ────────────────────────────────────────────────

_ubertooth_proc  = None
_ubertooth_lock  = threading.Lock()
_ubertooth_state = {'running': False, 'started_at': None, 'restarts': 0}

DATA_RE = re.compile(
    r"ch=\s*(?P<ch>\d+).*UAP=(?P<uap>[0-9a-fA-F]{2}).*LAP=(?P<lap>[0-9a-fA-F]{6})"
    r".*clkn=(?P<clkn>\d+).*clk_offset=(?P<cfo>\d+).*s=(?P<rssi>-?\d+)",
    re.IGNORECASE)

_last_emit = {}
_live_uap  = {}

def process_packet(raw):
    clkn         = int(raw['clkn'])
    role         = "Master" if (clkn & 2) == 0 else "Slave"
    lap          = raw['lap']
    now          = time.strftime("%Y-%m-%d %H:%M:%S")
    ts           = time.time()
    ch, rssi     = int(raw['ch']), int(raw['rssi'])
    uap_raw      = raw['uap'].lower()
    uap_resolved = uap_raw != 'ff'
    prev_live    = _live_uap.get(lap)
    _live_uap[lap] = uap_raw

    uap_conflict = (prev_live and prev_live != 'ff' and uap_resolved and prev_live != uap_raw)

    with get_db() as db:
        db.execute("""
            INSERT INTO devices (lap,uap,role,rssi,ch,cfo,packets,first_seen,last_seen)
            VALUES (:lap,:uap,:role,:rssi,:ch,:cfo,1,:now,:now)
            ON CONFLICT(lap) DO UPDATE SET
                uap=CASE WHEN :uap_resolved THEN excluded.uap ELSE uap END,
                role=excluded.role, rssi=excluded.rssi, ch=excluded.ch,
                cfo=excluded.cfo, packets=packets+1, last_seen=excluded.last_seen
        """, {'lap':lap,'uap':uap_raw,'uap_resolved':uap_resolved,'role':role,
              'rssi':rssi,'ch':ch,'cfo':int(raw['cfo']),'now':now})
        db.execute("UPDATE channel_rssi    SET rssi=?,updated_at=? WHERE ch=?", (rssi,ts,ch))
        db.execute("UPDATE channel_packets SET count=count+1,rssi=? WHERE ch=?", (rssi,ch))
        db.commit()

    # Feed behavioral analyzer (in-memory, no I/O)
    analyzer.record_packet(lap, uap_raw, ch, rssi, ts)

    if uap_conflict:
        msg = f"UAP conflict for LAP {lap}: was {prev_live}, now {uap_raw}"
        add_alert('critical','sniff', msg, lap=lap, uap=uap_raw)
        socketio.emit('uap_conflict',{'lap':lap,'uap_prev':prev_live,'uap_new':uap_raw})

    if ts - _last_emit.get(lap, 0) >= 1.0:
        _last_emit[lap] = ts
        socketio.emit('channel_update',{'ch':ch,'rssi':rssi})

def _run_ubertooth():
    global _ubertooth_proc
    cmd = ["stdbuf","-oL","ubertooth-rx","-z"]
    with _ubertooth_lock:
        if _ubertooth_state['running']: return
        _ubertooth_proc = subprocess.Popen(
            cmd, stdout=subprocess.PIPE, stderr=subprocess.STDOUT, text=True, bufsize=1)
        _ubertooth_state['running']    = True
        _ubertooth_state['started_at'] = time.time()
    socketio.emit('ubertooth_status', _ubertooth_status_dict())
    print("[UBERTOOTH] started")
    try:
        for line in iter(_ubertooth_proc.stdout.readline, ""):
            m = DATA_RE.search(line.strip())
            if m: process_packet(m.groupdict())
    finally:
        with _ubertooth_lock:
            _ubertooth_state['running'] = False
            _ubertooth_proc = None
        socketio.emit('ubertooth_status', _ubertooth_status_dict())
        print("[UBERTOOTH] stopped")

def ubertooth_start():
    if _ubertooth_state['running']: return {'ok': False, 'error': 'already running'}
    threading.Thread(target=_run_ubertooth, daemon=True).start()
    return {'ok': True}

def ubertooth_stop():
    global _ubertooth_proc
    with _ubertooth_lock:
        if _ubertooth_proc:
            _ubertooth_proc.terminate()
            return {'ok': True}
    return {'ok': False, 'error': 'not running'}

def _ubertooth_status_dict():
    uptime = None
    if _ubertooth_state['running'] and _ubertooth_state['started_at']:
        uptime = int(time.time() - _ubertooth_state['started_at'])
    return {'running': _ubertooth_state['running'],
            'uptime':  uptime,
            'restarts': _ubertooth_state['restarts']}

def ubertooth_watchdog():
    """Auto-restart ubertooth every N hours if configured."""
    while True:
        time.sleep(60)
        with get_db() as db:
            row = db.execute("SELECT ubertooth_restart_hours FROM sensors WHERE name=?",
                             (config.SENSOR_NAME,)).fetchone()
        hours = row['ubertooth_restart_hours'] if row else 0
        if not hours or not _ubertooth_state['running']: continue
        elapsed = time.time() - (_ubertooth_state['started_at'] or 0)
        if elapsed >= hours * 3600:
            print(f"[WATCHDOG] restarting ubertooth after {hours}h")
            ubertooth_stop()
            time.sleep(3)
            _ubertooth_state['restarts'] += 1
            ubertooth_start()
            add_alert('info','sniff',f"Ubertooth auto-restarted after {hours}h")

# ─── BLUETOOTH SCAN ───────────────────────────────────────────────────────────

_scan_lock    = threading.Lock()
_scan_state   = {'running': False, 'started_at': None, 'last_run': None, 'count': 0}
MAC_RE        = re.compile(r'([0-9A-Fa-f]{2}:){5}[0-9A-Fa-f]{2}')

def mac_to_parts(mac):
    """Split XX:XX:XX:XX:XX:XX into nap(4B), uap(1B), lap(3B) as hex strings."""
    parts = mac.upper().replace(':','')
    nap = parts[0:4]
    uap = parts[4:6]
    lap = parts[6:12]
    return nap.lower(), uap.lower(), lap.lower()

def _run_scan(duration=None):
    if not _scan_lock.acquire(blocking=False):
        return {'ok': False, 'error': 'scan already running'}
    duration = duration or config.SCAN_DURATION_SEC
    _scan_state['running']    = True
    _scan_state['started_at'] = time.time()
    socketio.emit('scan_status', _scan_status_dict())

    # Get current sensor position
    with get_db() as db:
        sensor = db.execute("SELECT * FROM sensors WHERE name=?",
                            (config.SENSOR_NAME,)).fetchone()
    sensor = dict(sensor) if sensor else {}
    lat = sensor.get('gps_lat') if sensor.get('gps_fix') else sensor.get('manual_lat')
    lon = sensor.get('gps_lon') if sensor.get('gps_fix') else sensor.get('manual_lon')
    now = time.strftime("%Y-%m-%d %H:%M:%S")

    found = {}  # mac → {name, rssi}

    try:
        # Use bluetoothctl scan with timeout
        proc = subprocess.Popen(
            ['bluetoothctl'], stdin=subprocess.PIPE,
            stdout=subprocess.PIPE, stderr=subprocess.STDOUT, text=True)

        def _feed():
            time.sleep(0.5)
            proc.stdin.write("scan bredr\n"); proc.stdin.flush()
            time.sleep(duration)
            proc.stdin.write("scan off\n"); proc.stdin.flush()
            time.sleep(1)
            proc.stdin.write("quit\n");    proc.stdin.flush()

        feeder = threading.Thread(target=_feed, daemon=True)
        feeder.start()

        # Compile patterns — strip ANSI escape codes first (bluetoothctl uses colour)
        _ansi_re = re.compile(r'\x1b\[[0-9;]*[mGKHF]')
        dev_re   = re.compile(r'\[NEW\]\s+Device\s+([0-9A-Fa-f:]{17})\s+(.*)')
        rssi_re  = re.compile(r'RSSI[:\s]+(-?\d+)')
        last_mac = None

        for line in iter(proc.stdout.readline, ""):
            line = _ansi_re.sub('', line).strip()   # strip colour codes
            m = dev_re.search(line)
            if m:
                last_mac = m.group(1).upper()
                # Drop duplicate dash-form address bluetoothctl appends when no name is known
                raw_name = m.group(2).strip()
                # If the 'name' is just the MAC in dash form (XX-XX-…), treat as unnamed
                name = '' if re.fullmatch(r'[0-9A-Fa-f]{2}(-[0-9A-Fa-f]{2}){5}', raw_name) else raw_name
                if last_mac not in found:
                    found[last_mac] = {'name': name, 'rssi': -100}
            r = rssi_re.search(line)
            if r and last_mac:
                found[last_mac]['rssi'] = int(r.group(1))

        proc.wait(timeout=5)
        feeder.join(timeout=2)

        # Persist results & cross-reference
        with get_db() as db:
            for mac, info in found.items():
                nap, uap, lap = mac_to_parts(mac)
                db.execute("""
                    INSERT INTO scan_results
                        (mac,name,uap,lap,nap,rssi,sensor_name,sensor_lat,sensor_lon,first_seen,last_seen,scan_count)
                    VALUES (?,?,?,?,?,?,?,?,?,?,?,1)
                    ON CONFLICT(mac) DO UPDATE SET
                        name=excluded.name, uap=excluded.uap, lap=excluded.lap,
                        nap=excluded.nap,   rssi=excluded.rssi,
                        sensor_name=excluded.sensor_name,
                        sensor_lat=excluded.sensor_lat, sensor_lon=excluded.sensor_lon,
                        last_seen=excluded.last_seen, scan_count=scan_count+1
                """, (mac, info['name'], uap, lap, nap, info['rssi'],
                      config.SENSOR_NAME, lat, lon, now, now))

                # Cross-reference: does sniff DB have this LAP with a different UAP?
                sniff = db.execute(
                    "SELECT uap FROM devices WHERE lap=?", (lap,)).fetchone()
                if sniff:
                    sniff_uap = sniff['uap'].lower()
                    if sniff_uap not in ('ff','--','') and sniff_uap != uap:
                        msg = (f"UAP mismatch: scan MAC {mac} → UAP={uap}, "
                               f"sniff LAP={lap} → UAP={sniff_uap}")
                        # Avoid duplicate alerts
                        existing = db.execute(
                            "SELECT id FROM alerts WHERE lap=? AND source='xref' "
                            "AND message=? AND dismissed=0", (lap, msg)).fetchone()
                        if not existing:
                            db.execute(
                                "INSERT INTO alerts (ts,severity,source,lap,uap,mac,message) "
                                "VALUES (?,?,?,?,?,?,?)",
                                (now,'critical','xref', lap, uap, mac, msg))
                            socketio.emit('new_alert',{
                                'ts':now,'severity':'critical','source':'xref',
                                'lap':lap,'uap':uap,'mac':mac,'message':msg})
            db.commit()

        _scan_state['count'] += len(found)
        _scan_state['last_run'] = now
        print(f"[SCAN] found {len(found)} devices")
        socketio.emit('scan_complete', {'count': len(found), 'ts': now})

    except Exception as e:
        print(f"[SCAN] error: {e}")
        add_alert('warning','scan',f"Scan error: {e}")
    finally:
        _scan_state['running'] = False
        _scan_lock.release()
        socketio.emit('scan_status', _scan_status_dict())

def _scan_status_dict():
    uptime = None
    if _scan_state['running'] and _scan_state['started_at']:
        uptime = int(time.time() - _scan_state['started_at'])
    return {'running':  _scan_state['running'],
            'uptime':   uptime,
            'last_run': _scan_state['last_run'],
            'count':    _scan_state['count']}

def scan_scheduler():
    """Auto-scan every N hours if configured."""
    while True:
        time.sleep(60)
        with get_db() as db:
            row = db.execute("SELECT scan_interval_hours FROM sensors WHERE name=?",
                             (config.SENSOR_NAME,)).fetchone()
        hours = row['scan_interval_hours'] if row else 0
        if not hours or _scan_state['running']: continue
        last = _scan_state['last_run']
        if last is None:
            last_ts = 0
        else:
            try:
                import datetime
                last_ts = datetime.datetime.strptime(last, "%Y-%m-%d %H:%M:%S").timestamp()
            except Exception:
                last_ts = 0
        if time.time() - last_ts >= hours * 3600:
            print(f"[SCHEDULER] auto-scan triggered")
            threading.Thread(target=_run_scan, daemon=True).start()

# ─── REST API ─────────────────────────────────────────────────────────────────

# ── Ubertooth control ──────────────────────────────────────────────
@app.route('/api/ubertooth/status')
def api_ubertooth_status(): return jsonify(_ubertooth_status_dict())

@app.route('/api/ubertooth/start',  methods=['POST'])
def api_ubertooth_start():  return jsonify(ubertooth_start())

@app.route('/api/ubertooth/stop',   methods=['POST'])
def api_ubertooth_stop():   return jsonify(ubertooth_stop())

@app.route('/api/ubertooth/restart_interval', methods=['PATCH'])
def api_ubertooth_restart_interval():
    hours = float(request.get_json(force=True).get('hours', 0))
    with get_db() as db:
        db.execute("UPDATE sensors SET ubertooth_restart_hours=? WHERE name=?",
                   (hours, config.SENSOR_NAME))
        db.commit()
    return jsonify({'ok': True, 'hours': hours})

# ── Scan control ───────────────────────────────────────────────────
@app.route('/api/scan/status')
def api_scan_status(): return jsonify(_scan_status_dict())

@app.route('/api/scan/start', methods=['POST'])
def api_scan_start():
    data     = request.get_json(force=True) or {}
    duration = int(data.get('duration', config.SCAN_DURATION_SEC))
    threading.Thread(target=_run_scan, args=(duration,), daemon=True).start()
    return jsonify({'ok': True})

@app.route('/api/scan/interval', methods=['PATCH'])
def api_scan_interval():
    hours = float(request.get_json(force=True).get('hours', 0))
    with get_db() as db:
        db.execute("UPDATE sensors SET scan_interval_hours=? WHERE name=?",
                   (hours, config.SENSOR_NAME))
        db.commit()
    return jsonify({'ok': True, 'hours': hours})

@app.route('/api/scan/results')
def api_scan_results():
    page     = max(1, int(request.args.get('page', 1)))
    per_page = max(1, min(200, int(request.args.get('per_page', 25))))
    q        = request.args.get('q','').strip().lower()
    offset   = (page - 1) * per_page
    where    = "1=1"
    params   = []
    if q:
        where  = "(lower(mac) LIKE ? OR lower(name) LIKE ? OR lower(uap) LIKE ? OR lower(lap) LIKE ? OR lower(alias) LIKE ? OR lower(location) LIKE ?)"
        params = [f'%{q}%'] * 6
    with get_db() as db:
        total = db.execute(f"SELECT COUNT(*) FROM scan_results WHERE {where}", params).fetchone()[0]
        rows  = db.execute(
            f"SELECT * FROM scan_results WHERE {where} ORDER BY last_seen DESC LIMIT ? OFFSET ?",
            params + [per_page, offset]).fetchall()
    result = []
    for r in rows:
        d = dict(r)
        # Cross-ref with sniff devices
        with get_db() as db2:
            sniff = db2.execute("SELECT uap,packets FROM devices WHERE lap=?",
                                (d['lap'],)).fetchone()
        d['sniff_uap']     = sniff['uap']     if sniff else None
        d['sniff_packets'] = sniff['packets'] if sniff else None
        d['xref_conflict'] = (sniff and sniff['uap'] not in ('ff','--','')
                              and sniff['uap'].lower() != d['uap'].lower())
        result.append(d)
    return jsonify({'results': result, 'total': total,
                    'page': page, 'per_page': per_page,
                    'pages': max(1, -(-total // per_page))})

@app.route('/api/scan/result/<mac>', methods=['PATCH'])
def api_scan_result_patch(mac):
    data = request.get_json(force=True)
    fields = {}
    if 'alias'       in data: fields['alias']       = str(data['alias'])[:64]
    if 'location'    in data: fields['location']    = str(data['location'])[:128]
    if 'whitelisted' in data: fields['whitelisted'] = 1 if data['whitelisted'] else 0
    if not fields: return jsonify({'error': 'nothing to update'}), 400
    set_clause = ", ".join(f"{k}=:{k}" for k in fields)
    fields['mac'] = mac
    with get_db() as db:
        db.execute(f"UPDATE scan_results SET {set_clause} WHERE mac=:mac", fields)
        db.commit()
    return jsonify({'ok': True})

# ── Devices (sniff) ────────────────────────────────────────────────
@app.route('/api/devices')
def api_devices():
    page     = max(1, int(request.args.get('page', 1)))
    per_page = max(1, min(200, int(request.args.get('per_page', 25))))
    show_all = request.args.get('show_all','0') == '1'
    q        = request.args.get('q','').strip().lower()
    offset   = (page - 1) * per_page
    base     = "1=1" if show_all else "(packets>=10 OR (uap!='--' AND uap!=''))"
    params   = []
    if q:
        base += " AND (lower(lap) LIKE ? OR lower(uap) LIKE ? OR lower(alias) LIKE ? OR lower(location) LIKE ?)"
        params = [f'%{q}%'] * 4
    where = base
    with get_db() as db:
        total = db.execute(f"SELECT COUNT(*) FROM devices WHERE {where}", params).fetchone()[0]
        rows  = db.execute(f"SELECT * FROM devices WHERE {where} ORDER BY packets DESC LIMIT ? OFFSET ?",
                           params + [per_page, offset]).fetchall()
    result = []
    for r in rows:
        d = dict(r)
        live = _live_uap.get(d['lap'])
        d['uap_db']       = d['uap']
        d['uap_live']     = live
        d['uap_cached']   = (live == 'ff' and d['uap'] not in ('ff','--',''))
        d['uap_conflict'] = (live and live != 'ff' and d['uap'] not in ('ff','--','') and live != d['uap'])
        result.append(d)
    return jsonify({'devices': result, 'total': total, 'page': page,
                    'per_page': per_page, 'pages': max(1, -(-total // per_page))})

@app.route('/api/channel_events')
def api_channel_events():
    with get_db() as db:
        rows = db.execute("SELECT ch,count,rssi FROM channel_packets ORDER BY ch").fetchall()
    return jsonify([dict(r) for r in rows])

@app.route('/api/device/<lap>', methods=['PATCH'])
def api_update_device(lap):
    data, fields = request.get_json(force=True), {}
    if 'alias'       in data: fields['alias']       = str(data['alias'])[:64]
    if 'location'    in data: fields['location']    = str(data['location'])[:128]
    if 'whitelisted' in data: fields['whitelisted'] = 1 if data['whitelisted'] else 0
    if not fields: return jsonify({'error': 'nothing to update'}), 400
    set_clause = ", ".join(f"{k}=:{k}" for k in fields)
    fields['lap'] = lap
    with get_db() as db:
        db.execute(f"UPDATE devices SET {set_clause} WHERE lap=:lap", fields)
        db.commit()
    return jsonify({'ok': True})

# ── Sensor ─────────────────────────────────────────────────────────
@app.route('/api/sensor', methods=['GET'])
def api_sensor_get():
    with get_db() as db:
        row = db.execute("SELECT * FROM sensors WHERE name=?", (config.SENSOR_NAME,)).fetchone()
    return jsonify(dict(row) if row else {})

@app.route('/api/sensor', methods=['PATCH'])
def api_sensor_patch():
    data, fields = request.get_json(force=True), {}
    for k in ('manual_lat','manual_lon'):
        if k in data:
            v = data[k]
            fields[k] = float(v) if v not in (None,'') else None
    if not fields: return jsonify({'error': 'nothing to update'}), 400
    fields['updated_at'] = time.strftime("%Y-%m-%d %H:%M:%S")
    fields['name']       = config.SENSOR_NAME
    set_clause = ", ".join(f"{k}=:{k}" for k in fields if k != 'name')
    with get_db() as db:
        db.execute(f"UPDATE sensors SET {set_clause} WHERE name=:name", fields)
        db.commit()
    return jsonify({'ok': True})

# ── Alerts ─────────────────────────────────────────────────────────
@app.route('/api/alerts')
def api_alerts():
    dismissed = request.args.get('dismissed','0') == '1'
    with get_db() as db:
        rows = db.execute(
            "SELECT * FROM alerts WHERE dismissed=? ORDER BY ts DESC LIMIT 200",
            (1 if dismissed else 0,)).fetchall()
    return jsonify([dict(r) for r in rows])

@app.route('/api/alerts/<int:alert_id>/dismiss', methods=['POST'])
def api_alert_dismiss(alert_id):
    with get_db() as db:
        db.execute("UPDATE alerts SET dismissed=1 WHERE id=?", (alert_id,))
        db.commit()
    return jsonify({'ok': True})

@app.route('/api/alerts/dismiss_all', methods=['POST'])
def api_alerts_dismiss_all():
    with get_db() as db:
        db.execute("UPDATE alerts SET dismissed=1 WHERE dismissed=0")
        db.commit()
    return jsonify({'ok': True})

# ── Actions: l2ping + export ───────────────────────────────────────
import uuid as _uuid

def build_mac(uap, lap, nap='0000'):
    """Build a full XX:XX:XX:XX:XX:XX MAC from NAP+UAP+LAP hex strings."""
    raw = (nap.replace(':','') + uap.replace(':','') + lap.replace(':',''))
    raw = raw.zfill(12)[:12]
    return ':'.join(raw[i:i+2] for i in range(0,12,2)).upper()

# Short-lived ping jobs: token -> {mac, count}
_ping_jobs = {}

@app.route('/api/l2ping', methods=['POST'])
def api_l2ping_post():
    """Validate target, store job, return stream token."""
    data  = request.get_json(force=True)
    count = str(max(1, min(50, int(data.get('count', 5)))))

    if 'mac' in data and MAC_RE.match(data['mac'].strip()):
        mac = data['mac'].strip().upper()
    elif 'uap' in data and 'lap' in data:
        uap = data['uap'].strip().lower()
        lap = data['lap'].strip().lower()
        if uap in ('ff','--','') or len(uap) != 2 or len(lap) != 6:
            return jsonify({'error': 'UAP not resolved'}), 400
        nap = data.get('nap','0000').strip().lower() or '0000'
        mac = build_mac(uap, lap, nap)
    else:
        return jsonify({'error': 'provide mac or uap+lap'}), 400

    token = _uuid.uuid4().hex
    if len(_ping_jobs) >= 32:
        _ping_jobs.pop(next(iter(_ping_jobs)))
    _ping_jobs[token] = {'mac': mac, 'count': count}
    return jsonify({'ok': True, 'token': token, 'mac': mac})

@app.route('/api/l2ping/stream/<token>')
def api_l2ping_stream(token):
    """SSE stream — client opens EventSource on this URL after POST."""
    job = _ping_jobs.pop(token, None)

    def generate(job=job):
        if not job:
            yield "data: [error] invalid or expired token\n\n"
            return
        mac, count = job['mac'], job['count']
        yield f"data: Pinging {mac} ({count} packets)...\n\n"
        try:
            proc = subprocess.Popen(
                ['l2ping', '-i', config.HCI_DEVICE, '-c', count, mac],
                stdout=subprocess.PIPE, stderr=subprocess.STDOUT,
                text=True, bufsize=1)
            for line in iter(proc.stdout.readline, ''):
                s = line.rstrip()
                if s:
                    yield f"data: {s}\n\n"
            proc.wait()
            yield "data: [done]\n\n"
        except FileNotFoundError:
            yield f"data: [error] l2ping not found on {config.HCI_DEVICE} — run: sudo setcap cap_net_raw+eip $(which l2ping)\n\n"
        except Exception as e:
            yield f"data: [error] {e}\n\n"

    return Response(stream_with_context(generate()),
                    mimetype='text/event-stream',
                    headers={'Cache-Control': 'no-cache', 'X-Accel-Buffering': 'no'})


@app.route('/api/export', methods=['POST'])
def api_export():
    """Export selected sniff or scan rows as CSV for direction finding."""
    data   = request.get_json(force=True)
    source = data.get('source','sniff')   # 'sniff' or 'scan'
    ids    = data.get('ids', [])           # list of lap (sniff) or mac (scan)
    if not ids: return jsonify({'error': 'no ids'}), 400

    out = io.StringIO()
    w   = csv.writer(out)

    if source == 'sniff':
        w.writerow(['lap','uap','alias','location','rssi','packets','role','last_seen'])
        placeholders = ','.join('?' for _ in ids)
        with get_db() as db:
            rows = db.execute(
                f"SELECT lap,uap,alias,location,rssi,packets,role,last_seen "
                f"FROM devices WHERE lap IN ({placeholders})", ids).fetchall()
        for r in rows: w.writerow(list(r))
    else:
        w.writerow(['mac','name','uap','lap','nap','alias','location','rssi','last_seen'])
        placeholders = ','.join('?' for _ in ids)
        with get_db() as db:
            rows = db.execute(
                f"SELECT mac,name,uap,lap,nap,alias,location,rssi,last_seen "
                f"FROM scan_results WHERE mac IN ({placeholders})", ids).fetchall()
        for r in rows: w.writerow(list(r))

    out.seek(0)
    return Response(out.read(), mimetype='text/csv',
                    headers={'Content-Disposition': f'attachment; filename=export_{source}.csv'})


# -- Behavioral analysis ------------------------------------------------
@app.route('/api/behavior/events')
def api_behavior_events():
    dismissed = request.args.get('dismissed','0') == '1'
    lap       = request.args.get('lap','').strip()
    limit     = min(500, int(request.args.get('limit', 200)))
    clauses   = ['dismissed=' + ('1' if dismissed else '0')]
    params    = []
    if lap:
        clauses.append('lap=?'); params.append(lap)
    where = ' AND '.join(clauses)
    with get_db() as db:
        rows = db.execute(
            'SELECT * FROM behavioral_events WHERE ' + where + ' ORDER BY ts DESC LIMIT ?',
            params + [limit]).fetchall()
    return jsonify([dict(r) for r in rows])

@app.route('/api/behavior/events/<int:eid>/dismiss', methods=['POST'])
def api_behavior_dismiss(eid):
    with get_db() as db:
        db.execute('UPDATE behavioral_events SET dismissed=1 WHERE id=?', (eid,))
        db.commit()
    return jsonify({'ok': True})

@app.route('/api/behavior/timeline')
def api_behavior_timeline():
    lap   = request.args.get('lap','').strip()
    hours = min(168, int(request.args.get('hours', 24)))
    if not lap:
        return jsonify({'error': 'lap required'}), 400
    cutoff = time.time() - hours * 3600
    with get_db() as db:
        rows = db.execute(
            'SELECT ts_start,ts_end,packets,rssi_avg,rssi_min,rssi_max,ch_count '
            'FROM activity_blocks WHERE lap=? AND ts_start>=? ORDER BY ts_start',
            (lap, cutoff)).fetchall()
    return jsonify([dict(r) for r in rows])

@app.route('/api/behavior/heatmap')
def api_behavior_heatmap():
    lap  = request.args.get('lap','').strip()
    days = min(90, int(request.args.get('days', 7)))
    if not lap:
        return jsonify({'error': 'lap required'}), 400
    cutoff = time.time() - days * 86400
    with get_db() as db:
        rows = db.execute(
            "SELECT "
            "CAST(strftime('%H', datetime(ts_start,'unixepoch','localtime')) AS INTEGER) as hour,"
            "CAST(strftime('%w', datetime(ts_start,'unixepoch','localtime')) AS INTEGER) as dow,"
            "SUM(packets) as pkts "
            "FROM activity_blocks WHERE lap=? AND ts_start>=? GROUP BY hour,dow",
            (lap, cutoff)).fetchall()
    return jsonify([dict(r) for r in rows])

@app.route('/api/behavior/summary')
def api_behavior_summary():
    hours      = min(168, int(request.args.get('hours', 24)))
    page       = max(1,   int(request.args.get('page', 1)))
    per_page   = max(1,   min(200, int(request.args.get('per_page', 25))))
    q          = request.args.get('q','').strip().lower()
    min_blocks = max(1,   int(request.args.get('min_blocks', 3)))
    min_pkts   = max(1,   int(request.args.get('min_packets', 15)))
    offset     = (page - 1) * per_page
    cutoff     = time.time() - hours * 3600

    min_span   = max(0, int(request.args.get('min_span', 25)))

    # Build WHERE / HAVING — search on lap, uap, alias
    having_clauses = ['blocks >= ?', 'total_packets >= ?',
                      '(MAX(ab.ts_end) - MIN(ab.ts_start)) >= ?']
    having_params  = [min_blocks, min_pkts, min_span]
    where_clause   = 'ab.ts_start >= ?'
    where_params   = [cutoff]
    if q:
        where_clause += " AND (lower(ab.lap) LIKE ? OR lower(COALESCE(d.uap,'')) LIKE ? OR lower(COALESCE(d.alias,'')) LIKE ? OR lower(COALESCE(d.location,'')) LIKE ?)"
        where_params += [f'%{q}%'] * 4

    base_sql = (
        "SELECT ab.lap, COALESCE(d.uap,'--') as uap,"
        " COALESCE(d.alias,'') as alias, COALESCE(d.location,'') as location,"
        " COUNT(ab.id) as blocks, SUM(ab.packets) as total_packets,"
        " AVG(ab.rssi_avg) as rssi_avg,"
        " MIN(ab.ts_start) as first_active, MAX(ab.ts_end) as last_active,"
        " (MAX(ab.ts_end) - MIN(ab.ts_start)) as span_seconds,"
        " COUNT(be.id) as event_count"
        " FROM activity_blocks ab"
        " LEFT JOIN devices d ON d.lap=ab.lap"
        " LEFT JOIN behavioral_events be ON be.lap=ab.lap AND be.dismissed=0"
        f" WHERE {where_clause}"
        " GROUP BY ab.lap"
        " HAVING " + " AND ".join(having_clauses)
    )
    all_params = where_params + having_params

    with get_db() as db:
        total_rows = db.execute(
            f"SELECT COUNT(*) FROM ({base_sql})", all_params).fetchone()[0]
        rows = db.execute(
            base_sql + " ORDER BY total_packets DESC LIMIT ? OFFSET ?",
            all_params + [per_page, offset]).fetchall()

    return jsonify({
        'summary':  [dict(r) for r in rows],
        'total':    total_rows,
        'page':     page,
        'per_page': per_page,
        'pages':    max(1, -(-total_rows // per_page)),
        'min_blocks':  min_blocks,
        'min_packets': min_pkts,
        'min_span':    min_span,
    })

@app.route('/')
def index(): return render_template('index.html')

# ─── MAIN ─────────────────────────────────────────────────────────────────────

if __name__ == '__main__':
    init_db()
    threading.Thread(target=gps_worker,          daemon=True).start()
    threading.Thread(target=ubertooth_watchdog,  daemon=True).start()
    threading.Thread(target=scan_scheduler,      daemon=True).start()
    analyzer.set_socketio(socketio)
    threading.Thread(target=analyzer.block_flusher,     daemon=True).start()
    threading.Thread(target=analyzer.behavior_analyzer, daemon=True).start()
    # Auto-start ubertooth on launch
    ubertooth_start()
    socketio.run(app, host=config.HOST, port=config.PORT, allow_unsafe_werkzeug=True )
