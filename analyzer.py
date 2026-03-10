"""
analyzer.py — BT-EDR behavioral analysis engine

Two workers run as daemon threads launched from app.py:

  block_flusher()    — aggregates in-memory packet events into 10s
                       activity_blocks rows every FLUSH_INTERVAL seconds.

  behavior_analyzer()— runs every ANALYZE_INTERVAL seconds over recent
                       activity_blocks and writes detected patterns to
                       behavioral_events (which feed the alerts system).

The packet hot-path in app.py calls:
  record_packet(lap, uap, ch, rssi, ts)
which is purely in-memory and never blocks on I/O.
"""

import time
import math
import threading
import sqlite3
from collections import defaultdict
from contextlib import contextmanager
import config

# ── tunables ──────────────────────────────────────────────────────
FLUSH_INTERVAL   = 10        # seconds per activity block
ANALYZE_INTERVAL = 120       # run detectors every 2 min
NIGHT_START      = 0         # 00:00
NIGHT_END        = 6         # 06:00
SPIKE_RATIO      = 5.0       # packet_count / baseline to flag spike
SPIKE_MIN_PKTS   = 20        # minimum packets in window to consider spike
PERIODIC_MIN_BLOCKS = 6      # need at least N blocks to detect periodicity
PERIODIC_CORR_THRESH = 0.65  # autocorrelation threshold
HOP_MIN_CHANNELS = 8         # unique channels in one block = high hop rate
SILENCE_HOURS    = 1.0       # hours of silence before spike is "sudden"

# Minimum evidence thresholds — LAPs below these are considered noise/glitches
# and are skipped in ALL detectors AND excluded from the summary table.
MIN_BLOCKS        = 3    # need at least N flushed blocks
MIN_PACKETS       = 15   # need at least N total packets across all blocks
MIN_SPAN_SECONDS  = 25   # first→last block must span at least this many seconds
                         # (filters one-off glitches that write 1 block then vanish)

# Override defaults from config.py if present
try:
    MIN_BLOCKS       = config.ANALYSIS_MIN_BLOCKS
    MIN_PACKETS      = config.ANALYSIS_MIN_PACKETS
    MIN_SPAN_SECONDS = config.ANALYSIS_MIN_SPAN_SECONDS
except AttributeError:
    pass  # older config.py — defaults above apply

# ── in-memory accumulator ─────────────────────────────────────────
# Structure: {lap: {'uap': str, 'pkts': int, 'rssi': [], 'chs': set, 'start': float}}
_acc      = defaultdict(lambda: {'uap':'ff','pkts':0,'rssi':[],'chs':set(),'start':None})
_acc_lock = threading.Lock()

# socketio reference — injected by app.py after import
_socketio = None

def set_socketio(sio):
    global _socketio
    _socketio = sio

# ── public API called from app.py process_packet ──────────────────

def record_packet(lap: str, uap: str, ch: int, rssi: int, ts: float):
    """Hot path — purely in-memory, no I/O."""
    with _acc_lock:
        e = _acc[lap]
        if e['start'] is None:
            e['start'] = ts
        if uap != 'ff':
            e['uap'] = uap
        e['pkts']  += 1
        e['rssi'].append(rssi)
        e['chs'].add(ch)

# ── database helpers ──────────────────────────────────────────────

@contextmanager
def _db():
    conn = sqlite3.connect(config.DB_PATH)
    conn.row_factory = sqlite3.Row
    try:
        yield conn
    finally:
        conn.close()

def init_tables():
    with _db() as db:
        db.execute("""
            CREATE TABLE IF NOT EXISTS activity_blocks (
                id         INTEGER PRIMARY KEY AUTOINCREMENT,
                lap        TEXT,
                uap        TEXT,
                ts_start   REAL,   -- unix epoch
                ts_end     REAL,
                packets    INTEGER,
                rssi_min   REAL,
                rssi_max   REAL,
                rssi_avg   REAL,
                ch_count   INTEGER,  -- unique channels seen
                ch_mask    TEXT      -- hex bitmask of channels (79 bits, stored as hex string)
            )""")
        # Migrate ch_mask column from INTEGER to TEXT if needed (one-time)
        try:
            info = db.execute("PRAGMA table_info(activity_blocks)").fetchall()
            for col in info:
                if col['name'] == 'ch_mask' and col['type'].upper() == 'INTEGER':
                    # SQLite can't ALTER COLUMN type — recreate the table
                    db.execute("ALTER TABLE activity_blocks RENAME TO activity_blocks_old")
                    db.execute("""
                        CREATE TABLE activity_blocks (
                            id         INTEGER PRIMARY KEY AUTOINCREMENT,
                            lap        TEXT, uap TEXT,
                            ts_start   REAL, ts_end REAL,
                            packets    INTEGER,
                            rssi_min   REAL, rssi_max REAL, rssi_avg REAL,
                            ch_count   INTEGER,
                            ch_mask    TEXT
                        )""")
                    db.execute("INSERT INTO activity_blocks SELECT id,lap,uap,ts_start,ts_end,packets,rssi_min,rssi_max,rssi_avg,ch_count,CAST(ch_mask AS TEXT) FROM activity_blocks_old")
                    db.execute("DROP TABLE activity_blocks_old")
                    db.commit()
                    print("[ANALYZER] migrated ch_mask column INTEGER→TEXT")
                    break
        except Exception as e:
            print(f"[ANALYZER] migration check: {e}")

        db.execute("CREATE INDEX IF NOT EXISTS idx_ab_lap    ON activity_blocks(lap)")
        db.execute("CREATE INDEX IF NOT EXISTS idx_ab_start  ON activity_blocks(ts_start)")

        db.execute("""
            CREATE TABLE IF NOT EXISTS behavioral_events (
                id         INTEGER PRIMARY KEY AUTOINCREMENT,
                ts         TEXT,
                detector   TEXT,    -- night_burst / new_device_night / spike /
                                    -- periodic / high_hop
                severity   TEXT,
                lap        TEXT,
                uap        TEXT,
                message    TEXT,
                evidence   TEXT,    -- JSON blob with supporting numbers
                dismissed  INTEGER DEFAULT 0
            )""")
        db.execute("CREATE INDEX IF NOT EXISTS idx_be_lap ON behavioral_events(lap)")
        db.commit()

# ── block flusher ─────────────────────────────────────────────────

def _flush_once(now: float):
    with _acc_lock:
        snapshot = dict(_acc)
        _acc.clear()

    if not snapshot:
        return

    rows = []
    for lap, e in snapshot.items():
        if not e['pkts']:
            continue
        rssi_list = e['rssi']
        ch_mask_int = 0
        for ch in e['chs']:
            if 0 <= ch < 79:
                ch_mask_int |= (1 << ch)
        rows.append((
            lap,
            e['uap'],
            e['start'] or (now - FLUSH_INTERVAL),
            now,
            e['pkts'],
            min(rssi_list),
            max(rssi_list),
            sum(rssi_list) / len(rssi_list),
            len(e['chs']),
            hex(ch_mask_int),   # store as '0x…' string — avoids 64-bit overflow
        ))

    # Drop single-packet glitch blocks before writing
    rows = [r for r in rows if r[4] >= 2]  # r[4] = packets

    if rows:
        with _db() as db:
            db.executemany("""
                INSERT INTO activity_blocks
                    (lap,uap,ts_start,ts_end,packets,rssi_min,rssi_max,rssi_avg,ch_count,ch_mask)
                VALUES (?,?,?,?,?,?,?,?,?,?)""", rows)
            db.commit()

def block_flusher():
    """Flush accumulated packets to DB every FLUSH_INTERVAL seconds."""
    init_tables()
    while True:
        time.sleep(FLUSH_INTERVAL)
        try:
            _flush_once(time.time())
        except Exception as e:
            print(f"[FLUSHER] error: {e}")

# ── behavioral detectors ──────────────────────────────────────────

import json as _json
from datetime import datetime as _dt

def _now_str():
    return time.strftime("%Y-%m-%d %H:%M:%S")

def _already_flagged(db, detector, lap, since_hours=6):
    """Avoid duplicate alerts within a time window."""
    cutoff = time.time() - since_hours * 3600
    cutoff_str = time.strftime("%Y-%m-%d %H:%M:%S", time.localtime(cutoff))
    row = db.execute(
        "SELECT id FROM behavioral_events WHERE detector=? AND lap=? AND ts>=? AND dismissed=0",
        (detector, lap, cutoff_str)).fetchone()
    return row is not None

def _emit_event(db, detector, severity, lap, uap, message, evidence: dict):
    ts = _now_str()
    ev = _json.dumps(evidence)
    db.execute("""
        INSERT INTO behavioral_events (ts,detector,severity,lap,uap,message,evidence)
        VALUES (?,?,?,?,?,?,?)""", (ts, detector, severity, lap, uap, message, ev))
    if _socketio:
        _socketio.emit('behavioral_event', {
            'ts': ts, 'detector': detector, 'severity': severity,
            'lap': lap, 'uap': uap, 'message': message})
    # Also push to main alerts table
    db.execute("""
        INSERT INTO alerts (ts,severity,source,lap,uap,message)
        VALUES (?,?,?,?,?,?)""", (ts, severity, 'behavior', lap, uap, message))

# ── shared noise gate ────────────────────────────────────────────
def _is_noise(db, lap: str, window_start: float) -> bool:
    """Return True if this LAP doesn't meet minimum evidence thresholds.
    Checks:
      - total blocks  : < MIN_BLOCKS  → single-flush glitch
      - total packets : < MIN_PACKETS → too weak / too brief
      - time span     : < MIN_SPAN_SECONDS → one-shot burst that vanished
    """
    row = db.execute(
        "SELECT COUNT(*) as nb, COALESCE(SUM(packets),0) as np,"
        " MIN(ts_start) as t_first, MAX(ts_end) as t_last"
        " FROM activity_blocks WHERE lap=?",
        (lap,)).fetchone()
    if row['nb'] < MIN_BLOCKS:       return True
    if row['np'] < MIN_PACKETS:      return True
    span = (row['t_last'] or 0) - (row['t_first'] or 0)
    if span < MIN_SPAN_SECONDS:      return True
    return False

# ── detector: night burst ─────────────────────────────────────────

def detect_night_burst(db, window_start: float):
    """Flag devices that are active at night but were silent during the day."""
    night_start = window_start - 24 * 3600
    rows = db.execute("""
        SELECT lap, uap, SUM(packets) as npkts,
               MIN(ts_start) as first_ts
        FROM activity_blocks
        WHERE ts_start >= ? AND ts_start <= ?
          AND CAST(strftime('%H', datetime(ts_start,'unixepoch','localtime')) AS INTEGER) >= ?
          AND CAST(strftime('%H', datetime(ts_start,'unixepoch','localtime')) AS INTEGER) <  ?
        GROUP BY lap
        HAVING npkts >= 10
    """, (night_start, window_start, NIGHT_START, NIGHT_END)).fetchall()

    for row in rows:
        lap, uap, npkts = row['lap'], row['uap'], row['npkts']
        if _is_noise(db, lap, window_start): continue
        if _already_flagged(db, 'night_burst', lap): continue
        # Check if device was silent during daytime hours (06:00–22:00) same day
        day_pkts = db.execute("""
            SELECT COALESCE(SUM(packets),0) as dp
            FROM activity_blocks
            WHERE lap=? AND ts_start >= ?
              AND CAST(strftime('%H', datetime(ts_start,'unixepoch','localtime')) AS INTEGER) BETWEEN 6 AND 21
        """, (lap, night_start)).fetchone()['dp']

        if day_pkts < 5:
            msg = (f"Night-only activity: LAP {lap} sent {npkts} packets "
                   f"between {NIGHT_START:02d}:00–{NIGHT_END:02d}:00 with no daytime presence")
            _emit_event(db, 'night_burst', 'warning', lap, uap, msg,
                        {'night_packets': npkts, 'day_packets': int(day_pkts)})

# ── detector: new device at night ────────────────────────────────

def detect_new_device_night(db, window_start: float):
    """Flag devices first ever seen during night hours."""
    rows = db.execute("""
        SELECT d.lap, d.uap, d.first_seen
        FROM devices d
        WHERE CAST(strftime('%H', d.first_seen) AS INTEGER) >= ?
          AND CAST(strftime('%H', d.first_seen) AS INTEGER) <  ?
          AND datetime(d.first_seen) >= datetime(?, 'unixepoch')
    """, (NIGHT_START, NIGHT_END, window_start - ANALYZE_INTERVAL)).fetchall()

    for row in rows:
        lap, uap = row['lap'], row['uap']
        if _is_noise(db, lap, window_start): continue
        if _already_flagged(db, 'new_device_night', lap, since_hours=12): continue
        msg = f"New device first seen at night: LAP {lap} (first_seen {row['first_seen']})"
        _emit_event(db, 'new_device_night', 'warning', lap, uap, msg,
                    {'first_seen': row['first_seen']})

# ── detector: sudden spike after silence ─────────────────────────

def detect_spike(db, window_start: float):
    """Detect sudden burst after a long silence period."""
    silence_sec = SILENCE_HOURS * 3600
    # Get all laps active in last FLUSH_INTERVAL*2 window
    recent_cutoff = window_start - FLUSH_INTERVAL * 3
    active = db.execute("""
        SELECT lap, uap, SUM(packets) as recent_pkts
        FROM activity_blocks
        WHERE ts_start >= ?
        GROUP BY lap HAVING recent_pkts >= ?
    """, (recent_cutoff, SPIKE_MIN_PKTS)).fetchall()

    for row in active:
        lap, uap, recent_pkts = row['lap'], row['uap'], row['recent_pkts']
        if _is_noise(db, lap, window_start): continue
        if _already_flagged(db, 'spike', lap, since_hours=2): continue

        # Check silence window before this burst
        silence_start = window_start - silence_sec - FLUSH_INTERVAL * 3
        pre_pkts = db.execute("""
            SELECT COALESCE(SUM(packets),0) as pp
            FROM activity_blocks
            WHERE lap=? AND ts_start >= ? AND ts_end <= ?
        """, (lap, silence_start, recent_cutoff)).fetchone()['pp']

        if pre_pkts < 3:
            # Check longer-term baseline
            baseline_start = window_start - 24 * 3600
            baseline = db.execute("""
                SELECT COALESCE(AVG(packets),0) as avg_p
                FROM activity_blocks
                WHERE lap=? AND ts_start >= ? AND ts_end <= ?
            """, (lap, baseline_start, silence_start)).fetchone()['avg_p']

            if baseline < 1 or (recent_pkts / max(baseline, 1)) >= SPIKE_RATIO:
                msg = (f"Sudden burst after silence: LAP {lap} — "
                       f"{recent_pkts} packets after >{SILENCE_HOURS}h silence "
                       f"(baseline avg {baseline:.1f} pkt/block)")
                _emit_event(db, 'spike', 'warning', lap, uap, msg,
                            {'recent_packets': int(recent_pkts),
                             'baseline_avg': round(float(baseline), 2),
                             'silence_hours': SILENCE_HOURS})

# ── detector: periodic burst (autocorrelation) ────────────────────

def _autocorr(series: list, lag: int) -> float:
    """Pearson autocorrelation at given lag."""
    n = len(series)
    if n <= lag: return 0.0
    x  = series[:n - lag]
    y  = series[lag:]
    mx = sum(x) / len(x)
    my = sum(y) / len(y)
    num  = sum((a - mx) * (b - my) for a, b in zip(x, y))
    den  = math.sqrt(sum((a - mx) ** 2 for a in x) * sum((b - my) ** 2 for b in y))
    return num / den if den else 0.0

def detect_periodic(db, window_start: float):
    """Detect repetitive burst patterns via autocorrelation on block packet counts."""
    lookback = window_start - 6 * 3600  # 6h history
    laps = db.execute("""
        SELECT lap, uap, COUNT(*) as nblocks
        FROM activity_blocks
        WHERE ts_start >= ?
        GROUP BY lap HAVING nblocks >= ?
    """, (lookback, PERIODIC_MIN_BLOCKS)).fetchall()

    for row in laps:
        lap, uap = row['lap'], row['uap']
        if _is_noise(db, lap, window_start): continue
        if _already_flagged(db, 'periodic', lap, since_hours=4): continue

        blocks = db.execute("""
            SELECT packets FROM activity_blocks
            WHERE lap=? AND ts_start >= ?
            ORDER BY ts_start
        """, (lap, lookback)).fetchall()

        series = [b['packets'] for b in blocks]
        if len(series) < PERIODIC_MIN_BLOCKS: continue

        # Test lags from 2 to len/2
        best_corr, best_lag = 0.0, 0
        for lag in range(2, len(series) // 2 + 1):
            c = _autocorr(series, lag)
            if c > best_corr:
                best_corr, best_lag = c, lag

        if best_corr >= PERIODIC_CORR_THRESH:
            period_sec = best_lag * FLUSH_INTERVAL
            msg = (f"Periodic burst pattern: LAP {lap} — "
                   f"repeating every ~{period_sec}s "
                   f"(autocorr={best_corr:.2f}, lag={best_lag} blocks)")
            _emit_event(db, 'periodic', 'warning', lap, uap, msg,
                        {'period_seconds': period_sec, 'autocorr': round(best_corr, 3),
                         'lag_blocks': best_lag, 'series_len': len(series)})

# ── detector: high channel hop rate ──────────────────────────────

def detect_high_hop(db, window_start: float):
    """Flag devices using an unusually high number of channels in a short window."""
    cutoff = window_start - ANALYZE_INTERVAL
    rows = db.execute("""
        SELECT lap, uap, AVG(ch_count) as avg_ch, MAX(ch_count) as max_ch,
               COUNT(*) as nblocks
        FROM activity_blocks
        WHERE ts_start >= ?
        GROUP BY lap
        HAVING avg_ch >= ? AND nblocks >= 2
    """, (cutoff, HOP_MIN_CHANNELS)).fetchall()

    for row in rows:
        lap, uap = row['lap'], row['uap']
        if _is_noise(db, lap, window_start): continue
        if _already_flagged(db, 'high_hop', lap, since_hours=1): continue
        msg = (f"High channel hop rate: LAP {lap} — "
               f"avg {row['avg_ch']:.1f} channels/block, "
               f"max {row['max_ch']} (normal BT AFH uses ~20 of 79)")
        _emit_event(db, 'high_hop', 'info', lap, uap, msg,
                    {'avg_ch': round(float(row['avg_ch']), 1),
                     'max_ch': int(row['max_ch'])})

# ── main analyzer loop ────────────────────────────────────────────

def behavior_analyzer():
    """Run all detectors periodically."""
    # Wait for first flush to have data
    time.sleep(FLUSH_INTERVAL * 3)
    while True:
        try:
            now = time.time()
            with _db() as db:
                detect_night_burst(db, now)
                detect_new_device_night(db, now)
                detect_spike(db, now)
                detect_periodic(db, now)
                detect_high_hop(db, now)
                db.commit()
        except Exception as e:
            print(f"[ANALYZER] error: {e}")
        time.sleep(ANALYZE_INTERVAL)