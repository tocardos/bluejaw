# bluejaw

A real-time Bluetooth EDR monitoring and analysis dashboard built around the [Ubertooth One](https://github.com/greatscottgadgets/ubertooth) hardware sniffer.

It captures raw BT-EDR traffic, builds a persistent device database, runs active scans via `bluetoothctl`, cross-references sniffed LAP/UAP against scan MACs, and runs a background behavioral analysis engine to detect anomalous patterns — night-only activity, sudden spikes after silence, periodic beaconing, high channel hop rates, and new devices appearing at night.

Designed to run permanently on a Raspberry Pi as a passive sensor node.

---

## Features

| Area | Details |
|---|---|
| **Passive sniffing** | `ubertooth-rx -z` continuous capture, LAP/UAP/RSSI/channel/clock offset per packet |
| **Device database** | Persistent SQLite — alias, location tag, whitelist, first/last seen |
| **BT active scan** | `bluetoothctl` scan with ANSI-clean parsing, MAC→NAP/UAP/LAP decomposition |
| **Cross-reference** | Scan MACs matched against sniff DB — UAP divergence flagged as alert |
| **Waterfall display** | Live 79-channel RSSI waterfall, canvas-rendered, per-device overlay markers |
| **Behavioral analysis** | 10s activity blocks → autocorrelation, spike, night burst, hop rate detectors |
| **Alerts** | Unified alert log: UAP conflicts, scan/sniff mismatches, behavioral events |
| **l2ping** | Server-side l2ping streamed live to browser via SSE, MAC built from UAP+LAP |
| **CSV export** | Direction-finding export of selected sniff or scan rows |
| **GPS sensor position** | NMEA serial GPS with manual fallback, OpenStreetMap link |
| **Ubertooth control** | Start/stop/restart from UI, configurable auto-restart watchdog |
| **Configurable noise gate** | Min blocks / packets / time-span before a LAP enters analysis |

---

## Hardware

- **Ubertooth One** — [Great Scott Gadgets](https://greatscottgadgets.com/ubertoothone/)
- Raspberry Pi 4 or 5 (tested on Raspbian Trixie)
- Optional: USB GPS dongle (any NMEA $GPGGA/$GNGGA device)
- Optional: internal or USB Bluetooth adapter for active scanning (`hci0`)

---

## Ubertooth firmware and host tools

This project requires the **modified Ubertooth host tools** that include LAP/UAP export support (`ubertooth-rx -z`).

- **Firmware + host tools**: [https://github.com/tocardos/ubertooth](https://github.com/tocardos/ubertooth)
- **libbtbb** (Bluetooth baseband library, required dependency): [https://github.com/tocardos/libbtbb](https://github.com/tocardos/libbtbb)

Build order: `libbtbb` first, then `ubertooth` host tools.

```bash
# libbtbb
git clone https://github.com/tocardos/libbtbb
cd libbtbb && mkdir build && cd build
cmake .. && make && sudo make install && sudo ldconfig
cd ../..

# ubertooth host tools
git clone https://github.com/tocardos/ubertooth
cd ubertooth/host && mkdir build && cd build
cmake .. && make && sudo make install
```

Verify:
```bash
ubertooth-rx --help
```

---

## Installation

### System packages

```bash
sudo apt update
sudo apt install -y \
    python3-flask \
    python3-flask-socketio \
    python3-serial \
    bluez \
    bluetooth \
    l2ping
```

> **No virtualenv needed** — system packages are used directly (`python3-flask` etc.).

### l2ping without sudo

`l2ping` requires raw socket access. Grant it permanently with:

```bash
sudo setcap cap_net_raw+eip $(which l2ping)
```

### Project files

Copy the following files into a single directory (e.g. `/home/pi/bluejaw/`):

```
bluejaw.py          — Flask backend, REST API, SocketIO, scan engine
analyzer.py     — Activity block flusher + behavioral detectors
config.py       — All tunables (edit this before first run)
templates/
  index.html    — Single-page frontend (move index.html here)
```



### Database

The SQLite database (`ubertooth.db`) is created automatically on first run in the working directory.

---

## Configuration

All settings are in `config.py`. Key values to review before first run:

```python
SENSOR_NAME  = "Ubertooth-1"       # label shown in UI

# GPS — set GPS_PORT to enable, e.g. "/dev/ttyUSB1"
GPS_PORT     = None

# Manual position fallback (decimal degrees)
MANUAL_LAT   = None
MANUAL_LON   = None

# Ubertooth auto-restart (0 = disabled)
UBERTOOTH_RESTART_HOURS = 2

# Active scan schedule (0 = manual only)
SCAN_INTERVAL_HOURS = 2
SCAN_DURATION_SEC   = 30

# Bluetooth HCI adapter for scanning
HCI_DEVICE = "hci0"

# Behavioral analysis noise gate
# LAPs below ALL THREE thresholds are ignored by all detectors
ANALYSIS_MIN_BLOCKS       = 3    # minimum 10s blocks recorded
ANALYSIS_MIN_PACKETS      = 15   # minimum total packets
ANALYSIS_MIN_SPAN_SECONDS = 25   # seconds between first and last block
```

All `UBERTOOTH_RESTART_HOURS`, `SCAN_INTERVAL_HOURS`, and sensor position can also be changed live from the **Config** tab in the UI without restarting.

---

## Running

```bash
cd /home/pi/bluejaw
python3 bluejaw.py
```

Then open `http://<pi-ip>:5000` in a browser.

The Ubertooth starts automatically on launch. Scan and GPS workers start as daemon threads and run in the background.

### Run as a systemd service

```ini
# /etc/systemd/system/ubertooth-monitor.service
[Unit]
Description=Ubertooth Monitor
After=network.target

[Service]
User=pi
WorkingDirectory=/home/pi/bluejaw
ExecStart=/usr/bin/python3 bluejaw.py
Restart=on-failure
RestartSec=5

[Install]
WantedBy=multi-user.target
```

```bash
sudo systemctl daemon-reload
sudo systemctl enable ubertooth-monitor
sudo systemctl start ubertooth-monitor
```

---

## UI overview

| Tab | Contents |
|---|---|
| **Sniff** | Live waterfall + sniffed device table with search, pagination, inline alias/location edit, whitelist, l2ping, CSV export |
| **BT Scan** | Active scan results, cross-reference indicator against sniff DB, same edit/export/l2ping actions |
| **Alerts** | Unified log: UAP conflicts, scan/sniff UAP mismatches, behavioral detections |
| **Behavior** | Per-device activity summary, zoomable timeline chart (packets/RSSI/channels), hour×day heatmap, behavioral events list |
| **Config** | Ubertooth start/stop/restart, auto-restart interval, scan schedule, sensor GPS/manual position |

---

## Behavioral detectors

The `analyzer.py` engine runs every 2 minutes over the `activity_blocks` time series:

| Detector | Trigger | Severity |
|---|---|---|
| 🌙 **Night burst** | Active 00:00–06:00 with no daytime presence | warning |
| 👻 **New device at night** | `first_seen` falls in night window | warning |
| ⚡ **Sudden spike** | Burst ≥5× baseline after ≥1h silence | warning |
| 🔁 **Periodic burst** | Autocorrelation ≥0.65 across 6h block series | warning |
| 📡 **High hop rate** | Avg ≥8 unique channels per 10s block | info |

All detectors silently skip LAPs that don't pass the noise gate (configurable in `config.py`).

---

## Database schema

| Table | Purpose |
|---|---|
| `devices` | One row per LAP — latest state, alias, whitelist |
| `channel_packets` | Running packet/RSSI count per BT channel (1–79) |
| `scan_results` | Active scan MACs with NAP/UAP/LAP decomposition |
| `activity_blocks` | 10s aggregated time series — the behavioral analysis source |
| `behavioral_events` | Detected anomalies with evidence JSON |
| `alerts` | Unified alert log (UAP conflicts, xref, behavioral) |
| `sensors` | Sensor name, GPS state, manual position, schedule config |

---

## License

Copyright © 2026 — the project author(s).

**Note on AI-assisted development**: significant portions of this codebase (UI, API structure, analysis engine) were written with the assistance of Claude (Anthropic). Under current copyright law in most jurisdictions, AI-generated output is not independently copyrightable — all copyright in this work belongs to the human author(s).

This project is released under the **GNU General Public License v2.0**, consistent with the Ubertooth and libbtbb projects it depends on.

```
This program is free software; you can redistribute it and/or modify
it under the terms of the GNU General Public License as published by
the Free Software Foundation; either version 2 of the License, or
(at your option) any later version.

This program is distributed in the hope that it will be useful,
but WITHOUT ANY WARRANTY; without even the implied warranty of
MERCHANTABILITY or FITNESS FOR A PARTICULAR PURPOSE. See the
GNU General Public License for more details.
```

Full license text: https://www.gnu.org/licenses/old-licenses/gpl-2.0.html

---

## Acknowledgements

- [Great Scott Gadgets](https://greatscottgadgets.com/) — Ubertooth One hardware and host tools
- [Dominic Spill](https://github.com/dominicgs) and contributors — libbtbb and ubertooth-rx
- [Flask](https://flask.palletsprojects.com/) / [Flask-SocketIO](https://flask-socketio.readthedocs.io/) — web framework
- [Chart.js](https://www.chartjs.org/) — timeline and heatmap visualization
