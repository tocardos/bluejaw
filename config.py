# ─── Ubertooth Monitor — Configuration ────────────────────────────────────────

# Name shown in the sensor panel for this Ubertooth instance
SENSOR_NAME = "Ubertooth-1"

# Manual position (used when GPS is unavailable or disabled)
# Set to None to leave unset until GPS fixes
MANUAL_LAT = None   # e.g. 48.8566
MANUAL_LON = None   # e.g. 2.3522

# GPS configuration
# Set GPS_PORT to None to disable GPS entirely and rely on manual position
GPS_PORT     = "/dev/ttyACM0"          # e.g. "/dev/ttyUSB1"
GPS_BAUDRATE = 9600
GPS_TIMEOUT  = 2             # seconds between NMEA read attempts

# Database
DB_PATH = "ubertooth.db"

# Ubertooth auto-restart interval in hours (0 = disabled, overridable from UI)
UBERTOOTH_RESTART_HOURS = 2

# BT scan: auto-scan interval in hours (0 = disabled, overridable from UI)
SCAN_INTERVAL_HOURS = 2
# Duration passed to bluetoothctl scan (seconds)
SCAN_DURATION_SEC   = 30

# HCI device for scanning (e.g. "hci0")
HCI_DEVICE = "hci0"

# ── Behavioral analysis noise gate ───────────────────────────────────────────
# LAPs below ALL three thresholds are silently ignored by every detector
# and hidden from the Behavior summary table by default.
ANALYSIS_MIN_BLOCKS       = 3    # minimum number of 10s activity blocks ever recorded
ANALYSIS_MIN_PACKETS      = 15   # minimum total packets ever recorded
ANALYSIS_MIN_SPAN_SECONDS = 25   # seconds between first and last block
                                  # (filters one-shot bursts that never returned)

# Flask
HOST = "0.0.0.0"
PORT = 5000