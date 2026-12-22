"""HoneyCam AI - sensor settings (read from environment variables)."""
import os


def _env(name, default):
    return os.environ.get(name, default)


SENSOR_ID = _env("SENSOR_ID", "local-lab")

# Fake device identity (stays the same for the whole run, so every session sees the same camera)
DEVICE_HOSTNAME = _env("DEVICE_HOSTNAME", "VG-H200")
DEVICE_MODEL = _env("DEVICE_MODEL", "VisionGate IPC-H200")
DEVICE_FIRMWARE = _env("DEVICE_FIRMWARE", "V5.4.2 build 230611")
DEVICE_MAC = _env("DEVICE_MAC", "00:1a:3f:7c:21:5e")

# Listening ports inside the container
SSH_PORT = int(_env("SSH_PORT", "2222"))
TELNET_PORT = int(_env("TELNET_PORT", "2323"))
WEB_PORT = int(_env("WEB_PORT", "8080"))

# Weak default credentials the "camera" accepts (user:pass, comma separated)
ACCEPT_CREDS = {
    tuple(p.split(":", 1))
    for p in _env("ACCEPT_CREDS", "admin:admin,root:admin,root:12345").split(",")
    if ":" in p
}

# Honeytoken: a made-up account that exists only in this trap. Nobody has a reason to know it,
# so any use proves that it was stolen from the camera. ".example" is a reserved domain.
CLOUD_USER = "svc-backup@visiongate.example"
CLOUD_PASS = "Fake-Trap-Key-4471"

# Where events go (the dashboard container) and the shared key file it creates
COLLECTOR_URL = _env("COLLECTOR_URL", "http://dashboard:5000/ingest")
INGEST_KEY_FILE = _env("INGEST_KEY_FILE", "/keys/ingest.key")

# Local copy of every event (JSON lines), kept even if the dashboard is down
LOCAL_LOG = _env("LOCAL_LOG", "/data/events.jsonl")
SSH_HOST_KEY = _env("SSH_HOST_KEY", "/data/ssh_host_key")

# Abuse limits
IDLE_TIMEOUT = int(_env("IDLE_TIMEOUT", "300"))        # seconds without input -> disconnect
MAX_SESSIONS_PER_IP = int(_env("MAX_SESSIONS_PER_IP", "10"))
MAX_LINE = 4096

# Set by entrypoint.sh after it tries to install the outbound firewall
EGRESS_FIREWALL = _env("EGRESS_FIREWALL", "off")
