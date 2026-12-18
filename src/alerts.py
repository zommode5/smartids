import csv

from datetime import datetime
from config import BASE_DIR

LOG_FILE = BASE_DIR / "logs" / "alerts.csv"
SEVERITY = {"DDoS": "High", "DoS": "High", "Botnet": "High",
            "WebAttack": "High", "BruteForce": "Medium", "PortScan": "Low"}


def log_alert(source, attack, severity, details=""):
    new = not LOG_FILE.exists()
    LOG_FILE.parent.mkdir(exist_ok=True)
    with open(LOG_FILE, "a", newline="", encoding="utf-8") as f:
        writer = csv.writer(f)
        if new:
            writer.writerow(["time", "source", "attack", "severity", "details"])
        now = datetime.now().strftime("%Y-%m-%d %H:%M:%S")
        writer.writerow([now, source, attack, severity, details])
    print(f"[{now}] {severity:6} | {attack} | {details}")
    if severity == "High":
        pass
