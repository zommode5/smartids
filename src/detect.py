import time
import joblib
import pandas as pd
from alerts import log_alert, SEVERITY
from config import MODELS_DIR, PROCESSED_DIR

clf = joblib.load(MODELS_DIR / "classifier.joblib")
iso = joblib.load(MODELS_DIR / "anomaly.joblib")
features = joblib.load(MODELS_DIR / "features.joblib")

data = pd.read_parquet(PROCESSED_DIR / "demo.parquet").head(60)
proba = clf.predict_proba(data[features])
anomaly = iso.predict(data[features]) == -1

print("Simulation started (Ctrl+C to stop)")
for i in range(len(data)):
    attack = clf.classes_[proba[i].argmax()]
    info = f"confidence={proba[i].max():.0%} true={data['Label'].iloc[i]}"
    if attack != "Normal":
        log_alert("AI", attack, SEVERITY.get(attack, "Medium"), info)
    elif anomaly[i]:
        log_alert("AI", "Unknown anomaly", "Medium", info)
    time.sleep(0.5)
print("Done")
