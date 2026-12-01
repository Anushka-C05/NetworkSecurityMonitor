import joblib
from sklearn.ensemble import IsolationForest

from app.processor import load_logs

df = load_logs()

features = [
    "bytes",
    "packets",
    "connection_count",
    "dst_port"
]

X = df[features]

model = IsolationForest(
    contamination=0.15,
    random_state=42
)

model.fit(X)

joblib.dump(
    model,
    "models/anomaly_model.pkl"
)

print("Anomaly detection model trained!")