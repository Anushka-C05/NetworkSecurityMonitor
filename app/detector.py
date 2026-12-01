
import joblib

def detect_suspicious_activity(df):
    df = df.copy()

    features = [
        "bytes",
        "packets",
        "connection_count",
        "dst_port"
    ]

    model = joblib.load("models/anomaly_model.pkl")

    df["ml_prediction"] = model.predict(df[features])

    df["ml_alert"] = df["ml_prediction"] == -1

    df["rule_alert"] = (
        (df["connection_count"] > 100) |
        (df["bytes"] > 50000) |
        (df["packets"] > 500)
    )

    df["is_alert"] = df["rule_alert"] | df["ml_alert"]

    df["alert_type"] = df["is_alert"].apply(
        lambda x: "Suspicious Activity" if x
        else "Normal"
    )

    return df
