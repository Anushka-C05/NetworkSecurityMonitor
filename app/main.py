
from fastapi import FastAPI
from app.processor import load_logs
from app.detector import detect_suspicious_activity
from app.database import save_alerts, get_saved_alerts

app = FastAPI(
    title="Network Security Monitoring API",
    description="API for monitoring network logs and alerts"
)

def get_processed_logs():
    df = load_logs()
    df = detect_suspicious_activity(df)
    df["timestamp"] = df["timestamp"].astype(str)
    return df

@app.get("/")
def home():
    return {"message": "Network Security Monitor API"}

@app.get("/logs")
def get_logs():
    df = get_processed_logs()
    return df.to_dict(orient="records")

@app.get("/alerts")
def get_alerts():
    df = get_processed_logs()
    alerts = df[df["rule_alert"] == True]
    return alerts.to_dict(orient="records")

@app.get("/summary")
def get_summary():
    df = get_processed_logs()

    return {
        "total_logs": len(df),
        "total_alerts": int(df["rule_alert"].sum()),
        "normal_logs": int((~df["rule_alert"]).sum())
    }

@app.post("/save-alerts")
def save_detected_alerts():
    df = get_processed_logs()
    save_alerts(df)

    return {"message": "Alerts saved to database"}

@app.get("/history")
def get_alert_history():
    return get_saved_alerts()