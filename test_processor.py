
from app.processor import load_logs
from app.detector import detect_suspicious_activity

df = load_logs()
df = detect_suspicious_activity(df)

print(df[[
    "src_ip",
    "connection_count",
    "bytes",
    "alert_type"
]])
