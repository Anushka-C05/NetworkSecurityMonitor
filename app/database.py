
import os
import pandas as pd
from sqlalchemy import create_engine, text

DATABASE_URL = os.getenv("DATABASE_URL")

engine = create_engine(DATABASE_URL)

def save_alerts(df):
    alerts = df[df["is_alert"] == True]

    with engine.begin() as connection:
        for _, row in alerts.iterrows():
            connection.execute(
                text("""
                    INSERT IGNORE INTO security_events
                    (timestamp, src_ip, dst_ip, dst_port,
                     bytes, packets, alert_type)
                    VALUES
                    (:timestamp, :src_ip, :dst_ip, :dst_port,
                     :bytes, :packets, :alert_type)
                """),
                {
                    "timestamp": pd.to_datetime(row["timestamp"]).to_pydatetime(),
                    "src_ip": row["src_ip"],
                    "dst_ip": row["dst_ip"],
                    "dst_port": int(row["dst_port"]),
                    "bytes": int(row["bytes"]),
                    "packets": int(row["packets"]),
                    "alert_type": row["alert_type"]
                }
            )

def get_saved_alerts():
    query = text("""
        SELECT id, timestamp, src_ip, dst_ip, dst_port,
               bytes, packets, alert_type
        FROM security_events
        ORDER BY timestamp DESC
    """)

    with engine.connect() as connection:
        df = pd.read_sql(query, connection)

    if not df.empty:
        df["timestamp"] = df["timestamp"].astype(str)

    return df.to_dict(orient="records")
