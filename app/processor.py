
import pandas as pd

def load_logs(path="data/network_logs.csv"):
    df = pd.read_csv(path)

    df["timestamp"] = pd.to_datetime(
        df["timestamp"], errors="coerce"
    )

    numeric_columns = [
        "src_port",
        "dst_port",
        "bytes",
        "packets",
        "connection_count"
    ]

    for col in numeric_columns:
        df[col] = pd.to_numeric(
            df[col], errors="coerce"
        )

    df = df.dropna()
    df = df.drop_duplicates()

    return df
