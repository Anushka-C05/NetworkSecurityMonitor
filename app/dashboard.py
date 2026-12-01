
import os
import streamlit as st
import pandas as pd
import requests
import plotly.express as px

# --------------------------------------------------
# PAGE CONFIGURATION
# --------------------------------------------------

st.set_page_config(
    page_title="Network Security Monitor",
    page_icon="🛡️",
    layout="wide"
)

API_URL = os.getenv(
    "API_URL",
    "http://127.0.0.1:8000"
)

st.title("🛡️ AI-Powered Network Security Monitor")

st.caption(
    "Network traffic analysis and suspicious activity detection"
)

# --------------------------------------------------
# REFRESH BUTTON
# --------------------------------------------------

if st.button("🔄 Refresh Dashboard"):
    st.rerun()

# --------------------------------------------------
# FETCH DATA FROM FASTAPI
# --------------------------------------------------

try:
    summary_response = requests.get(
        f"{API_URL}/summary",
        timeout=10
    )
    summary_response.raise_for_status()
    summary = summary_response.json()

    logs_response = requests.get(
        f"{API_URL}/logs",
        timeout=10
    )
    logs_response.raise_for_status()
    logs = logs_response.json()

    alerts_response = requests.get(
        f"{API_URL}/alerts",
        timeout=10
    )
    alerts_response.raise_for_status()
    alerts = alerts_response.json()

    history_response = requests.get(
        f"{API_URL}/history",
        timeout=10
    )
    history_response.raise_for_status()
    history = history_response.json()

    # --------------------------------------------------
    # SAVE ALERTS TO MYSQL
    # --------------------------------------------------

    if st.button("💾 Save Detected Alerts to Database"):
        save_response = requests.post(
            f"{API_URL}/save-alerts",
            timeout=15
        )
        save_response.raise_for_status()

        st.success(
            "Detected alerts saved to MySQL successfully!"
        )

        # Refresh historical records after saving
        history_response = requests.get(
            f"{API_URL}/history",
            timeout=10
        )
        history_response.raise_for_status()
        history = history_response.json()

    # --------------------------------------------------
    # COLOURED METRIC CARDS
    # --------------------------------------------------

    col1, col2, col3 = st.columns(3)

    with col1:
        st.markdown(
            f"""
            <div style="
                background:#1e3a5f;
                padding:18px;
                border-radius:12px;
                border-left:5px solid #3b82f6;
            ">
                <p style="color:#bfdbfe;margin:0;">
                    TOTAL NETWORK LOGS
                </p>
                <h1 style="color:white;margin:5px 0;">
                    {summary["total_logs"]}
                </h1>
            </div>
            """,
            unsafe_allow_html=True
        )

    with col2:
        st.markdown(
            f"""
            <div style="
                background:#581c1c;
                padding:18px;
                border-radius:12px;
                border-left:5px solid #ef4444;
            ">
                <p style="color:#fecaca;margin:0;">
                    SECURITY ALERTS
                </p>
                <h1 style="color:white;margin:5px 0;">
                    {summary["total_alerts"]}
                </h1>
            </div>
            """,
            unsafe_allow_html=True
        )

    with col3:
        st.markdown(
            f"""
            <div style="
                background:#14532d;
                padding:18px;
                border-radius:12px;
                border-left:5px solid #22c55e;
            ">
                <p style="color:#bbf7d0;margin:0;">
                    NORMAL LOGS
                </p>
                <h1 style="color:white;margin:5px 0;">
                    {summary["normal_logs"]}
                </h1>
            </div>
            """,
            unsafe_allow_html=True
        )

    st.divider()

    # --------------------------------------------------
    # NETWORK TRAFFIC OVERVIEW
    # --------------------------------------------------

    st.subheader("📊 Network Traffic Overview")

    if logs:
        log_df = pd.DataFrame(logs)

        if "is_alert" in log_df.columns:
            alert_count = int(
                log_df["is_alert"]
                .fillna(False)
                .astype(bool)
                .sum()
            )

            normal_count = len(log_df) - alert_count

            chart_df = pd.DataFrame({
                "Traffic Type": [
                    "Normal Traffic",
                    "Suspicious Traffic"
                ],
                "Count": [
                    normal_count,
                    alert_count
                ]
            })

            fig = px.pie(
                chart_df,
                names="Traffic Type",
                values="Count",
                hole=0.4,
                color="Traffic Type",
                color_discrete_map={
                    "Normal Traffic": "#16A34A",
                    "Suspicious Traffic": "#DC2626"
                }
            )

            st.plotly_chart(
                fig,
                use_container_width=True
            )

    else:
        st.info("No network traffic data available.")

    st.divider()

    # --------------------------------------------------
    # NETWORK LOGS
    # --------------------------------------------------

    st.subheader("🌐 Network Logs")

    if logs:
        st.dataframe(
            pd.DataFrame(logs),
            use_container_width=True,
            hide_index=True
        )
    else:
        st.info("No network logs available.")

    st.divider()

    # --------------------------------------------------
    # SUSPICIOUS ACTIVITY
    # --------------------------------------------------

    st.subheader("🚨 Suspicious Activity")

    if alerts:
        alert_df = pd.DataFrame(alerts)

        def highlight_alert(row):
            return [
                "background-color: #7f1d1d; color: white"
            ] * len(row)

        st.dataframe(
            alert_df.style.apply(
                highlight_alert,
                axis=1
            ),
            use_container_width=True,
            hide_index=True
        )

        # ML AND RULE-BASED ALERT COUNTS

        if (
            "ml_alert" in alert_df.columns
            and "rule_alert" in alert_df.columns
        ):
            ml_count = int(
                alert_df["ml_alert"]
                .fillna(False)
                .astype(bool)
                .sum()
            )

            rule_count = int(
                alert_df["rule_alert"]
                .fillna(False)
                .astype(bool)
                .sum()
            )

            c1, c2 = st.columns(2)

            c1.metric(
                "ML-Detected Alerts",
                ml_count
            )

            c2.metric(
                "Rule-Detected Alerts",
                rule_count
            )

    else:
        st.success(
            "No suspicious activity detected!"
        )

    st.divider()

    # --------------------------------------------------
    # HISTORICAL SECURITY ALERTS
    # --------------------------------------------------

    st.subheader("📜 Historical Security Alerts")

    if history:
        history_df = pd.DataFrame(history)

        # --------------------------------------------------
        # ALERT SEVERITY AND EXPLANATION
        # Demonstration heuristic, not a validated risk score
        # --------------------------------------------------

        def get_severity(row):
            if int(row["dst_port"]) == 22:
                return "High"

            elif int(row["bytes"]) >= 50000:
                return "Medium"

            return "Low"

        def get_explanation(row):
            if int(row["dst_port"]) == 22:
                return "SSH connection flagged by detection system"

            elif int(row["bytes"]) >= 50000:
                return "High data transfer flagged"

            return "Flagged by detection system"

        history_df["severity"] = history_df.apply(
            get_severity,
            axis=1
        )

        history_df["explanation"] = history_df.apply(
            get_explanation,
            axis=1
        )

        # --------------------------------------------------
        # SEARCH BY IP ADDRESS
        # --------------------------------------------------

        search_ip = st.text_input(
            "🔍 Search by source or destination IP",
            placeholder="Example: 10.0.0.50"
        )

        filtered_df = history_df.copy()

        if search_ip:
            source_match = (
                filtered_df["src_ip"]
                .astype(str)
                .str.contains(
                    search_ip,
                    case=False,
                    na=False,
                    regex=False
                )
            )

            destination_match = (
                filtered_df["dst_ip"]
                .astype(str)
                .str.contains(
                    search_ip,
                    case=False,
                    na=False,
                    regex=False
                )
            )

            filtered_df = filtered_df[
                source_match | destination_match
            ]

        # --------------------------------------------------
        # DISPLAY HISTORICAL ALERTS
        # --------------------------------------------------

        st.dataframe(
            filtered_df,
            use_container_width=True,
            hide_index=True
        )

        st.caption(
            f"Showing {len(filtered_df)} of "
            f"{len(history_df)} stored alerts"
        )

        # --------------------------------------------------
        # DOWNLOAD CSV REPORT
        # --------------------------------------------------

        csv_data = filtered_df.to_csv(
            index=False
        ).encode("utf-8")

        st.download_button(
            label="📥 Download Alerts as CSV",
            data=csv_data,
            file_name="security_alerts.csv",
            mime="text/csv"
        )

    else:
        st.info(
            "No historical alerts found in database."
        )

# --------------------------------------------------
# ERROR HANDLING
# --------------------------------------------------

except requests.exceptions.RequestException as e:
    st.error(
        f"Could not connect to the API: {e}"
    )

except (KeyError, ValueError, TypeError) as e:
    st.error(
        f"Unexpected API response: {e}"
    )

except Exception as e:
    st.error(
        f"Dashboard error: {e}"
    )
