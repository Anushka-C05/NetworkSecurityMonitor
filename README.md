# 🛡️ Network Security Monitor

A Machine Learning-based Network Security Monitoring System that analyzes network traffic logs, detects suspicious activities, and stores security alerts using **Python, Scikit-learn, FastAPI, MySQL, Streamlit, and Docker**.

The project combines rule-based detection and Machine Learning anomaly detection to identify potentially unusual network activities and display them through an interactive dashboard.

## 🚀 Features

- **Machine Learning Anomaly Detection:** Uses the Isolation Forest algorithm to identify unusual network activity.
- **Rule-Based Detection:** Identifies suspicious activities using predefined security rules.
- **REST API:** FastAPI provides endpoints for retrieving network logs, alerts, summaries, and historical records.
- **Database Integration:** MySQL stores detected security events and maintains alert history.
- **Interactive Dashboard:** Streamlit provides visual summaries, charts, network logs, and suspicious activity details.
- **Alert Management:** Save detected alerts to the database and view historical security events.
- **Search and Filtering:** Search network activity using source and destination IP addresses.
- **CSV Export:** Download security event records for further analysis.
- **Docker Support:** Docker Compose runs the API, dashboard, and database as separate services.

## 🧰 Tech Stack

| Category | Technologies |
|---|---|
| Programming Language | Python |
| Data Processing | Pandas, NumPy |
| Machine Learning | Scikit-learn, Isolation Forest |
| Backend | FastAPI |
| Frontend / Dashboard | Streamlit |
| Data Visualization | Plotly |
| Database | MySQL |
| ORM / Database Connectivity | SQLAlchemy, PyMySQL |
| Containerization | Docker, Docker Compose |
| API Testing | FastAPI Swagger UI |

## 🏗️ System Architecture

```text
       Network Traffic Logs
                |
                v
       Data Processing
          (Pandas)
                |
                v
       Detection Engine
         /          \
        /            \
 Rule-Based       ML-Based
 Detection        Detection
        \            /
         \          /
                |
                v
          FastAPI Backend
                |
          +-----+------+
          |            |
          v            v
       MySQL       REST API
       Database        |
          |             v
          |       Streamlit Dashboard
          |             |
          +------> Alert History
```

## 📊 Dashboard Features

The interactive dashboard provides:

- Total network logs
- Total security alerts
- Normal network logs
- Traffic overview with visual charts
- Network activity table
- Suspicious activity table
- ML-detected and rule-detected alerts
- Historical security alerts from MySQL
- IP address search and filtering
- CSV download functionality
- Save detected alerts to the database

## 📁 Project Structure

```text
NetworkSecurityMonitor/
│
├── app/
│   ├── __init__.py
│   ├── main.py
│   ├── dashboard.py
│   ├── database.py
│   ├── detector.py
│   ├── processor.py
│   └── train_model.py
│
├── data/
│   └── network_logs.csv
│
├── models/
│   └── anomaly_model.pkl
│
├── Dockerfile
├── docker-compose.yml
├── init.sql
├── requirements.txt
├── test_processor.py
├── .gitignore
└── README.md
```

## ⚙️ Installation and Setup

### Prerequisites

Install the following:

- Python 3.11 or later
- Docker Desktop
- Git

### 1. Clone the Repository

```bash
git clone https://github.com/Anushka-C05/NetworkSecurityMonitor.git
```

```bash
cd NetworkSecurityMonitor
```

### 2. Create Environment File

Create a `.env` file in the project root directory.

Add the following configuration:

```env
MYSQL_ROOT_PASSWORD=rootpassword
DATABASE_URL=mysql+pymysql://root:rootpassword@mysql/network_security
```

**Note:** These are demo credentials. Use strong credentials for any deployment and never upload your `.env` file to GitHub.

### 3. Build and Run Using Docker

Make sure Docker Desktop is running.

Execute:

```bash
docker compose up -d --build
```

This starts three services:

- FastAPI backend
- Streamlit dashboard
- MySQL database

### 4. Verify Running Containers

```bash
docker compose ps
```

Check that all three services are running and MySQL is healthy.

### 5. Access the Application

| Component | URL |
|---|---|
| Streamlit Dashboard | http://localhost:8501 |
| FastAPI Backend | http://localhost:8000 |
| Swagger API Documentation | http://localhost:8000/docs |

## 🔌 API Endpoints

| Method | Endpoint | Description |
|---|---|---|
| GET | `/` | Check API status |
| GET | `/logs` | Retrieve network logs |
| GET | `/alerts` | Retrieve detected alerts |
| GET | `/summary` | Get network activity summary |
| POST | `/save-alerts` | Save detected alerts to MySQL |
| GET | `/history` | Retrieve historical security alerts |

Interactive API testing is available through FastAPI Swagger documentation at `/docs`.

## 🧠 Machine Learning Approach

This project uses the **Isolation Forest algorithm** from Scikit-learn for anomaly detection.

Isolation Forest identifies unusual observations by isolating data points that differ from normal patterns.

The model analyzes network traffic characteristics such as:

- Source IP address
- Destination IP address
- Destination port
- Number of bytes transferred
- Number of packets

The trained model is saved as:

```text
models/anomaly_model.pkl
```

The project also uses rule-based detection to identify suspicious network activity based on predefined conditions.

## 🗄️ Database

MySQL is used to persist detected security events.

The `security_events` table stores:

- Event ID
- Timestamp
- Source IP
- Destination IP
- Destination port
- Bytes transferred
- Number of packets
- Alert type

Duplicate alert records are prevented using a unique database constraint and `INSERT IGNORE`.

## 🧪 Testing

Run the processor tests locally using:

```bash
pytest test_processor.py
```

You can also verify the backend using:

```text
http://localhost:8000/docs
```

## 🐳 Docker Commands

Start services:

```bash
docker compose up -d
```

Rebuild services:

```bash
docker compose up -d --build
```

Check containers:

```bash
docker compose ps
```

View logs:

```bash
docker compose logs
```

Stop services:

```bash
docker compose down
```

**Note:** Avoid `docker compose down -v` unless you intentionally want to delete the persistent MySQL data volume.

## 🔮 Future Improvements

- Integrate live network packet capture.
- Add real-time traffic monitoring.
- Implement email notifications for critical alerts.
- Introduce user authentication and role-based access.
- Improve anomaly detection using larger and more diverse datasets.
- Add advanced threat classification and reporting.
- Deploy the application to a cloud platform.

## ⚠️ Project Limitations

This is an academic prototype that currently analyzes sample network traffic logs. It does not perform live packet capture or provide production-grade intrusion detection.

Machine Learning predictions and rule-based alerts should be treated as indicators for further investigation, not confirmation of an actual cyberattack.

## 👩‍💻 Author

**Anushka Chaudhari**

- GitHub: https://github.com/Anushka-C05
- Project Repository: https://github.com/Anushka-C05/NetworkSecurityMonitor

---

⭐ If you find this project useful, consider giving the repository a star!