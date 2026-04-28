# DarkState – Cloud Attack Path Reasoning Engine

## 📌 Overview

DarkState is a graph-based security analysis system designed to identify **multi-step attack paths** in cloud environments.
It models identities, roles, and resources as a graph and performs reasoning to detect how low-risk permissions can combine into critical privilege escalation paths.

Unlike traditional tools that flag isolated misconfigurations, DarkState focuses on **relationship-driven analysis**, uncovering hidden attack chains across the system.

---

## 🚀 Features

* 🔐 IAM policy-based relationship extraction
* 🧠 Graph-based attack path reasoning (Neo4j)
* 🔗 Multi-hop privilege escalation detection
* ☁️ Cloud resource integration (e.g., S3)
* ⚡ FastAPI backend for querying and automation
* 🔄 Continuous monitoring support (background sync)

---

## 🏗️ Architecture

```
Cloud (AWS / LocalStack)
        ↓
CloudCollector (boto3)
        ↓
Policy Parser
        ↓
Graph Builder (Neo4j)
        ↓
Attack Path Engine
        ↓
Detection Engine (Alerts)
```

---

## ⚙️ Setup Instructions

### 1. Clone Repository

```bash
git clone <repo-url>
cd DarkState_Main
```

---

### 2. Backend Setup

```bash
cd backend
python -m venv venv
venv\Scripts\activate   # Windows
pip install -r requirements.txt
```

---

### 3. Start Services

#### ▶️ Start LocalStack (Docker)

```bash
docker start localstack
```

#### ▶️ Run Backend

```bash
uvicorn app.main:app --reload
```

---

### 4. Configure AWS CLI (LocalStack)

```bash
aws configure
```

Use:

```
Access Key: test
Secret Key: test
Region: us-east-1
```

---

### 5. Setup Test Environment

Create a setup script (`setup_env.bat`) or run manually:

```bash
aws --endpoint-url=http://localhost:4566 iam create-user --user-name Alice
aws --endpoint-url=http://localhost:4566 iam create-user --user-name Bob
```

Create roles using trust policies (Alice → DevRole → AdminRole), then:

```bash
aws --endpoint-url=http://localhost:4566 s3 mb s3://sensitive-data-bucket
```

---

## 🧪 Running the System

### 1. Ingest Cloud Data

```
http://127.0.0.1:8000/cloud/users
http://127.0.0.1:8000/cloud/roles
```

---

### 2. Build Graph from Policies

```
http://127.0.0.1:8000/cloud/build-from-policies
```

---

### 3. Detect Attack Paths

```
http://127.0.0.1:8000/detect-attacks
```

---

### 4. Example Attack Path

```
Alice → DevRole → AdminRole → sensitive-data-bucket
```

---

## 🔍 API Endpoints

| Endpoint                         | Description                      |
| -------------------------------- | -------------------------------- |
| `/cloud/users`                   | Fetch IAM users                  |
| `/cloud/roles`                   | Fetch IAM roles                  |
| `/cloud/build-from-policies`     | Build graph from IAM + resources |
| `/attack-path/{source}/{target}` | Get attack paths                 |
| `/detect-attacks`                | Detect risky paths               |
| `/graph/clear`                   | Reset graph                      |

---

## 🧠 Key Concepts

* **Identity Graph**: Nodes represent users, roles, and resources
* **Relationships**:

  * `CAN_ASSUME` → role trust
  * `CAN_ACCESS` → resource access
* **Attack Path**: Multi-hop chain from identity → sensitive resource

---

## ⚠️ Notes

* LocalStack is used for simulation; replace with real AWS for production.
* The system is **read-only** and does not modify cloud infrastructure.
* Infrastructure setup (users, roles, buckets) is external to the backend.

---

## 📈 Future Improvements

* Real IAM policy parsing (no simulation)
* Multi-service support (Lambda, EC2, RDS)
* Risk scoring and prioritization
* UI dashboard for visualization
* Event-driven updates (CloudTrail)
