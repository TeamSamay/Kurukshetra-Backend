# Kurukshetra Backend — Adaptive Cyber Deception & Threat Intelligence Platform

**Kurukshetra-Backend** is the core ingestion, analysis, and real-time alerting engine built with **FastAPI** and **MongoDB**. It receives live telemetry from distributed honeypot sensors (SSH, HTTP, FTP, API), extracts Indicators of Compromise (IOCs), calculates deterministic risk scores, generates behavioral attacker DNA fingerprints, maps observed actions to **MITRE ATT&CK**, performs AI-powered threat intelligence analysis using **Groq (`llama-3.1-8b-instant`)**, logs tamper-evident evidence to a **Blockchain Evidence Ledger**, and broadcasts live alerts to the SOC dashboard over **WebSockets**.

[![Python](https://img.shields.io/badge/Python-3.10+-3776AB?style=flat-square&logo=python&logoColor=white)](https://www.python.org/)
[![FastAPI](https://img.shields.io/badge/FastAPI-009688?style=flat-square&logo=fastapi&logoColor=white)](https://fastapi.tiangolo.com/)
[![MongoDB](https://img.shields.io/badge/MongoDB-Atlas%20%7C%20Local-47A248?style=flat-square&logo=mongodb&logoColor=white)](https://www.mongodb.com/)
[![Docker](https://img.shields.io/badge/Docker-Ready-2496ED?style=flat-square&logo=docker&logoColor=white)](https://www.docker.com/)
[![Groq](https://img.shields.io/badge/AI-Groq%20Llama%203.1%208B-F55036?style=flat-square)](https://groq.com/)

- **Live SOC Dashboard:** https://kurukshetra-frontend-pi.vercel.app/
- **Local API Documentation (Swagger UI):** http://127.0.0.1:8000/docs
- **Local WebSocket Stream:** `ws://127.0.0.1:8000/ws/attacks`

---

## Table of Contents

1. [Key Features](#key-features)
2. [System Architecture](#system-architecture)
3. [Tech Stack](#tech-stack)
4. [Project Structure](#project-structure)
5. [Prerequisites](#prerequisites)
6. [Installation & Setup](#installation--setup)
7. [Environment Variables](#environment-variables)
8. [Running with Docker](#running-with-docker)
9. [API Reference](#api-reference)
10. [Integration Guide (Payloads & WebSockets)](#integration-guide-payloads--websockets)
11. [Testing & Utility Scripts](#testing--utility-scripts)
12. [Troubleshooting](#troubleshooting)
13. [Contributors](#contributors)

---

## Key Features

- **Real-Time Honeypot Telemetry Ingestion:** High-throughput `POST /api/events` endpoint supporting SSH, HTTP, FTP, and custom decoy services.
- **Automated IOC Extraction:** Parses and stores IP addresses, file hashes, domains, URLs, and attacker tools directly from raw event payloads.
- **Deterministic Risk Scoring (0–100):** Continuously recalculates session risk and classifies threats as `LOW`, `MEDIUM`, `HIGH`, or `CRITICAL` as new events arrive.
- **Attacker DNA Fingerprinting:** Generates behavioral signatures (for example, `SSH-RECON-CRED-E4`) to cluster and identify repeat attackers across multiple sessions.
- **MITRE ATT&CK Mapping:** Automatically maps observed commands, exploits, and behaviors to standard MITRE ATT&CK techniques and tactics.
- **AI Threat Intelligence (Groq):** Uses `llama-3.1-8b-instant` with in-memory caching to generate fast, structured incident summaries and recommended mitigation steps.
- **Blockchain Evidence Ledger:** Records tamper-evident cryptographic entries for forensic auditing and incident integrity.
- **Live WebSocket Alerts:** Pushes `NEW_EVENT` and `SESSION_CONTAINED` notifications directly to connected SOC dashboards with zero polling.
- **One-Click Session Containment:** Exposes an isolation endpoint to mark active attack sessions as `CONTAINED` and alert analysts immediately.

---

## System Architecture

```text
Honeypot Sensors (SSH / HTTP / FTP / API)
                 │
                 ▼
      FastAPI (POST /api/events)
                 │
                 ▼
MongoDB Collections:
  events | attack_sessions | iocs | attackers | mitre | reports
                 │
                 ▼
Enrichment & Analysis Pipeline:
  1. IOC Extraction
  2. Deterministic Risk Scoring (0–100)
  3. Attacker DNA Fingerprinting
  4. MITRE ATT&CK Technique Mapping
  5. Groq Llama 3.1 AI Threat Analysis (with caching)
  6. Blockchain Evidence Ledger Logging
                 │
                 ▼
   WebSocket Broadcast (/ws/attacks) ──► Live SOC Dashboard


'''

## Tech Stack

| Layer | Technology | Purpose |
| :--- | :--- | :--- |
| **API Framework** | FastAPI (Python 3.10+) | REST API, WebSocket server, and OpenAPI docs |
| **ASGI Server** | Uvicorn | High-performance async server |
| **Database** | MongoDB (Local / Atlas) | Stores events, sessions, IOCs, attackers, MITRE mappings, and reports |
| **AI / LLM** | Groq (`llama-3.1-8b-instant`) | Fast threat intelligence report generation with caching |
| **Real-Time** | WebSockets | Live alert push to the SOC frontend |
| **Containerization** | Docker & Docker Compose | Reproducible local and cloud deployment |

## Project Structure

```text
Kurukshetra-Backend/
├── app/                   # Core FastAPI app, routes, schemas, services, and AI engine
├── .env.example           # Template for required environment variables
├── Dockerfile             # Production container image definition
├── docker-compose.yml     # Multi-service orchestration for local development
├── requirements.txt       # Python package dependencies
├── simulate.py            # Live attack telemetry simulator for testing risk evolution
├── seed_database.py       # Optional script to populate initial sample data
├── clear_mock_data.py     # Utility to remove mock/test records for pure live telemetry
├── test_all.py            # Unit and REST API test suite
└── test_e2e_platform.py   # End-to-end platform verification script
```

## Prerequisites

Before running the project locally, make sure you have:

- **Python 3.10** or higher installed
- **MongoDB** running locally (`mongodb://127.0.0.1:27017`) or a MongoDB Atlas cluster URI
- **Groq API Key** from the Groq Console (for AI threat analysis)
- **Git** installed (and **Docker** if running via containers)

## Installation & Setup

### 1. Clone the Repository

```bash
git clone https://github.com/TeamSamay/Kurukshetra-Backend.git
cd Kurukshetra-Backend
```

### 2. Create and Activate a Virtual Environment

**Windows (PowerShell):**

```powershell
python -m venv venv
.\venv\Scripts\activate
```

**Linux / macOS:**

```bash
python3 -m venv venv
source venv/bin/activate
```

### 3. Install Dependencies

```bash
pip install -r requirements.txt
```

### 4. Configure Environment Variables

Copy the example file and add your credentials:

```bash
cp .env.example .env
```

Open `.env` and fill in your MongoDB connection URI and Groq API key.

### 5. Start the Server

```bash
uvicorn app.main:app --reload --host 127.0.0.1 --port 8000
```

Once running, open:

- **Interactive API Docs (Swagger):** `http://127.0.0.1:8000/docs`
- **Alternative API Docs (ReDoc):** `http://127.0.0.1:8000/redoc`
- **WebSocket Endpoint:** `ws://127.0.0.1:8000/ws/attacks`

## Environment Variables

Refer to `.env.example` in the repository root for the exact variable names. Typical required settings include:

| Variable | Description | Example |
| :--- | :--- | :--- |
| `MONGO_URI` | MongoDB local or Atlas connection string | `mongodb://127.0.0.1:27017` |
| `DB_NAME` | Target database name in MongoDB | `kurukshetra` |
| `GROQ_API_KEY` | API key for Groq Llama 3.1 threat analysis | `gsk_xxxxxxxxxxxx` |

> Do not commit your `.env` file to version control.

## Running with Docker

To build and launch the backend in an isolated container:

```bash
docker compose up --build
```

To run it in the background:

```bash
docker compose up -d --build
```

To stop the containers:

```bash
docker compose down
```

## API Reference

| Method | Endpoint | Description |
| :--- | :--- | :--- |
| `POST` | `/api/events` | Ingest a live honeypot event and run the full enrichment pipeline |
| `GET` | `/api/dashboard/summary` | Fetch live KPI counts, top MITRE techniques, and recent attacks |
| `GET` | `/api/attacks` | List all attack sessions with risk scores, status, and DNA fingerprints |
| `GET` | `/api/sessions/{session_id}` | Get detailed telemetry and ordered event timeline for a session |
| `GET` | `/api/iocs` | Retrieve extracted Indicators of Compromise (IPs, hashes, domains, tools) |
| `GET` | `/api/attackers` | View correlated attacker behavioral DNA profiles |
| `GET` | `/api/mitre/{session_id}` | List MITRE ATT&CK techniques mapped to a specific session |
| `GET` | `/api/reports/{session_id}` | Retrieve the full threat intelligence report with Groq AI analysis |
| `POST` | `/api/sessions/{session_id}/contain` | Isolate/contain an active attack session and trigger a live alert |

## Integration Guide (Payloads & WebSockets)

### 1. Ingesting a Honeypot Event (`POST /api/events`)

Send a JSON payload whenever an attacker interacts with a honeypot sensor:

```json
{
  "event_id": "EVT-001",
  "session_id": "ATK-001",
  "source_ip": "192.168.1.15",
  "target_ip": "192.168.1.20",
  "service": "ssh",
  "timestamp": "2026-09-11T10:30:00Z",
  "event_type": "command",
  "event": "whoami",
  "metadata": {}
}
```

**Sample Response (`200 OK`):**

```json
{
  "status": "success",
  "message": "Event ingested and processed successfully",
  "event_id": "EVT-001",
  "session_id": "ATK-001",
  "current_session_risk": 30,
  "risk_level": "LOW",
  "fingerprint": "SSH-RECON-A1"
}
```

### 2. WebSocket Events (`ws://127.0.0.1:8000/ws/attacks`)

**`NEW_EVENT` (Broadcast on every ingested honeypot event):**

```json
{
  "type": "NEW_EVENT",
  "data": {
    "event": {
      "event_id": "EVT-001",
      "session_id": "ATK-001",
      "source_ip": "192.168.1.15",
      "service": "ssh",
      "event": "whoami"
    },
    "session": {
      "session_id": "ATK-001",
      "risk_score": 75,
      "risk_level": "HIGH",
      "fingerprint": "SSH-RECON-CRED-E4",
      "status": "ACTIVE"
    },
    "extracted_iocs": [],
    "mitre_matches": []
  }
}
```

**`SESSION_CONTAINED` (Broadcast when an analyst isolates a session):**

```json
{
  "type": "SESSION_CONTAINED",
  "data": {
    "session_id": "ATK-001",
    "containment_info": {
      "status": "CONTAINED",
      "action": "ISOLATE",
      "timestamp": "2026-09-11T10:35:00Z"
    }
  }
}
```

## Testing & Utility Scripts

Run these scripts from the repository root with your virtual environment active:

```bash
# 1. Simulate live attack telemetry and watch risk scores evolve in real time
python simulate.py

# 2. Run unit and API integration tests
python test_all.py

# 3. Run the end-to-end platform verification suite
python test_e2e_platform.py

# 4. Optional: Seed the database with sample attack sessions
python seed_database.py

# 5. Clear all mock/test data before switching to pure live honeypot telemetry
python clear_mock_data.py
```

## Troubleshooting

- **MongoDB connection errors:** Confirm MongoDB is running locally (`mongod`) or that your Atlas IP allowlist permits your current IP address.
- **Groq AI report errors:** Verify your `GROQ_API_KEY` is correctly set in `.env` and has active quota.
- **Port 8000 already in use:** Start Uvicorn on another port using `uvicorn app.main:app --reload --port 8001`.
- **WebSocket not receiving updates:** Ensure the frontend points to `ws://127.0.0.1:8000/ws/attacks` (or `wss://` when deployed over HTTPS).

## Contributors

- **Samay Powade** — [@Samay-AI-Verse](https://github.com)



   
