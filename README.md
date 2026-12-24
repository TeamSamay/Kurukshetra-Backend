<div align="center">

# Kurukshetra Backend
### Adaptive Cyber Deception & Threat Intelligence Platform

Real-time honeypot telemetry ingestion, IOC extraction, MITRE ATT&CK mapping, attacker DNA fingerprinting, Groq Llama AI threat analysis, and live WebSocket alerts — built with **FastAPI** and **MongoDB**.

[![Python](https://img.shields.io/badge/Python-3.10+-3776AB?style=for-the-badge&logo=python&logoColor=white)](https://www.python.org/)
[![FastAPI](https://img.shields.io/badge/FastAPI-009688?style=for-the-badge&logo=fastapi&logoColor=white)](https://fastapi.tiangolo.com/)
[![MongoDB](https://img.shields.io/badge/MongoDB-Atlas%20%7C%20Local-47A248?style=for-the-badge&logo=mongodb&logoColor=white)](https://www.mongodb.com/)
[![Docker](https://img.shields.io/badge/Docker-Ready-2496ED?style=for-the-badge&logo=docker&logoColor=white)](https://www.docker.com/)
[![Groq](https://img.shields.io/badge/AI-Groq%20Llama%203.1%208B-F55036?style=for-the-badge)](https://groq.com/)

[Live Dashboard](https://kurukshetra-frontend-pi.vercel.app/) • [API Docs (Local)](http://127.0.0.1:8000/docs) • [Report Bug](https://github.com/TeamSamay/Kurukshetra-Backend/issues)

</div>

---

## Overview

**Kurukshetra-Backend** is the core processing engine and API layer for the Adaptive Cyber Deception & Threat Intelligence Platform. It ingests live attack telemetry from distributed honeypots (SSH, HTTP, FTP, API), enriches each session with deterministic risk scoring and AI-powered threat reports, records tamper-evident evidence, and pushes real-time alerts to the SOC dashboard via WebSockets.

### Key Features

- **Real-Time Honeypot Ingestion:** Low-latency `POST /api/events` pipeline for SSH, HTTP, FTP, and custom decoy services.
- **Automated IOC Extraction:** Parses IPs, file hashes, domains, and attacker tools directly from raw event payloads.
- **Deterministic Risk Scoring (0–100):** Dynamically evaluates session severity (`LOW`, `MEDIUM`, `HIGH`, `CRITICAL`) as an attack unfolds.
- **Attacker DNA Fingerprinting:** Generates behavioral signatures (e.g., `SSH-RECON-CRED-E4`) to correlate repeat offenders across sessions.
- **MITRE ATT&CK Mapping:** Automatically maps observed commands and TTPs to standard MITRE techniques.
- **AI Threat Analysis (Groq):** Uses `llama-3.1-8b-instant` with high-speed in-memory caching to generate concise, actionable threat intelligence reports.
- **Blockchain Evidence Ledger:** Maintains tamper-evident records for incident forensics and auditing.
- **Live WebSocket Alerts & Containment:** Broadcasts `NEW_EVENT` and `SESSION_CONTAINED` payloads to connected SOC dashboards in real time.

---

## Architecture Pipeline

```text
Honeypot Sensors (SSH / HTTP / FTP / API)
                 │
                 ▼
      FastAPI (POST /api/events)
                 │
                 ▼
MongoDB (events, attack_sessions, iocs, attackers, mitre, reports)
                 │
                 ▼
Processing Engine:
  • IOC Extraction
  • Deterministic Risk Scoring (0–100)
  • Attacker DNA Fingerprinting
  • MITRE ATT&CK Mapping
  • Groq Llama 3.1 AI Threat Analysis (cached)
  • Blockchain Evidence Ledger
                 │
                 ▼
   WebSocket Broadcast (/ws/attacks) ──► Live SOC Dashboard
