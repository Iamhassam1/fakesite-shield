# 🛡️ FakeSite Shield

![Python](https://img.shields.io/badge/Python-3.12+-000000?style=for-the-badge&logo=python&logoColor=white)
![FastAPI](https://img.shields.io/badge/FastAPI-Async-000000?style=for-the-badge&logo=fastapi&logoColor=white)
![PostgreSQL](https://img.shields.io/badge/PostgreSQL-Neon-000000?style=for-the-badge&logo=postgresql&logoColor=white)
![Pytest](https://img.shields.io/badge/Tests-Passing-000000?style=for-the-badge&logo=pytest&logoColor=white)

> **Multi-engine URL threat and phishing scanner** built with FastAPI, SQLAlchemy (`asyncpg`), PostgreSQL, and a minimalist pitch-black dashboard UI.

---

## ✨ Key Features

- **Multi-Engine Threat Inspection:** Runs independent heuristic and domain/SSL engines concurrently to detect phishing patterns, suspicious TLDs, IP-based URLs, and insecure protocols.
- **Centralized Risk Scoring (`0–100`):** Aggregates weighted engine findings into a clear verdict (`Safe`, `Suspicious`, or `High Risk`) with per-engine score breakdowns.
- **Persistent Scan History:** Stores every scan report in PostgreSQL using async SQLAlchemy (`asyncpg`).
- **Pitch-Black Dashboard UI:** Clean, high-contrast dark interface with live scan feedback and recent scan history.
- **Automated Test Suite:** Verified with unit and API integration tests using `pytest`.

---

## 🏗️ System Architecture

| Component | Path | Responsibility |
| :--- | :--- | :--- |
| **API & Web Server** | `app/main.py` | FastAPI routes (`/`, `/api/scan`, `/api/history`) & lifecycle |
| **Scan Orchestrator** | `app/orchestrator.py` | Coordinates engines & aggregates risk scores |
| **Heuristic Engine** | `app/engines/heuristic_engine.py` | URL length, keywords, subdomains, entropy & IP checks |
| **Domain & SSL Engine** | `app/engines/domain_ssl_engine.py` | HTTPS verification, domain structure & TLD risk signals |
| **Database Models** | `app/models.py` | Async SQLAlchemy ORM models & PostgreSQL persistence |
| **Frontend Dashboard** | `app/templates/`, `app/static/` | Minimalist black UI (`index.html`, `style.css`, `dashboard.js`) |

---

## 🚀 Quick Setup & Run

```bash
# 1. Install dependencies
pip install -r requirements.txt

# 2. Configure environment variables
cp .env.example .env

# 3. Start the FastAPI server
python -m uvicorn app.main:app --reload
