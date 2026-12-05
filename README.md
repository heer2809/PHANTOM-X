# PHANTOM-X: AI-Powered Adaptive Cyber Deception & Threat Intelligence System

![PHANTOM-X Architecture](https://img.shields.io/badge/PHANTOM--X-Cyber_Deception_SOC-00f0ff?style=for-the-badge)
![FastAPI](https://img.shields.io/badge/Backend-FastAPI_Python_3.11+-009688?style=for-the-badge)
![React](https://img.shields.io/badge/Frontend-React_19_Tailwind-61DAFB?style=for-the-badge)
![Scikit-Learn](https://img.shields.io/badge/AI/ML-Random_Forest_&_Isolation_Forest-F7931E?style=for-the-badge)
![License](https://img.shields.io/badge/Security-Isolated_Lab_Environment-10b981?style=for-the-badge)

**PHANTOM-X** is an enterprise-grade AI-powered cyber deception and threat intelligence system designed for engineering research and Security Operations Center (SOC) environments. It deploys multiple simulated vulnerable network and IoT services, attracts and captures adversary interactions in a strictly isolated sandbox, performs real-time machine learning threat scoring, dynamically adapts deception profiles, and generates downloadable executive PDF threat intelligence reports.

---

## 1. System Architecture

```mermaid
flowchart TD
    subgraph Adversaries["Simulated Attack Lab / External Probes"]
        A1["SSH Brute-Force Spray"]
        A2["SYN Recon Port Scanner"]
        A3["HTTP Directory Traversal / .env Probe"]
        A4["MQTT IoT Telemetry Snooping"]
        A5["Malicious Shell Injection (sudo -l, shadow)"]
        A6["Database Enumeration (SQLi, SHOW TABLES)"]
    end

    subgraph Honeynet["PHANTOM-X Honeynet Engine (Isolated Sockets)"]
        H1["SSH Honeypot (:2222)"]
        H2["Telnet Decoy (:2323)"]
        H3["HTTP Web Admin Decoy (:8080)"]
        H4["IoT MQTT Decoy (:1883)<br/>(Camera, Router, PLC Sensor)"]
        H5["Fake Database Decoy (:3306)"]
    end

    subgraph CoreEngine["PHANTOM-X Core Telemetry & Intelligence"]
        TM["Threadsafe Socket Handler"]
        DB[("SQLite + SQLAlchemy ORM")]
        WS["FastAPI WebSockets Broadcaster"]
        
        subgraph AIEngine["AI / ML Threat Detection"]
            RF["Random Forest Classifier (100 Trees)"]
            IF["Isolation Forest Anomaly Detector"]
            NLP["Command NLP & Regex Heuristics"]
            TS["Threat Scorer (0-100 / Low-Critical)"]
        end

        subgraph AdaptiveEngine["Adaptive Deception Engine"]
            P1["Basic Profile (Baseline)"]
            P2["Intermediate (Tarpit Delays)"]
            P3["Advanced (Honeytokens & Deep Decoy)"]
        end
    end

    subgraph SOCUI["PHANTOM-X Real-Time SOC Interface"]
        UI1["Security Overview & Metrics"]
        UI2["Honeypot Decoy Management"]
        UI3["Interactive Attack Simulation Lab"]
        UI4["Live WebSocket Stream Monitor"]
        UI5["AI Model Inspector & Command Sandbox"]
        UI6["Attacker Behavior Profiling"]
        UI7["MITRE ATT&CK Threat Intel"]
        UI8["Automated PDF Report Generator"]
    end

    A1 --> H1
    A2 --> H1 & H2 & H3 & H4 & H5
    A3 --> H3
    A4 --> H4
    A5 --> H1
    A6 --> H5

    H1 & H2 & H3 & H4 & H5 --> TM
    TM --> AIEngine
    AIEngine --> TS
    TS --> AdaptiveEngine
    AdaptiveEngine -.->|Auto-escalate profile & tarpit| H1 & H2 & H3 & H4 & H5
    TM --> DB
    TM --> WS
    WS --> SOCUI
    DB --> SOCUI
```

---

## 2. Key Modules & Capabilities

### Module A: Security Operations Center (SOC) Dashboard
- **Telemetry Aggregation:** Live count of total captured attempts, unique adversary IPs, active decoys, captured shell commands, and ML anomaly rates.
- **Visual Analytics:** Real-time attack activity area chart, category distribution donut, honeypot port engagement bar chart, and synthetic geographical subnet clusters.
- **Live Event Feed:** High-priority intrusion cards with one-click forensic drill-down.

### Module B: Multi-Protocol Honeypot Decoy Network
1. **SSH Honeypot (`:2222`):** Emulates OpenSSH 8.9p1 on Ubuntu 22.04 LTS. Captures authentication attempts, hashes passwords with SHA-256, and records interactive shell commands in an isolated sandbox.
2. **Telnet Honeypot (`:2323`):** Insecure Telnet banner emulation capturing micro-credentials and automated telnet scans.
3. **HTTP Honeypot (`:8080`):** Emulates vulnerable web administration portals. Intercepts directory traversal (`../etc/passwd`), `.env` configuration file probes, and phpinfo queries.
4. **IoT Device Fleet Honeypot (`:1883`):** Simulates an MQTT broker virtualizing 4 smart endpoints:
   - *HikVision IP Camera (DS-2CD2042WD-I)*
   - *MikroTik Edge Router (RB750Gr3)*
   - *Siemens Industrial PLC Sensor (S7-1200)*
   - *Zigbee Smart Home Gateway (ZGW-04)*
5. **Fake Database Honeypot (`:3306`):** Intercepts unauthorized MySQL/PostgreSQL handshakes, `SHOW TABLES` recon, and SQL injection probes using synthetic schemas.

### Module C: Interactive Attack Simulation Lab
Execute controlled, synthetic attacks against local honeypot listeners to demonstrate real-time detection and logging:
- **SSH Dictionary Brute-Force:** Multi-credential spray against port 2222.
- **Port Scanning Reconnaissance:** Multi-port SYN sweep across all 5 decoy listeners.
- **Suspicious Web HTTP Probing:** Path traversal and sensitive file scraping against port 8080.
- **MQTT IoT Unauthorized Access:** Rogue telemetry injection and actuator override attempts against port 1883.
- **Suspicious Command Execution:** Privilege escalation (`cat /etc/shadow`, `sudo -l`, `curl | bash`).
- **Fake Database Access Attempt:** SQL injection and table dumping against port 3306.

### Module D: Real-Time Attack Monitoring
- High-throughput WebSocket stream updating without page reloads.
- Multi-dimensional filters: Attack Category, Severity (Low, Medium, High, Critical), Target Decoy, and Attacker IP.
- Interactive inspection modal displaying full forensic payload, SHA-256 hashes, protocol transcripts, and AI rationale.

### Module E: AI-Powered Threat Detection & Command NLP
- **Supervised Classifier:** Random Forest (100 estimators) trained on synthetic cyber deception dataset classifying 7 attack categories.
- **Unsupervised Anomaly Detector:** Isolation Forest (contamination=0.08) identifying zero-day connection spikes.
- **NLP Command Sandbox:** Test any arbitrary shell command (`rm -rf /`, `nc -e /bin/sh`, `cat /etc/shadow`) with instant MITRE ATT&CK mapping, heuristic flags, and threat scoring.
- **Reproducible Retraining:** One-click ML model retraining trigger backed by Python pipeline.

### Module F: Adaptive Cyber Deception Engine
Dynamically alters honeypot behavior based on adversary aggressiveness:
- **Basic Profile:** Immediate response, standard banners, baseline logging.
- **Intermediate Profile:** 200–400ms tarpit latency introduced to stall automated fuzzers; exposes synthetic mock directories.
- **Advanced Profile:** 600–1200ms tarpit delay, active deceptive honeytokens, and forensic shell logging.

### Module G: Attacker Behavior Profiling & Clustering
- Consolidates interactions by source IP and session identifiers.
- Maps multi-stage intrusion campaigns, attempted usernames, executed commands, and calculated threat scores.

### Module H: Threat Intelligence Center
- **MITRE ATT&CK Matrix Alignment:** Maps observed attacks to technique IDs (T1110, T1046, T1059.004, T1190, T1078, T1087).
- **Enterprise Defensive Playbooks:** Actionable, educational hardening recommendations (Fail2ban, TLS client certs, Linux auditd, WAF rules).

### Module I: Automated PDF Security Reports
- Compiles executive audit reports directly from live SQLite database records via ReportLab.
- Downloadable PDF containing executive summaries, category charts, threat scoring breakdown, and defensive roadmaps.

---

## 3. Technology Stack

- **Backend:** Python 3.11+, FastAPI, Uvicorn, SQLAlchemy ORM, WebSockets, ReportLab, Pydantic v2
- **Frontend:** React 19, Tailwind CSS, Recharts, Lucide Icons, Vite
- **Database:** SQLite with threadsafe connection pooling
- **AI/ML:** Scikit-Learn (Random Forest, Isolation Forest), Joblib, NumPy
- **Containerization:** Docker, Docker Compose (isolated dual-bridge networks)

---

## 4. Local Installation & Execution

### Prerequisites
- Python 3.11+
- Node.js 18+ & npm
- Git

### Step 1: Clone or Navigate to Project
```bash
cd PHANTOM-X
```

### Step 2: Set Up Backend
```bash
cd backend

# Create and activate Python virtual environment
python -m venv venv
# On Windows:
venv\Scripts\activate
# On Linux/macOS:
source venv/bin/activate

# Install dependencies
pip install -r requirements.txt

# Run automated tests to verify setup
python -m pytest tests/test_decoy_x.py
```

### Step 3: Start Backend API & Honeynet Listeners
```bash
# From backend directory with venv activated:
python -m uvicorn app.main:app --host 0.0.0.0 --port 8000
```
*The backend starts the FastAPI server on `http://localhost:8000` and automatically initializes all 5 honeypot socket listeners on ports 2222, 2323, 8080, 1883, and 3306.*

### Step 4: Run Frontend Development Server (Optional if serving via Vite)
In a second terminal window:
```bash
cd frontend
npm install --legacy-peer-deps
npm run dev
```
*Frontend will be accessible at `http://localhost:5173` (proxied to port 8000).*

Alternatively, the production frontend build is already pre-compiled into `frontend/dist` and served directly by FastAPI at `http://localhost:8000/`.

---

## 5. Docker Deployment

Deploy PHANTOM-X with isolated networking using Docker Compose:

```bash
# Start all containers in background
docker-compose up --build -d

# Check running status
docker-compose ps

# View backend logs
docker-compose logs -f backend
```

Access Points:
- **Web Dashboard:** `http://localhost:80` or `http://localhost:5173`
- **Backend API Docs:** `http://localhost:8000/docs`
- **SSH Decoy:** `ssh -p 2222 root@localhost`
- **Telnet Decoy:** `telnet localhost 2323`
- **HTTP Admin Decoy:** `http://localhost:8080`
- **IoT MQTT Decoy:** `mqtt://localhost:1883`
- **Fake Database Decoy:** `mysql -h 127.0.0.1 -P 3306 -u root -p`

---

## 6. Security & Safe Execution Guarantees

1. **Host Isolation:** Attacker shell inputs are parsed exclusively through synthetic regex & NLP analyzers. Commands are **NEVER** executed on the host OS.
2. **Credential Sanitization:** Plaintext passwords captured during brute-force attempts are immediately hashed via SHA-256 before database storage.
3. **Loopback Traffic Restriction:** All attack simulation scenarios transmit synthetic packets strictly to `127.0.0.1` sockets. External scanning is disabled by design.
4. **Synthetic Payloads:** Decoy endpoints respond with synthetic banners and mocked payloads to safeguard host credentials and architecture.

---

## 7. Verification & Automated Test Suite

Run backend test verification using Pytest:
```bash
cd backend
python -m pytest tests/test_decoy_x.py -v
```

Tests cover:
- Service health checks (`/health`)
- Decoy state initialization and listing
- Command NLP analyzer heuristics
- AI threat detection and Isolation Forest scoring
- SSH brute-force attack simulation
- HTTP probing simulation
- IoT MQTT intrusion simulation
- Fake database enumeration simulation
- Dashboard statistics calculation
- WebSocket event publishing
- Threat intelligence summary aggregation
- Dynamic PDF report generation and download
