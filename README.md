# TraceMatrix v1.2.0 - AI-Powered Windows Forensic Analysis Platform

## Overview

TraceMatrix is a next-generation forensic analysis tool designed to combat modern Windows-based threats. Using artificial intelligence, it live-scrapes system artifacts, correlates multiple parameters (Registry, Network, Process Trees), and generates a high-fidelity "Infection Timeline" to distinguish malicious activity from benign behavior.

**Key Features:**
- ✅ **Live System Scraping** - Real-time collection of processes, registry, network, and event logs
- ✅ **AI-Powered Anomaly Detection** - Unsupervised learning identifies suspicious patterns
- ✅ **Sequence Analysis** - Detects multi-step attack patterns using temporal correlation
- ✅ **Infection Timeline** - Builds the "Golden Thread" showing attack progression
- ✅ **Forensic Integrity** - SHA-256 hashing and Chain of Custody logging
- ✅ **Court-Ready Exports** - CSV, Excel, PDF, JSON with metadata and XAI reasoning
- ✅ **MITRE ATT&CK Mapping** - Tactical framework alignment for incident response
- ✅ **React Dashboard** - Intuitive UI with real-time visualization
- ✅ **Vector.dev Stream Ingest (Optional)** - Real-time event pipeline with buffering/retry
- ✅ **Signature Vector Matching** - Local vector database for signature-to-evidence correlation
- ✅ **VirusTotal IOC Enrichment (Optional)** - External reputation checks for IP/file-hash indicators

---

## Project Structure

```
foren/
├── backend/                          # Python FastAPI server
│   ├── main.py                       # Main API server
│   ├── config.py                     # Configuration
│   ├── requirements.txt              # Python dependencies
│   ├── scrapers/                     # Windows data collection
│   ├── ai_engine/                    # ML/AI models
│   ├── data_normalization/           # Schema unification
│   ├── database/                     # TimescaleDB client
│   └── exporters/                    # Forensic export engine
│
├── frontend/                         # React.js dashboard
│   ├── package.json                  # NPM dependencies
│   ├── vite.config.js                # Vite bundler config
│   ├── src/
│       ├── main.jsx                  # React entry point
│       └── pages/
│
└── README.md                         # This file
```

---

## Installation & Setup

### Prerequisites

- **Windows 10/11** (for live scraping features)
- **Python 3.11+** (for backend)
- **Node.js 18+** (for frontend)
- **Administrator privileges** (for registry and event log access)

### Step 1: Backend Setup

```bash
# Navigate to backend directory
cd backend

# Create virtual environment
python -m venv venv
.\venv\Scripts\activate

# Install Python dependencies
pip install -r requirements.txt

# (Optional) Install Windows-specific packages for live scraping
pip install pywin32
# Run post-install script (if needed)
python Scripts/pywin_postinstall.py -install
```

### Step 2: Frontend Setup

```bash
# Navigate to frontend directory
cd ../frontend

# Install Node dependencies
npm install
```

### Step 3: LLM Setup (Offline + Online Hybrid)

```bash
# In backend folder
cd ../backend

# Create env file for LLM configuration
cp .env.example .env
```

Set these variables in `backend/.env`:
- `LLM_PROVIDER=hybrid` to use both offline + online models for answers
- `LLM_PROVIDER=offline` for local-only answering (Ollama)
- `LLM_PROVIDER=online` for OpenRouter-only answering
- `OPENROUTER_API_KEY=...`
- `OPENROUTER_MODEL=openai/gpt-4.1`
- `OFFLINE_PROVIDER=ollama`
- `OFFLINE_MODEL=tracematrix-local:latest`
- `OLLAMA_BASE_URL=http://127.0.0.1:11434`
- `CHAT_FORCE_HYBRID=true` (forces chatbot to use both offline+online when both are available)
- `VT_API_KEY=...` (optional but recommended)
- `VIRUSTOTAL_API_KEY=...` (legacy alias; optional)
- `VIRUSTOTAL_ENABLED=true`
- `VIRUSTOTAL_MAX_DOMAINS=2` (optional)

Install/pull offline model:

```bash
cd backend
./install_local_llm.sh
```

This build no longer uses the GGUF + `llama-cpp` path.

### Step 4 (Optional): Vector.dev Real-Time Ingest

```bash
# In project root
cp backend/vector/vector.toml.example backend/vector/vector.toml

# Optional: set token in backend/.env and your shell
# VECTOR_INGEST_TOKEN=your_shared_secret

# Start vector agent
./backend/vector/start_vector_linux.sh
```

Vector status endpoint:
- `GET /api/ingest/vector/status`

Default sample config routes events to:
- TraceMatrix backend ingest API
- Local JSONL archive at `backend/vector/archive/`

---

## Running TraceMatrix

### Using the Helper Script

Double-click `start_dev.bat` in the root folder to launch both backend and frontend.

### Linux Helper Script

```bash
# From project root
./start_stack.sh start

# Optional full-privilege mode
sudo ./start_stack.sh start

# Optional stream mode (starts Vector agent too)
ENABLE_VECTOR_AGENT=1 ./start_stack.sh start

# Stop / status
./start_stack.sh stop
./start_stack.sh status
```

### Manual Launch

**Terminal 1 - Backend API:**
```bash
cd backend
python main.py
# API runs on http://localhost:5006
```

**Terminal 2 - Frontend Dashboard:**
```bash
cd frontend
npm run dev
# Dashboard runs on http://localhost:3000 (or http://localhost:5173)
```

---

## API Endpoints

### Health Check
```
GET /health
```

### LLM Runtime Status
```
GET /api/llm/status
```

### Vector Ingest Status
```
GET /api/ingest/vector/status
```

### Vector Ingest Endpoint
```
POST /api/ingest/vector/events
```

### Signature Vector Status
```
GET /api/signatures/status
```

### VirusTotal Integration Status
```
GET /api/integrations/virustotal/status
```

### Manual VirusTotal Lookup
```
POST /api/integrations/virustotal/lookup
```
Payload:
```json
{
  "ioc_type": "ip|file|hash|domain|url",
  "ioc_value": "1.1.1.1",
  "use_cache": true
}
```

### Runtime Identity
```
GET /api/system/identity
```

### Real Case Records (from scrape history)
```
GET /api/cases/list
```

### Page 1: Live Scraping
```
POST /api/scrape/start
{
  "scope": "full_system|volatile_only|custom",
  "include_processes": true,
  "include_registry": true,
  "include_network": true,
  "include_event_logs": true
}
```

---

## Support

For issues, questions, or feature requests, contact the development team.

**Status**: ✅ Production Ready | Last Updated: 2026-02-17
