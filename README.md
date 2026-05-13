# WebScanPro

A full-stack web vulnerability scanner application with an AI-driven backend API and a React-based frontend dashboard.

## Architecture

- **Backend**: FastAPI + Python subprocesses for crawler and security testers (SQLi, XSS, Access Control)
- **Frontend**: React 18 + TypeScript + Vite + CSS-in-JS

## Quick Start

### Prerequisites

- Python 3.10+
- Node.js 18+
- curl or Postman (for testing API endpoints)

---

## Backend Setup

### 1. Create Virtual Environment

```bash
cd /path/to/webscanpro
python3 -m venv .venv
source .venv/bin/activate
```

On Windows:
```bash
python -m venv .venv
.venv\Scripts\activate
```

### 2. Install Python Dependencies

```bash
pip install --upgrade pip
pip install -r requirements.txt
```

Verify installation:
```bash
python -c "import aiohttp, fastapi; print('Dependencies OK')"
```

### 3. Run FastAPI Server

```bash
uvicorn api.main:app --reload --host 127.0.0.1 --port 8000
```

You should see:
```
INFO:     Uvicorn running on http://127.0.0.1:8000
INFO:     Application startup complete.
```

**API is now live** at `http://127.0.0.1:8000`.

Test health endpoint:
```bash
curl http://127.0.0.1:8000/health
```

Expected response:
```json
{"status":"healthy","version":"1.0.0"}
```

---

## Frontend Setup

### 1. Navigate to Frontend Directory

```bash
cd frontend
```

### 2. Install Node Dependencies

```bash
npm install
```

### 3. Configure Backend URL (Optional)

Create `.env` from the example if you need to change the API base URL:

```bash
cp .env.example .env
```

Edit `.env` if your backend is not running on `http://127.0.0.1:8000`:
```env
VITE_API_BASE_URL=http://127.0.0.1:8000
```

### 4. Run Development Server

```bash
npm run dev
```

You should see:
```
  ➜  Local:   http://localhost:5173/
  ➜  Network: use --host to expose
```

**Frontend is now live** at `http://localhost:5173`.

---

## Development Workflow

### Terminal 1: Backend

```bash
cd /path/to/webscanpro
source .venv/bin/activate
uvicorn api.main:app --reload
```

### Terminal 2: Frontend

```bash
cd /path/to/webscanpro/frontend
npm run dev
```

### Terminal 3: Optional — Run Tests

```bash
# From root directory, activate venv
source .venv/bin/activate

# Run individual scanner modules manually
python modules/sqli_tester.py <url> <login_url> result.json
python modules/xss_tester.py <url> <login_url> result.json
python modules/access_control_tester.py <url> <login_url> result.json
```

---

## API Endpoints

All requests require JSON body with:
```json
{
  "url": "http://target.com",
  "login_url": "http://target.com/login.php",
  "username": "admin",
  "password": "password"
}
```

### Available Endpoints

| Method | Endpoint | Description |
|--------|----------|-------------|
| GET | `/health` | Liveness check |
| POST | `/scan/all` | Run all scanners (crawler + SQLi + XSS + Access Control) |
| POST | `/scan/sqli` | Run SQL injection tester only |
| POST | `/scan/xss` | Run XSS tester only |
| POST | `/scan/access-control` | Run IDOR/privilege checker only |

### Example cURL Request

```bash
curl -X POST http://127.0.0.1:8000/scan/all \
  -H "Content-Type: application/json" \
  -d '{
    "url": "http://testphp.vulnweb.com",
    "login_url": "",
    "username": "admin",
    "password": "password"
  }'
```

### Example Response

```json
{
  "status": "completed",
  "crawler_stats": {
    "urls": 42,
    "forms": 8,
    "parameters": 15,
    "logged_in": false
  },
  "vulnerabilities": {
    "sql_injection": [...],
    "xss": [...],
    "access_control": [...]
  },
  "total_vulnerabilities": 47,
  "error": null
}
```

---

## Project Structure

```
webscanpro/
├── api/                          # FastAPI backend
│   ├── main.py                   # FastAPI app + CORS middleware
│   ├── models/schemas.py         # Pydantic request/response models
│   ├── routes/scan.py            # Scan endpoints
│   └── services/
│       ├── crawler.py            # Run crawler subprocess
│       └── tester.py             # Run scanner subprocesses
├── frontend/                     # React + TypeScript UI
│   ├── src/
│   │   ├── App.tsx              # Main UI component
│   │   ├── App.css              # Page styling
│   │   ├── api.ts               # API client
│   │   └── types.ts             # TypeScript types
│   ├── package.json
│   ├── .env.example
│   └── vite.config.ts
├── webscan/                      # Crawler module
│   ├── crawler.py               # WebCrawler class
│   └── ...
├── modules/                      # Security testers
│   ├── sqli_tester.py           # SQL injection checks
│   ├── xss_tester.py            # XSS checks
│   └── access_control_tester.py # IDOR/ACL checks
├── requirements.txt              # Python dependencies
└── README.md                     # This file
```









## Questions?

Check [frontend/README.md](frontend/README.md) for frontend-specific docs.
Check [api/main.py](api/main.py) for API configuration.
