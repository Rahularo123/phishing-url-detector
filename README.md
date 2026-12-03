# PhishGuard — AI-Powered Phishing URL Detector

A full-stack cybersecurity web application that analyzes submitted URLs in real time using a **hybrid multi-layer detection pipeline**—combining machine learning, live threat intelligence, Internationalized Domain Name (IDN) homoglyph detection, brand typosquatting analysis, RDAP domain-age checks, and live SSL/TLS certificate forensics.

---

## Key Features

### Multi-Layer Detection Engine (`/ml`)
Instead of relying on static blocklists alone, every scanned URL passes through a layered scoring pipeline (`0–100` risk score with explainable severity flags):

1. **Google Safe Browsing API v4 (`threat_intel.py`):** Queries Google's live threat lists (`SOCIAL_ENGINEERING`, `MALWARE`, `UNWANTED_SOFTWARE`) with an in-memory TTL cache and graceful fallback when unconfigured.
2. **Official Brand Whitelist (`domain_checks.py`):** Caps risk on verified authentic brand domains to prevent false positives.
3. **Homoglyph & Punycode (IDN) Spoofing Detection (`domain_checks.py`):** Decodes `xn--` Punycode labels, flags mixed-script attacks (e.g., Cyrillic/Greek lookalike characters mixed with Latin), and maps visual confusables back to ASCII to catch impersonation attempts.
4. **Typosquatting & Brand Impersonation (`domain_checks.py`):** Detects embedded brand names, leetspeak substitutions, hyphenation tricks, and Levenshtein edit-distance typos across 50+ targeted brands.
5. **Trained ML Classifier (`features.py`, `train_model.py`, `predict_service.py`):** A `RandomForestClassifier` trained on 26 lexical and top-level domain (TLD) features—evaluating URL length, dot/hyphen/digit counts, subdomain depth, raw IP usage, HTTPS presence, special characters, and phishing trigger keywords without loading external page content.
6. **Parallel RDAP Domain Age & Live SSL/TLS Forensics (`domain_checks.py`, `ssl_checks.py`):** Runs RDAP registration lookups and live TLS socket handshakes concurrently via `ThreadPoolExecutor`, flagging newly registered domains, invalid/expired/self-signed certificates, and freshly issued certs on young domains.

### Full-Stack Web App (`/frontend` & `/backend`)
- **Interactive URL Scanner:** Real-time risk gauge (`Safe`, `Suspicious`, `Phishing`), explainable `high`/`medium`/`low` severity flags, sample attack presets, and automatic HTTP/HTTPS protocol prompting.
- **Scan History & Inspector:** Searchable/filterable table of past scans with slide-out detailed flag inspection and record deletion.
- **Analytics Dashboard:** Aggregated scan counts and threat breakdown summary cards.
- **JWT Authentication:** Password hashing with `bcryptjs` and stateless Bearer token auth (`jsonwebtoken`) backed by MongoDB Atlas (`mongoose`).

---

## Tech Stack

- **Frontend:** React 19, Vite, Context API, Lucide Icons, custom CSS
- **Backend:** Node.js, Express 5, Mongoose, JWT, bcryptjs, Axios
- **ML & Security Service:** Python, Flask, scikit-learn, pandas, tldextract, requests, `ssl`/`socket`/`unicodedata`
- **Database:** MongoDB Atlas

---

## Project Structure

```text
phishing-url-detector/
├── frontend/          # React + Vite web interface
│   └── src/
│       ├── components/    # Scanner, History, Dashboard, Navbar, AuthModal
│       ├── context/       # AuthContext (JWT session state)
│       └── utils/         # Centralized fetch wrapper
├── backend/           # Express REST API & MongoDB schemas
│   ├── server.js
│   └── .env.example
├── ml/                # Python Flask ML & forensics microservice
│   ├── predict_service.py # Flask API (/predict) & hybrid scoring orchestration
│   ├── features.py        # 26-feature URL lexical extractor
│   ├── domain_checks.py   # Brand impersonation, homoglyph/IDN & RDAP age checks
│   ├── ssl_checks.py      # Live TLS handshake & certificate inspection
│   ├── threat_intel.py    # Google Safe Browsing API v4 integration
│   ├── train_model.py     # Model benchmarking & training script
│   └── requirements.txt
└── docs/              # API contract and architecture notes
```

---

## Getting Started

### 1. ML Microservice (Python — Port `5002`)
```bash
cd ml
python -m venv .venv
# Windows: .venv\Scripts\activate | macOS/Linux: source .venv/bin/activate
pip install -r requirements.txt
python predict_service.py
```
*(Optional)* Create `ml/.env` to enable Google Safe Browsing lookups:
```env
GOOGLE_SAFE_BROWSING_KEY=your_google_safe_browsing_api_key
```

### 2. Backend API (Node.js — Port `5000`)
```bash
cd backend
npm install
```
Copy `backend/.env.example` to `backend/.env` and fill in your MongoDB Atlas URI and JWT secret:
```env
MONGO_URI=your_mongodb_atlas_connection_string
JWT_SECRET=your_random_secret_key
PORT=5000
FLASK_URL=http://localhost:5002
```
Start the server:
```bash
node server.js
```

### 3. Frontend UI (React/Vite — Port `5173`)
```bash
cd frontend
npm install
npm run dev
```
Open `http://localhost:5173` in your browser.

---

## API Overview

Full request/response schemas are documented in [`docs/API_CONTRACT.md`](./docs/API_CONTRACT.md).

| Method | Endpoint | Description |
| :--- | :--- | :--- |
| `POST` | `/api/auth/register` | Register a new user and issue a JWT |
| `POST` | `/api/auth/login` | Authenticate user and issue a JWT |
| `GET` | `/api/auth/me` | Return current authenticated user |
| `POST` | `/api/scan` | Analyze a URL via the ML & forensics service and store the scan |
| `GET` | `/api/history` | List past scans for the authenticated user |
| `GET` | `/api/history/:id` | Fetch full flag details for a specific scan |
| `DELETE` | `/api/history/:id` | Delete a scan record |
| `GET` | `/api/dashboard/stats` | Return aggregate scan counts by verdict |

---

## Evaluation Results

The complete hybrid detection pipeline (ML model + threat intelligence + homoglyph/brand checks + parallel RDAP & SSL forensics) was evaluated across two separate benchmarks:

### Set A: Real-World Benchmark (589 URLs)
*Composition: 289 live real-world phishing URLs + 300 real-world legitimate URLs (deep paths, query strings, and Indian/international domains).*

| Metric | Strict Phishing ($\ge 70$) | Flagged Alert ($\ge 40$, `Suspicious` + `Phishing`) |
| :--- | :---: | :---: |
| **Accuracy** | **92.36%** | **90.15%** |
| **Precision** | **91.50%** | **85.76%** |
| **Recall** | **93.08%** | **95.85%** |
| **F1-Score** | **92.28%** | **90.52%** |
| **False Positive Rate** | **8.33%** | **15.33%** |

### Set B: Synthetic Attacks & Hard Negatives (400 URLs)
*Composition: 200 synthetic phishing URLs across 8 attack vectors (homoglyphs, Punycode, mixed-script, leetspeak, typosquatting, brand-in-hostname, IP/`@` tricks, keyword stuffing) + 200 hard-negative safe URLs (whitelisted domains, brand-substring CDNs, mature long URLs, and legitimate European IDN domains).*

| Metric | Strict Phishing ($\ge 70$) | Flagged Alert ($\ge 40$, `Suspicious` + `Phishing`) |
| :--- | :---: | :---: |
| **Accuracy** | **99.25%** | **97.75%** |
| **Precision** | **98.52%** | **95.69%** |
| **Recall** | **100.00%** | **100.00%** |
| **F1-Score** | **99.26%** | **97.80%** |
| **False Positive Rate** | **1.50%** | **4.50%** |
