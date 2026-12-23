# SentinelScan — Context-Aware Web Vulnerability Scanner

**SentinelScan** is a full-stack web application security scanner built with **Python (Flask)** and **React (Vite + Tailwind CSS)**. It crawls a target web application, executes a suite of non-destructive automated security checks, runs every raw finding through a **centralized context-aware validation & deduplication engine**, computes a **transparent 0–100 security score**, and generates a **fail-safe 18-section PDF assessment report**.

> ⚠️ **Authorized Testing Only.** Run this tool strictly against web applications you own or have explicit written permission to assess. Unauthorized scanning may violate the Computer Fraud and Abuse Act (CFAA), the Computer Misuse Act, or equivalent laws in your jurisdiction. This project is built for **educational and authorized security-testing** purposes only.

---

## Why SentinelScan Is Different From a Basic Scanner

Most lightweight student/demo scanners simply send payloads, count missing headers, and dump raw alerts. SentinelScan is engineered around a **multi-stage validation pipeline** designed to minimize false positives and produce defensible, executive-ready reports:

1. **Context-Aware Validation Engine (`validation_engine.py`)** — Instead of treating every raw hit as a confirmed vulnerability, findings are classified into six explicit states (`CONFIRMED`, `POTENTIAL`, `HARDENING`, `INFO`, `EXPECTED`, `NOT_VULNERABLE`), mapped to a controlled OWASP taxonomy, cleaned of alarmist phrasing, and deduplicated across endpoints.
2. **False-Positive Reduction Built Into the Probes**:
   - **SPA Fallback Detection** in directory enumeration prevents React/Vercel/Netlify 200-OK catch-all routes from being flagged as exposed files.
   - **Baseline-vs-Payload Comparison** in SQLi checks status codes, content-length deltas, and response times—confirming SQLi *only* on real database error signatures.
   - **Reflection Context & Encoding Checks** in XSS testing skip safely HTML-escaped reflections and mark unverified reflections as `POTENTIAL` (Low confidence).
   - **CSP-Aware Clickjacking Logic** marks a missing `X-Frame-Options` header as `EXPECTED` when a CSP `frame-ancestors` directive is already enforced.
   - **Service-Aware Port Scanning** recognizes port `443` and HTTP→HTTPS redirecting port `80` as `EXPECTED`, while actively inspecting port `8080` for exposed admin consoles (Tomcat, Jenkins, Manager, etc.).
3. **Transparent Risk Scoring (`risk_engine.py`)** — Every point deducted from `100` is itemized with its exact validation state and severity so the score is auditable rather than a black box.
4. **Fail-Safe 18-Section PDF Reports (`report_generator.py`)** — Six pre-render consistency assertions run before generating every PDF, preventing count mismatches, broken reference mappings, mismatched HTTPS/TLS URLs, or contradictory labels.

---

## Architecture & Scan Pipeline

When a user starts a scan from the frontend, Flask spawns a **background daemon thread** (`scan_service.py`) and tracks live progress and logs in an in-memory registry (`ACTIVE_SCANS`) so the UI can poll in real time without repeatedly querying large SQLite log blobs.

```mermaid
flowchart TD
    A["React Frontend (Vite :5173)"] -->|"/api/* proxy"| B["Flask REST API (:5000)"]
    B --> C["Background Scan Thread (scan_service.py)"]
    C --> D["1. Reachability Check"]
    D --> E["2. Same-Origin Crawler (max 12 pages)"]
    E --> F["3. Automated Scanner Modules"]
    F --> G["SQLi / XSS / Open Redirect"]
    F --> H["Headers (9) / Cookies / SSL-TLS"]
    F --> I["Dir Enum + CORS + Banners"]
    F --> J["Port Scan (12 TCP) / HTTP Methods"]
    G --> K["4. Validation & Post-Processing Engine"]
    H --> K
    I --> K
    J --> K
    K --> L["5. Risk Scoring Engine (0–100 + Grade)"]
    L --> M["6. SQLite Persistence (scans + findings)"]
    M --> N["Results Dashboard & Charts"]
    M --> O["18-Section Fail-Safe PDF Report (ReportLab)"]
```

The post-processing pipeline inside `validation_engine.py` follows a strict flow:

`Detection → Evidence Collection → Response Classification → Context Analysis → Validation → Confidence → Classification → Severity → Deduplication / Aggregation → Reference Mapping → Score Calculation → Report Generation`

---

## Security Check Modules (`backend/scanners/`)

| Module | What It Tests | Key Implementation Details |
|--------|--------------|----------------------------|
| **`crawler.py`** | Site discovery | Same-origin BFS crawl using `BeautifulSoup4` (`max_pages=12` in `scan_service.py`, default `15`). Extracts pages, forms (including login form detection), inputs, scripts, links, images, headers, and cookies. |
| **`sqli.py`** | SQL Injection | Tests non-hidden/non-submit form inputs with safe syntax probes (`'`, `' OR '1'='1`, `admin'--`, `" OR "1"="1`). Compares baseline vs. payload status, length delta, and response time. Matches DB error signatures (MySQL, SQLite, PostgreSQL, Oracle, ODBC) for `CONFIRMED` (`Critical`), otherwise logs 5xx or significant length anomalies as `POTENTIAL` (`Medium`). |
| **`xss.py`** | Reflected XSS | Submits a unique alphanumeric canary (`'"><canary>`) to form fields. Analyzes reflection context (`HTML text`, `HTML attribute`, `JavaScript string`) and encoding state. Skips safely escaped reflections; reports unescaped/filtered reflections as `POTENTIAL` (`Medium`, `Low` confidence) since browser execution is not run. |
| **`open_redirect.py`** | Open Redirect | Checks common redirect query parameters (`redirect`, `url`, `next`, `return`, `returnurl`, `return_url`, `dest`, `destination`, `continue`, `target`) against a harmless canary (`https://example.com/`) with `allow_redirects=False`. Flags 3xx responses redirecting to the canary. |
| **`headers_check.py`** | Security Headers | Audits 9 HTTP headers: `CSP` (including parsing weak directives like `'unsafe-inline'`, `'unsafe-eval'`, wildcards, missing `object-src`/`base-uri`), `X-Frame-Options`, `X-Content-Type-Options`, `HSTS` (live HTTPS probe checking `max-age >= 15768000`), `Referrer-Policy`, `Permissions-Policy`, `COOP`, `CORP`, and `COEP`. |
| **`cookies_check.py`** | Cookie Security | Parses every `Set-Cookie` header individually for `Secure`, `HttpOnly`, and `SameSite`. Identifies session/auth cookies via regex (`SESSION_COOKIE_REGEX`) for higher severity, and generates remediation **only** for the attributes that are actually missing. |
| **`directory_enum.py`** | Sensitive Paths, CORS & Banners | Probes 14 common paths (`/admin`, `/login`, `/uploads`, `/private`, `/config`, `/backup`, `/.git`, `/.env`, `/config.php`, `/web.config`, `/settings.py`, `/robots.txt`, `/sitemap.xml`, `/main.js.map`). Includes **SPA fallback detection** (compares against a random nonexistent route), content-signature checks, directory-listing checks, **CORS misconfiguration tests** (wildcard w/ credentials, arbitrary `Origin` reflection), and **`Server` / `X-Powered-By` fingerprinting**. |
| **`port_scan.py`** | TCP Port & Service Scan | Pure-socket TCP connect scan across 12 common ports (`21, 22, 25, 53, 80, 110, 143, 443, 445, 3306, 8080, 8443`). Flags risky ports (`21, 23, 445, 3306, 3389`), checks whether port `80` redirects to HTTPS, and actively probes port `8080` for admin console keywords (`tomcat`, `manager/html`, `coyote`, `jenkins`, `dashboard`, `admin`, `web console`). |
| **`ssl_check.py`** | SSL/TLS Configuration | Connects to port `443` with Python's verified default SSL context. Extracts TLS protocol version, Subject CN, SANs, issuer, and expiration window. Flags expired certificates (`Critical`), expiring < 30 days (`Medium`), untrusted/invalid chains (`High`), weak protocols (`TLSv1`, `TLSv1.1`, `SSLv2`, `SSLv3` — `High`), and logs valid configs as a positive control (`Info`). |
| **`http_methods.py`** | HTTP Methods | Sends `OPTIONS` to read `Allow` headers and explicitly tests `TRACE` (Cross-Site Tracing vector). Flags dangerous verbs (`PUT`, `DELETE`, `TRACE`, `CONNECT`). |

---

## Validation & Classification Engine (`validation_engine.py`)

Raw outputs from all scanners pass through `validate_findings(raw_findings, target_url)` before scoring or persistence:

### Validation States
- **`CONFIRMED`** — Verified via concrete evidence (e.g., DB error signature, expired TLS certificate, exposed admin console on port `8080`).
- **`POTENTIAL`** — Heuristic anomaly or unverified reflection requiring manual review (assigned `Low` confidence).
- **`HARDENING`** — Defense-in-depth improvement (e.g., missing CSP, missing `X-Content-Type-Options`, server version disclosure).
- **`INFO`** — Informational observation (e.g., COOP/COEP/CORP notes, non-admin open port `8080`, generic platform banner).
- **`EXPECTED`** — Standard, safe behavior (e.g., open port `443`, port `80` redirecting to HTTPS, valid TLS certificate, `X-Frame-Options` omitted when CSP `frame-ancestors` is set).
- **`NOT_VULNERABLE`** — Explicitly safe control state.

### Post-Processing Capabilities
- **Controlled Taxonomy** — Maps findings into consistent categories (`Main Category → Sub-Category`), such as `Web Application → Injection`, `Web Security → Security Headers`, `Information Disclosure → Technology Fingerprinting`, and `Network Security → Service Exposure`.
- **Verified Reference Registry** — Attaches OWASP Cheat Sheet, OWASP WSTG, and MDN links strictly matched to each finding's category key.
- **Tech-Specific Remediation** — Tailors banner-suppression instructions for Apache Coyote/Tomcat, Nginx, Apache HTTP Server, and Vercel.
- **Deduplication & Aggregation** — Groups identical findings (same category, title, validation status, finding type, and severity) across multiple URLs into **one root-cause finding** listing every affected endpoint in the evidence block.
- **Tone Normalization** — Replaces overly absolute/alarmist language with measured, professional assessment phrasing.

---

## Transparent Risk Scoring (`risk_engine.py`)

Security scores start at **100** and subtract explicit deductions based on both **validation state** and **severity**, clamped to `[0, 100]`:

| Severity | `CONFIRMED` Deduction | `POTENTIAL` / `HARDENING` Deduction | `INFO` / `EXPECTED` / `NOT_VULNERABLE` |
|----------|----------------------|-------------------------------------|----------------------------------------|
| **Critical** | `-25` | `-10` | `0` |
| **High** | `-15` | `-6` | `0` |
| **Medium** | `-7` | `-3` | `0` |
| **Low** | `-3` | `-1` | `0` |
| **Info** | `0` | `0` | `0` |

### Letter Grades
- **A:** 90–100
- **B:** 75–89
- **C:** 60–74
- **D:** 40–59
- **F:** 0–39

Both `severity_counts` and `validation_counts` are tracked independently and returned alongside the itemized `deductions` list and scoring `formula`.

---

## Fail-Safe 18-Section PDF Report (`report_generator.py`)

Built with **ReportLab**, the PDF generator enforces **6 fail-safe assertions** before building the document (aborting rather than emitting an inconsistent report):
1. Sum of `severity_counts` equals total findings count.
2. Sum of `validation_counts` equals total findings count.
3. Aggregated findings metadata matches the filtered aggregated list.
4. Attached references match the finding's category (e.g., no SQLi link on a header finding, no XFO link on a non-framing finding).
5. TLS/HSTS findings reference an `https://` URL (unless explicitly marked omitted/unavailable).
6. `POTENTIAL` findings never contain `confirmed`/`proven`/`verified` in the title, and `EXPECTED`/`NOT_VULNERABLE` findings always have `Info` severity.

### Report Structure
- **Cover Page** — Brand, target URL, scan date, security score & grade, assessment notice
1. **Executive Summary** — Grouped counts across all validation states + overall grade
2. **Scope** — Same-origin target boundary
3. **Coverage** — Pages discovered/analyzed, forms tested, 12 ports probed, HTTPS status
4. **Methodology** — Pipeline overview and validation logic
5. **Security Score & Calculation** — Exact formula and itemized deduction table
6. **Severity Distribution** — Critical / High / Medium / Low / Info counts
7. **Validation Status Distribution** — Table + ReportLab pie chart
8. **Confirmed Vulnerabilities**
9. **Potential Vulnerabilities**
10. **Security Weaknesses / Hardening**
11. **Informational Observations**
12. **Expected / Positive Controls**
13. **Aggregated Findings** — Root-cause groupings with sorted affected endpoints
14. **Detailed Evidence** — Metadata card, description, observed evidence, impact, remediation, references
15. **Remediation Summary** — Prioritized action list
16. **Manual Validation Recommendations** — Dynamic guidance for `POTENTIAL` items
17. **Limitations** — Automated scan scope caveats
18. **References** — Mapped OWASP, WSTG, and MDN links

---

## Frontend Pages (`frontend/src/pages/`)

A modern dark-themed React dashboard powered by **Tailwind CSS**, **Framer Motion**, **Chart.js**, **Lucide Icons**, and **Axios**:

- **Login (`/login`)** — JWT authentication UI with remember-me toggle (30 days vs. 8 hours), password visibility toggle, and authorized-use notice.
- **Dashboard (`/`)** — Total scans, critical/high counts, average security score, severity doughnut & bar charts, and recent scans table.
- **New Scan (`/scan`)** — Target URL input, mandatory authorization checkbox, 11-stage live progress bar, real-time polling log console (`1.2s` interval), and Start / Stop / Clear controls.
- **Results (`/results/:scanId`)** — Animated score ring, risk meter cards, severity doughnut chart, severity-filterable findings breakdown, and one-click PDF export.
- **Reports (`/reports`)** — Searchable scan history (delete scans) and generated PDF report library (download or delete).

---

## REST API Reference

Base URL: `http://localhost:5000` (Vite proxies `/api` from port `5173`).

| Method | Endpoint | Description |
|--------|----------|-------------|
| `GET` | `/api/health` | Health check (`{"status": "ok"}`) |
| `POST` | `/api/auth/login` | Authenticate user and return HS256 JWT (`remember` sets 30d vs. 8h expiry) |
| `GET` | `/api/auth/verify` | Verify `Bearer <token>` JWT |
| `GET` | `/api/dashboard/stats` | Aggregate totals, average score of completed scans, and 5 most recent scans |
| `POST` | `/api/scans` | Validate URL and launch a background scan (`201`, returns `scan_id`) |
| `GET` | `/api/scans` | List scan history (supports optional `?q=` URL substring filter) |
| `GET` | `/api/scans/:scan_id` | Fetch scan status, live/stored logs, summary, and findings |
| `POST` | `/api/scans/:scan_id/stop` | Request cooperative stop for an active scan |
| `DELETE` | `/api/scans/:scan_id` | Delete a scan along with its findings and report records |
| `POST` | `/api/scans/:scan_id/report` | Generate a PDF report and save its record (`report_id`, `download_url`) |
| `GET` | `/api/reports` | List all generated PDF reports joined with scan metadata |
| `GET` | `/api/reports/:report_id/download` | Download the generated PDF file |
| `DELETE` | `/api/reports/:report_id` | Delete a report record and its PDF file on disk |

---

## Database Schema (SQLite)

Initialized automatically at `backend/database/scanner.db` on startup (`database/db.py`), with foreign keys enabled and lightweight column migrations for existing databases:

- **`users`** — `id`, `username` (unique), `password_hash` (Werkzeug), `created_at` (auto-seeds `admin` / `admin123`)
- **`scans`** — `id`, `target_url`, `status`, `started_at`, `finished_at`, `duration_seconds`, `pages_crawled`, `security_score`, severity counts (`critical_count`, `high_count`, `medium_count`, `low_count`, `info_count`), JSON `logs`, JSON `summary`
- **`findings`** — `id`, `scan_id` (FK cascade), `vulnerability`, `severity`, `affected_url`, `description`, `impact`, `exploitation`, `recommendation`, `owasp_ref`, `status`, plus validation fields: `finding_type`, `confidence`, `category`, `evidence`, `why_this_matters`, `validation_status`, `references_links`
- **`reports`** — `id`, `scan_id` (FK cascade), `file_path`, `created_at`

---

## Tech Stack

| Layer | Technologies |
|-------|--------------|
| **Frontend** | React 18, Vite 5, Tailwind CSS 3, React Router 6, Chart.js (`react-chartjs-2`), Framer Motion, Lucide React, Axios |
| **Backend** | Python 3.10+, Flask 3, Flask-CORS, Requests, BeautifulSoup4, python-dotenv, PyJWT, Werkzeug |
| **Reporting** | ReportLab 4 (PDF tables, typography, charts) |
| **Database** | SQLite 3 (Python stdlib `sqlite3`) |
| **Testing** | Python `unittest` (24 regression test scenarios) |

---

## Project Structure

```text
webvuln-scanner/
├── README.md
├── backend/
│   ├── app.py                      # Flask app factory & entrypoint (:5000)
│   ├── requirements.txt            # Python dependencies
│   ├── .env.example                # Environment template (JWT_SECRET)
│   ├── database/
│   │   └── db.py                   # SQLite schema, migrations, demo user seed
│   ├── models/
│   │   └── schemas.py              # Dataclass shape reference
│   ├── routes/
│   │   ├── auth_routes.py          # /api/auth/* (JWT login & verify)
│   │   ├── scan_routes.py          # /api/scans/* & /api/dashboard/stats
│   │   └── report_routes.py        # /api/reports/* & PDF generation trigger
│   ├── scanners/
│   │   ├── crawler.py              # Same-origin crawler & form extractor
│   │   ├── sqli.py                 # Baseline-vs-payload SQLi detector
│   │   ├── xss.py                  # Context-aware reflected XSS detector
│   │   ├── open_redirect.py        # Canary-based open redirect tester
│   │   ├── headers_check.py        # 9-header analyzer + live HTTPS HSTS probe
│   │   ├── cookies_check.py        # Per-attribute cookie flag checker
│   │   ├── directory_enum.py       # Sensitive paths, SPA fallback, CORS, banners
│   │   ├── port_scan.py            # Service-aware TCP connect scanner (12 ports)
│   │   ├── ssl_check.py            # TLS protocol & certificate validator
│   │   ├── http_methods.py         # OPTIONS & TRACE method enumerator
│   │   ├── validation_engine.py    # Taxonomy, validation, dedup, references
│   │   └── risk_engine.py          # Transparent 0–100 deduction scoring
│   ├── reports/
│   │   ├── report_generator.py     # Fail-safe 18-section ReportLab PDF builder
│   │   └── generated/              # Output folder for PDFs (auto-created)
│   ├── utils/
│   │   └── scan_service.py         # Threaded scan orchestrator & live log cache
│   └── tests/
│       └── test_scanner.py         # 24 unit tests for validation & scoring rules
└── frontend/
    ├── index.html
    ├── package.json
    ├── vite.config.js              # Dev server (:5173) & /api proxy to :5000
    ├── tailwind.config.js
    ├── postcss.config.js
    └── src/
        ├── main.jsx / App.jsx      # Router & protected route wrapper
        ├── index.css
        ├── components/             # Layout, Sidebar, Toast, UI primitives
        ├── hooks/useAuth.jsx       # Auth context (localStorage token handling)
        ├── pages/                  # Login, Dashboard, Scan, Results, Reports
        └── services/api.js         # Axios client with Bearer token interceptor
```

---

## Setup & Running Locally

### Prerequisites
- **Python 3.10+**
- **Node.js 18+**

### 1. Backend Setup

```bash
cd backend
python -m venv venv
```

Activate the virtual environment:
- **Windows (PowerShell):** `.\venv\Scripts\Activate.ps1` (or `venv\Scripts\activate` in CMD)
- **macOS / Linux:** `source venv/bin/activate`

Install dependencies, configure `.env`, and start Flask:

```bash
pip install -r requirements.txt
cp .env.example .env    # Set a strong random JWT_SECRET (Windows: copy .env.example .env)
python app.py
```

The API runs at **http://127.0.0.1:5000**. On first run, `scanner.db` and `backend/reports/generated/` are created automatically.

### 2. Frontend Setup

In a second terminal:

```bash
cd frontend
npm install
npm run dev
```

Open **http://localhost:5173** in your browser. Requests to `/api/*` are automatically proxied to the Flask backend on port `5000`.

### Default Demo Credentials

```text
Username: admin
Password: admin123
```

---

## Running the Unit Tests

The backend includes **24 regression test scenarios** in `backend/tests/test_scanner.py` covering port classification, HTTP→HTTPS redirects, CSP hardening, XSS/SQLi `POTENTIAL` vs. `CONFIRMED` separation, cookie attribute isolation, TLS expiry, port `8080` admin console escalation, endpoint aggregation, reference-category accuracy, and taxonomy mapping.

```bash
cd backend
python -m unittest tests/test_scanner.py -v
```

---

## Limitations & Planned Improvements

- **Educational / Lightweight Scope** — SentinelScan is not a replacement for full DAST suites (OWASP ZAP, Burp Suite) or manual penetration testing. Heuristic findings should always be verified manually.
- **Non-Destructive Checks Only** — SQLi and XSS tests avoid time-based blind payloads, headless browser execution, data exfiltration, or state-changing requests.
- **Unauthenticated Crawling** — The crawler stays within same-origin public pages (`max_pages=12`) and does not log into authentication-gated areas.
- **Hardening for Production Use** — JWT authentication is currently implemented for `/api/auth/*` and frontend route protection with a single seeded demo user; scan/report Flask endpoints do not yet enforce a server-side JWT decorator. Before any multi-user or production deployment, add endpoint-level auth middleware, proper user registration/management, rate limiting, restricted CORS origins, and HTTPS-only cookies.
- **Empty-Findings Report Edge Case** — If a scan records zero findings, `report_routes.py` builds a minimal fallback risk dict that should include `severity_counts` and `validation_counts` to satisfy the PDF generator's pre-render assertions.
- **In-Memory Live Logs** — `ACTIVE_SCANS` is held in process memory; restarting the backend clears in-progress state (completed logs are persisted in SQLite).

---

## License

For educational and authorized security-testing use only.
