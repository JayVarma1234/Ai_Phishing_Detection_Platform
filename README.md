# AI Phishing Detection Platform

A web application that checks URLs and email text for signs of phishing.
React frontend, FastAPI backend, PostgreSQL or SQLite, JWT authentication.

**About the "AI" in the name:** detection is rule-based analysis plus two
reputation services, as the project brief describes. There is no trained
machine-learning model. Say so if asked in an interview.

## Features
- Register and sign in (bcrypt password hashes, JWT)
- URL scanner: look-alike domains, IP hosts, `@` tricks, shorteners, VirusTotal, Google Safe Browsing
- Email analysis: urgency, threats, credential requests, lures, sender spoofing, mismatched links
- Dashboard: totals, risk statistics, 14-day trend, history with search and filters
- Threat reports with CSV download
- Admin panel: analytics, user management, detection logs

## Run locally (no database or API keys needed)
Requires Python 3.11+ and Node.js 22+.

Terminal 1, backend:

    cd backend
    python -m venv .venv
    source .venv/bin/activate          # Windows: .venv\Scripts\activate
    pip install -r requirements.txt
    cp .env.example .env               # Windows: copy .env.example .env
    uvicorn app.main:app --reload

Terminal 2, frontend:

    cd frontend
    npm install
    npm run dev

Open http://localhost:5173. API documentation is at http://127.0.0.1:8000/docs.

To get an admin account, set `ADMIN_EMAIL` and `ADMIN_PASSWORD` (10+ characters)
in `backend/.env` and restart the backend.

## Run with Docker (PostgreSQL)

    cp .env.example .env      # fill in POSTGRES_PASSWORD and SECRET_KEY
    docker compose up --build

Open http://localhost:8000.

## API keys (optional)
| Variable | Where to get it |
|---|---|
| `VIRUSTOTAL_API_KEY` | virustotal.com account, then "API key" |
| `SAFE_BROWSING_API_KEY` | Google Cloud console: enable the Safe Browsing API, create a key |

- VirusTotal's free tier allows 4 requests a minute and 500 a day.
- Both free services are for **non-commercial use** only. A commercial product needs
  VirusTotal Premium and Google Web Risk.
- Safe Browsing uses v5 `urls:search`, not the older v4 API.
- `VIRUSTOTAL_SUBMIT_UNKNOWN=true` sends unseen URLs for analysis, which shares them
  with the VirusTotal community. It is off by default.

## Deploy
**Render:** push to GitHub, then New > Blueprint and pick the repository (`render.yaml`).
Check Render's current free-plan limits; free databases expire.

**Railway:** New project from the repository, add PostgreSQL, then set `DATABASE_URL`,
`SECRET_KEY` and `FORWARDED_ALLOW_IPS=*` on the service.

**Supabase:** use its PostgreSQL connection string as `DATABASE_URL`.

**Frontend hosted separately (Vercel, Netlify):** build with
`VITE_API_URL=https://your-api-host`, add the frontend address to `CORS_ORIGINS`,
and configure the host to serve `index.html` for all paths.

## Tests

    cd backend
    pip install -r requirements-dev.txt
    pytest

## API
| Method | Path | Purpose |
|---|---|---|
| POST | `/api/auth/register`, `/api/auth/login` | Get a token |
| GET | `/api/auth/me` | Current user |
| POST | `/api/scans/url`, `/api/scans/email` | Run a scan |
| GET, DELETE | `/api/scans`, `/api/scans/{id}` | History |
| GET | `/api/dashboard` | Statistics |
| POST, GET, DELETE | `/api/reports` | Reports (`/{id}/csv` to download) |
| GET, PATCH | `/api/admin/...` | Analytics, users, logs (admin only) |
| GET | `/api/health` | Status |

## Structure

    backend/app/
      routes/       HTTP endpoints
      controllers/  business logic
      services/     URL and email analysis, reputation APIs
      models/       database tables and request schemas
      middleware/   authentication, rate limiting
      utils/        passwords, tokens, URL parsing
      config/       settings, database
    frontend/src/
      pages/  components/  api/

## Database
- `users`: id, name, email, password (hash), role, is_active, created_at
- `scan_history`: id, user_id, scan_type, content, result, risk_level, score, created_at
- `reports`: id, user_id, report_type, title, details, created_at

## Limitations
- Rule-based checks miss new tricks and can flag legitimate sites. LOW does not mean safe.
- Keyword rules are English only.
- Rate limits are held in memory, so they apply per server process.
- No email verification, password reset or database migrations (add Alembic before changing tables).
- With `FORWARDED_ALLOW_IPS=*`, a client can forge its address and dodge the sign-in rate limit.
- Daily statistics are grouped by UTC date.
- The sign-in token is kept in browser local storage and lasts 8 hours.
