# 30-day schedule, mapped to the code

The brief mentions a Node.js backend on Day 4; the rest of it specifies Python, so FastAPI is used.

| Days | Work | Where to study it |
|---|---|---|
| 1-2 | Requirements, schema, architecture | README.md, backend/app/models |
| 3-5 | Frontend, backend, database setup | frontend/, app/main.py, app/config |
| 6, 8 | Authentication | controllers/auth_controller.py, utils/security.py, pages/Login.jsx |
| 7, 9 | Homepage and dashboard | pages/Home.jsx, pages/Dashboard.jsx |
| 10-13 | URL scanning and APIs | services/, pages/UrlScanner.jsx, components/Result.jsx |
| 14 | Scan history | controllers/scan_controller.py, pages/History.jsx |
| 15-16 | Email analysis | services/email_analyzer.py, pages/EmailAnalyzer.jsx |
| 17 | Reports | controllers/report_controller.py, pages/Reports.jsx |
| 18-20 | Admin, analytics, filters | controllers/admin_controller.py, pages/Admin.jsx |
| 21 | Testing | backend/tests |
| 22-26 | UI, loading states, responsive, security, API handling | styles.css, middleware/, services/reputation.py |
| 27-29 | Deployment and final testing | Dockerfile, render.yaml, railway.json |
| 30 | Documentation, resume, GitHub | this file, README.md |

# Resume points (use only what you can explain)
- Built a phishing detection web app with React, FastAPI, SQLAlchemy and PostgreSQL.
- Wrote rule-based URL and email risk scoring, combined with VirusTotal and Google Safe Browsing.
- Implemented JWT authentication, role-based admin access and rate limiting.
- Packaged the app with Docker and covered the API and analysers with pytest.

# GitHub checklist
- Never commit `.env` or API keys.
- Add screenshots and, once deployed, the live link to the README.
