# Ansh Gupta - portfolio

**Live Website:** https://anshgupta2004.pythonanywhere.com/
**Admin Dashboard:** https://anshgupta2004.pythonanywhere.com/admin *(password protected)*

Portfolio website with a lightweight **Python + SQLite** login tracker (`server.py` / `wsgi.py`).
No external packages are required — it uses only Python's standard library.

## Run locally

```bash
python server.py
```

- Portfolio: http://127.0.0.1:8000/
- Admin dashboard: http://127.0.0.1:8000/admin
  - Default local password: `ansh2027` (always override with `ADMIN_PASSWORD` when hosting!)
- SQLite database file: `data/visitors.db`

## How the database works

- **`visitors`** — stores each email **only once** (`email TEXT NOT NULL UNIQUE COLLATE NOCASE`), along with `first_login_at`, `last_login_at`, and `login_count`.
- **`login_events`** — stores a row with the exact timestamp (`logged_in_at`) **every time** an email logs in, so repeat logins (2+ times) show full history in `/admin` and CSV export.

## Host it online

> Note: GitHub Pages only serves static files and cannot run Python or SQLite. Use a Python host such as **Render**, **Railway**, or a VPS.

1. Push this folder to a GitHub repo (`data/` and `*.db` are ignored by `.gitignore`).
2. Create a Web Service with:
   - **Start command:** `python server.py`
   - **Environment variables:**
     - `ADMIN_PASSWORD=<strong-secret-password>`
     - `SECURE_COOKIES=1`
     - `DB_PATH=/path/to/persistent/disk/visitors.db` (attach a persistent disk/volume so logins are not wiped on redeploy)
3. `PORT` is automatically read by `server.py`, and it binds to `0.0.0.0` when `PORT` is set.
4. Health check URL: `/api/health`

## Change things

- Portfolio text, styles, and links: `index.html`
- Admin dashboard: `admin.html`
- Backend API & SQLite logic: `server.py`
- Pictures: `img/`
