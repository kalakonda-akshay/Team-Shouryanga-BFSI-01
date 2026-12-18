# Saffron Bank · Zero-Trust SQL Masking Gateway — Console (ZENITH 2K26 · BFSI-01)

React + Vite + Tailwind + lucide-react UI over the existing Starlette API.
Every table, metric, hash, leak score and audit check is fetched live; nothing is mocked.

## Run (two terminals, from the repo root)

```powershell
# Terminal 1 — backend (venv active, .env present)
uvicorn app.api:app --host 127.0.0.1 --port 8000

# Terminal 2 — frontend
cd frontend
npm install
npm run dev          # http://127.0.0.1:5173
```

Production check: `cd frontend && npm run build` (runs `tsc -b` then `vite build`).

## How it talks to the API
- Browser calls go to `/api/*`; the Vite dev/preview server proxies them to `http://127.0.0.1:8000`
  (so no CORS is needed). To call the API directly instead, set `VITE_API_BASE=http://127.0.0.1:8000`
  (then the API must allow origin `http://127.0.0.1:5173`).
- Override the proxy target with `VITE_API_TARGET`.
- JWT is held in memory only (never localStorage/sessionStorage/cookies).
- The REST API has no policy endpoint, so the Policy Matrix reads the real `../config/policy.yaml`
  through a read-only Vite server route (`/local/policy`). Works with `npm run dev` / `npm run preview`.
- Demo usernames in the switcher: `support_ravi`, `analyst_kavya`, `admin_anita` (+ "Other user…").
  Edit `src/lib/config.ts` to change them. Roles always come from the live `/auth/login` response.
- `mysql` is in the backend switcher, but `app/api.py` currently wires only `sqlite` and `postgres`.
