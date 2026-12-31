# SecuCall Deployment Guide

This folder contains deployment configurations for **all** supported platforms.
Pick the one that matches your infrastructure. The single-server Docker
deployment is recommended for most use cases — it serves frontend + backend
from one image on one port.

---

## Quick decision guide

| You have… | Use… | Notes |
|---|---|---|
| A VPS / Docker host | **Docker** (single image) | Recommended. Frontend + backend in one container, one port. QUIC works. |
| A Render account | **`render.yaml`** | One web service, TCP+UDP 443, persistent disk for the DB. |
| A Vercel account | **`vercel.json`** | Frontend only. Backend must run elsewhere (QUIC needs UDP). |
| A Cloudflare account | **`cloudflare/wrangler.toml`** | Frontend only (Pages). Backend must run elsewhere. |

> **Important:** The backend uses **QUIC over UDP** for WebTransport.
> Cloudflare Pages and Vercel do **not** support UDP. They can only host the
> frontend. The backend must run on a QUIC-capable host (VPS, Docker, Render,
> or any server with UDP support).

---

## 1. Single-server Docker (RECOMMENDED)

**Best for:** Self-hosted VPS, home server, small deployment.

Everything (frontend + backend + QUIC) runs in one container on port 443.

```bash
# From the project root:
cp .env.example .env          # fill in your values
docker compose up -d          # starts the full stack on :443 (TCP + UDP)
```

**Requirements:**
- Docker + Docker Compose
- TLS certificate (self-signed for testing, or real cert for production)
- Port 443 TCP + UDP open

**Environment variables** (see `.env.example` at project root):

| Variable | Purpose |
|---|---|
| `SECUCALL_DB_PATH` | SQLite database file path |
| `SECUCALL_DB_ENC_KEY` | Master key for encrypting the DB at rest |
| `SECUCALL_TLS_CERT` / `SECUCALL_TLS_KEY` | TLS certificate + private key (PEM) |
| `SECUCALL_COOKIE_SIGN_KEY` | HMAC key for signing session cookies |
| `SECUCALL_PORT` | Port to listen on (default 443) |
| `SECUCALL_STATIC_DIR` | Directory with built frontend (default `./static`) |
| `SECUCALL_CORS_ORIGIN` | Leave empty for same-origin; set for split deployments |
| `SECUCALL_COOKIE_SAMESITE` | `Strict` (same-origin) or `None` (split) |
| `SECUCALL_SMTP_*` | SMTP settings for sending verification emails |

**Building the frontend into the image:**
The Dockerfile is multi-stage — it builds the frontend and backend together.
No separate frontend build step is needed:

```bash
docker compose build
docker compose up -d
```

---

## 2. Render

**Best for:** Managed hosting with persistent disk and UDP support.

`render.yaml` defines a single Docker service with:
- TCP + UDP on port 443
- Persistent disk for the SQLite database
- Health check on `/health`

**Steps:**
1. Push this repo to GitHub
2. Connect GitHub to Render
3. Render will detect `render.yaml` automatically
4. Set environment variables (same as Docker above)
5. Deploy

**Important:** Set `SECUCALL_STATIC_DIR` to `/app/static` so the backend
serves the frontend built by the Docker image.

---

## 3. Vercel (Frontend Only)

**Best for:** Frontend on Vercel's edge network, backend on a separate host.

`vercel.json` builds the frontend and serves it as a static SPA.

**Steps:**
1. Import the `frontend/` directory on Vercel
2. Set `VITE_API_URL` to your backend's public URL
   (e.g. `https://api.secucall.example.com`)
3. Deploy

**Backend must run separately** on a QUIC-capable host (VPS, Docker, Render).
Configure the backend with:
```
SECUCALL_CORS_ORIGIN=https://your-frontend.vercel.app
SECUCALL_COOKIE_SAMESITE=None
```

---

## 4. Cloudflare Pages (Frontend Only)

**Best for:** Frontend on Cloudflare's edge, backend on a separate host.

`cloudflare/wrangler.toml` configures Cloudflare Pages for the frontend build.

**Steps:**
1. In Cloudflare Dashboard → Pages → Create Project
2. Connect to your Git repository
3. Build settings:
   - Framework preset: **Vite**
   - Build command: `npm run build`
   - Output directory: `dist`
4. Set `VITE_API_URL` to your backend's public URL
5. Deploy

**Backend must run separately** on a QUIC-capable host. Same CORS/cookie
configuration as the Vercel split deployment.

---

## Testing your deployment

After deploying, verify the status page:

```bash
curl https://your-domain.com/status
```

This returns JSON with server status, database status, active call count,
and recent incidents — all without sensitive data.

For a full check, open `https://your-domain.com/` in a browser and click
the **📊 status** button in the contacts screen.
