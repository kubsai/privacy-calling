# SecuCall — QUIC Double-E2EE Calling App

A fully custom, phone-app-style calling application built on **Rust**, using
**QUIC as the only UDP transport protocol** with **WebTransport** session
layers. **No WebRTC, no WebSockets, no ICE/STUN/TURN servers.** Two layers of
end-to-end encryption. Call media and encryption keys are **never persisted**
— they live only in browsers. User/friend/call metadata is stored in an
**encrypted SQLite database** (all sensitive fields encrypted at rest).

> "Nothing is hack-proof, but we make it strict against all known attack types."

---

## 1. Architecture at a glance

```
┌─────────────────────────────────────────────────────────────┐
│                        Browser (frontend)                     │
│  React + Vite · phone-app UI · WebTransport client           │
│  2-layer E2EE in WebCrypto · Opus/H.264 codecs              │
└───────────────┬─────────────────────────────────────────────┘
                │  QUIC (single UDP protocol)  — NO WebRTC/WS
                │  WebTransport data channels (bidirectional)
┌───────────────┴─────────────────────────────────────────────┐
│                    Rust backend (single server)               │
│  axum + tokio · quinn (QUIC) · rustls (TLS 1.3)             │
│  Encrypted SQLite DB (users/friends/calls) · SMTP OTP        │
│  HttpOnly/Secure/SameSite cookies · strict CSP · CORS        │
│  Panic-catching + auto-restart · static frontend serving     │
│  Server relays SEALED ciphertext — it NEVER decrypts         │
└─────────────────────────────────────────────────────────────┘
        ▲ single port (443)  ▲ UDP+TCP   ▲ configurable via env
```

### Why no WebRTC / WebSockets

| Concern | WebRTC/WebSockets | SecuCall |
|---|---|---|
| Transport | Multiple (ICE/STUN/TURN cluster needed) | **One UDP protocol: QUIC** |
| Signaling cluster | STUN/TURN servers required | **None — WebTransport over QUIC** |
| NAT traversal | External TURN relays (data leak risk) | **QUIC handles NAT natively** |
| Data leakage surface | TURN servers see relayed data | **Server relays sealed ciphertext only** |
| Protocol age | "Too old" (2011-era) | **Modern QUIC (RFC 9000)** |

QUIC eliminates the ICE/STUN/TURN cluster entirely. The server is a single
process on a single port. No separate signaling infrastructure, no NAT
traversal relays that could observe or leak data.

---

## 2. Two-layer E2EE

**Layer 1 — Session Envelope (ECDH + AES-256-GCM)**
- X25519 ECDH establishes a shared secret between the two callers.
- HKDF-SHA256 derives an AES-256-GCM key.
- Every packet is sealed with a per-packet nonce.

**Layer 2 — Ratchet Envelope (DH ratchet + KDF chain)**
- Sits ON TOP of Layer 1.
- Root key advances via a DH ratchet (fresh X25519 ephemeral each time the
  sender ratchets) → **post-compromise security**.
- Within a chain, message keys are derived via a KDF chain and deleted after
  use → **forward secrecy**.

**Key handling:**
- Identity keys (X25519 static) live **only in the user's HttpOnly cookie**.
- The server holds **no call keys** — it only relays opaque ciphertext.
- Call media and per-call encryption keys are **never stored** in any database.

---

## 3. Project structure

```
calling-app/
├── README.md                  # this file
├── Makefile                   # fast server management (build/dev/test/docker)
├── .env.example               # root env (for docker-compose)
├── .gitignore
├── docker-compose.yml         # local full-stack (single container)
│
├── backend/                   # Rust backend (QUIC + HTTP + static serving)
│   ├── src/
│   │   ├── main.rs           # entry: restart loop, panic catch, graceful shutdown
│   │   ├── config.rs         # env-driven config (CORS, static dir, cookies)
│   │   ├── crypto.rs         # Layer 1 (ECDH+AES-GCM) + Layer 2 (ratchet) + FieldCipher
│   │   ├── db.rs             # encrypted SQLite layer (users, friends, invites, calls)
│   │   ├── auth.rs           # OTP store, SMTP, signed cookies, token generators
│   │   ├── state.rs          # AppState (DB + in-memory relay cache)
│   │   ├── security.rs       # CSP headers, packet/token/email validation
│   │   ├── transport.rs      # QUIC/WebTransport relay + HTTP router (CORS, static, panic)
│   │   └── handlers.rs       # REST API: auth, contacts, search, invites, profile, calls
│   ├── tests/
│   │   └── integration.rs    # DB, auth, friend, search, invite, call, encryption-at-rest tests
│   ├── Cargo.toml
│   ├── Dockerfile            # multi-stage: builds frontend + backend → single image
│   ├── .dockerignore
│   └── .env.example
│
├── frontend/                  # React + Vite
│   ├── src/
│   │   ├── main.jsx
│   │   ├── App.jsx           # state machine + tab nav + backend health check
│   │   ├── components/
│   │   │   ├── AuthScreen.jsx     # OTP + email verification
│   │   │   ├── ContactScreen.jsx  # contact grid + call button + add-friend
│   │   │   ├── SearchScreen.jsx   # dynamic DB-only user search + friend request
│   │   │   ├── RequestsScreen.jsx # incoming + outgoing friend requests
│   │   │   ├── QrScreen.jsx       # QR generator + camera scanner
│   │   │   ├── ProfileScreen.jsx  # display name + avatar color
│   │   │   ├── InviteScreen.jsx   # invite-link landing page
│   │   │   ├── CallScreen.jsx     # call system: caller/callee, accept/decline, drop
│   │   │   └── StatusPage.jsx     # monitoring: server, DB, incidents
│   │   ├── lib/
│   │   │   ├── webtransport.js    # QUIC WebTransport client (frame routing)
│   │   │   ├── crypto.js          # 2-layer E2EE (WebCrypto)
│   │   │   ├── media.js           # audio/screen capture + codecs
│   │   │   └── api.js             # REST client (env-based backend URL)
│   │   └── styles/app.css         # full animated design system
│   ├── index.html
│   ├── vite.config.js
│   ├── package.json
│   └── .env.example          # VITE_API_URL (empty = same-origin default)
│
└── deploy/                    # deployment configs by platform
    ├── render.yaml           # Render: single Docker web service (TCP+UDP)
    ├── vercel.json           # Vercel: frontend only (backend deployed separately)
    └── cloudflare/
        └── wrangler.toml      # Cloudflare Pages: frontend only (backend on QUIC origin)
```

---

## 4. Deployment overview

SecuCall supports two deployment modes:

### Mode A: Single-server (recommended)
**One process serves everything** — frontend, REST API, and QUIC relay.
The backend serves the built frontend at `/` and the API at `/auth`,
`/contacts`, `/calls`. No CORS, no cross-origin cookies.

**Best for:** Bare VPS, Render (Docker + UDP), any Docker host.

**How it works:** The `backend/Dockerfile` is multi-stage — it builds the
frontend and the backend, then ships a single image. The backend serves
`frontend/dist` from `SECUCALL_STATIC_DIR`.

### Mode B: Split (frontend + backend on different hosts)
**Frontend on a static host** (Vercel, Cloudflare Pages), **backend on a
QUIC-capable server**. The frontend uses `VITE_API_URL` to point at the
backend.

**Important:** Vercel and Cloudflare Pages/Workers do **NOT** support
UDP/QUIC. The backend (with the QUIC relay) **must** run on a separate
QUIC-capable server (VPS, Render, or Cloudflare Spectrum).

**How it works:**
1. Deploy the backend to a QUIC-capable host (see below).
2. Deploy the frontend to a static host with `VITE_API_URL` set to the
   backend's public URL.
3. Configure the backend with `SECUCALL_CORS_ORIGIN` (the frontend's URL)
   and `SECUCALL_COOKIE_SAMESITE=None` (cross-site cookies require HTTPS).

### QUIC platform support

| Platform | QUIC (UDP) | Use for |
|---|---|---|
| Bare VPS / Docker | ✅ | Backend (Mode A or B) |
| Render (web service) | ✅ (TCP+UDP) | Backend (Mode A or B) |
| Cloudflare Spectrum | ✅ | Backend (Mode B) |
| Vercel | ❌ | Frontend only (Mode B) |
| Cloudflare Pages | ❌ | Frontend only (Mode B) |

---

## 5. Running locally

### Prerequisites
- Rust 1.85+ (for the backend)
- Node.js 20+ (for the frontend)
- Docker (optional, for the full-stack container)

### Development (hot reload)

```bash
# Backend (port 8080 for dev)
cd backend
cp .env.example .env
# Edit .env: set COOKIE_SIGN_KEY, SECUCALL_DB_ENC_KEY, SMTP credentials
SECUCALL_PORT=8080 cargo run

# Frontend (port 5173, proxies to backend)
cd frontend
npm install
npm run dev
```

Open http://localhost:5173 — the Vite dev server proxies API + WebTransport
to the backend on port 8080.

### Full stack (Docker — single container)

```bash
# Copy env and set required secrets
cp .env.example .env
# Edit .env: set SECUCALL_DB_ENC_KEY and COOKIE_SIGN_KEY

docker compose up --build
```

One container serves everything on port 443 (TCP + UDP). The frontend is
built into the image and served by the backend.

### Using the Makefile (fast server management)

```bash
make help            # list all commands
make dev             # run backend + frontend in dev mode
make build           # build backend (release) + frontend
make test            # run all tests (backend + frontend)
make run             # run backend in release mode
make docker          # build and run the full stack in Docker
make docker-down     # stop Docker
make docker-logs     # view Docker logs
make clean           # clean all build artifacts
```

---

## 6. Deploying

### 6a. Bare VPS / single server

1. **Build the Docker image** (includes frontend + backend):
   ```bash
   docker compose build
   ```

2. **Run with Docker** (handles TLS, UDP, everything):
   ```bash
   docker compose up -d
   ```

3. **Or run without Docker:**
   ```bash
   # Build backend
   cd backend && cargo build --release
   # Build frontend
   cd ../frontend && npm run build
   # Copy frontend build into the backend's static dir
   cp -r dist ../backend/static
   # Run the backend (serves frontend + API + QUIC)
   cd ../backend && SECUCALL_STATIC_DIR=./static cargo run --release
   ```

4. **Get TLS certs** (QUIC and HTTPS require TLS). Use Let's Encrypt:
   ```bash
   certbot --cert-only -d calls.example.com
   # Place cert.pem and key.pem where TLS_CERT / TLS_KEY point
   ```

5. **Set env vars** (see `backend/.env.example`):
   - `SECUCALL_DB_ENC_KEY` — `openssl rand -hex 32`
   - `COOKIE_SIGN_KEY` — `openssl rand -hex 32`
   - `SECUCALL_DOMAIN` — your domain
   - `SECUCALL_ORIGIN` — `https://your-domain`
   - SMTP credentials for OTP/email verification

### 6b. Render

Render reads `deploy/render.yaml`. Connect the repo to Render and it
provisions a single Docker web service with TCP + UDP on port 443.

1. Connect the GitHub repo to Render.
2. Render auto-detects `deploy/render.yaml`.
3. Set the required env vars in the Render dashboard:
   - `SECUCALL_DB_ENC_KEY` — `openssl rand -hex 32`
   - `COOKIE_SIGN_KEY` — `openssl rand -hex 32`
   - `SMTP_HOST`, `SMTP_USER`, `SMTP_PASS` — your SMTP credentials
4. Render auto-provisions TLS and deploys. The frontend is built into the
   Docker image and served by the backend.

### 6c. Vercel (frontend only — split deployment)

Vercel cannot run QUIC. Deploy the frontend to Vercel and the backend to a
separate QUIC-capable server.

1. **Deploy the backend** first (to a VPS, Render, or Docker host) — see
   6a or 6b.
2. **Configure the backend** for split mode:
   ```
   SECUCALL_CORS_ORIGIN=https://your-app.vercel.app
   SECUCALL_COOKIE_SAMESITE=None
   ```
3. **Deploy the frontend to Vercel:**
   - Import the repo on Vercel.
   - Vercel reads `deploy/vercel.json` (builds `frontend/`, outputs
     `frontend/dist`).
   - Set the env var `VITE_API_URL` to your backend's public URL
     (e.g. `https://api.secucall.app`) in the Vercel dashboard.
   - Deploy.

### 6d. Cloudflare Pages (frontend only — split deployment)

Cloudflare Pages/Workers cannot run QUIC. Deploy the frontend to Pages and
the backend to a QUIC-capable origin.

1. **Deploy the backend** to a QUIC-capable host (VPS, Render, or
   Cloudflare Spectrum).
2. **Configure the backend** for split mode:
   ```
   SECUCALL_CORS_ORIGIN=https://your-app.pages.dev
   SECUCALL_COOKIE_SAMESITE=None
   ```
3. **Deploy the frontend to Cloudflare Pages:**
   ```bash
   cd frontend && npm run build
   npx wrangler pages deploy dist --project-name=secucall-frontend
   ```
   - Set `VITE_API_URL` to your backend's public URL in the Pages env vars.

### 6e. Split deployment summary

For any split deployment (frontend on a static host, backend elsewhere):

| Config | Value |
|---|---|
| Frontend `VITE_API_URL` | `https://your-backend.example.com` |
| Backend `SECUCALL_CORS_ORIGIN` | Frontend's public URL |
| Backend `SECUCALL_COOKIE_SAMESITE` | `None` (requires HTTPS) |

---

## 7. Environment variables

### Backend (`backend/.env.example`)

| Variable | Default | Description |
|---|---|---|
| `SECUCALL_BIND` | `0.0.0.0` | Bind address |
| `SECUCALL_PORT` | `443` | Port (TCP + UDP share this) |
| `SECUCALL_DOMAIN` | `localhost` | Domain for cookies/CSP |
| `SECUCALL_ORIGIN` | `https://{domain}` | Public origin for CSP |
| `SECUCALL_STATIC_DIR` | `./static` | Frontend dist directory (served at `/`) |
| `SECUCALL_CORS_ORIGIN` | *(empty)* | CORS origin for split deployments |
| `SECUCALL_COOKIE_SAMESITE` | `Strict` | `Strict` (same-origin) or `None` (split, HTTPS) |
| `SECUCALL_DB_PATH` | `secucall.db` | SQLite file path |
| `SECUCALL_DB_ENC_KEY` | *(required)* | Master secret for DB field encryption (`openssl rand -hex 32`) |
| `COOKIE_SIGN_KEY` | *(required)* | HMAC key for session cookies (`openssl rand -hex 32`) |
| `SMTP_HOST` | `localhost` | SMTP server for OTP/email |
| `SMTP_PORT` | `587` | SMTP port |
| `SMTP_USER` | | SMTP user |
| `SMTP_PASS` | | SMTP password |
| `SMTP_FROM` | `no-reply@secucall.app` | From address |
| `SMTP_TLS` | `true` | SMTP TLS |
| `SESSION_TTL_SECS` | `604800` | Session cookie lifetime |
| `OTP_TTL_SECS` | `180` | OTP validity window |
| `MAX_CALLS` | `10000` | Max concurrent calls (0 = unlimited) |
| `TLS_CERT` | `cert.pem` | TLS certificate path |
| `TLS_KEY` | `key.pem` | TLS key path |
| `LOG_LEVEL` | `info` | `trace`/`debug`/`info`/`warn`/`error` |

### Frontend (`frontend/.env.example`)

| Variable | Default | Description |
|---|---|---|
| `VITE_API_URL` | *(empty)* | Backend URL. Empty = same-origin (default). Set for split deployments. |

---

## 8. Server resilience

The backend is designed to **never stay down**:

- **Panic catching:** A `CatchPanicLayer` wraps every handler. If a handler
  panics (wrong input, unexpected error), the server returns a 500 response
  and **continues serving** — it does not crash.
- **Auto-restart:** The main server loop catches serve-level errors (port
  rebind races, transient network errors). The error is logged and the
  server **restarts automatically** (1-second delay). Only an explicit
  `Ctrl+C` or `SIGTERM` stops the server.
- **Config errors fail fast:** Bad `COOKIE_SIGN_KEY` or `SECUCALL_DB_ENC_KEY`
  stop startup immediately (these are unrecoverable misconfigurations).
- **DB errors are logged, not fatal:** Database operations return `Result`
  and are logged on failure without crashing the server.

---

## 9. Testing

### Backend (Rust)
```bash
cd backend
cargo test
```
Covers: OTP lifecycle, security validators, friend-request + call flow,
stranger-call rejection, call-capacity enforcement, token uniqueness,
encryption-at-rest, persistence-across-reopen, and crypto round-trips
(Layer 1 + Layer 2).

### Frontend (Vitest)
```bash
cd frontend
npm test
```
Covers: Layer 1 + Layer 2 crypto round-trips, ratchet header/continuation
semantics, and WebTransport frame encoding.

### All tests via Makefile
```bash
make test
```

---

## 10. Security model

| Layer | Control |
|---|---|
| Transport | QUIC + TLS 1.3 only. No WebRTC, no WebSockets. |
| CSP | `default-src 'none'`, no inline scripts, no external CDNs, `frame-ancestors 'none'`. |
| Cookies | HttpOnly, Secure, SameSite (configurable), HMAC-signed. |
| Auth | OTP via SMTP (no third-party API). No passwords. |
| Keys | In cookies only. Server never stores call keys. |
| Packet validation | Token shape check, frame size cap, participant check, friend check. |
| Origin | Same-origin enforcement on WebTransport; CORS when configured. |
| Storage | Encrypted SQLite. All sensitive fields AES-256-GCM at rest. |
| Panic handling | CatchPanicLayer returns 500; server restarts on fatal errors. |
| TLS | TLS 1.3 only (older versions disabled). |

---

## 11. "No room id" call joining

There are no guessable room IDs. Each call gets a **high-entropy bearer token**
(`uuid + 32 random hex bytes`). To join a call, a participant must:

1. Be an **email-verified** user (OTP + SMTP).
2. Be in the **other participant's accepted friend list**.
3. Hold the **call token** — delivered only through the authenticated app.
4. Pass the **same-origin + token + friend** verification gate.

A hacker, even with a sniffed token, cannot join unless they are a verified
friend in the accepted list. The server validates every frame against the call
and participant before relaying.

---

## 12. Call system

The call system is a full state machine with explicit lifecycle management.

### Call lifecycle

```
Caller starts call → Ringing → (Callee accepts) → Connecting → Active → Ended
                                ↘ (Callee declines)   Declined
  Any state → (disturbance) → Dropped
  Any state → (permission revoked) → Failed
```

### Caller flow (Alice → Bob)

1. **Start call** — Alice picks a contact and starts a call. The server
   creates a call in `ringing` status and checks that both are accepted friends.
2. **Calling…** — Alice's screen shows "Calling…" and polls the call status.
3. **Connecting…** — Bob accepts. The call transitions to `connecting`.
4. **Connected** — WebTransport is established, 2-layer E2EE keys are exchanged,
   and media flows. The call transitions to `active`.
5. **Call ended** — Either side hangs up → `ended`.
6. **Call declined** — If Bob declines, Alice's screen shows "Call declined".
7. **Call dropped** — If the network fails, the call is marked `dropped` and
   an incident is logged.

### Callee flow (Bob receives a call)

1. **Incoming call** — Bob's screen (while on the contacts screen) polls for
   incoming calls every 3 seconds. When a ringing call arrives, the UI
   switches to the call screen with **Accept** / **Decline** buttons.
2. **Accept** → "Connecting…" → "Connected" (same as above).
3. **Decline** → "Call declined" → caller sees the decline flag.

### Permission checks (before AND during the call)

Permission is checked at **multiple points**:

| Checkpoint | Where | What |
|---|---|---|
| Start call | `start_call` handler | Caller and callee must be accepted friends |
| Accept call | `accept_call` handler | Friendship re-verified before accepting |
| WebTransport connect | `serve_connection` relay | Friendship re-verified on each stream |
| Mid-call (periodic) | `check_call_permission` endpoint | Called every 15s while active; force-ends if revoked |

If friendship is revoked mid-call, the call is **force-ended** with a
`failed` status and an incident is logged.

### Call drop handling

- If the WebTransport session closes unexpectedly (network disturbance),
  the server detects the disconnect, marks the call as `dropped`, and logs
  an incident.
- The client also detects the closed transport and reports the drop.
- **Any disturbance ends in a call drop** — the call state is properly
  transitioned and cleaned up.

---

## 12a. Friend system, search & invites

SecuCall includes a full social layer for building your contact list before
you can call anyone.

### Friend requests

To call someone, you must first be **accepted friends**. The friend-request
flow:

1. **Send** — find a user (via search, email, or invite link) and send a
   request. The recipient sees it on the **Requests** tab.
2. **Accept** — the recipient accepts; the friendship is recorded (encrypted
   at rest) and the contact appears in the **Contacts** tab.
3. **Decline** — the recipient declines; the pending request is removed.
4. **Remove** — either friend can remove the other at any time; this revokes
   the friendship immediately (and force-ends any active call via the
   mid-call permission re-check).

Both **incoming** (people who requested you) and **outgoing** (requests you
sent, still awaiting) are shown on the Requests page, with a badge count on
the tab.

### Dynamic user search

The **Search** tab provides live, debounced search of the application
database. Only **registered, verified users** are returned:

- If the query matches no registered user, **no suggestions are shown** —
  the person you're searching for simply isn't on SecuCall yet.
- Users you are already friends with, or who have a pending request in
  either direction, are excluded so search only surfaces **new** contacts.
- Each result shows the user's display name, email, and avatar, with an
  **Add** button to send a friend request.

### Profile

Each user has a **display name** and an **avatar color** (8 preset colors),
editable on the **Profile** tab. If no display name is set, it defaults to
the email local part.

### Invite links & QR codes

The **QR** tab generates a shareable **invite link** and a **QR code** for
it:

- **Generate** — creates a one-time invite token, renders the full URL as a
  QR code, and shows the raw link with a copy button. Anyone who opens the
  link (or scans the QR) sees the inviter's profile and can accept with one
  tap, sending a friend request automatically.
- **Scan** — opens the device camera and scans a friend's invite QR code.
  On success, the friend request is sent automatically and the result is
  confirmed.

Invite tokens are high-entropy, expire after the configured TTL, and are
single-use.

**API endpoints:**

| Endpoint | Method | Returns |
|---|---|---|
| `GET /contacts/search?q=&limit=` | GET | Matching registered users |
| `GET /contacts/pending` | GET | Incoming pending requests |
| `GET /contacts/sent` | GET | Outgoing pending requests |
| `GET /contacts/relationship/:peer_id` | GET | Relationship status |
| `POST /contacts/request` | POST | Send a friend request (by email) |
| `POST /contacts/accept/:requester_id` | POST | Accept a request |
| `POST /contacts/decline/:requester_id` | POST | Decline a request |
| `POST /contacts/remove/:peer_id` | POST | Remove a friend |
| `POST /profile` | POST | Update display name + avatar color |
| `POST /invites` | POST | Create an invite token + URL |
| `GET /invites/:token/profile` | GET | Inviter's public profile |
| `POST /invites/:token/accept` | POST | Accept an invite (sends request) |

---

## 13. Status page (monitoring)

A **signaling-only status page** accessible from the contacts screen (📊 button)
that shows:

- **Server live status** — uptime, active call count
- **Database live status** — connectivity check (`SELECT 1`)
- **Incidents & issues** — auto-generated by the server, persisted to the
  database, shown on the page

**No sensitive data is exposed.** The status page shows only:
- Server uptime and call count
- Database up/down status
- Incident severity, type, message, and timestamp

Incidents are logged automatically for:
- Database ping failures
- Call permission rejections (not friends)
- Call drops (disturbance)
- Mid-call permission revocation

The page auto-refreshes every 10 seconds.

**API endpoints:**

| Endpoint | Returns |
|---|---|
| `GET /status` | Combined overview (server, DB, calls, incidents) |
| `GET /status/health` | Server uptime + active calls |
| `GET /status/database` | DB connectivity check |
| `GET /status/incidents?limit=50` | Recent incidents |

---

## 14. Deployment guide

Deployment configurations for **all** platforms live in the [`deploy/`](deploy/)
folder, with a complete guide in [`deploy/README.md`](deploy/README.md).

| Platform | File | Mode |
|---|---|---|
| Docker (single server) | `docker-compose.yml` | Full stack (frontend + backend + QUIC) |
| Render | `deploy/render.yaml` | Full stack (Docker, TCP+UDP) |
| Vercel | `deploy/vercel.json` | Frontend only |
| Cloudflare Pages | `deploy/cloudflare/wrangler.toml` | Frontend only |

**Quick start (Docker, recommended):**
```bash
cp .env.example .env
docker compose up --build -d
```

**Makefile deploy targets:**
```bash
make deploy-guide      # show deployment options
make deploy-docker     # build and run Docker
make deploy-render     # Render instructions
make deploy-vercel     # Vercel instructions
make deploy-cloudflare # Cloudflare Pages instructions
```

> **QUIC/UDP note:** The backend uses QUIC over UDP. Vercel and Cloudflare
> Pages do **not** support UDP — they can only host the frontend. The backend
> must run on a QUIC-capable host (VPS, Docker, Render, or Cloudflare Spectrum).

---

## 15. Codec & device support

- **Audio:** Opus (universal, low-latency, RFC 6716).
- **Screen share / video:** H.264 (maximum hardware compatibility), with
  VP8/VP9 fallback.
- The codec is negotiated and shown in the call UI. Frames are sealed with the
  2-layer E2EE before transport, so any device that supports WebCrypto +
  WebTransport can decode universally.

> **Browser note:** WebTransport is supported in Chromium-based browsers
> (Chrome, Edge, Opera). Use a Chromium browser for the full QUIC calling
> experience. The REST/auth/contact UI works in all modern browsers.

---

## 16. Package philosophy

Every dependency is a well-known, actively maintained crate with a clear
upgrade path:

| Crate | Purpose | Why |
|---|---|---|
| `quinn` | QUIC transport | The only UDP protocol; actively maintained |
| `rustls` | TLS 1.3 | Rust-native, memory-safe, audited |
| `axum` | HTTP framework | Minimal, maintained, tokio-native |
| `tower-http` | Middleware | CORS, panic catching, tracing, static files |
| `x25519-dalek` | ECDH | Standard, audited X25519 |
| `aes-gcm` | AEAD | NIST/standard algorithm |
| `rusqlite` | SQLite | Embedded, no external DB service |
| `lettre` | SMTP | Self-hosted email, no API |
| `uuid` | IDs | Standard |

All pinned and lockfile-controlled. Upgrading is a single `cargo update`.
