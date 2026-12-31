# ===== SecuCall — fast server management =====
# Common commands for building, running, testing, and deploying SecuCall.
#
# Quick start:
#   make dev          # run backend + frontend in dev mode
#   make build        # build backend (release) + frontend (production)
#   make test         # run all tests (backend + frontend)
#   make docker       # build and run the full stack in Docker
#   make run          # run the backend in release mode

SHELL := /bin/bash
BACKEND_DIR := backend
FRONTEND_DIR := frontend

.PHONY: help dev dev-backend dev-frontend build build-backend build-frontend \
        test test-backend test-frontend run run-release clean clean-backend \
        clean-frontend docker docker-down docker-logs \
        deploy deploy-guide deploy-docker deploy-render deploy-vercel deploy-cloudflare

help: ## Show available commands
	@grep -E '^[a-zA-Z_-]+:.*?## .*$$' $(MAKEFILE_LIST) | \
		awk 'BEGIN {FS = ":.*?## "}; {printf "  \033[36m%-18s\033[0m %s\n", $$1, $$2}'

# ---- Development ----

dev: ## Run backend + frontend in dev mode (uses docker-compose for frontend)
	@echo "Starting SecuCall dev (backend + frontend)..."
	@echo "Backend: http://localhost:8080  |  Frontend: http://localhost:5173"
	SECUCALL_PORT=8080 $(MAKE) run-dev &
	cd $(FRONTEND_DIR) && npm run dev

dev-backend: ## Run the Rust backend in dev mode (port 8080)
	cd $(BACKEND_DIR) && SECUCALL_PORT=8080 cargo run

dev-frontend: ## Run the Vite dev server (port 5173)
	cd $(FRONTEND_DIR) && npm run dev

# ---- Building ----

build: build-backend build-frontend ## Build backend (release) + frontend

build-backend: ## Build the Rust backend in release mode
	cd $(BACKEND_DIR) && cargo build --release

build-frontend: ## Build the frontend for production
	cd $(FRONTEND_DIR) && npm run build

# ---- Testing ----

test: test-backend test-frontend ## Run all tests

test-backend: ## Run Rust backend tests
	cd $(BACKEND_DIR) && cargo test

test-frontend: ## Run frontend (Vitest) tests
	cd $(FRONTEND_DIR) && npm test

# ---- Running ----

run: ## Run the backend in release mode (serves frontend from static/)
	cd $(BACKEND_DIR) && cargo run --release

run-dev: ## Run the backend in dev mode (port 8080)
	cd $(BACKEND_DIR) && SECUCALL_PORT=8080 cargo run

# ---- Docker ----

docker: ## Build and run the full stack in Docker (single container)
	docker compose up --build

docker-down: ## Stop and remove Docker containers
	docker compose down

docker-logs: ## Show Docker logs
	docker compose logs -f

# ---- Cleanup ----

clean: clean-backend clean-frontend ## Clean all build artifacts

clean-backend: ## Clean Rust build artifacts
	cd $(BACKEND_DIR) && cargo clean

clean-frontend: ## Clean frontend build artifacts
	cd $(FRONTEND_DIR) && rm -rf dist node_modules

# ---- Deployment ----

deploy-guide: ## Show the deployment guide (all platforms)
	@echo "SecuCall Deployment Guide:"
	@echo "=========================="
	@echo "  Deploy configs live in: deploy/"
	@echo "  See: deploy/README.md"
	@echo ""
	@echo "  make deploy-docker    — Single-server Docker (RECOMMENDED)"
	@echo "  make deploy-render    — Render.com (render.yaml)"
	@echo "  make deploy-vercel    — Vercel (frontend only)"
	@echo "  make deploy-cloudflare — Cloudflare Pages (frontend only)"

deploy: deploy-guide ## Show deployment options and guide

deploy-docker: ## Build and run the single-server Docker deployment
	@echo "Starting Docker deployment (frontend + backend + QUIC, port 443)..."
	cp .env.example .env 2>/dev/null || true
	docker compose up --build -d

deploy-render: ## Deploy to Render (push to GitHub, then connect in Render dashboard)
	@echo "To deploy to Render:"
	@echo "  1. Push this repo to GitHub"
	@echo "  2. In Render: New → Web Service → Connect GitHub"
	@echo "  3. Render auto-detects deploy/render.yaml"
	@echo "  4. Set env vars (see .env.example)"

deploy-vercel: ## Deploy frontend to Vercel (backend must run separately)
	@echo "To deploy frontend to Vercel:"
	@echo "  1. Import the frontend/ directory on Vercel"
	@echo "  2. Set VITE_API_URL=https://your-backend-url"
	@echo "  3. Deploy (uses deploy/vercel.json)"

deploy-cloudflare: ## Deploy frontend to Cloudflare Pages (backend separate)
	@echo "To deploy frontend to Cloudflare Pages:"
	@echo "  1. Cloudflare Dashboard → Pages → Create Project → Connect Git"
	@echo "  2. Build: npm run build | Output: dist"
	@echo "  3. Set VITE_API_URL=https://your-backend-url"
	@echo "  4. Deploy (uses deploy/cloudflare/wrangler.toml)"
