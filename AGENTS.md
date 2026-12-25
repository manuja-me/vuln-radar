# AGENTS.md

This file documents the local verification commands and development guardrails for **VulnRadar**, matching `.github/workflows/ci.yml`.

## Repository Layout

- **Frontend** (repository root): Svelte 5 + SvelteKit + TypeScript + Tailwind CSS v4 + Vite (`package.json`).
- **Backend** (`src-tauri/`): Rust + Tauri v2 desktop core, scanner modules, local HTTP server, and SQLite storage (`src-tauri/Cargo.toml`).

## Prerequisites

- **Node.js**: v22+ (with `npm`)
- **Rust**: stable toolchain (`cargo`, `rustc`)
- **Linux (Ubuntu / Debian) system libraries** required to compile and test `src-tauri`:
  ```bash
  sudo apt-get update
  sudo apt-get install -y libwebkit2gtk-4.1-dev libappindicator3-dev librsvg2-dev patchelf libssl-dev
  ```

## Local Verification Commands

Run the exact commands executed in `.github/workflows/ci.yml` before committing or opening a pull request:

### Frontend

```bash
npm ci
npm run check
npm run build
```

- `npm ci` installs dependencies strictly from `package-lock.json` (do not mask lockfile drift by falling back to `npm install`).
- `npm run check` runs `svelte-kit sync && svelte-check --tsconfig ./tsconfig.json`.
- `npm run build` runs `vite build` to verify the production static bundle compiles cleanly.

### Rust Backend

```bash
cd src-tauri
cargo test
```

- Runs all Rust unit tests across `src-tauri/src/` (including scanner heuristics, DNS/port/cookie/subdomain parsers, wordlists, and server security tests).

## CI & Guardrails

- `.github/workflows/ci.yml` runs on pushes to `main` and pull requests targeting `main`.
- Frontend checks run on `ubuntu-22.04`, and `cargo test` runs across `ubuntu-22.04`, `macos-latest`, and `windows-latest`.
- Keep strict exit codes in all scripts and workflows; do not mask errors or bypass lockfile verification.
