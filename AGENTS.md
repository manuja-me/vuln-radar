# AGENTS.md

This file documents the local verification commands, pre-commit hooks, and development guardrails for **VulnRadar**, matching `.github/workflows/ci.yml`.

## Repository Layout

- **Frontend** (repository root): Svelte 5 + SvelteKit + TypeScript + Tailwind CSS v4 + Vite (`package.json`).
- **Backend** (`src-tauri/`): Rust + Tauri v2 desktop core, scanner modules, local HTTP server, and SQLite storage (`src-tauri/Cargo.toml`).

## Prerequisites

- **Node.js**: v22+ (with `npm`)
- **Rust**: stable toolchain (`cargo`, `rustc`, `rustfmt`, `clippy`)
- **Linux (Ubuntu / Debian) system libraries** required to compile and test `src-tauri`:
  ```bash
  sudo apt-get update
  sudo apt-get install -y libwebkit2gtk-4.1-dev libappindicator3-dev librsvg2-dev patchelf libssl-dev
  ```

## Local Checks and Pre-Commit Hooks

This repository uses [Lefthook](https://github.com/evilmartians/lefthook), ESLint (`eslint-plugin-svelte`), Prettier (`prettier-plugin-svelte`), `rustfmt`, and `clippy`.

### Install and Run Git Hooks

```bash
npm ci
npx lefthook install
npx lefthook run pre-commit
```

## Local Verification Commands (CI Parity)

### Frontend

```bash
npm ci
npm run check
npm run lint
npm run format:check
npm run build
```

- `npm ci` installs dependencies strictly from `package-lock.json` (do not mask lockfile drift by falling back to `npm install`).
- `npm run check` runs `svelte-kit sync && svelte-check --tsconfig ./tsconfig.json`.
- `npm run build` runs `vite build` to verify the production static bundle compiles cleanly.

### Rust Backend

```bash
cd src-tauri
cargo fmt --check
cargo check
cargo clippy -- -D warnings
cargo test
```

To auto-format files locally:

```bash
npm run format
cd src-tauri && cargo fmt
```

## CI & Guardrails

- `.github/workflows/ci.yml` runs on pushes to `main` and pull requests targeting `main`.
- Frontend and Rust static checks run on `ubuntu-22.04`, and `cargo test` runs across `ubuntu-22.04`, `macos-latest`, and `windows-latest`.
- Keep strict exit codes in all scripts and workflows; do not mask errors or bypass lockfile verification.
