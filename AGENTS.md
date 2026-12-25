# AGENTS.md

## Local Checks and Pre-Commit Hooks

This repository uses [Lefthook](https://github.com/evilmartians/lefthook), ESLint (`eslint-plugin-svelte`), Prettier (`prettier-plugin-svelte`), `rustfmt`, and `clippy` to enforce code quality and formatting across both the SvelteKit frontend and the Rust Tauri backend (`src-tauri/`).

### Install Git Hooks

```bash
npm ci
npx lefthook install
```

### Run Pre-Commit Hooks

```bash
npx lefthook run pre-commit
```

### Lint, Format, and Build Commands (CI Parity)

Run these commands from the repository root before opening a pull request:

```bash
npm run lint
npm run format:check
npm run build
```

Run Rust checks inside `src-tauri/`:

```bash
cd src-tauri
cargo fmt --check
cargo check
cargo clippy -- -D warnings
```

To auto-format files locally:

```bash
npm run format
cd src-tauri && cargo fmt
```
