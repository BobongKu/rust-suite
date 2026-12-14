## Summary

Briefly describe what changed and why.

## Area

- [ ] Core networking library (`core/`)
- [ ] Desktop Rust backend (`desktop/src-tauri/`)
- [ ] Desktop frontend (`desktop/web/`)
- [ ] CI / packaging / docs

## Verification

- [ ] `cargo test --manifest-path desktop/src-tauri/Cargo.toml`
- [ ] `cargo check --manifest-path desktop/src-tauri/Cargo.toml --features custom-protocol`
- [ ] `cd desktop/web && npx tsc --noEmit && npm run build`
- [ ] `cargo test --manifest-path core/Cargo.toml` (if `core/` was touched)

## Notes

- Confirm all new user-facing text is localized in both `en.ts` and `ko.ts`.
- By submitting this pull request, you agree to license your contribution under GNU AGPL-3.0-or-later.
