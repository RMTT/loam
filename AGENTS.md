## Environment

Run build, lint, and test commands inside `nix develop`:

```sh
nix develop -c bash -c "cargo fmt --check && cargo clippy --all-targets --all-features -- -D warnings && cargo test --workspace"
```

## References

- **Domain terms**: read `GLOSSARY.md` before naming public types, SQL tables, or crate descriptions.
- **Architecture**: read `docs/adr/` before changing EventBlock format, Present Table projection, compaction, or macro/Document APIs.
- **Public API docs**: document public items with `///` including `# Examples`, `# Errors`, and `# Panics` where applicable.
- **Testing**: read `docs/testing.md` before adding, editing, or reorganizing unit, spec, or integration tests.
