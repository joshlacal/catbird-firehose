# Working on Catbird firehose

Use the [repository guide](README.md) for the pipeline, environment and build commands. Start at [main.rs](src/main.rs) to see which consumers and background tasks run. Nest owns device registration and push delivery.

Use the pinned Petrel and PetrelCatbird siblings for a deployable build. The [provenance check](scripts/check-canonical-sibling-provenance.sh) requires a clean checkout of each pinned revision. Run the witness storage tests against a disposable PostgreSQL database.

Check formatting with `cargo fmt --all --check` and lint with `SQLX_OFFLINE=true cargo clippy --workspace --all-targets --locked -- -D warnings`.
