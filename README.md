# Catbird firehose

Catbird firehose reads Bluesky repository events from `com.atproto.sync.subscribeRepos` and shares them with two consumers. The push consumer writes notification candidates to `push_event_queue` in PostgreSQL. Nest reads that queue, applies the recipient’s preferences and delivers eligible notifications. The witness consumer verifies signed repository commits and Merkle search tree proofs for device and mailbox key records. It records observations, gaps and anomalies in PostgreSQL.

## Build and test

Place Petrel and PetrelCatbird beside this checkout. Their Rust crates are path dependencies. CI uses the revisions in the [sibling manifest](scripts/canonical-sibling-provenance.env).

From the repository root, run:

```sh
SQLX_OFFLINE=true cargo build --workspace --locked
cargo fmt --all --check
```

To run the full suite, set `WITNESS_TEST_DATABASE_URL` to a disposable PostgreSQL database where the test role can create and drop schemas. CI uses PostgreSQL 16. Then run:

```sh
SQLX_OFFLINE=true cargo test --workspace --locked
```

Before a deployable build, verify the locked dependency graph and sibling revisions with `./scripts/check-canonical-sibling-provenance.sh`. The CI and release workflows show the complete build settings. [CI](.github/workflows/ci.yml) · [Release binary](.github/workflows/release-binary.yml)

## Run the worker locally

Set `DATABASE_URL` to your local development database. With the SQLx CLI installed, apply the repository migrations before starting the worker:

```sh
sqlx migrate run --source migrations
SQLX_OFFLINE=true cargo run --locked --bin catbird-firehose
```

Look for `Starting firehose ingest` in the logs. The worker reads the last saved cursor on startup. It acknowledges an event after dispatch to at least one consumer. The cursor records progress through the relay stream, so a cursor advance alone does not verify push delivery.

| Setting | Use | Default |
| --- | --- | --- |
| `DATABASE_URL` | PostgreSQL connection for cursors, notification candidates and witness records | Required |
| `BSKY_SERVICE_URL` | Relay origin | `https://bsky.network` |
| `PLC_DIRECTORY_URL` | PLC directory for witness DID resolution | `https://plc.directory` |
| `DATABASE_MAX_CONNECTIONS` | Database pool size | Twice the CPU count plus one |
| `TOKIO_WORKER_THREADS` | Async runtime worker threads | CPU count |
| `LOG_LEVEL` | Base tracing level for the binary | `info` |
| `EXTRA_LOG_DIRECTIVES` | Comma-separated tracing filters | Empty |

Export runtime thread and logging settings in the shell before starting the worker. The process reads them before it loads a local `.env` file.

## Source map

- [Ingest](crates/ingest/src) owns the relay connection, reconnection and cursor checkpoints.
- [Fanout](crates/fanout/src) broadcasts events to consumer tasks.
- [Push consumer](crates/consumer-push/src/lib.rs) classifies posts, likes, reposts and follows for registered recipients.
- [Witness consumer](crates/consumer-witness/src/lib.rs) verifies `blue.catbird.chat.device` and `blue.catbird.labyrinth.mailboxKeys` changes.
