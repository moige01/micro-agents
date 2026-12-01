# Research: SQLite Suitability Across Runtime Workloads vs. Embedded KV and Time-Series Stores

**Context:** GitHub Issue #15  
**Scope:** V1 single-host Rust **Runtime** daemon (Linux VPS with `/dev/kvm`, Windows WSL 2, macOS local dev), zero-dependency single-binary goal, pluggable **Object Store** already handling manifests, **Flow Run** snapshots, large **Artifacts**, and full per-**Invocation** JSONL egress logs ([ADR-0002](../adr/0002-sqlite-and-object-store-storage-split.md), [ADR-0005](../adr/0005-cold-boot-burst-scheduler-and-kernel-bound-sandbox-lifecycle.md), [ADR-0006](../adr/0006-vsock-egress-and-host-credential-proxy.md), [ADR-0007](../adr/0007-vsock-inter-agent-consultation-protocol.md)).

---

## Executive Summary

| Workload | V1 Recommendation | Rationale |
| :--- | :--- | :--- |
| **1. Transactional orchestration & durable burst queue** | **SQLite WAL (`runtime.db`)** | Needs multi-table ACID transactions, composite priority/fairness/aged-backfill indexes, `UNIQUE` dedup constraints, and SQL inspection. Peak V1 load (~1–15 writes/sec) is orders of magnitude below SQLite's ceiling. |
| **2a. Control-plane KV (idempotency keys, polling cursors, active Sandbox leases)** | **SQLite WAL (`runtime.db`)** | Must commit atomically with **Trigger Event** / **Flow Run** / **Consultation** transitions; splitting into a separate KV store breaks crash-atomic deduplication. |
| **2b. High-write append index (Credential Proxy egress audit index)** | **Time-partitioned SQLite WAL (`audit_YYYY-Www.db`) + batched async writer** | Isolates write locks and WAL checkpoints from `runtime.db`; peak burst (~50–300 rows/sec) collapses to 2–4 batched transactions/sec; retention drops weekly shards via `unlink()` with zero `DELETE`/`VACUUM` overhead. |
| **3. Time-series metrics & retention rollups** | **In-memory ring buffer (1s–2s live) + time-partitioned SQLite WAL (`telemetry_1m_YYYY-Www.db` for 7d, `telemetry_1h.db` for 90d) + Prometheus `/metrics` & optional OTLP push** | Live telemetry costs ~10 MiB RAM and 0 disk I/O; rollups add <1 batched txn/10s; weekly `unlink()` avoids fragmentation; external Prometheus/VictoriaMetrics handles >90d retention and alerting without embedding a TSDB. |
| **4. V2 multi-node migration path** | **Narrow domain repository traits (`StateStore`, `AuditStore`, `MetricsSink`/`MetricsQuery`)** | Cleanly swaps `SqliteStateStore` → PostgreSQL (`FOR UPDATE SKIP LOCKED`) and local rollups → external TSDB/ClickHouse without exposing SQLite or KV internals. |

**Bottom line:** Introducing an embedded KV store (`redb`, `fjall`, `rocksdb`, `heed`) or embedded TSDB (`tsink`, `duckdb`, GreptimeDB) in V1 adds significant operational, binary, or ecosystem risk to solve a write-throughput bottleneck that single-host V1 workloads will never reach (<0.5% of SQLite WAL's batched write ceiling).

---

## 1. SQLite WAL Deep-Dive (SQLite 3.45–3.54+, `rusqlite` & `sqlx`)

### 1.1 Single-Writer Concurrency Model & Essential Pragmas

In Write-Ahead Logging (WAL) mode, readers never block writers and writers never block readers, because readers observe a consistent snapshot via the WAL index (`-shm`) while new commits append sequentially to the `-wal` file ([SQLite WAL Documentation](https://www.sqlite.org/wal.html)). However, **SQLite strictly enforces a single active writer per database file** ([SQLite WAL Documentation](https://www.sqlite.org/wal.html)).

Critical concurrency mechanics in modern SQLite (latest release `3.54.1` as of October 2026; [SQLite Release History](https://www.sqlite.org/changes.html)):

- **`BEGIN IMMEDIATE` vs. `BEGIN DEFERRED` (mandatory rule):** SQLite defaults to `BEGIN DEFERRED`, which acquires no lock until the first statement. If a deferred transaction executes a `SELECT` (acquiring a read snapshot) and later attempts an `INSERT`/`UPDATE`, SQLite tries to upgrade the read transaction to a write transaction in place. If another writer committed in the meantime, SQLite **immediately returns `SQLITE_BUSY_SNAPSHOT` (extended code `517`) and completely bypasses `PRAGMA busy_timeout`** ([SQLite Transactions](https://www.sqlite.org/lang_transaction.html), [SQLite Result Codes](https://www.sqlite.org/rescode.html#busy_snapshot)). In WAL mode, `BEGIN IMMEDIATE` and `BEGIN EXCLUSIVE` behave identically: they acquire the single-writer lock up front and **do** honor `busy_timeout`, eliminating mid-transaction upgrade failures ([SQLite Transactions](https://www.sqlite.org/lang_transaction.html)).
- **`PRAGMA busy_timeout = 5000` (and `sqlite3_setlk_timeout`):** Sets the retry/sleep window before returning `SQLITE_BUSY` ([SQLite PRAGMA Documentation](https://www.sqlite.org/pragma.html#pragma_busy_timeout)). SQLite 3.50.0 additionally introduced `sqlite3_setlk_timeout()` to configure blocking-lock timeouts independently of `sqlite3_busy_timeout()` ([SQLite 3.50.0 Release Notes](https://www.sqlite.org/releaselog/3_50_0.html)).
- **`PRAGMA synchronous = NORMAL`:** Under `FULL`, SQLite calls `fsync()` on the `-wal` file at every transaction commit. Under `NORMAL` in WAL mode, SQLite skips per-commit `fsync()` and syncs only during checkpoints ([SQLite PRAGMA synchronous](https://www.sqlite.org/pragma.html#pragma_synchronous), [SQLite WAL Documentation](https://www.sqlite.org/wal.html)). Databases remain completely immune to corruption across process and OS crashes; only a sudden power loss can roll back transactions committed since the last checkpoint ([SQLite WAL Documentation](https://www.sqlite.org/wal.html)).
  - *V1 Guidance:* Use `synchronous = FULL` (or batched `NORMAL` where durability trade-off is acceptable) on `runtime.db` if strict power-loss durability is required for accepted **Trigger Events**, and `synchronous = NORMAL` unconditionally on audit/telemetry databases.
- **`PRAGMA wal_autocheckpoint = 1000` (default ~4 MiB at 4 KiB pages):** Triggers a `PASSIVE` checkpoint automatically when the `-wal` reaches 1,000 frames ([SQLite PRAGMA wal_autocheckpoint](https://www.sqlite.org/pragma.html#pragma_wal_autocheckpoint)).
- **`PRAGMA journal_size_limit = 67108864` (e.g., 64 MiB):** Caps the retained size of the `-wal` file **only after a checkpoint successfully resets it** — it is *not* a hard ceiling during active checkpoint starvation ([SQLite PRAGMA journal_size_limit](https://www.sqlite.org/pragma.html#pragma_journal_size_limit), [SQLite WAL Documentation](https://www.sqlite.org/wal.html#avoiding_excessively_large_wal_files)).
- **`PRAGMA mmap_size` & `PRAGMA temp_store = MEMORY`:** `mmap_size` enables memory-mapped reads bypassing `read()` syscalls (effective on Linux/macOS; e.g., `268435456` for 256 MiB per DB) ([SQLite Memory-Mapped I/O](https://www.sqlite.org/mmap.html)). `temp_store = MEMORY` keeps temporary sort/group B-trees in RAM ([SQLite PRAGMA temp_store](https://www.sqlite.org/pragma.html#pragma_temp_store)).
- **Why bundling modern SQLite matters:** SQLite `3.53.0` (and backport `3.51.3`, March–April 2026) fixed a WAL-reset corruption bug; `3.51.0` reduced read-transaction commit CPU cycles and added `jsonb_each()`/`jsonb_tree()` plus built-in `carray`/`percentile` extensions; `3.53.0` added `ALTER TABLE` `NOT NULL`/`CHECK` constraint management ([SQLite Release History](https://www.sqlite.org/changes.html)). Bundling SQLite avoids drifting onto outdated OS `libsqlite3` packages across Linux/WSL 2/macOS.

### 1.2 Rust Client Crates: `rusqlite` vs. `sqlx`

- **`rusqlite` (`0.43.x`, [github.com/rusqlite/rusqlite](https://github.com/rusqlite/rusqlite)):** Synchronous, thin, SQLite-native wrapper. Its `bundled` feature compiles and statically links the latest SQLite amalgamation (`3.54.x` in `rusqlite 0.43.0`) via `libsqlite3-sys` ([rusqlite Releases](https://github.com/rusqlite/rusqlite/releases), [crates.io/crates/rusqlite](https://crates.io/crates/rusqlite)). Exposes full SQLite C-API control (custom busy handlers, `sqlite3_wal_checkpoint_v2`, prepared statement caching, `sqlite3_limit`).
- **`sqlx` (`0.9.x`, moved to [github.com/transact-rs/sqlx](https://github.com/transact-rs/sqlx)):** Async, multi-database crate (SQLite + PostgreSQL) with compile-time SQL checking (`sqlx.toml`, `sqlite` / `sqlite-unbundled` features; [transact-rs/sqlx Releases](https://github.com/transact-rs/sqlx/releases)).
  - **Pool Pitfall:** A single multi-connection `SqlitePool` causes lock thrashing and `SQLITE_BUSY` when async tasks contend on write upgrades or yield across `.await` points while holding transactions; `sqlx` also runs connection-init PRAGMAs whenever spawning new pool connections ([docs.rs/sqlx](https://docs.rs/sqlx/latest/sqlx/sqlite/struct.SqliteConnectOptions.html)).
  - **SemVer Link Hazard:** Both `rusqlite` (`bundled`) and `sqlx` (`sqlite`) link `libsqlite3-sys`; Cargo forbids two versions of the same native `links = "sqlite3"` crate in one dependency graph, so a workspace should standardize on **one** of them ([docs.rs/sqlx](https://docs.rs/sqlx/latest/sqlx/sqlite/index.html)).
- **Recommended Rust Connection Pattern (either crate):** Mirror SQLite's concurrency model explicitly in code:
  1. **Single dedicated writer**: Either a dedicated writer thread/actor owning one `rusqlite::Connection` behind a bounded channel (ideal for micro-batching egress/telemetry writes) or a `sqlx::SqlitePool` capped at `max_connections(1)` using `BEGIN IMMEDIATE`.
  2. **Separate read-only pool**: Multiple connections opened with `read_only(true)` (e.g., `4–8` connections) for concurrent API, CLI, and Web Dashboard queries.

### 1.3 Production Pitfalls & File-Partitioning Mitigations

1. **WAL Checkpoint Starvation:**
   - A checkpoint copies WAL frames back into the main database file and can only reset the `-wal` file when no active reader holds an older end-mark ([SQLite WAL Documentation — Avoiding Excessively Large WAL Files](https://www.sqlite.org/wal.html#avoiding_excessively_large_wal_files)).
   - If a Web Dashboard executes a slow analytical scan, leaves an unfinalized statement open, or streams HTTP chunks while holding a read transaction open, checkpoints stall partway and the `-wal` file grows unboundedly—degrading subsequent reads (which must hash-probe a huge WAL) and ignoring `journal_size_limit` ([SQLite WAL Documentation](https://www.sqlite.org/wal.html)).
   - *Mitigations:* (a) Materialize dashboard query results into memory and immediately drop/finalize the read transaction before writing to HTTP sockets; (b) isolate `runtime.db` from dashboard-heavy telemetry/audit tables so slow analytics can never block `runtime.db` checkpoints; (c) run a periodic checkpoint monitor calling `sqlite3_wal_checkpoint_v2(..., SQLITE_CHECKPOINT_PASSIVE)` (escalating to `RESTART`/`TRUNCATE` only when `-wal` exceeds a high-water alert) and expose WAL size as a **Runtime** health metric.

2. **`DELETE` Bloat, Freelist Fragmentation, and `VACUUM` vs. `auto_vacuum=INCREMENTAL`:**
   - By default (`PRAGMA auto_vacuum = NONE`), deleting expired rows moves freed pages onto an internal freelist; future inserts reuse them, **but the `.db` file never shrinks on disk** ([SQLite PRAGMA auto_vacuum](https://www.sqlite.org/pragma.html#pragma_auto_vacuum)).
   - Running full `VACUUM` copies the entire database into a new file under an exclusive lock, requiring up to 2× disk space and pausing all writes ([SQLite VACUUM](https://www.sqlite.org/lang_vacuum.html)).
   - `PRAGMA auto_vacuum = INCREMENTAL` (must be enabled on a new DB before creating tables) plus periodic `PRAGMA incremental_vacuum(N)` reclaims pages incrementally without full-DB stalls, but still incurs B-tree `DELETE` write amplification and page fragmentation over high-churn rolling windows ([SQLite PRAGMA incremental_vacuum](https://www.sqlite.org/pragma.html#pragma_incremental_vacuum)).

3. **Multi-File Split & Time-Partitioned SQLite Files:**
   - Splitting into `runtime.db` + time-partitioned weekly shards (`audit_YYYY-Www.db`, `telemetry_1m_YYYY-Www.db`) solves all three failure modes simultaneously:
     - **Independent write locks & WALs:** Audit/telemetry batches never contend with burst-queue scheduling commits in `runtime.db`.
     - **O(1) retention via `unlink()`:** Expiring old data closes cached read handles to the expired weekly file and unlinks `*.db`, `*.db-wal`, and `*.db-shm`—zero `DELETE` I/O, zero freelist fragmentation, zero `VACUUM`.
     - **Querying across shards (`ATTACH` vs. app fan-out):** SQLite defaults to `SQLITE_MAX_ATTACHED = 10` per connection (compile-time ceiling 125; `ATTACH`/`DETACH` cannot run inside a transaction; and WAL commits across `ATTACH`ed files are **not** cross-file crash-atomic) ([SQLite Limits](https://www.sqlite.org/limits.html#max_attached), [SQLite ATTACH DATABASE](https://www.sqlite.org/lang_attach.html)). Because 7-day retention spans at most 2 weekly files (or 7–8 daily files) and 90-day `1h` rollups fit in a single tiny file, **application-level fan-out** across read-only shard handles avoids `ATTACH` limits completely and cleanly supports concurrent shard reads.

### 1.4 Real-World Throughput Ceilings

SQLite throughput depends almost entirely on commit batching and `fsync` policy ([SQLite FAQ #19](https://www.sqlite.org/faq.html#q19)):

| Mode / Pattern | Measured Throughput | Source |
| :--- | :--- | :--- |
| Auto-commit single `INSERT` (`synchronous = FULL`) | ~50–60 txn/s (7200 RPM HDD); ~142–500 txn/s (NVMe/SSD fsync-bound) | [SQLite FAQ #19](https://www.sqlite.org/faq.html#q19), [`redb` Benchmarks](https://github.com/cberner/redb) |
| Single-row transactions (`WAL` + `synchronous = NORMAL`) | ~2,000–10,000+ txn/s (no per-commit `fsync`; checkpoint-amortized) | [SQLite WAL Docs](https://www.sqlite.org/wal.html) |
| Small batched writes (`BEGIN IMMEDIATE` … `COMMIT`, prepared statements) | ~37,600 keys/s (random) | [`redb` Benchmarks](https://github.com/cberner/redb) |
| Bulk-loaded batched inserts (`BEGIN IMMEDIATE` … `COMMIT`) | ~386,000 keys/s (random) up to **~868,000 keys/s** (monotonic/sorted) | [`redb` Benchmarks](https://github.com/cberner/redb) |

---

## 2. Rust Embedded Key-Value Store Alternatives

### 2.1 Comparative Matrix

| Engine | Implementation | Latest Version | Architecture | Write Concurrency | Small Batch (keys/s)* | Individual Durable (txn/s)* | Sorted Inserts (keys/s)* | Secondary Indexes / SQL | Space Reclamation |
| :--- | :--- | :--- | :--- | :--- | :--- | :--- | :--- | :--- | :--- |
| **SQLite (WAL)** | C (bundled amalgamation) | `3.54.1` (`rusqlite 0.43`) | B-tree + WAL | **Single writer**, concurrent readers | ~37.6K | ~142 (`FULL`) / ~2K–10K (`NORMAL`) | ~868K | Full SQL, composite indexes, `CHECK`, `UNIQUE`, FKs | `incremental_vacuum` or shard `unlink()` |
| **`redb`** | Pure Rust | `4.6.0` (`2.6.x` older line) | CoW B+ tree (MVCC) | **Single active `WriteTransaction`**, concurrent readers | ~79.2K | ~1.11K | ~4.38M | None (manual KV tables) | Manual `Database::compact()` (requires no active writer) |
| **`fjall`** | 100% safe Rust | `3.1.x` | LSM-tree (`lsm-tree`) | Concurrent memtable writes + shared WAL | ~254K | ~414 | ~570K | None (prefix/range scans only) | Background compaction + v3.1 Compaction Filters (TTL) |
| **`rocksdb` (`rust-rocksdb`)** | C++ FFI (`librocksdb-sys`) | RocksDB 9.x/10.x bindings | LSM-tree | Concurrent memtable/WAL pipelining | ~205K | ~408 | ~518K | None (column families, prefix bloom) | Background Level/Universal/FIFO + native TTL compaction |
| **`heed` (LMDB)** | C FFI (`lmdb`) | `0.20+` (Meilisearch) | mmap CoW B+ tree | **Single writer**, lock-free readers | ~70.7K | ~620 | ~7.74M | None | Internal freelist (bloats under long readers; fixed `map_size`) |
| **`sled`** | Pure Rust | `0.34.x` (beta) | Lock-free log-structured | Concurrent | N/A | N/A | N/A | None | Perpetual beta; not production-recommended |

*\*Benchmark figures from [`cberner/redb` comparative benchmark suite](https://github.com/cberner/redb).*

### 2.2 Detailed Assessment

#### `redb` ([github.com/cberner/redb](https://github.com/cberner/redb), [docs.rs/redb](https://docs.rs/redb/latest/redb/))
- **Architecture & Status:** Mature, actively maintained pure-Rust ACID MVCC key-value store built on copy-on-write (CoW) B+ trees (`4.6.0` latest; `2.6.x` older stable branch; [redb Releases](https://github.com/cberner/redb/releases)). Typed `TableDefinition<K, V>`, range scans, and savepoints.
- **Write Concurrency Myth-Bust:** `redb` does **not** eliminate SQLite's single-writer constraint—only **one `WriteTransaction`** can be active at a time (`db.begin_write()` serializes writers; while `4.5.0+` added multi-process `ConcurrencyMode::{ExclusiveWriter, SingleWriter, MultiWriter}`, writers still execute one at a time, with intra-transaction parallelism only across distinct tables) ([docs.rs/redb Database](https://docs.rs/redb/latest/redb/struct.Database.html), [redb Releases](https://github.com/cberner/redb/releases)).
- **Write Amplification & Compaction:** CoW B+ trees rewrite modified pages along the path to the root on commit, producing higher write amplification than LSM-trees on random mutations. Deleted space stays in the file until explicit `Database::compact()` is called, which fails with `DatabaseError::TransactionInProgress` if a `WriteTransaction` is open ([docs.rs/redb Database::compact](https://docs.rs/redb/latest/redb/struct.Database.html#method.compact)).
- **Fit for Micro Agents V1:** Poor ROI. Same single-writer bottleneck as SQLite, no SQL or secondary indexes, and adds a second on-disk format to back up and migrate.

#### `fjall` ([github.com/fjall-rs/fjall](https://github.com/fjall-rs/fjall), [fjall-rs.github.io](https://fjall-rs.github.io/))
- **Architecture & Status:** 100% safe Rust (`forbid(unsafe)`) LSM-tree engine built on `lsm-tree`, with `Database` → isolated `Keyspace`s (renamed from `Keyspace`/`Partition` in `v3.0`, Jan 2026) sharing a unified durable WAL/journal (`PersistMode::SyncAll`, etc.), KV separation with online GC, and `v3.1` (Mar 2026) custom **Compaction Filters** for lazy TTL eviction ([Fjall GitHub](https://github.com/fjall-rs/fjall), [Fjall Blog/Docs](https://fjall-rs.github.io/)).
- **Throughput & Memory:** Strong small-batch write throughput (~254K keys/s), double-ended prefix/range scans, and reworked bounded-queue backpressure in `v3`. Memory is bounded by block cache (typically sized at 20–25% of available RAM for read-heavy workloads, or capped smaller) plus per-keyspace memtables; `v3` switched deeper-level Bloom filters and indexes to partitioned/paged loading to prevent linear RAM growth under monotonic time-series writes ([Fjall Docs](https://fjall-rs.github.io/)).
- **Maturity Caveat:** Rapidly evolving (`v3.0` introduced a new disk format with `migrate-v2-v3` and breaking API renames; active patch cadence for recovery/fsync edge cases) ([Fjall Releases](https://github.com/fjall-rs/fjall/releases)).
- **Fit for Micro Agents V1:** Best pure-Rust KV option *if* V1 ever needed >10K–50K random KV writes/sec with native TTL compaction. At V1's actual write rate (~5–300 writes/sec), adding an LSM engine + manual key encoding + custom query layer adds complexity with zero user-visible gain.

#### `rocksdb` (`rust-rocksdb`, [github.com/rust-rocksdb/rust-rocksdb](https://github.com/rust-rocksdb/rust-rocksdb))
- **Strengths:** Battle-tested C++ LSM engine with Column Families, shared WAL, `ColumnFamilyTtl`, Level/Universal/FIFO compaction, and ~205K small-batch keys/s ([RocksDB Wiki](https://github.com/facebook/rocksdb/wiki), [docs.rs/rocksdb](https://docs.rs/rocksdb/latest/rocksdb/)).
- **Dealbreakers for V1:** Statically compiles C++ RocksDB via `librocksdb-sys`, requiring Clang/LLVM, heavily increasing cold Rust compile times and binary sizes (even after stripping Snappy/Zstd/Zlib/Bzip2 and enabling LTO) ([rust-rocksdb README](https://github.com/rust-rocksdb/rust-rocksdb)). Massive tuning surface area that directly conflicts with V1's lean cross-OS (Linux/WSL 2/macOS) single-binary daemon goals.

#### Brief Status Note: `heed` (LMDB) & `sled`
- **`heed` ([github.com/meilisearch/heed](https://github.com/meilisearch/heed)):** Production-hardened typed Rust wrapper over C LMDB powering Meilisearch. Blazing zero-copy reads and sorted inserts (~7.74M keys/s), **but** strictly single-writer, requires pre-declaring a fixed virtual `map_size` ceiling (`MDB_MAP_FULL` hard failure if exceeded), and suffers the **exact same long-lived-reader bloat trap** as SQLite WAL (an open `RoTxn` pins freelist pages and balloons disk usage) ([LMDB Docs / ReadTheDocs](https://lmdb.readthedocs.io/en/release/)).
- **`sled` ([github.com/spacejam/sled](https://github.com/spacejam/sled)):** Self-described as *"the champagne of beta embedded databases"*, stuck pre-1.0 with sporadic maintenance as author work shifted to modular successor experiments (`komora`/`marble`) and historical crash-recovery edge cases. **Do not use in production.**

---

## 3. Embedded & Lightweight Time-Series Store (TSDB) Alternatives

### 3.1 Survey of the Rust Embedded TSDB Ecosystem

Today, **no SQLite-caliber, battle-tested, ultra-lightweight embedded Rust TSDB exists** that matches SQLite's maturity, single-binary footprint, and zero-ops reliability:

| Candidate | Type & Language | Footprint / RAM | Maturity & Fit for Micro Agents V1 |
| :--- | :--- | :--- | :--- |
| **`tsink`** ([github.com/aidlx/tsink](https://github.com/aidlx/tsink), [crates.io/crates/tsink](https://crates.io/crates/tsink)) | Pure Rust embedded library + optional server/cluster | Low; Gorilla/delta/XOR/zstd (~1.37 bytes/pt), mmap reads, segmented WAL | **`v0.10.2`, ~328 GitHub stars.** Impressive feature list (LSM compaction, labels, PromQL, OTLP/Prometheus ingest), but pre-1.0 with a very small community/maintainer footprint. High ecosystem/format-churn risk for a core **Runtime** dependency. |
| **GreptimeDB** ([github.com/GreptimeTeam/greptimedb](https://github.com/GreptimeTeam/greptimedb)) | Rust (Arrow + DataFusion + Parquet); offers "Edge" mode | ~50–150+ MiB idle RSS; massive Arrow/DataFusion dependency & compile graph | Designed as a standalone server or dedicated edge telemetry node, not a thin embedded crate inside an orchestration daemon. Heavy binary & RAM overhead on a VPS where every MiB of RAM is **Sandbox** admission budget (ADR-0005). |
| **InfluxDB 3 Core** ([github.com/influxdata/influxdb](https://github.com/influxdata/influxdb)) | Rust (Arrow + DataFusion + Parquet / IOx) | ~80–200+ MiB idle RSS | Distributed primarily as a **standalone server binary** + client SDKs (`influxdb3-rust`), not a `libsqlite3`-style in-process library; OSS Core applies short-term file/cache query window constraints ([InfluxDB 3 Docs](https://docs.influxdata.com/)). |
| **CnosDB** ([github.com/cnosdb/cnosdb](https://github.com/cnosdb/cnosdb)) | Rust (Arrow / DataFusion columnar) | ~80–150+ MiB idle RSS | Server-focused distributed TSDB for IoT/tick workloads; not an embedded library. |
| **`duckdb` (`duckdb-rs`)** ([github.com/duckdb/duckdb-rs](https://github.com/duckdb/duckdb-rs), [duckdb.org](https://duckdb.org/docs/)) | C++ FFI columnar OLAP library | Large static footprint (~150–200 MiB full CLI/static; ~10–25 MiB compressed shared lib) + slow C++ builds | Optimized for bulk OLAP scans, **not** streaming small appends (requires batched `Appender` API; [DuckDB Appender Docs](https://duckdb.org/docs/data/appender.html)). Enforces single-process RW file lock (external CLI inspection requires `READ_ONLY`; [DuckDB Concurrency](https://duckdb.org/docs/connect/concurrency.html)). Massive binary bloat for <500 MiB of rollup data. |
| **External TSDB delegation** (Prometheus / VictoriaMetrics via `metrics-exporter-prometheus` & `opentelemetry-otlp`) | Standard pull `/metrics` + push OTLP ([metrics-rs](https://github.com/metrics-rs/metrics), [opentelemetry-rust](https://github.com/open-telemetry/opentelemetry-rust), [VictoriaMetrics](https://docs.victoriametrics.com/)) | <2 MiB binary overhead; ~5–15 MiB for local in-memory ring buffer | **Production gold standard** for >90d retention, multi-node federation, PromQL/MetricsQL, Grafana, and alerting—zero embedded TSDB maintenance. |

### 3.2 Direct Comparison: V1 Telemetry Storage Architectures

| Dimension | (a) Single `telemetry.db` SQLite WAL (`1m`/`1h` rollups + batched writer) | (b) Time-Partitioned SQLite WAL (`telemetry_1m_YYYY-Www.db` + `telemetry_1h.db`) | (c) In-Memory Ring Buffer + Prometheus / OTLP Export Only |
| :--- | :--- | :--- | :--- |
| **Zero-dep Web Dashboard (7d / 90d charts)** | Yes, works out-of-the-box | Yes, works out-of-the-box | **No** — historical charts vanish on **Runtime** restart unless operator deploys external Prometheus/VictoriaMetrics |
| **Live 1s–2s telemetry cost** | Should still use in-memory ring buffer (don't write 1s rows to SQLite) | Pair with in-memory ring buffer (~10 MiB RAM, 0 disk I/O) | In-memory ring buffer (~10 MiB RAM, 0 disk I/O) |
| **Retention & disk reclamation** | Periodic `DELETE` + `incremental_vacuum` (write amp + B-tree fragmentation) | **O(1) `unlink()` of expired weekly `1m` files** (zero `DELETE`/`VACUUM`); `1h` DB is <80 MiB total | Delegated to external TSDB |
| **WAL checkpoint starvation impact on `runtime.db`** | None (separate file from `runtime.db`) | None (separate files from `runtime.db`, and cold weekly shards are read-only with no WAL!) | None |
| **Cross-range query simplicity** | Single SQL query | Fan-out across ≤2 weekly files for 7d `1m` range; single query for 90d `1h` range | Requires external PromQL/OTLP backend |
| **Implementation complexity** | Low | Low–Moderate (~150–250 LoC shard router + weekly reaper) | Lowest (for metrics), but degrades standalone V1 UX |

**Winner for V1:** **Option (b) paired with Option (c)'s in-memory ring buffer and Prometheus/OTLP exporters** — delivers zero-dependency standalone dashboards (live 1s–2s + 7d `1m` + 90d `1h`) with O(1) retention cleanup, while seamlessly integrating with existing Prometheus/VictoriaMetrics stacks for enterprise operators.

---

## 4. Workload-by-Workload Analysis for Micro Agents V1

### 4.1 Quantitative Single-Host V1 Workload Model

Assumptions aligned to V1 hardware and ADR-0005/0006/0007 constraints:
- **Host:** 8–32 vCPU, 16–64 GiB RAM Linux VPS (or local WSL 2 / macOS dev laptop).
- **Concurrency:** 4–32 concurrent **Sandboxes**.
- **Burst rate:** 50–500 **Invocations**/hour (peak burst ~1.5 **Invocations**/sec during PR storms or fan-out **Flows**).
- **Credential Proxy egress:** 10–100 HTTP/HTTPS requests per **Invocation** (LLM streaming calls + VCS/tracker read fetches + package registry downloads).

| Workload Stream | Steady Rate | Peak Burst Rate | Batched SQLite Txn Rate | Estimated Storage Volume | % of SQLite WAL Ceiling* |
| :--- | :--- | :--- | :--- | :--- | :--- |
| **Orchestration & burst queue** (`Trigger Events`, `Flow Runs`, `Invocations`, `Consultations`, `Actions`, leases, cursors) | ~0.1–1.5 writes/s | ~10–25 writes/s (5–10 state transitions/Invocation) | ~10–25 txn/s (`BEGIN IMMEDIATE`) | ~50–300 MiB / 90 days (metadata only; blobs in **Object Store**) | **<0.5%** |
| **Credential Proxy egress audit index** (compact summary row; full JSONL in **Object Store** per ADR-0006) | ~0.14–14 rows/s (500–50K req/hr) | ~50–300 rows/s (32 concurrent **Sandboxes** bursting) | **2–4 txn/s** (async batcher flushing every 250–500 ms) | ~150–250 MiB/week typical (~1.5–2.5 GiB/week at sustained 50K req/hr max) | **<0.8%** |
| **Live telemetry (1s–2s sampling)** (~20 host series + ~10 series × 32 **Sandboxes** = ~340 series) | ~170–340 pts/s | ~340 pts/s | **0 txn/s** (in-memory ring buffer: 1,800 samples × 340 × 16 B ≈ **9.8 MiB RAM**) | 0 disk | **0%** |
| **`1m` metric rollups (7d retention)** (~100–500 series × 1,440 min/d × 7d) | ~2–8 rows/s | ~8 rows/s | **0.02–0.1 txn/s** (1 batch every 10–60 s) | **~80–400 MiB** (1.0M–5.0M rows across ≤2 weekly shards) | **<0.03%** |
| **`1h` metric rollups (90d retention)** (~100–500 series × 24 hr/d × 90d) | ~0.03–0.14 rows/s | ~0.14 rows/s | **1 txn/hour** | **~15–80 MiB** (216K–1.08M rows in single `telemetry_1h.db`) | **<0.001%** |

*\*Against SQLite WAL's measured ~2,000–10,000 small `NORMAL` txn/s and ~37,600–386,000 batched rows/s.*

### 4.2 Detailed Workload Breakdown

#### Workload 1: Transactional Orchestration & Durable Burst Queue
- **Requirements (ADR-0002, ADR-0005, ADR-0007):** Atomic deduplication of **Trigger Events**, immutable **Flow Run** snapshot references, durable burst queue supporting priority tiers, per-**Flow** round-robin fairness, aged backfilling (`starvation_threshold`), `concurrency.group` (`cancel_in_progress`) superseding queued runs in place before `max_queue_depth` rejection, consultation depth/budget enforcement, **Action** idempotency, and crash-recovery (`interrupted` state + orphan reaper).
- **Verdict:** **SQLite WAL (`runtime.db`) is uniquely suited.** Complex multi-index dequeue queries (`WHERE status = 'queued' ORDER BY priority, ...`) and atomic compare-and-swap transitions (`BEGIN IMMEDIATE`) are natural, concise, and bug-resistant in SQL. Implementing fair-queueing and `concurrency.group` replacement over a raw KV store (`redb`/`fjall`) would mean hand-building secondary indexes, join loops, and crash-safe multi-index maintenance.

#### Workload 2: High-Write Append & Key-Lookup Workloads
This workload splits cleanly into two distinct durability/coupling classes:
1. **Control-plane keys (idempotency keys for Trigger Events & Consultations, Connector polling cursors, ephemeral Sandbox leases):**
   - **Verdict:** **Keep inside `runtime.db`.** Polling cursor advancement and idempotency-key insertion *must* commit in the exact same ACID transaction as inserting the resulting **Trigger Event** / **Flow Run** / **Consultation**. Moving them to `redb` or `fjall` creates a dual-write split-brain window on crash (duplicate **Flow Runs** or lost **Trigger Events**). Active **Sandbox** lease records total ≤32 rows and belong beside crash-recovery state.
2. **Append-only Credential Proxy egress audit index:**
   - **Verdict:** **Separate time-partitioned SQLite WAL (`audit_YYYY-Www.db`) with an async batching writer.**
   - Per ADR-0006, verbose per-**Invocation** JSONL egress logs already go to the **Object Store** as **Artifacts**; SQLite stores only compact indexed summary rows (`ts_ms`, `invocation_id`, `flow_run_id`, `host`, `method`, `status_code`, `bytes_out`, `action`, `sentinel_alert`) for fast dashboard filtering and security triage.
   - An in-process bounded MPSC channel batches incoming audit events and flushes every `250–500 ms` or `500` rows in one `BEGIN IMMEDIATE ... COMMIT` under `synchronous = NORMAL`. Even at a 300 req/s burst across 32 **Sandboxes**, that is only 2–4 tiny transactions/sec, completely decoupled from `runtime.db`. Expired weekly shards are dropped via `unlink()`.

#### Workload 3: Time-Series Metrics & Retention Rollups
- **Verdict:** **Three-tier zero-TSDB design:**
  1. **Live Tier (1s–2s resolution, 30–60 min window):** Fixed-capacity in-memory ring buffer (~10 MiB RAM) updated lock-free/per-shard by the host **Runtime** sampler (`cgroups v2` / `proc_pid_rusage` + **Credential Proxy** LLM token/byte hooks). Feeds Web Dashboard live streams with zero disk writes.
  2. **Embedded Rollup Tier:**
     - `telemetry_1m_YYYY-Www.db` (weekly SQLite WAL shards, 7-day retention → max 2 active files; expired files dropped via `unlink()`).
     - `telemetry_1h.db` (single SQLite WAL file, 90-day retention → <80 MiB total; hourly rollup job deletes >90d rows cleanly with negligible churn).
     - Single background aggregator computes `min`/`max`/`avg`/`sum`/`p95` (or histogram buckets) in memory and commits once every 10–60 seconds (`synchronous = NORMAL`).
  3. **External Export Tier (opt-in):** Built-in Prometheus `/metrics` scrape endpoint (`metrics-exporter-prometheus`) and optional OTLP push (`opentelemetry-otlp`) so operators needing >90d retention, PromQL alerting, or fleet dashboards plug straight into Prometheus or VictoriaMetrics.

#### Workload 4: Operational Footprint & V2 Multi-Node Migration Trait Seams
- **Operational Footprint:** Standardizing on bundled SQLite (`rusqlite` `bundled` or `sqlx` `sqlite`) adds ~1.5–2 MiB to the **Runtime** binary, compiles in seconds, requires zero external processes, ships identical behavior on Linux VPS, WSL 2, and macOS, and allows operators to inspect/backup state using the standard `sqlite3` CLI or `sqlite3_rsync` / online backup API.
- **V2 Multi-Node Trait Seams:** Keep storage abstractions aligned to **domain operations**, not generic SQL or KV primitives:
  - **`StateStore`** (or cohesive sub-traits `FlowRunStore`, `QueueStore`, `ConnectorCursorStore`, `SandboxLeaseStore`): Implemented by `SqliteStateStore` (`runtime.db`) in V1 and `PostgresStateStore` (using `SELECT ... FOR UPDATE SKIP LOCKED` for multi-node burst scheduling + distributed leases) in V2. Keep V1 SQL standard-compliant (avoid SQLite-only virtual tables/extensions in core schemas).
  - **`AuditStore`**: `append_batch(&[EgressAuditRecord])`, `query(AuditFilter)`. V1 uses `SqlitePartitionedAuditStore` (`audit_YYYY-Www.db`); V2 can swap in PostgreSQL range-partitioned tables, ClickHouse, or Object-Store Parquet.
  - **`MetricsSink` & `MetricsQuery`**: V1 uses `RingBuffer + SqlitePartitionedRollupStore` (+ optional Prometheus/OTLP exporter); V2 delegates historical queries to external Prometheus/VictoriaMetrics.
  - Note: Scaling to V2 multi-node moves state to a **networked** store (PostgreSQL + external TSDB), never to an embedded KV store—further confirming that investing in embedded `redb`/`fjall`/`rocksdb` in V1 would be throwaway work for V2.

---

## 5. Concrete Recommendations & Micro-Benchmark Criteria

### 5.1 Prescriptive V1 Storage Layout

```text
<runtime_dir>/
├── state/
│   └── runtime.db                # SQLite WAL: transactional orchestration, burst queue, cursors, dedup keys, leases
├── telemetry/
│   ├── audit_2026-W48.db         # SQLite WAL: weekly Credential Proxy egress audit index (dropped via unlink)
│   ├── telemetry_1m_2026-W48.db  # SQLite WAL: weekly 1m metric rollups (7d retention, dropped via unlink)
│   └── telemetry_1h.db           # SQLite WAL: 90d 1h metric rollups (<80 MiB)
└── objects/                      # Pluggable Object Store (file:// default in V1; manifests, Artifacts, JSONL egress logs)
```

**Mandatory SQLite Connection Defaults (applied per connection on open):**
```sql
PRAGMA journal_mode = WAL;
PRAGMA foreign_keys = ON;
PRAGMA busy_timeout = 5000;
PRAGMA synchronous = NORMAL;          -- FULL optional for runtime.db if power-loss durability is required
PRAGMA temp_store = MEMORY;
PRAGMA mmap_size = 268435456;         -- 256 MiB cap (verify behavior on WSL 2)
PRAGMA journal_size_limit = 67108864; -- 64 MiB post-checkpoint cap
PRAGMA wal_autocheckpoint = 1000;
```

### 5.2 When Is a Micro-Benchmark Prototype Worth Running?

- **Do NOT benchmark SQLite vs. `redb`/`fjall`/`rocksdb`/`tsink`:** The throughput gap between V1 demand (<300 rows/s peak) and SQLite WAL's capacity (37K–386K batched rows/s) is >100×. A cross-engine benchmark would burn engineering time confirming an already-settled mathematical margin.
- **DO run a focused 1-day SQLite concurrency & FS smoke-test prototype** before locking `rusqlite` vs. `sqlx` in implementation, specifically targeting real V1 risk areas:
  1. **Zero `SQLITE_BUSY` / `SQLITE_BUSY_SNAPSHOT` verification:** Simulate 32 concurrent **Sandbox** lifecycles + 300 egress audit rows/s + 10 concurrent Web Dashboard polling readers for 15 minutes; verify 0 busy errors with `BEGIN IMMEDIATE` + split writer/reader pools.
  2. **WAL checkpoint bound test:** Confirm `-wal` stays bounded under `journal_size_limit` while continuous dashboard read loops run (proving no accidental long-lived read transactions or unfinalized statements).
  3. **Filesystem parity check (Linux ext4/NVMe vs. WSL 2 ext4 vs. macOS APFS):** Measure p99 commit latency for `runtime.db` (`synchronous = FULL` vs. `NORMAL`) and verify `mmap_size` safety on WSL 2 (never store SQLite DBs on WSL 2 Windows-mounted `/mnt/c` DrvFs—require native Linux filesystem).
  4. **Pass/fail bar:** p99 `runtime.db` queue-dequeue + state-transition latency `< 10 ms`, zero `SQLITE_BUSY` errors, `-wal` file size `< 64 MiB` steady-state.

### 5.3 Re-Evaluation Triggers (When to Revisit KV or Embedded/External TSDB)

Re-evaluate this decision *only* if future product requirements cross one of these concrete thresholds:
1. Single-host sustained write load exceeds **5,000+ unbatchable transactions/sec** or **25,000+ raw rows/sec** (consider `fjall` for non-relational KV append indexes, or batch deeper).
2. Embedded metric cardinality exceeds **50,000 active time series** per host or users require sub-minute (>10s resolution) on-disk historical queries with PromQL without an external TSDB.
3. Multi-node **Runtime** clustering begins (V2): migrate `StateStore` to PostgreSQL and `MetricsQuery` to external Prometheus/VictoriaMetrics—not to an embedded KV store.

---

## Primary Sources

- SQLite Write-Ahead Logging & Checkpoint Starvation: https://www.sqlite.org/wal.html
- SQLite PRAGMA Reference (`busy_timeout`, `synchronous`, `wal_autocheckpoint`, `journal_size_limit`, `mmap_size`, `temp_store`, `auto_vacuum`, `incremental_vacuum`): https://www.sqlite.org/pragma.html
- SQLite Transactions (`BEGIN DEFERRED` vs. `BEGIN IMMEDIATE`): https://www.sqlite.org/lang_transaction.html
- SQLite Extended Result Codes (`SQLITE_BUSY_SNAPSHOT`): https://www.sqlite.org/rescode.html#busy_snapshot
- SQLite `ATTACH DATABASE` & Cross-DB WAL Atomicity: https://www.sqlite.org/lang_attach.html
- SQLite Implementation Limits (`SQLITE_MAX_ATTACHED`): https://www.sqlite.org/limits.html
- SQLite `VACUUM`: https://www.sqlite.org/lang_vacuum.html
- SQLite FAQ #19 (Insert Throughput & Batched Transactions): https://www.sqlite.org/faq.html#q19
- SQLite Release History (`3.49`–`3.54.1`): https://www.sqlite.org/changes.html
- `rusqlite` Repository & Releases (`0.43.x`, bundled SQLite `3.54.x`): https://github.com/rusqlite/rusqlite and https://github.com/rusqlite/rusqlite/releases
- `sqlx` Repository & Releases (`transact-rs/sqlx` `0.9.x`): https://github.com/transact-rs/sqlx and https://docs.rs/sqlx/latest/sqlx/sqlite/struct.SqliteConnectOptions.html
- `redb` Repository, Benchmarks, Releases (`4.6.0`), & Docs: https://github.com/cberner/redb, https://github.com/cberner/redb/releases, https://docs.rs/redb/latest/redb/
- `fjall` Repository, Releases (`3.0`/`3.1`), & Documentation: https://github.com/fjall-rs/fjall and https://fjall-rs.github.io/
- `rust-rocksdb` & Facebook RocksDB: https://github.com/rust-rocksdb/rust-rocksdb and https://github.com/facebook/rocksdb/wiki
- `heed` (Meilisearch LMDB Wrapper) & LMDB Docs: https://github.com/meilisearch/heed and https://lmdb.readthedocs.io/en/release/
- `sled` Repository (Beta Status): https://github.com/spacejam/sled
- `tsink` Crate & Repository (`0.10.2`): https://crates.io/crates/tsink and https://github.com/aidlx/tsink
- DuckDB Concurrency, Appender API, & `duckdb-rs`: https://duckdb.org/docs/connect/concurrency.html, https://duckdb.org/docs/data/appender.html, https://github.com/duckdb/duckdb-rs
- GreptimeDB, InfluxDB 3 Core, CnosDB: https://github.com/GreptimeTeam/greptimedb, https://github.com/influxdata/influxdb, https://github.com/cnosdb/cnosdb
- Prometheus/OTLP/VictoriaMetrics Export: https://github.com/metrics-rs/metrics, https://github.com/open-telemetry/opentelemetry-rust, https://docs.victoriametrics.com/
