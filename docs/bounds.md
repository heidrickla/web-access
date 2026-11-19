# Resource bounds

Every piece of state, every file and every config value a derivation multiplies by, with what bounds it. Taken on `8836c0b5` (2026-11-19), before the fixes of that round; each row says what it found there.

## Deployment model and adversary

web-access is public, so a deployment may face the internet with nothing in front of it. The bounds hold for the product, whatever stands in front of a given install. The adversary is an unauthenticated sender who can make any number of requests from many addresses, IPv4 and IPv6 (a /48 is 65,536 /64s), at any rate and speed, and who holds no pinned identity provider key. A signed-in user is trusted not to attack, but what a signed-in user can grow still has a stated bound or a written reason. An administrator and the config file are trusted, but a config value that a derivation multiplies by is checked at start against the range the derivation was made for.

The rule: an item an unauthenticated sender can grow has a cap (a named constant, or a config value validated at start) and a test that holds it. Any other item has a cap, or a reason it is already bounded that cites the line that checks the caller first.

## How the inventory was taken

Commands, run on `8836c0b5` with `git grep -nE '<pattern>' 8836c0b5 -- <path>`, and the hits each gave:

| Pattern | Path | Hits | What it finds |
|---|---|---|---|
| `^\s*(pub(\([a-z]+\))?\s+)?static\s\|thread_local!\|OnceLock\|LazyLock\|lazy_static` | `src` | 5 | process-wide state |
| `Mutex<\|RwLock<\|DashMap\|HashMap<\|BTreeMap<\|HashSet<\|VecDeque<\|Semaphore\|mpsc::\|broadcast::\|watch::` | `src` | 70 | shared and long-lived containers |
| `pub [a-z_]+: (u8\|u16\|u32\|u64\|usize\|i64\|Option<u(32\|64)>\|Vec<)` | `src/config.rs` | 17 | numbers and lists in the config |
| `pub [a-z_]+: (String\|Option<String>)` | `src/config.rs` | 16 | strings in the config |
| `tokio::spawn\|spawn_blocking\|thread::spawn` | `src` | 61 | tasks and blocking threads |
| `\.audit\(` | `src` | 53 | activity log rows |
| `\b(warn\|error\|info)!\(` | `src` | 70 | log lines |
| `with_capacity\|to_bytes\(\|DefaultBodyLimit\|Json\(req\)\|body: Bytes` | `src` | 39 | buffers sized by a request |
| `OpenOptions\|File::create\|fs::write\|fs::copy\|create_dir` | `src` | 48 | files written |
| `CREATE TABLE` | `src/store.rs` | 12 | persistent tables, with the migrations' |
| `\.route\(` | `src/web.rs src/admin.rs` | 35 | entry points, to tell unauthenticated from signed-in |

Each hit was read in place and classed: test-only, a local of one call, or long-lived. Long-lived ones are below, with the gate that keeps a caller out where there is one. The gates: `CurrentUser` (`src/web.rs:255`, a session row by the cookie's hash through `session_of`, `src/web.rs:272`), `AdminUser` (`src/web.rs:287`) and `AdminToken` (`src/web.rs:301`). Extractors run before the body is read, so a route that takes one of them reads no body from an unauthenticated sender. The unauthenticated routes are `POST /api/login`, `GET /api/sign-in-methods`, `GET /api/saml/start`, `POST /api/saml/acs`, `GET /api/saml/metadata` and the static files; every other route takes `CurrentUser` or an admin extractor. `gate_requests` (`src/web.rs:432`) reads the body of every route that does not take the gate itself before any extractor runs, so that read is unauthenticated whatever the route.

## Totals

Filled in by the fixes below; see "Stated totals" once they land.

## Unauthenticated: state an unauthenticated sender can grow

| Item | Holds | Cap at 8836c0b5 | Counts toward | Test |
|---|---|---|---|---|
| `auth::Throttle` `failures` and `reported` (`src/auth.rs:121`, `:125`), three of them in `App` (`throttle`, `address_throttle`, `saml_throttle`, `src/app.rs:60-64`) | per key, a `Vec<Instant>` and a report time; keys are client addresses, or usernames of local accounts | none: one entry per address, and every take runs `retain` over the whole table under a std `Mutex` (100k addresses: 2.0 ms a take, 14.8 MB) | memory, time | none |
| `sso::RefusalLog` queue (`src/sso.rs:215`) | refusal rows waiting for the activity log | `REFUSALS_WAITING` (1,024) rows; the row size check is a `debug_assert` (`src/sso.rs:239`), and `REFUSAL_MAX_BYTES` counts 256 bytes of own words while three refusals name `acs_url`, `entity_id` and `sid_attribute`, which config does not limit | memory | `the_refusal_queue_holds_at_most_its_derived_bytes` |
| `RefusalLog` lost count (`src/sso.rs:217`) | refusals a full queue turned away | fixed size; its row can wait for the next refusal when the writer drains between a failed `try_send` and `lost.count += 1` (`src/sso.rs:248-261`) | memory, disk | `a_refusal_past_a_full_refusal_queue_is_answered_and_counted` |
| `sso::CheckQueue` (`src/sso.rs:107`) | permits and places for SAML checks | `CHECKS_AT_ONCE` (2) and `CHECKS_WAITING` (16) | threads, memory | `past_the_queue_a_response_is_turned_away_at_once` |
| SAML check heap | one `accept` | `HEAP_PER_BYTE` (88) per byte plus `HEAP_BASE_BYTES`; but a too-large value is copied whole before its size check (`src/saml.rs:719-726`): 1,082,000 bytes are refused holding 2,097,202 | memory | `accept_holds_a_bounded_multiple_of_the_response_on_the_heap`, which covers accepted fixtures and no refusal path but parse errors |
| `read_form` buffer (`src/sso.rs:449`) | the acs form | `ACS_BODY_LIMIT` (1,082,380) each, reserved from the Content-Length before a byte arrives; nothing bounds the sum: 1,024 connections reserve about 1.1 GB | memory | `the_form_is_read_into_one_buffer_at_the_limit` (one request) |
| `gate_requests` body (`src/web.rs:439`) | the body of every route that does not take the gate itself, read before any extractor checks the caller | `GATED_BODY_LIMIT` (2 MiB) each; nothing bounds the sum: `max_connections` of them, 2 GiB at 1,024 | memory | none |
| `/api/login` JSON body (`src/web.rs:688`) | username and password | axum's default 2 MB each | memory | none |
| hyper's read and write buffers | per connection | hyper's default `max_buf_size`, 408 KiB each way | memory | none |
| connection permits (`src/server.rs:166`) | connections from accept to the end of their request cycle | `max_connections`, default 1,024, with no upper limit in config | memory, file descriptors, tasks | `connections_over_the_limit_are_closed_on_accept` |
| `hash_permits` (`src/app.rs:51`) | Argon2 runs, 64 MiB each, for local accounts | `HASH_PERMITS` (4); waiters bounded by the connection limit | memory, threads | `a_local_sign_in_hashes_within_the_bound_and_outside_the_gate` |
| directory connections from sign-ins (`src/directory.rs:437`) | one LDAPS connection per attempt | one per connection in flight; `connect` tries every URL with the full `timeout_secs`, so the acs lookup alone can take `urls × timeout_secs` plus two steps: three DCs, two silent, reach 118 s, past `ACS_DEADLINE` (110), whose comment says one connect at 30 s where the default is 10 | time | `a_directory_lookup_slower_than_the_acs_deadline_is_a_terminal_stop` (one URL) |
| `HandshakeLog` (`src/https.rs:169`) | failed TLS handshakes, one line a minute | fixed size | disk | `failed_handshakes_are_logged_once_a_minute_with_a_count` |
| flow cookies | started single sign-ons | nothing is stored: the cookie carries the request ID under an HMAC | none | `a_flow_lasts_its_seconds_and_no_longer` |

## Persistent: the database and files

| Item | Grown by | Cap at 8836c0b5 | Counts toward | Test |
|---|---|---|---|---|
| `audit` table, `signin.refused` rows from `POST /api/login` (`src/web.rs:656`, `:731`) | unauthenticated: every refused sign-in, the throttled ones included, writes a row synchronously | none in rows a second; `audit_days` (400 by default, no upper limit) days of them | disk | none |
| `audit` table, `signin.refused` rows from the acs | unauthenticated, per address within `failed_signins_per_address` in five minutes; a /48 has 65,536 addresses | none in rows a second beyond what the checks admit | disk | none |
| `audit` table, everything else | signed-in users and administrators, and the system | `audit_days`, pruned hourly in batches of `AUDIT_PRUNE_BATCH` (1,000) | disk | `activity_past_retention_is_removed_and_the_rest_kept` |
| the service log (`src/logfile.rs`), on Windows | every log line, several of them caused by unauthenticated senders: `connection limit reached; closing` (`src/server.rs:186`) once per refused connection, `domain controller unreachable` (`src/directory.rs:453`) and `sign-in could not reach a decision` (`src/web.rs:932`) once per attempt, `request failed` (`src/web.rs:167`), `audit write failed` (`src/store.rs:1366`) | one file a day, `LOG_DAYS` (30) kept, nothing per day | disk | `a_new_day_opens_a_new_file_and_only_the_newest_are_kept` |
| `users` | administrators; directory and single sign-on sign-ins that passed the directory (`finish_directory`, `src/web.rs:939`) | the directory's accounts: a row needs a password or assertion the directory accepts | disk | none |
| `servers`, `server_groups`, `assignments` | administrators (`AdminUser`) | written reason: administrators are trusted; `assignments` at most users × servers by its key | disk | none |
| `credentials` | signed-in users (`save_credential`, `CurrentUser` at `src/web.rs:1270`) | one row per assigned server (key `(user_id, server_id)`), username and domain at most 256 bytes, password 1,024 (`src/web.rs:1283-1287`) | disk | none |
| `sessions` | successful sign-ins | purged every `SESSION_CHECK` (30 s) once expired; a sign-in lasts at most the Settings limit (720 hours) | disk | none |
| `session_log` | established RDP sessions | one row per `(user_id, server_id)` | disk | none |
| `meta` | administrators and start | a fixed set of keys | disk | none |
| backups (`backup-*.db`) | an administrator's import | `KEEP_BACKUPS` (5) | disk | `old_import_backups_are_pruned` |
| `export-*.tmp`, `import-*.tmp` | an administrator's export or import | removed when done; swept at start after an hour | disk | `stale_temporary_files_are_swept_and_fresh_ones_kept` |
| `serving.lock`, `local.key` | start | one empty file; 32 bytes off Windows | disk | none |

## Signed-in, administrator and start-only state

| Item | Holds | Bound, or why it needs none | Gate |
|---|---|---|---|
| `Tickets` (`src/auth.rs:73`) | connect tickets, 60 s each | expired ones go at the next issue; the count is a signed-in user's clicks in 60 s; a signed-in user is trusted | `CurrentUser`, `connect` (`src/web.rs:1210`) |
| `LiveSessions` (`src/live.rs:38`) | one entry per WebSocket | under `max_connections` while setting up; established sessions are a signed-in user's open servers | `CurrentUser`, `ws_upgrade` (`src/web.rs:1340`) |
| `Notices` (`src/scan/mod.rs:132`) | per user, `NOTICES_KEPT` (32) notices | per-user count capped; the text names the files of one clipboard offer, a signed-in user's or their assigned server's | `CurrentUser` and an established session |
| clipboard staging (`src/scan/clip.rs`) | files held for the scan | `max_staged_mb` across every session, reserved per offer before a byte moves; config has no upper limit, and `max_staged_mb * 1024 * 1024` overflows past 2^44 MB | an established session |
| proxy channels (`src/proxy.rs:354-356`) | 64 messages each way per session | per session; a signed-in user's own traffic | an established session |
| `Wakes` flights (`src/wake.rs:232`) | one wake per server in flight | at most the server count, 90 s each | `CurrentUser` and the assignment |
| `imports` (`src/app.rs:43`) | uploaded archives | `MAX_PENDING` (2) of at most `IMPORT_LIMIT` (1 GiB), 30 minutes each | `AdminToken`, `upload_import` (`src/admin.rs:1088`) |
| `revocation` (`src/app.rs:68`) | the last account check, with the names it could not read | replaced each pass; names of accounts with sessions | background task |
| `gate`, `export_lock` | nothing | no data | n/a |
| `vault` master key (`src/vault.rs:140`), `Certificate` (`src/https.rs:24-27`), `scan` health (`src/scan/mod.rs:25`), `store` connection (`src/store.rs:307`) | fixed-size state | fixed size | start, administrators, background tasks |
| `SYSTEM_STORE` (`src/directory.rs:815`), `heap` counters (`src/heap.rs`) | test serialisation and the test allocator | test builds only | n/a |
| background tasks (`src/server.rs:94-110`) | certificate watch, session checks, account checks, activity log retention, scanner checks | one each for the process | start |

## Config values a derivation uses

| Setting | Derivations that use it | Range at 8836c0b5 |
|---|---|---|
| `max_connections` | connections, their buffers and tasks; how many acs and gated bodies can be read at once | default 1,024, no limit |
| `audit_days` | disk for the activity log | at least 1, no upper limit |
| `[directory] failed_signins_per_address` | the throttles' entry size, the refusal queue's 34 addresses | any, 0 for none |
| `[directory] timeout_secs` | `ACS_DEADLINE`'s directory stage, the sign-in time | any; 0 treated as 1 |
| `[directory] urls` | the acs lookup time (each tried for `timeout_secs`) | at least one, ldaps only, no upper limit, no length limit |
| `[directory] check_interval_secs` | the account check period | any; 30 at least in use (`src/server.rs:336`) |
| `[saml] url`, `entity_id`, `sid_attribute` | the refusal row size: three refusals name `acs_url`, `entity_id` or `sid_attribute` | no length limit |
| `[saml] clock_skew_secs` | how long spent IDs are held | at most 300 |
| identity provider metadata: signing certificates | each signature is tried with each, so the check time | no limit on the count |
| `[scan] timeout_secs`, `max_staged_mb`, `check_every_mins` | staging held, scan time | at least 1; `check_every_mins` 5 to 1,440 |
| `[[target]]`, `admins`, `listen`, `data_dir`, `[https]`, `[tls]` | start only | n/a |

## Gaps found

1. The throttles have no size cap and scan their whole table on every take.
2. Request bodies read before authentication (acs, gated routes, login) are bounded each, not in sum.
3. The acs directory lookup's time grows with the URL count and `timeout_secs`.
4. `accept` copies a too-large value before refusing it, and no heap test covers a refusal path.
5. Refused sign-ins write activity log rows with no budget in rows or bytes a second; `audit_days` has no upper limit.
6. The service log grows without a daily limit, and unauthenticated senders cause lines in it.
7. Config strings that reach refusal rows are not limited, and the row check is debug-only.
8. Config values the derivations multiply by (`max_connections`, `audit_days`, `failed_signins_per_address`, `timeout_secs`, `urls`, `max_staged_mb`, the metadata's certificates) are not checked against the derivations' ranges.
9. Tests read the activity log without waiting for the refusal writer.
