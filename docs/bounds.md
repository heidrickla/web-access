# Resource bounds

Every piece of state, every file and every config value that a derivation multiplies by, with what bounds it. The inventory was first taken on `8836c0b5` (2026-11-19), and the fixes of that round closed the gaps it found ("Found on 8836c0b5" at the end). The tables give the state after those fixes.

## Deployment model and adversary

web-access is public, so a deployment may face the internet with nothing in front of it. The bounds hold for the product, whatever stands in front of a given install. The adversary is an unauthenticated sender who can make any number of requests from many addresses, IPv4 and IPv6 (a /48 holds 65,536 /64s), at any rate and speed, and who holds no pinned identity provider key. A signed-in user is trusted not to attack, but anything a signed-in user can grow still has a stated bound or a written reason. An administrator and the config file are trusted, but a config value that a derivation multiplies by is checked at start against the range the derivation was made for, and a value outside it refuses to start with the setting named.

The rule: an item an unauthenticated sender can grow has a cap (a named constant, or a config value validated at start) and a test that holds it. Any other item has a cap, or a reason it is already bounded that cites the line that checks the caller first.

## How the inventory was taken

Each command is `git grep -nE '<pattern>' <commit> -- <path>`. The hit counts are given on `8836c0b5` and on the round's final source.

| Pattern | Path | 8836c0b5 | Final | What it finds |
|---|---|---|---|---|
| `^\s*(pub(\([a-z]+\))?\s+)?static\s\|thread_local!\|OnceLock\|LazyLock\|lazy_static` | `src` | 5 | 5 | process-wide state |
| `Mutex<\|RwLock<\|DashMap\|HashMap<\|BTreeMap<\|HashSet<\|VecDeque<\|Semaphore\|mpsc::\|broadcast::\|watch::` | `src` | 70 | 79 | shared and long-lived containers |
| `pub [a-z_]+: (u8\|u16\|u32\|u64\|usize\|i64\|Option<u(32\|64)>\|Vec<)` | `src/config.rs` | 17 | 17 | numbers and lists in the config |
| `pub [a-z_]+: (String\|Option<String>)` | `src/config.rs` | 16 | 16 | strings in the config |
| `tokio::spawn\|spawn_blocking\|thread::spawn` | `src` | 61 | 66 | tasks and blocking threads |
| `\.audit\(` | `src` | 53 | 52 | activity log rows |
| `\b(warn\|error\|info)!\(` | `src` | 70 | 71 | log lines |
| `with_capacity\|to_bytes\(\|DefaultBodyLimit\|Json\(req\)\|body: Bytes` | `src` | 39 | 44 | buffers sized by a request |
| `OpenOptions\|File::create\|fs::write\|fs::copy\|create_dir` | `src` | 48 | 50 | files written |
| `CREATE TABLE` | `src/store.rs` | 12 | 12 | persistent tables, with the migrations' |
| `\.route\(` | `src/web.rs src/admin.rs` | 35 | 35 | entry points, to tell unauthenticated from signed-in |

Each hit was read in place and classed: test-only, a local of one call, or long-lived. The long-lived ones are below, with the gate that keeps a caller out where there is one. The hits added in the round are the new items below (the throttle's table and queue, the refusal writer, the body budget, the log limiters) and their tests.

The gates: `CurrentUser` (`src/web.rs`, `impl FromRequestParts for CurrentUser`, a session row found by the cookie's hash through `session_of`), `AdminUser` and `AdminToken`. Extractors run before the body is read, so a route that takes one of them reads no body from an unauthenticated sender. The unauthenticated routes are `POST /api/login`, `GET /api/sign-in-methods`, `GET /api/saml/start`, `POST /api/saml/acs`, `GET /api/saml/metadata` and the static files; every other route takes `CurrentUser` or an admin extractor. `gate_requests` reads the body of every route that does not take the gate itself before any extractor runs, so that read is unauthenticated whatever the route; it takes the body's room from the body budget first.

## Stated totals

What an unauthenticated sender can make the proxy hold, at most, by kind. The figures are their constants; `the_stated_figures_are_their_constants` (`src/saml.rs`) pins each one.

| Kind | Total | Made of |
|---|---|---|
| Memory, fixed | 106,566,064 bytes (102 MiB) | the three throttles, 3 x `THROTTLE_HELD_MAX_BYTES` (4,841,472) = 14,524,416; the refusal queue, `REFUSALS_HELD_MAX_BYTES` (4,841,472); request bodies, `BODIES_HELD_MAX_BYTES` (38,965,680); the SAML checks running, `CHECKS_AT_ONCE` (2) x (`HEAP_PER_BYTE` (88) x `MAX_RESPONSE_BYTES` (262,144) + `HEAP_BASE_BYTES` (1 MiB)) = 48,234,496 |
| Memory, Argon2 | 268,435,456 bytes (256 MiB) | `HASH_PERMITS` (4) local-account password hashes of 64 MiB, reached by a sign-in naming a local account (the username throttle refuses a sixth failure in five minutes without hashing) |
| Memory, per connection | about 352 KiB, `max_connections` times: 352 MiB at the default 1,024, 1.4 GiB at `MAX_CONNECTIONS` (4,096) | hyper's read buffer, at most 2 x `CONNECTION_BUFFER_BYTES` (64 KiB) = 128 KiB, and its write buffer, 64 KiB; with HTTPS, rustls's deframer (at most 64 KiB, `MAX_HANDSHAKE_SIZE`, during a handshake), its send buffer (`DEFAULT_BUFFER_LIMIT`, 64 KiB) and its received plaintext (16 KiB and one record). Library figures, not measured here |
| Disk, activity log | `REFUSAL_BYTES_PER_DAY` (3,641,088) x `AUDIT_STORED_FACTOR` (2) x `audit_days`: 2.9 GB at the default 400 days, 13.3 GB at `AUDIT_DAYS_MAX` (1,830) | refusal rows within `REFUSAL_BYTES_PER_HOUR` (128 KiB) and a count row a minute (`LOST_ROW_MAX_BYTES`, 280); SQLite measured at 1.03 times the row bytes |
| Disk, service log | 30 x (`LOG_DAY_MAX_BYTES` (32 MiB) + 2 x `LOG_NOTE_MAX_BYTES` (256)) = 1,006,647,616 bytes (960 MiB) | `LOG_DAYS` (30) daily files |
| Time per request | `ACS_DEADLINE` (110 s) for the identity provider's POST, `REQUEST_DEADLINE` (120 s) for the rest; a TLS handshake 10 s; the first head 10 s from the end of the handshake (from accept over HTTP), so 20 s from accept over HTTPS | the POST: `ACS_BODY_DEADLINE` (67 s), its check under a second, and a directory lookup within `CALL_BUDGET` (30 s); a password sign-in's directory call within `CALL_BUDGET` |
| Time per connection | `ANONYMOUS_LEASE` (150 s) from accept, or from the first request without a live sign-in that follows one with it; between requests `HEAD_DEADLINE` (10 s); while a write waits, a `WRITE_WINDOW` (10 s) in which the client takes under `WRITE_FLOOR_BYTES` (16 KiB); a close `TEARDOWN_DEADLINE` (10 s); after the last write, the kernel's queue drained at the floor, at most `SOCKET_SEND_BUFFER_BYTES` at 16 KiB in 10 s | the lease is `TLS_HANDSHAKE` (10 s), `HEAD_DEADLINE`, `REQUEST_DEADLINE` and `WRITE_WINDOW` added up, so one request of any kind finishes inside it |
| Kernel memory per connection | `SOCKET_SEND_BUFFER_BYTES` (256 KiB) of send buffer, `max_connections` times: 256 MiB at the default 1,024, 1 GiB at `MAX_CONNECTIONS` (4,096) | set on each accepted socket instead of autotuning, which reaches 4 MiB on Linux; Linux reserves twice the figure after capping it at `net.core.wmem_max`, and Windows takes at most one `WRITE_CHUNK_BYTES` (16 KiB) write past it. A connection keeps its slot until the kernel's queue for it has drained or been dropped by an abortive close, so the queues of connections let go do not add to it |
| File descriptors | 4 x `max_connections` + `FIXED_DESCRIPTORS` (64): 4,160 at the default 1,024 | each admitted connection, the one outbound connection it may hold (LDAPS for a sign-in in flight, the RDP server while a session sets up), as many established sessions at two sockets each, and the listener, the database and its log, the day's log file. On Linux the soft limit is raised to the hard limit at start, and a limit below this refuses to start, naming `max_connections` |
| Threads | the tokio workers, and at most `CHECKS_AT_ONCE` (2) SAML checks and `HASH_PERMITS` (4) hashes on blocking threads at once | the other blocking work is a signed-in user's or the system's |

## Unauthenticated: state an unauthenticated sender can grow

| Item | Holds | Cap | Counts toward | Test |
|---|---|---|---|---|
| `auth::Throttle`, three in `App` (`throttle` by username, `address_throttle` and `saml_throttle` by client address, an IPv6 client by its /64) | per key, its attempt times (`limit` at most), when it was last reported, its place in the touch queue | `throttle_capacity(limit)` keys: `THROTTLE_HELD_MAX_BYTES` (the refusal queue's 4,841,472) over `THROTTLE_KEY_BYTES` (448) and the times; 9,169 keys at 5, 5,217 at 30, 2,364 at `MAX_FAILED_SIGNINS_PER_ADDRESS` (100), the most config accepts. Full, it forgets the key touched longest ago, counts it and logs the count once a `THROTTLE_WINDOW`; it never refuses a new address. Expired keys leave from the front of the touch queue, amortized O(1), with no scan | memory, time | `a_full_throttle_holds_at_most_its_bytes` (measured 3,902,992 to 4,384,272 bytes), `a_full_table_forgets_the_key_touched_longest_ago_and_counts_it`, `evictions_are_logged_once_a_window_with_their_count`, `keys_whose_window_passed_go_in_time_order_without_a_scan`, `a_take_costs_the_same_at_a_full_table_as_at_an_empty_one`, `a_key_of_any_length_costs_the_same`, `an_address_flood_refuses_no_fresh_address_on_any_throttle`, `the_address_budget_is_held_to_what_the_throttles_are_sized_for` |
| `refusals::RefusalLog` queue | refusal rows on their way to the activity log | `REFUSALS_WAITING` (1,024) rows of at most `REFUSAL_ROW_MAX_BYTES` (4,728), cut to it as each is queued in release builds too; `REFUSALS_HELD_MAX_BYTES` (4,841,472) | memory | `the_refusal_queue_holds_at_most_its_derived_bytes`, `a_row_longer_than_its_limit_is_cut_to_it` |
| `RefusalLog` budget and lost count | the hour's row bytes and the refusals turned away | `REFUSAL_BYTES_PER_HOUR` (128 KiB) of rows an hour; the count is a number, written by the writer within `LOST_ROW_EVERY` (60 s) without waiting for another refusal | memory, disk | `the_hours_budget_admits_its_bytes_and_then_nothing_until_the_hour_ends`, `a_refusal_counted_is_written_without_another_refusal_after_it`, `refused_sign_ins_past_the_hours_budget_are_counted_not_written` |
| `sso::CheckQueue` | permits and places for SAML checks | `CHECKS_AT_ONCE` (2) and `CHECKS_WAITING` (16) | threads, memory | `past_the_queue_a_response_is_turned_away_at_once` |
| SAML check heap | one `accept` | `HEAP_PER_BYTE` (88) per byte decoded and `HEAP_BASE_BYTES` (1 MiB); the value's length is checked as its base64 is collected, so a too-large value is refused having copied at most the base64 of `MAX_RESPONSE_BYTES` (349,528) | memory | `every_refusal_holds_a_bounded_multiple_of_what_it_decoded` (too large: 349,578 bytes for 1,082,000 sent; not base64, not UTF-8, unparsed, not a Response, wrong key, expired, spent), `accept_holds_a_bounded_multiple_of_the_response_on_the_heap` (the accepted fixtures) |
| Signing certificates checked per response | the metadata's pinned certificates | `MAX_SIGNING_CERTS` (4), refused at start past it | time | `metadata_pins_at_most_its_signing_certificates` |
| `bodies::BodyBudget` (`App::bodies`) | the room every body read before its sender is known takes before a byte is read: the acs form (`ACS_BODY_LIMIT`, 1,082,380), a password sign-in (`LOGIN_BODY_LIMIT`, 8 KiB), a route that does not take the gate itself (`GATED_BODY_LIMIT`, 2 MiB), each at its Content-Length or else its limit | `BODIES_HELD_MAX_BYTES` (38,965,680, twice what the SAML checks' queue holds); a request that finds it taken is answered 503 at once, the acs with its page and the flow cookie kept | memory | `bodies_past_their_budget_are_answered_busy_at_once` (18 gated bodies, 4,756 sign-ins), `forms_past_the_body_budget_are_answered_busy_at_once` (36 forms), `the_budget_gives_out_its_bytes_and_no_more_and_takes_them_back`, `a_body_reserves_its_length_or_else_its_limit`, `a_sign_in_form_past_its_limit_is_refused` |
| `read_form` buffer | the acs form, from its room in the budget to the end of its check | one buffer at the room taken, never grown; `acs_read_held` | memory | `the_form_is_read_into_one_buffer_at_the_limit`, `a_waiting_request_holds_no_more_than_the_form_limit` |
| hyper's buffers | each connection's read and write buffers | `CONNECTION_BUFFER_BYTES` (64 KiB); the read buffer grows by doubling, so at most twice it; a head past that is refused 431 | memory | `a_connection_buffers_at_most_its_bytes` |
| rustls's buffers | each HTTPS connection's | the library's constants: deframer at most 64 KiB during a handshake, send buffer 64 KiB, received plaintext 16 KiB | memory | reason: fixed in the vendored rustls; the handshake has `tls_handshake` (10 s) |
| connection permits (`server::accept_loop`) | connections from accept until the end of their request cycle and the kernel's queue for them is empty | `max_connections`, 1 to `MAX_CONNECTIONS` (4,096) at load; each permit given back by the release times in the next four rows | memory, file descriptors, tasks | `connections_over_the_limit_are_closed_on_accept`, `a_setting_out_of_its_range_refuses_to_start_and_is_named` |
| writes waiting on a client (`pace::Paced`, below TLS on every accepted connection, and on the relay's leg to the RDP server) | a response, a close_notify or a relayed message the client is not taking, and everything its connection holds | the client takes `WRITE_FLOOR_BYTES` (16 KiB) in every `WRITE_WINDOW` (10 s) of waiting, counted by the kernel's acknowledged bytes alone, or the write fails and the connection ends with a reset; a close has `TEARDOWN_DEADLINE` (10 s); at most `WRITE_CHUNK_BYTES` (16 KiB) goes to the socket at once | time, memory, file descriptors, tasks | `a_never_reading_client_on_a_large_response_is_cut_over_http` and `_over_https`, `a_never_reading_client_on_a_normal_route_is_cut_over_http` and `_over_https`, `a_relay_whose_browser_stops_reading_is_ended`, `a_relay_whose_server_stops_reading_is_ended`, `a_close_a_client_never_reads_ends_within_a_window`, `a_close_ends_at_its_deadline_even_for_a_reader_above_the_floor`, `a_reader_at_90_percent_of_the_floor_is_cut_within_one_window_over_http` and `_over_https`, `a_reader_at_75_percent_of_the_floor_is_cut_within_one_window`; kept: `a_reader_above_the_floor_keeps_its_connection_over_http` and `_over_https`, `a_reader_at_twice_the_standard_floor_keeps_its_connection`, `a_relay_whose_browser_reads_above_the_floor_is_kept`, `a_relay_whose_server_reads_above_the_floor_is_kept` |
| request heads and the wait between requests | a connection waiting for a head | `HEAD_DEADLINE` (10 s) from when hyper starts reading the head: for the first, the end of the TLS handshake over HTTPS (so `TLS_HANDSHAKE` and `HEAD_DEADLINE`, 20 s, from accept) and accept over HTTP; on a kept-alive connection, when the previous response was written | time, file descriptors, tasks | `a_silent_head_is_cut_at_the_head_deadline_over_http` and `_over_https`, `a_slow_head_is_cut_at_the_head_deadline`, `a_kept_alive_connection_that_sends_nothing_is_cut_at_the_head_deadline` |
| connections without a sign-in (`server::serve`) | an anonymous connection, however it progresses | `ANONYMOUS_LEASE` (150 s) from accept; lifted while the latest request carries a session `CurrentUser` accepts, and started again from the next request that does not | time, file descriptors, tasks | `an_anonymous_connection_is_closed_at_its_lease_however_busy`, `an_anonymous_request_after_a_signed_in_one_restarts_the_lease`; kept: `a_signed_in_connection_outlives_the_lease` |
| kernel send buffers | what the kernel queues for a client | `SOCKET_SEND_BUFFER_BYTES` (256 KiB) set on each accepted socket; after the last write the connection keeps its slot while the client takes the queue at the floor, then closes gracefully, or closes with a reset, which drops the queue | memory | `an_accepted_socket_has_its_send_buffer_set` (the setting read back), `a_never_reading_client_holds_at_most_the_send_buffer_in_the_kernel` (Linux: the bytes queued for the client, read from the kernel's table), `a_hundred_unread_answers_leave_the_kernel_within_the_send_buffer_bound` (the kernel's table once each slot is free); kept: `a_reader_above_the_floor_gets_the_whole_answer_and_a_graceful_close_over_http` and `_over_https` |
| `hash_permits` | Argon2 runs, 64 MiB each, for local accounts | `HASH_PERMITS` (4); waiters bounded by the connection limit | memory, threads | `a_local_sign_in_hashes_within_the_bound_and_outside_the_gate` |
| directory connections from sign-ins | one LDAPS connection per attempt | one per sign-in in flight; each call (connect across every controller, bind, search) within `CALL_BUDGET` (30 s), connect giving each controller left its share of the time left, and each step at most `timeout_secs` (1 to 30); `urls` 1 to `MAX_DIRECTORY_URLS` (8) | time, file descriptors | `silent_controllers_share_one_budget` (three silent controllers at 30 s each: answered at 30 s, where waiting each out would take 90), `a_silent_directory_is_a_terminal_stop_within_its_budget` (eight: 30 s), `the_acs_deadline_holds_its_stages_and_sits_under_the_request_deadline` |
| log lines caused by unauthenticated senders | a connection over the limit, a failed accept, a failed TLS handshake | one line a minute each with the count it stands for (`HandshakeLog`); a failed accept also pauses the loop `ACCEPT_ERROR_PAUSE` (100 ms) | disk, time | `connections_over_the_limit_are_logged_once_a_minute`, `failed_handshakes_are_logged_once_a_minute_with_a_count` |
| flow cookies | started single sign-ons | nothing is stored: the cookie carries the request ID under an HMAC | none | `a_flow_lasts_its_seconds_and_no_longer` |
| spent IDs (`ServiceProvider::spent`) | request and assertion IDs of responses that passed | `MAX_SPENT` (100,000) | memory | reason: a row needs a response the pinned identity provider key signed, which the adversary does not hold; `a_full_spent_table_is_busy_and_spends_nothing` |

## Persistent: the database and files

| Item | Grown by | Cap | Counts toward | Test or reason |
|---|---|---|---|---|
| `audit` table, `signin.refused` rows | unauthenticated: refused password sign-ins and single sign-on refusals, through the refusal writer | `REFUSAL_BYTES_PER_HOUR` (128 KiB) of rows an hour and a count row a minute, `REFUSAL_BYTES_PER_DAY` (3,641,088) a day, kept `audit_days` (1 to `AUDIT_DAYS_MAX`, 1,830) days | disk | `refused_sign_ins_past_the_hours_budget_are_counted_not_written` (2,731 refused: 1,365 rows of 131,040 bytes and 2 count rows), `the_activity_log_stores_a_refusal_in_at_most_twice_its_bytes`, `the_stated_daily_bytes_are_their_constants` |
| `audit` table, everything else | signed-in users, administrators and the system | `audit_days`, pruned hourly in batches of `AUDIT_PRUNE_BATCH` (1,000) | disk | `activity_past_retention_is_removed_and_the_rest_kept`; reason: each row follows an action behind `CurrentUser` or an admin extractor |
| the service log (`logfile::DailyLog`) | every log line, some caused by unauthenticated senders (`domain controller unreachable` and `sign-in could not reach a decision` once per attempt, `request failed`, `audit write failed`) | `LOG_DAY_MAX_BYTES` (32 MiB) a day, counting what an earlier run wrote that day; past it lines are counted, said once in the full file and at the top of the next; `LOG_DAYS` (30) files | disk | `a_days_file_holds_at_most_its_bytes_and_the_rest_are_counted`, `a_new_day_opens_a_new_file_and_only_the_newest_are_kept` |
| `users` | administrators; directory and single sign-on sign-ins that passed the directory (`finish_directory`) | the directory's accounts: a row needs a password or an assertion the directory accepts | disk | reason: no row without the directory's yes |
| `servers`, `server_groups`, `assignments` | administrators (`AdminUser`) | `assignments` at most users x servers by its key | disk | reason: administrators are trusted |
| `credentials` | signed-in users (`save_credential`, `CurrentUser`) | one row per assigned server (key `(user_id, server_id)`), username and domain at most 256 bytes, password 1,024 | disk | reason: `CurrentUser` and the assignment |
| `sessions` | successful sign-ins | purged every `SESSION_CHECK` (30 s) once expired; a sign-in lasts at most the Settings limit (720 hours) | disk | reason: a row needs a sign-in that passed |
| `session_log` | established RDP sessions | one row per `(user_id, server_id)` | disk | reason: its key |
| `meta` | administrators and start | a fixed set of keys | disk | reason: fixed keys |
| backups (`backup-*.db`) | an administrator's import | `KEEP_BACKUPS` (5) | disk | `old_import_backups_are_pruned` |
| `export-*.tmp`, `import-*.tmp` | an administrator's export or import | removed when done; swept at start after an hour | disk | `stale_temporary_files_are_swept_and_fresh_ones_kept` |
| `serving.lock`, `local.key` | start | one empty file; 32 bytes off Windows | disk | reason: written once at start |

## Signed-in, administrator and start-only state

| Item | Holds | Bound, or why it needs none | Gate |
|---|---|---|---|
| `Tickets` | connect tickets, 60 s each | expired ones go at the next issue; the count is a signed-in user's clicks in 60 s | `CurrentUser`, `connect` |
| `LiveSessions` | one entry per WebSocket | under `max_connections` while setting up; established sessions are a signed-in user's open servers | `CurrentUser`, `ws_upgrade` |
| `Notices` | per user, `NOTICES_KEPT` (32) notices | per-user count capped; the text names the files of one clipboard offer, from a signed-in user or their assigned server | `CurrentUser` and an established session |
| clipboard staging (`scan::clip`) | files held for the scan | `max_staged_mb` (1 to `MAX_STAGED_MB`, 1,048,576) across every session, reserved per offer before a byte moves; a stated size sum past u64 is refused, not wrapped (`folders_oversized_files_and_too_much_at_once_are_refused_before_any_byte_moves`) | an established session |
| proxy channels | 64 messages each way per session | per session; a signed-in user's own traffic | an established session |
| `Wakes` flights | one wake per server in flight | at most the server count, 90 s each | `CurrentUser` and the assignment |
| `imports` | uploaded archives | `MAX_PENDING` (2) of at most `IMPORT_LIMIT` (1 GiB), 30 minutes each | `AdminToken`, `upload_import` |
| `revocation` | the last account check, with the names it could not read | replaced each pass; the pass connects and binds within `CALL_BUDGET` and searches each account within `timeout_secs`, every `check_interval_secs` (30 to 86,400) | background task |
| `gate`, `export_lock` | nothing | no data | n/a |
| `vault` master key, `Certificate`, `scan` health, `store` connection | fixed-size state | fixed size | start, administrators, background tasks |
| identity provider metadata | read once at start from the administrator's file | start only; its signing certificates are capped above | start |
| `SYSTEM_STORE`, `heap` counters | test serialisation and the test allocator | test builds only | n/a |
| background tasks | certificate watch, session checks, account checks, activity log retention, scanner checks, the refusal writer | one each for the process | start |

## Config values a derivation uses

Each is checked at load; a value outside its range refuses to start, naming the setting (`a_setting_out_of_its_range_refuses_to_start_and_is_named`).

| Setting | Derivations that use it | Range |
|---|---|---|
| `max_connections` | connections, their buffers, tasks and kernel send buffers; file descriptors, 4 x it + 64, checked against the process's limit at start on Linux (`a_descriptor_limit_below_what_max_connections_needs_refuses_to_start`) | 1 to `MAX_CONNECTIONS` (4,096), default 1,024 |
| `audit_days` | disk for the activity log | 1 to `AUDIT_DAYS_MAX` (1,830), default 400 |
| `[directory] failed_signins_per_address` | the throttles' entry size and capacity | 0 to `MAX_FAILED_SIGNINS_PER_ADDRESS` (100), default 30 |
| `[directory] timeout_secs` | each directory step, within `CALL_BUDGET` | 1 to 30, default 10 |
| `[directory] urls` | each controller's share of `CALL_BUDGET` | 1 to `MAX_DIRECTORY_URLS` (8), ldaps only, each at most `SETTING_MAX_BYTES` (256) |
| `[directory] domain`, `netbios`, `base_dn`, `service_account` | bind names and searches each sign-in sends | at most `SETTING_MAX_BYTES` (256) each |
| `[directory] check_interval_secs` | the account check period | 30 to 86,400, default 600 |
| `[saml] url`, `entity_id`, `sid_attribute` | the refusal size: three refusals name the assertion consumer's address, the entity ID or the attribute, and `REFUSAL_MAX_BYTES` (3,614) counts one setting | `url` at most 238 bytes, so the addresses made from it are at most 256; `entity_id` and `sid_attribute` at most 256 |
| `[saml] clock_skew_secs` | how long spent IDs are held | at most 300 |
| identity provider metadata: signing certificates | each response is checked with each | at most `MAX_SIGNING_CERTS` (4) |
| `[scan] timeout_secs`, `max_staged_mb`, `check_every_mins` | staging held, scan time | 1 to `MAX_SCAN_TIMEOUT_SECS` (3,600); 1 to `MAX_STAGED_MB` (1,048,576); 5 to 1,440 |
| `[[target]]`, `admins`, `listen`, `data_dir`, `[https]`, `[tls]` | start only | n/a |

## Found on 8836c0b5

Each gap, what it was, and what closed it.

1. The throttles had no size cap and ran `retain` over the whole table under a std `Mutex` on every take (100,000 addresses: 2.0 ms a take, 14.8 MB). Now a table of `throttle_capacity(limit)` keys with a touch queue: expiry from the front, eviction of the key touched longest ago when full, counted and logged once a window.
2. Bodies read before authentication were bounded each and not in sum: 1,024 acs forms reserved about 1.1 GB, gated bodies 2 GiB, a sign-in 2 MB each, and hyper buffered 408 KiB a connection. Now one budget, `BODIES_HELD_MAX_BYTES`, taken before a byte is read; the sign-in form is held to 8 KiB; hyper to 64 KiB.
3. The acs directory lookup tried every URL with the full `timeout_secs`: three controllers, two silent, reached 118 s, past `ACS_DEADLINE` (110), whose comment counted one connect at 30 s where the default is 10. Now one `CALL_BUDGET` (30 s) across connect, bind and search, divided among the controllers left, and the comment derives the deadline from it.
4. `accept` copied a too-large value whole before checking its size (2,097,202 bytes held for a 1,082,000-byte value), and no heap test covered a refusal path. Now the length is checked as the base64 is collected, and every refusal path is measured.
5. Refused sign-ins wrote activity log rows synchronously with no budget in bytes, and `audit_days` had no upper limit. Now one writer within `REFUSAL_BYTES_PER_HOUR`, and `audit_days` at most 1,830.
6. The service log grew without a daily limit, and one line was written per connection over the limit. Now `LOG_DAY_MAX_BYTES` a day, and those lines once a minute.
7. Config strings that reach refusal rows were not limited, and the row size check was a `debug_assert`. Now the settings are limited at load, `REFUSAL_MAX_BYTES` counts one, and a row is cut to `REFUSAL_ROW_MAX_BYTES` in every build.
8. Config values the derivations multiply by were not checked against the derivations' ranges. Now each is, at load.
9. Tests read the activity log without waiting for the refusal writer, and the overflow count's row could wait for the next refusal. Now `refusals::written` waits for the writer to drain, every test that reads a refusal row uses it, the count is written by the writer on its own, and CI runs the sign-in modules in one process.
