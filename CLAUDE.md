# CLAUDE.md

This file provides guidance to Claude Code (claude.ai/code) when working with code in this repository.

## Overview

An FTP server (`src/server/`) and client (`src/client/`) written in C with the POSIX socket API. The default build uses no external libraries; `make TLS=1` adds TLS to both with OpenSSL, the only optional dependency. `web/viewer.py` is a small read-only web view of session sandboxes, written with the Python standard library only (no pip dependencies). Both link the helpers in `src/common/`. `make` writes objects to `build/` and the `srv` and `cli` binaries to the repository root, where the tests and `logfile` path expect them.

## Commands

```sh
make                # build srv and cli
make test           # build, then run the full end-to-end test suite
make TLS=1          # build with TLS (OpenSSL; openssl@3 from Homebrew on macOS); also: make test TLS=1
make clean

# Run a single test (srv and cli must already be built)
python3 -m unittest discover -s tests -k test_name -v

# Build with the same flags as CI
make clean && make CFLAGS="-O1 -g -Wall -Wextra -Werror -std=gnu11 -fsanitize=address,undefined"

# Docker demo (demo / demo123, port 2121, passive ports 30000-30019)
docker compose up --build

# Build the client binary, with OpenSSL linked statically, for an npm platform package
# (darwin, linux-x64, linux-arm64); darwin downloads OpenSSL into npm/.cache
npm/build-client.sh darwin

# Deploy the committed HEAD to the OCI instance (ports and DNS live in lmmh202/infra)
deploy/deploy.sh
```

CI runs on Ubuntu and macOS, each with and without `TLS=1`. Both builds write the same `srv` and `cli`; the Makefile keeps their objects apart (`build/`, `build/tls/`) and relinks when the mode changes. Ubuntu's gcc reports `warn_unused_result` as an error where macOS clang does not, so also build in a Linux container (`ubuntu:latest`) before pushing.

## Architecture

### Server

- The server `fork`s per connection, and each child handles one session. Per-session state lives in the single `g_session` (`struct session` in `src/server/session.h`); because each session is its own process, there is no locking.
- The parent (`main.c`) tracks live sessions in a slot table and refuses connections over the limits with `421`. `reserve_slot` is the only limit check: `MYFTP_MAX_CLIENTS` in total, `MYFTP_MAX_PER_IP` per network (an IPv4 address or an IPv6 /64), only `MYFTP_BUSY_PER_IP` per network once half of the slots are taken, and half of all slots per IPv6 /48. Touch that table only from the main loop: the handler for `SIGCHLD`, `SIGTERM` and `SIGINT` only sets a flag and writes to a pipe that the loop polls together with the listening sockets, and the loop then calls `waitpid`. Never log or use stdio in a signal handler. Signals are blocked only around `fork`, until the child has dropped the parent's handlers.
- `SIGTERM` and `SIGINT` stop the server: the parent kills the live sessions, deletes every sandbox (no parent would be left to expire them) and logs `Server is terminated`.
- `confine.c` limits what a session can reach once it is taken over. `run_session` calls `confine_session` after `create_sandbox` and before any client byte: no new processes, no access to its memory from other sessions, and on Linux a Landlock ruleset that allows the session's sandbox (or `MYFTP_ROOT` without sandboxes) read-write, and the template, `passwd`, `access.txt`, `motd`, `/etc/passwd`, `/etc/group`, `nsswitch.conf` and the time zone files read-only. A session that needs another file must have it opened or loaded by the parent before `fork`, or added to `readable` in `enter_landlock`. Sockets are not restricted.
- `MYFTP_CONFINE` is `auto` (default: log one line without Landlock and continue) or `require` (refuse to start); anything else refuses to start. Landlock ABI 1 counts as unavailable because it refuses renames between directories. If confining one session fails, it gets `421` in either mode.
- Fork sessions with `fork_session`, which gives them a higher OOM score than the parent. The parent is not dumpable either, so its `/proc` files belong to root. The log is one `O_APPEND` descriptor opened by the parent (`open_log`) and inherited; write each line with a single `write`. Each slot's keep byte is a mapping of its own, and a session unmaps all but its own.
- `read_command` enforces the login deadline, `MYFTP_LOGIN_TIMEOUT` seconds from connect to login however much the client sends; only the time spent checking a password is added to it, and until login a blocked reply also fails after that time. Anything else that runs before login must count against `g_session.login_deadline`. Sessions close after `MYFTP_IDLE_TIMEOUT` without a command, and data sockets fail after `MYFTP_DATA_TIMEOUT` without progress.
- The parent listens on two sockets, IPv4 and IPv6 with `IPV6_V6ONLY`, so IPv4 clients never appear as `::ffff:a.b.c.d`. Addresses are `sockaddr_storage` handled with `src/common/addr.c` (shared with the client): compare them with `same_host` or `same_prefix`, never as text. `g_session.client_ip` is only for the log.
- In a session, read, write and close the control and data sockets only with `net_read`, `net_read_within`, `net_write_full` and `net_close` (`src/common/net.c`); `write_full` is for files. End a transfer with `finish_data_conn` only if it is complete, otherwise with `close_data_conn`.
- TLS is explicit FTPS (RFC 4217). `tls.c` (`src/common/`) is the only file that uses OpenSSL, under `#ifdef MYFTP_TLS` with stubs for the default build; `net_start_tls` attaches a finished handshake to a descriptor and the `net_*` functions then use it. TLS sockets are non-blocking and `tls.c` waits as `SO_RCVTIMEO` and `SO_SNDTIMEO` say, so never use a raw `read` or `poll` on them: decrypted bytes may wait where `poll` cannot see them (`net_pending`).
- `secure.c` holds the settings, `AUTH`, `PBSZ`, `PROT` and the data handshake. The parent loads the certificate and key (`init_tls`) and, before accepting, loads them again when either file has changed (`reload_tls`), keeping the old pair if that fails. Sessions inherit them and must never open these files or the OpenSSL configuration, which Landlock denies. Every handshake is limited to 10 seconds and to the login deadline.
- A TLS stream ends only with `close_notify`: `net_read` returns -1 without one, so a cut upload gets `550`, and `finish_data_conn` sends it only after a complete download or listing, or in answer to the client's own after an upload, even one refused with `552`. TLS session tickets work only within one session (a random session ID context), and data connections send none, because a client that never reads them would reset the connection.
- Commands flow from `process_client_session` (`session.c`, line-based reads) through `run_line`, which checks, splits (`split_cmd`) and logs one line, to `handle_auth_cmd` (`auth.c`) before login or `dispatch_ftp_cmd` (`session.c`) after login, then to the `exec_*` functions in the per-area modules.
- `passwd` lines are `name:$pbkdf2-sha256$<iterations>$<32 hex salt>$<64 hex hash>:...`; `srv hashpw` (`pwhash.c`) prints the hash field, and `check_passwd_file` (`auth.c`) refuses to start on any other entry, naming the line but never its text. `sha256.c` holds SHA-256, HMAC and PBKDF2 and is checked against published vectors by `tests/hash_vectors.c`.
- `accounts.c` holds registration and `SITE WHO`, on only with `MYFTP_ACCOUNTS` (which needs a certificate). Only the parent opens that file, and it wipes the contents from memory because sessions inherit it; never add the file to `readable`. A session asks over a `SOCK_DGRAM` socket pair made before `fork` (`ask_parent`), and the parent answers one request per loop with `answer_session`, trusting nothing in it and never blocking. Sessions compute the hashes, so the parent never does. Every session closes the parent's ends of all pairs. A reply must stay under 2048 bytes (the macOS limit), so `SITE WHO` is paged.
- Lookups and registrations count against `MYFTP_ATTEMPTS_PER_IP` per network, and a login takes back only the attempt for the account it logged in to, or a wrong guess could be undone by logging in as `demo`. Names in `passwd` never reach the parent and are not counted.
- `USER` always gets `331` and never resets `auth_fail_count`; `user_match` spends the highest iteration count in `passwd` for every user, known or not. Keep both, so that replies and timing do not reveal which users exist. The exception, with accounts on, is a clear connection, where every name outside `passwd` gets the same `530`.
- `passwd`, `access.txt`, and `motd` are read from the directory the server is started in. `access.txt` takes dotted IPv4 patterns with `*`, addresses and CIDR blocks of both families; `*.*.*.*` admits IPv4 only, so the shipped file also has `::/0`. `MYFTP_ROOT` (or the start directory if unset) becomes the session root at login. With `MYFTP_SANDBOX` set, `sandbox.c` instead copies `MYFTP_ROOT` into a per-session directory that becomes the root, and enforces `MYFTP_QUOTA` and an entry limit on `STOR`/`APPE`/`MKD`. The parent owns the end of every sandbox: it picks the path before `fork` (`new_sandbox_path`), the child creates the empty directory before reading any client input (`create_sandbox`), fills it at login and then sets its shared "keep" byte (`enter_sandbox`). Once the child is reaped, however it ended, `end_sandbox` leaves a `<sandbox>.ended` marker holding the deletion time, or deletes the sandbox if the byte is unset or the grace period is 0. `sweep_sandboxes` (run before each `poll` in the main loop) deletes ended sandboxes after `MYFTP_SANDBOX_GRACE` seconds or beyond `MYFTP_SANDBOX_MAX_ENDED`. `logfile` is written next to the `srv` binary unless `MYFTP_LOG` names another path.

### Web view

- With `MYFTP_SANDBOX` and `MYFTP_WEB_URL` set, the server names each sandbox `session-<128-bit hex token>` and sends `230-Watch your files live: <url>/s/<token>` before `230`. The token is the only access control, so it must never reach a log: that line is written with `net_write_full`, not `send_reply`, and the viewer logs routes without paths.
- `web/viewer.py` serves `/s/<token>`, `/s/<token>/files` (JSON listing) and `/s/<token>/raw/<path>`. The listing carries each file's ready-made URL, because a browser cannot encode a name that is not valid UTF-8. Keep uploaded content inert: previews are `text/plain` rendered with `textContent`, downloads are attachments, and every path component is checked with `lstat` so `..` and symbolic links are refused.
- With accounts on, the parent also writes who is logged in for the viewer: `session-online` in the sandbox directory, one `<login time> <name>` line per session, and the session's own line in `<sandbox>.user`, deleted with the sandbox (`share_online` and `share_user` in `sandbox.c`, called from `accounts.c`). Files are replaced with `rename`, never edited, and must not hold an address or a token. Without accounts there are no such files and the viewer shows nothing about it.
- The front page is public, so the viewer puts only the number of sessions into it (`<!--online-->` in `index.html`). Names go only into `/s/<token>/files`, and the list of others only while that session is live.
- In production `myftp` is alone on the IPv6-enabled `ftp` network, so it sees the real addresses of IPv6 clients; the per-network limits and the passive peer check depend on that. Both containers share the `sessions` tmpfs volume (the viewer mounts it read-only) and run as UID 10001.

### Client

- `dispatch_user_cmd` (`commands.c`) routes user commands to the `handle_*` functions. Shared declarations and state are in `src/client/control.h`.
- Input is read with `getline` and split by `tokenize_line` (double quotes and backslash escapes; an unclosed quote or too many words sends nothing). Build every command that carries an argument with `format_ftp_line`, which refuses empty arguments, line breaks and overlong lines.
- `cli [-u user[:password]] <host> [port]` takes a name or an address of either family and tries every address in turn (`connect_to`), 5 seconds each and 10 for the last. SIGINT gets its handler only once connected; before that it kills the client. While waiting at the prompt, it sends `NOOP` every `MYFTP_KEEPALIVE` seconds (default 60) for up to `MYFTP_KEEPALIVE_MAX` seconds (default 30 minutes) so the server's idle timeout does not end the session.
- `control.c` sets `g_conn_lost` when the control connection ends or any reply is `421`, and `read_reply_code` then returns -1. Handlers only return on -1, without a message or a hint: the main loop reports the loss once and exits with 1. `wait_for_input` polls the control connection too, so the user learns of it at the prompt (`read_unasked_reply`).
- `-m` (`accounts.c`) shows a menu to log in, sign up or use the account from `-u` as the demo. It implies `-t`, because a new password must never be sent in clear. It asks for everything before connecting, as the server allows only a minute to log in, and a refusal closes the connection and shows the menu again. After login it runs `SITE WHO`, which `who` also sends; without `-m` nothing extra is sent after login.
- Read passwords with `read_password`, which hides them on a terminal and turns echo back on if a signal ends the client. It also disables the keys that stop a program (Ctrl-Z), because after `fg` the shell may have turned echo on.
- `-t` makes TLS mandatory and `-C <cafile>` adds trusted certificates and implies `-t`; both are refused in a build without TLS. `secure.c` sends `AUTH TLS` right after the greeting, then `PBSZ` and `PROT P`, all before `USER`. Any failure must end the client before a name or password is sent, and nothing may ever fall back to plain text, including the retry in passive mode. Without `-t` the client prints one "Not encrypted" line, the same in both builds.
- `tls_connect` always verifies the certificate against the host as typed (a name or an address). Data connections offer a copy of the control connection's session, which servers such as vsftpd require. `tls_load_client` looks for the system's certificates in several places, because a static binary was built elsewhere, and ignores `openssl.cnf`.
- Use the `net_*` functions for both channels. `net_set_interrupt` lets Ctrl-C end TLS waits; the server never calls it. After an upload `net_finish` reads until the server ends its side, because closing with unread bytes (session tickets) would reset the connection. `accept_data_conn` checks `net_pending` before `poll`.
- It is published to npm as `@lmmh202/ftp` (`npm/`): a JS wrapper that runs the prebuilt binary from the matching optional platform package and, with no arguments, connects to the public server with `-m` on a terminal and otherwise logs in to the demo with `-t`, so the server must support TLS and accounts before a release is tagged. OpenSSL fixes reach npm users only through a new release: raise `openssl_version` and its hash in `npm/build-client.sh` (macOS) and the Alpine image (Linux). Each platform package ships `OPENSSL-LICENSE.txt`, and the Linux ones `MUSL-LICENSE.txt`, which must match the musl release in the Alpine image. `.github/workflows/release.yml` builds and publishes on `v*` tags; versions in `npm/*/package.json` stay `0.0.0` in git and are set from the tag.
- Passive mode is the default. The family of the control connection decides the commands: `PASV`/`PORT` on IPv4, `EPSV`/`EPRT` on IPv6. Passive data connections (`setup_data_passive`) go to the peer address of the control connection rather than the IP in the `PASV` reply (for NAT and Docker), leave from its local address, and are given up after 10 seconds.
- `run_data_ftp_cmd` (`transfer.c`) runs a transfer. In active mode it listens, sends the transfer command and only then accepts (`accept_data_conn`), watching the listener and the control socket for up to 10 seconds. If no data moved, it switches the session to passive mode and retries once. Both modes meet after the `1xx` reply with a connected data socket, where `secure_data_conn` does the TLS handshake, with the client on the client's side in active mode too.

### Tests

`tests/test_web.py` covers the viewer alone and together with the server. `tests/test_ftp.py` starts the real `srv` and verifies it over TCP. `FtpTestCase` creates a temporary directory with the config files (its `passwd` uses few iterations, so logins stay fast under sanitizers) and data root for each test and starts the server on a free port, so new tests should inherit from it. Start a server that must refuse to run with `run_refused`, which retries when another socket takes its port. `FtpTestCase` raises the connection limits by default because every test client comes from `127.0.0.1` or `::1`; set `extra_env` (or restart the server as `LimitTests` does) to test other settings. `tests/path_probe.c` calls the `path.c` helpers directly, because no client can time a change between resolving a path and using it, and `tests/addr_check.c` checks the address helpers with addresses that cannot be reached over loopback; `tests/slot_check.c` includes `main.c` to do the same for `reserve_slot`. IPv6 tests are skipped only if `::1` is unavailable. `tests/confine_probe.c` confines itself with `confine.c` and tries forbidden operations, and `tests/block_landlock.c` runs a command as if the kernel had no Landlock. Set `MYFTP_TEST_LANDLOCK=1` to make the suite fail if Landlock is not active. `tests/test_accounts.py` covers registration, `SITE WHO` and their limits over TLS, the client's menu (also on a pseudo-terminal), the npm wrapper and what the web view shows about who is online, and `tests/account_check.c` includes `accounts.c` to check the limits for networks that cannot be reached over loopback. `tests/test_tls.py` creates its certificates with the `openssl` command and is skipped if `srv` has no TLS; with `MYFTP_TEST_TLS=1` (set in CI's TLS jobs) it fails instead.

## Protocol behavior rules

- Unimplemented commands must get a `502` reply. Without a reply, clients hang.
- The argument is everything after one space, byte for byte; never split or trim it, except with `trim_arg` for arguments that are not names (`TYPE`, `REST`, `EPSV`, `EPRT`). The verb is uppercased first, and `log_cmd_line` masks the password by that verb.
- A line over `MAX_CMD_LINE` gets one `500` and a line with NUL or a stray CR gets `501`; no part of either is run.
- Send replies with `send_reply`: it caps the text so the CRLF always fits, and masks control bytes in the log. `257` replies quote the path with `quote_path`.
- The `REST` offset survives `PORT`/`EPRT`/`PASV`/`EPSV` and is cleared by any other command. The logic is `keeps_rest` in `dispatch_ftp_cmd`.
- `NLST` sends one name per line, per the RFC. Standard clients depend on this, so do not output multiple columns. `LIST` lines follow `ls -l`.
- Listings have no entry cap: `send_directory` sorts and sends `LIST_SORT_MAX` names at a time, and all listing bytes leave through `list_flush`. A link shows its target's attributes only when `stat_entry` finds the target inside the root, so nothing outside the root is shown.
- Every client-supplied path must go through `resolve_path` (`path.c`) before touching the file system: `PATH_FOLLOW` for reading or entering an existing path, `PATH_ENTRY` for creating, deleting or renaming the entry itself. The result may be stale by the time it is used, so pass it only to the helpers in `path.c` (`open_resolved`, `open_dir_resolved`, `stat_resolved`, `stat_entry`, `chdir_resolved`, `mkdir_resolved`, `unlink_resolved`, `rename_resolved`), never to `open`, `stat` or `rename`: they walk from `g_session.root_fd` with `O_NOFOLLOW`, so a directory swapped for a link gets `550`. Paths are virtual: `/` is the session root, `..` at the root stays there, and `PWD` never shows the real path.
- `PORT` and `EPRT` (`exec_port`) only connect back to the control connection's IP on a port of 1024 or above; anything else gets `500` without a connection attempt. The parsed address is only compared: what is dialled is a copy of `g_session.peer` with the port changed. The connect is limited to 10 seconds and a failure gets `425`.
- On an IPv6 control connection `PASV` and `PORT` get `522`, and `EPSV`/`EPRT` accept only the protocol of the control connection. After `EPSV ALL`, `PASV`, `PORT` and `EPRT` get `503`.
- Before login only `USER`, `PASS`, `QUIT`, `FEAT`, `AUTH`, `PBSZ`, `PROT` and, with accounts on, `SITE REGISTER` are known; anything else gets `530` and a disconnect, so that a browser sent here cannot get through its HTTP headers.
- `AUTH TLS` is accepted once, before login. If more bytes arrived with it, the session ends without a handshake, because they were not protected; it also forgets the pending `USER` but not `auth_fail_count`. `AUTH SSL` gets `504` and the connection stays open, as `curl` tries it first. `PROT` needs `PBSZ` first, and `CCC` stays `502`.
- The data handshake runs after `150`, with the server on the server's side in active mode too (`attach_data_conn`); if it fails, the reply is `425`. With `MYFTP_TLS_REQUIRED=1`, `USER` in clear gets `530` and a transfer without `PROT P` gets `521`.
- `SITE REGISTER <password>` takes its name from the last `USER`, needs TLS and logs in at once. Its password is everything after one space, and every `SITE` line except `SITE WHO` is logged as `SITE ****`. A refusal counts as a failed login. Without `MYFTP_ACCOUNTS`, `SITE` stays `502`.
- When adding a command, register it in `dispatch_ftp_cmd`, and update the `FEAT` reply and `keeps_rest` if needed.

## Scope

Security hardening is in scope so the server can run as a public read-only demo: confining paths to `MYFTP_ROOT`, rejecting FTP bounce in `PORT` and `EPRT`, per-session sandboxes with a quota, and connection and idle limits. The read-only session web view is in scope as a portfolio showcase. Distributing the client through npm is in scope. Password hashing is in scope. TLS is in scope, with OpenSSL as an optional build; the default build must stay free of libraries. Windows support is out of scope. When a change lands, update the "한계" (limitations) section of the README in the same commit so it stays accurate.

Check the course's rules on publishing assignments before making this repository public.

## Working rules

- Commit messages use the `feat:`, `fix:`, `refactor:`, and `docs:` prefixes.
- Do not add `Co-authored-by` trailers.
- Reply in Korean in at most 3 lines; if a reply needs to be longer, ask first.
