# CLAUDE.md

This file provides guidance to Claude Code (claude.ai/code) when working with code in this repository.

## Overview

An FTP server (`src/server/`) and client (`src/client/`) written using only C and the POSIX socket API, with no external libraries. `web/viewer.py` is a small read-only web view of session sandboxes, written with the Python standard library only (no pip dependencies). Both link the helpers in `src/common/`. `make` writes objects to `build/` and the `srv` and `cli` binaries to the repository root, where the tests and `logfile` path expect them.

## Commands

```sh
make                # build srv and cli
make test           # build, then run the full end-to-end test suite
make clean

# Run a single test (srv and cli must already be built)
python3 -m unittest discover -s tests -k test_name -v

# Build with the same flags as CI
make clean && make CFLAGS="-O1 -g -Wall -Wextra -Werror -std=gnu11 -fsanitize=address,undefined"

# Docker demo (demo / demo123, port 2121, passive ports 30000-30009)
docker compose up --build

# Build the client binary for an npm platform package (darwin, linux-x64, linux-arm64)
npm/build-client.sh darwin

# Deploy the committed HEAD to the OCI instance (ports and DNS live in lmmh202/infra)
deploy/deploy.sh
```

CI runs on Ubuntu and macOS. Ubuntu's gcc reports `warn_unused_result` as an error where macOS clang does not, so also build in a Linux container (`ubuntu:latest`) before pushing.

## Architecture

### Server

- The server `fork`s per connection, and each child handles one session. Per-session state lives in the single `gSession` (`struct session` in `src/server/session.h`); because each session is its own process, there is no locking. Only `gListenfd` is process-wide.
- The parent (`main.c`) tracks live sessions in a slot table and refuses connections over `MYFTP_MAX_CLIENTS`/`MYFTP_MAX_PER_IP` with `421`. Touch that table only from the main loop: the handler for `SIGCHLD`, `SIGTERM` and `SIGINT` only sets a flag and writes to a pipe that the loop polls together with the listening socket, and the loop then calls `waitpid`. Never log or use stdio in a signal handler. Signals are blocked only around `fork`, until the child has dropped the parent's handlers.
- `SIGTERM` and `SIGINT` stop the server: the parent kills the live sessions, deletes every sandbox (no parent would be left to expire them) and logs `Server is terminated`.
- `confine.c` limits what a session can reach once it is taken over. `runSession` calls `confineSession` after `createSandbox` and before any client byte: no new processes, no access to its memory from other sessions, and on Linux a Landlock ruleset that allows the session's sandbox (or `MYFTP_ROOT` without sandboxes) read-write, and the template, `passwd`, `access.txt`, `motd`, `/etc/passwd`, `/etc/group`, `nsswitch.conf` and the time zone files read-only. A session that needs another file must have it opened or loaded by the parent before `fork`, or added to `readable` in `enterLandlock`. Sockets are not restricted.
- `MYFTP_CONFINE` is `auto` (default: log one line without Landlock and continue) or `require` (refuse to start); anything else refuses to start. Landlock ABI 1 counts as unavailable because it refuses renames between directories. If confining one session fails, it gets `421` in either mode.
- Fork sessions with `forkSession`, which gives them a higher OOM score than the parent. The parent is not dumpable either, so its `/proc` files belong to root. The log is one `O_APPEND` descriptor opened by the parent (`openLog`) and inherited; write each line with a single `write`. Each slot's keep byte is a mapping of its own, and a session unmaps all but its own.
- Sessions close after `MYFTP_IDLE_TIMEOUT` without a command, and data sockets fail after `MYFTP_DATA_TIMEOUT` without progress.
- Commands flow from `processClientSession` (`session.c`, line-based reads) through `runLine`, which checks, splits (`splitCmd`) and logs one line, to `handleAuthCmd` (`auth.c`) before login or `dispatchFtpCmd` (`session.c`) after login, then to the `exec*` functions in the per-area modules.
- `passwd` lines are `name:$pbkdf2-sha256$<iterations>$<32 hex salt>$<64 hex hash>:...`; `srv hashpw` (`pwhash.c`) prints the hash field, and `checkPasswdFile` (`auth.c`) refuses to start on any other entry, naming the line but never its text. `sha256.c` holds SHA-256, HMAC and PBKDF2 and is checked against published vectors by `tests/hash_vectors.c`.
- `USER` always gets `331` and never resets `authFailCount`; `userMatch` spends the highest iteration count in `passwd` for every user, known or not. Keep both, so that replies and timing do not reveal which users exist.
- `passwd`, `access.txt`, and `motd` are read from the directory the server is started in. `MYFTP_ROOT` (or the start directory if unset) becomes the session root at login. With `MYFTP_SANDBOX` set, `sandbox.c` instead copies `MYFTP_ROOT` into a per-session directory that becomes the root, and enforces `MYFTP_QUOTA` and an entry limit on `STOR`/`APPE`/`MKD`. The parent owns the end of every sandbox: it picks the path before `fork` (`newSandboxPath`), the child creates the empty directory before reading any client input (`createSandbox`), fills it at login and then sets its shared "keep" byte (`enterSandbox`). Once the child is reaped, however it ended, `endSandbox` leaves a `<sandbox>.ended` marker holding the deletion time, or deletes the sandbox if the byte is unset or the grace period is 0. `sweepSandboxes` (run before each `poll` in the main loop) deletes ended sandboxes after `MYFTP_SANDBOX_GRACE` seconds or beyond `MYFTP_SANDBOX_MAX_ENDED`. `logfile` is written next to the `srv` binary unless `MYFTP_LOG` names another path.

### Web view

- With `MYFTP_SANDBOX` and `MYFTP_WEB_URL` set, the server names each sandbox `session-<128-bit hex token>` and sends `230-Watch your files live: <url>/s/<token>` before `230`. The token is the only access control, so it must never reach a log: that line is written with `writeFull`, not `sendReply`, and the viewer logs routes without paths.
- `web/viewer.py` serves `/s/<token>`, `/s/<token>/files` (JSON listing) and `/s/<token>/raw/<path>`. Keep uploaded content inert: previews are `text/plain` rendered with `textContent`, downloads are attachments, and every path component is checked with `lstat` so `..` and symbolic links are refused.
- In production both containers share the `sessions` tmpfs volume (the viewer mounts it read-only) and run as UID 10001.

### Client

- `dispatchUserCmd` (`commands.c`) routes user commands to the `handle*` functions. Shared declarations and state are in `src/client/control.h`.
- `cli [-u user[:password]] <host> [port]` resolves host names and, while waiting at the prompt, sends `NOOP` every `MYFTP_KEEPALIVE` seconds (default 60) for up to 30 minutes so the server's idle timeout does not end the session.
- It is published to npm as `@lmmh202/ftp` (`npm/`): a JS wrapper that runs the prebuilt binary from the matching optional platform package and, with no arguments, logs in to the public demo. `.github/workflows/release.yml` builds and publishes on `v*` tags; versions in `npm/*/package.json` stay `0.0.0` in git and are set from the tag.
- Passive mode is the default. The client connects to the peer address of the control connection rather than the IP in the `PASV` reply (for NAT and Docker).

### Tests

`tests/test_web.py` covers the viewer alone and together with the server. `tests/test_ftp.py` starts the real `srv` and verifies it over TCP. `FtpTestCase` creates a temporary directory with the config files (its `passwd` uses few iterations, so logins stay fast under sanitizers) and data root for each test and starts the server on a free port, so new tests should inherit from it. It raises the connection limits by default because every test client comes from `127.0.0.1`; set `extra_env` (or restart the server as `LimitTests` does) to test other settings. `tests/path_probe.c` calls the `path.c` helpers directly, because no client can time a change between resolving a path and using it. `tests/confine_probe.c` confines itself with `confine.c` and tries forbidden operations, and `tests/block_landlock.c` runs a command as if the kernel had no Landlock. Set `MYFTP_TEST_LANDLOCK=1` to make the suite fail if Landlock is not active.

## Protocol behavior rules

- Unimplemented commands must get a `502` reply. Without a reply, clients hang.
- The argument is everything after one space, byte for byte; never split or trim it, except with `trimArg` for arguments that are not names (`TYPE`, `REST`, `EPSV`). The verb is uppercased first, and `logCmdLine` masks the password by that verb.
- A line over `MAX_CMD_LINE` gets one `500` and a line with NUL or a stray CR gets `501`; no part of either is run.
- Send replies with `sendReply`: it caps the text so the CRLF always fits, and masks control bytes in the log. `257` replies quote the path with `quotePath`.
- The `REST` offset survives `PORT`/`PASV`/`EPSV` and is cleared by any other command. The logic is `keepsRest` in `dispatchFtpCmd`.
- `NLST` sends one name per line, per the RFC. Standard clients depend on this, so do not output multiple columns. `LIST` lines follow `ls -l`.
- Listings have no entry cap: `sendDirectory` sorts and sends `LIST_SORT_MAX` names at a time, and all listing bytes leave through `listFlush`. A link shows its target's attributes only when `statEntry` finds the target inside the root, so nothing outside the root is shown.
- Every client-supplied path must go through `resolvePath` (`path.c`) before touching the file system: `PATH_FOLLOW` for reading or entering an existing path, `PATH_ENTRY` for creating, deleting or renaming the entry itself. The result may be stale by the time it is used, so pass it only to the helpers in `path.c` (`openResolved`, `openDirResolved`, `statResolved`, `statEntry`, `chdirResolved`, `mkdirResolved`, `unlinkResolved`, `renameResolved`), never to `open`, `stat` or `rename`: they walk from `gSession.rootFd` with `O_NOFOLLOW`, so a directory swapped for a link gets `550`. Paths are virtual: `/` is the session root, `..` at the root stays there, and `PWD` never shows the real path.
- `PORT` only connects back to the control connection's IP on a port of 1024 or above; anything else gets `500` without a connection attempt.
- When adding a command, register it in `dispatchFtpCmd`, and update the `FEAT` reply and `keepsRest` if needed.

## Scope

Security hardening is in scope so the server can run as a public read-only demo: confining paths to `MYFTP_ROOT`, rejecting FTP bounce in `PORT`, per-session sandboxes with a quota, and connection and idle limits. The read-only session web view is in scope as a portfolio showcase. Distributing the client through npm is in scope. Password hashing is in scope. Windows support and TLS are out of scope. When a change lands, update the "한계" (limitations) section of the README in the same commit so it stays accurate.

Check the course's rules on publishing assignments before making this repository public.

## Working rules

- Commit messages use the `feat:`, `fix:`, `refactor:`, and `docs:` prefixes.
- Do not add `Co-authored-by` trailers.
- Reply in Korean in at most 3 lines; if a reply needs to be longer, ask first.
