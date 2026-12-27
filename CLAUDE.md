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

- The server `fork`s per connection, and each child handles one session. Per-session state lives in the single `gSession` (`struct session` in `src/server/session.h`); because each session is its own process, there is no locking. Only `gListenfd` and `gLogPath` are process-wide.
- The parent (`main.c`) tracks live sessions in a slot table and refuses connections over `MYFTP_MAX_CLIENTS`/`MYFTP_MAX_PER_IP` with `421`. Touch that table only from the main loop: the handler for `SIGCHLD`, `SIGTERM` and `SIGINT` only sets a flag and writes to a pipe that the loop polls together with the listening socket, and the loop then calls `waitpid`. Never log or use stdio in a signal handler. Signals are blocked only around `fork`, until the child has dropped the parent's handlers.
- `SIGTERM` and `SIGINT` stop the server: the parent kills the live sessions, deletes every sandbox (no parent would be left to expire them) and logs `Server is terminated`.
- Sessions close after `MYFTP_IDLE_TIMEOUT` without a command, and data sockets fail after `MYFTP_DATA_TIMEOUT` without progress.
- Commands flow from `processClientSession` (`session.c`, line-based reads) to `handleAuthCmd` (`auth.c`) before login or `dispatchFtpCmd` (`session.c`) after login, then to the `exec*` functions in the per-area modules.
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

`tests/test_web.py` covers the viewer alone and together with the server. `tests/test_ftp.py` starts the real `srv` and verifies it over TCP. `FtpTestCase` creates a temporary directory with the config files and data root for each test and starts the server on a free port, so new tests should inherit from it. It raises the connection limits by default because every test client comes from `127.0.0.1`; set `extra_env` (or restart the server as `LimitTests` does) to test other settings.

## Protocol behavior rules

- Unimplemented commands must get a `502` reply. Without a reply, clients hang.
- The `REST` offset survives `PORT`/`PASV`/`EPSV` and is cleared by any other command. The logic is `keepsRest` in `dispatchFtpCmd`.
- `NLST` sends one name per line, per the RFC. Standard clients depend on this, so do not output multiple columns.
- Every client-supplied path must go through `resolvePath` (`path.c`) before touching the file system: `PATH_FOLLOW` for reading or entering an existing path, `PATH_ENTRY` for creating, deleting or renaming the entry itself. Paths are virtual: `/` is the session root, `..` at the root stays there, and `PWD` never shows the real path.
- `PORT` only connects back to the control connection's IP on a port of 1024 or above; anything else gets `500` without a connection attempt.
- When adding a command, register it in `dispatchFtpCmd`, and update the `FEAT` reply and `keepsRest` if needed.

## Scope

Security hardening is in scope so the server can run as a public read-only demo: confining paths to `MYFTP_ROOT`, rejecting FTP bounce in `PORT`, per-session sandboxes with a quota, and connection and idle limits. The read-only session web view is in scope as a portfolio showcase. Distributing the client through npm is in scope. Password hashing, Windows support, and TLS are out of scope. When a change lands, update the "한계" (limitations) section of the README in the same commit so it stays accurate.

Check the course's rules on publishing assignments before making this repository public.

## Working rules

- Commit messages use the `feat:`, `fix:`, `refactor:`, and `docs:` prefixes.
- Do not add `Co-authored-by` trailers.
- Reply in Korean in at most 3 lines; if a reply needs to be longer, ask first.
