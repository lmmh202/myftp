"""Read-only web view of myftp session sandboxes, standard library only.

The FTP server names each sandbox session-<token> and tells the client the
link /s/<token> at login. Knowing the token is the only way to see a sandbox,
so this server never lists sandboxes, never logs tokens and never renders
uploaded content as anything but plain text or an attachment.

If the FTP server has accounts, it also writes who is online. Everyone may see
how many there are, but names go only to the holder of a live session's link.
"""
import json
import os
import re
import signal
import socketserver
import stat
import sys
import time
from http.server import BaseHTTPRequestHandler, ThreadingHTTPServer
from urllib.parse import parse_qs, quote, unquote, urlsplit

SESSIONS = os.environ.get("MYFTP_SANDBOX", "/sessions")
QUOTA = int(os.environ.get("MYFTP_QUOTA", "0") or 0) or 10 * 1024 * 1024
MAX_ENTRIES = 100  # SANDBOX_MAX_ENTRIES in the server
PREVIEW_LIMIT = 64 * 1024
STATIC = os.path.join(os.path.dirname(os.path.abspath(__file__)), "static")
TOKEN = re.compile(r"[0-9a-f]{32}")
ROUTE = re.compile(r"/s/([^/]+)(/files|/raw/(.+))?")

PAGES = {
    "/": ("index.html", "text/html; charset=utf-8"),
    "/app.js": ("app.js", "text/javascript; charset=utf-8"),
    "/style.css": ("style.css", "text/css; charset=utf-8"),
}

SECURITY_HEADERS = {
    "Content-Security-Policy": "default-src 'none'; script-src 'self'; style-src 'self'; "
                               "connect-src 'self'; img-src 'self'; base-uri 'none'; "
                               "form-action 'none'; frame-ancestors 'none'",
    "X-Content-Type-Options": "nosniff",
    "Referrer-Policy": "no-referrer",
    "Cache-Control": "no-store",
}


def sandbox_dir(token):
    """Return the sandbox directory for a well-formed token, or None."""
    if not TOKEN.fullmatch(token):
        return None
    return os.path.join(SESSIONS, "session-" + token)


def resolve_file(base, rel):
    """Return the path of a regular file under base, refusing '..' and symbolic links."""
    parts = rel.split("/")
    if any(p in ("", ".", "..") for p in parts):
        return None
    path = base
    for part in parts:
        path = os.path.join(path, part)
        try:
            mode = os.lstat(path).st_mode
        except (OSError, ValueError):  # ValueError: a NUL byte in the name
            return None
        if stat.S_ISLNK(mode):
            return None
    return path if stat.S_ISREG(mode) else None


def content_disposition(name):
    """Return an attachment header with the full name (RFC 6266) and an ASCII fallback."""
    ascii_name = re.sub(r"[^A-Za-z0-9._-]", "_", name) or "download"
    # filename* must be valid UTF-8, so undecodable bytes become U+FFFD.
    utf8_name = quote(os.fsencode(name).decode("utf-8", "replace"), safe="")
    return f"attachment; filename=\"{ascii_name}\"; filename*=UTF-8''{utf8_name}"


def read_logins(path):
    """Return the (login time, name) pairs that the FTP server wrote, or None if there is no such file."""
    try:
        with open(path, "rb") as f:
            lines = f.read().decode("utf-8", "replace").split("\n")
        return [(int(since), name) for since, _, name in (line.partition(" ") for line in lines if line)]
    except (OSError, ValueError):
        return None


def read_online():
    return read_logins(os.path.join(SESSIONS, "session-online"))


def online_badge():
    """Return the HTML that says how many sessions are logged in, or "" if that is not known."""
    online = read_online()
    if online is None:
        return ""
    if not online:
        return '<span class="pill">지금 접속 중인 사람 없음</span>'
    return f'<span class="pill live">● 지금 {len(online)}명 접속 중</span>'


def describe_login(base, active):
    """Return who logged in to a sandbox and, while that session lasts, who else is online."""
    mine = (read_logins(base + ".user") or [None])[0]
    data = {"user": mine[1] if mine else None}
    online = read_online() if active else None
    if online is not None:
        online.sort(key=lambda login: -login[0])
        # Two sessions of one account from the same second look alike, so mark only one.
        me = online.index(mine) if mine in online else -1
        now = time.time()
        data["online"] = [{"name": name, "seconds": max(0, int(now - since)), "me": i == me}
                          for i, (since, name) in enumerate(online)]
    return data


def list_sandbox(base, raw_url):
    """List the files and directories of a sandbox, without following links.

    Each file carries its URL under raw_url. It is built here from the bytes of the
    name because a browser cannot percent-encode a name that is not valid UTF-8.
    """
    entries = []
    used = 0
    for dirpath, dirnames, filenames in os.walk(base, followlinks=False):
        for name in sorted(dirnames + filenames):
            full = os.path.join(dirpath, name)
            try:
                st = os.lstat(full)
            except OSError:
                continue  # removed while walking
            if stat.S_ISLNK(st.st_mode):
                continue
            is_dir = stat.S_ISDIR(st.st_mode)
            if not is_dir:
                used += st.st_size
            path = os.path.relpath(full, base).replace(os.sep, "/")
            entries.append({
                "path": path,
                "url": None if is_dir else raw_url + quote(os.fsencode(path)),
                "dir": is_dir,
                "size": 0 if is_dir else st.st_size,
                "mtime": int(st.st_mtime),
            })
        dirnames.sort()
    entries.sort(key=lambda e: e["path"])
    data = {"active": True, "entries": entries[:MAX_ENTRIES], "used": used,
            "quota": QUOTA, "maxEntries": MAX_ENTRIES}
    # At logout the FTP server writes "<sandbox>.ended" holding the time it will delete both.
    try:
        with open(base + ".ended") as f:
            data.update(active=False, expiresAt=int(f.read().strip() or 0))
    except (OSError, ValueError):
        pass
    data.update(describe_login(base, data["active"]))
    return data


class Handler(BaseHTTPRequestHandler):
    server_version = "myftp-web"
    sys_version = ""
    timeout = 30  # drop clients that stall mid-request

    def log_message(self, fmt, *args):
        # The request line carries the token, so log only what kind of request it was.
        route = "session" if self.path.startswith("/s/") else self.path.split("?")[0]
        sys.stderr.write(f"{self.address_string()} {self.command} {route} {args[1] if len(args) > 1 else ''}\n")

    def send(self, code, body, content_type, extra=None):
        self.send_response(code)
        headers = dict(SECURITY_HEADERS)
        headers.update(extra or {})
        headers["Content-Type"] = content_type
        headers["Content-Length"] = str(len(body))
        for key, value in headers.items():
            self.send_header(key, value)
        self.end_headers()
        if self.command != "HEAD":
            self.wfile.write(body)

    def send_json(self, code, data):
        self.send(code, json.dumps(data).encode(), "application/json")

    def not_found(self):
        self.send(404, b"Not found\n", "text/plain; charset=utf-8")

    def do_HEAD(self):
        self.do_GET()

    def do_GET(self):
        url = urlsplit(self.path)
        if url.path in PAGES:
            name, ctype = PAGES[url.path]
            with open(os.path.join(STATIC, name), "rb") as f:
                body = f.read()
            if name == "index.html":
                body = body.replace(b"<!--online-->", online_badge().encode())
            return self.send(200, body, ctype)

        m = ROUTE.fullmatch(url.path)
        base = sandbox_dir(m.group(1)) if m else None
        if base is None:
            return self.not_found()

        if m.group(2) is None:
            with open(os.path.join(STATIC, "session.html"), "rb") as f:
                return self.send(200, f.read(), "text/html; charset=utf-8")

        if m.group(2) == "/files":
            if not os.path.isdir(base):
                return self.send_json(404, {"active": False})
            return self.send_json(200, list_sandbox(base, f"/s/{m.group(1)}/raw/"))

        path = resolve_file(base, unquote(m.group(3), errors="surrogateescape"))
        if path is None:
            return self.not_found()
        name = os.path.basename(path)
        try:
            fd = os.open(path, os.O_RDONLY | getattr(os, "O_NOFOLLOW", 0))
        except OSError:
            return self.not_found()
        with os.fdopen(fd, "rb") as f:
            if parse_qs(url.query).get("preview") == ["1"]:
                data = f.read(PREVIEW_LIMIT + 1)
                truncated = len(data) > PREVIEW_LIMIT
                return self.send(200, data[:PREVIEW_LIMIT], "text/plain; charset=utf-8",
                                 {"X-Truncated": "1" if truncated else "0"})
            data = f.read()
        self.send(200, data, "application/octet-stream",
                  {"Content-Disposition": content_disposition(name)})


class Server(ThreadingHTTPServer):
    daemon_threads = True

    def server_bind(self):
        # HTTPServer.server_bind looks up the host name with socket.getfqdn, a reverse DNS
        # query that can stall for many seconds where DNS is slow. Nothing here needs it.
        socketserver.TCPServer.server_bind(self)
        self.server_name = "myftp-web"
        self.server_port = self.server_address[1]


def main():
    # As PID 1 in a container, a process ignores SIGTERM unless it installs a handler.
    signal.signal(signal.SIGTERM, lambda signo, frame: sys.exit(0))
    port = int(sys.argv[1]) if len(sys.argv) > 1 else 8080  # 0 lets the OS choose
    server = Server(("0.0.0.0", port), Handler)
    sys.stderr.write(f"myftp-web listening on :{server.server_address[1]}, sandboxes in {SESSIONS}\n")
    server.serve_forever()


if __name__ == "__main__":
    main()
