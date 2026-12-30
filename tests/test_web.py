"""Tests for web/viewer.py, alone and together with the FTP server."""
import io
import json
import os
import re
import signal
import socket
import subprocess
import sys
import tempfile
import time
import unittest
import urllib.error
import urllib.request
from urllib.parse import unquote_to_bytes

from test_ftp import HOST, PAYLOAD, ROOT, FtpTestCase, child_pids

VIEWER = os.path.join(ROOT, "web", "viewer.py")
TOKEN = "0123456789abcdef0123456789abcdef"


class ViewerMixin:
    def start_viewer(self, sessions):
        # Port 0: the viewer binds a free port itself and logs it, so nothing can race for it.
        fd, self.viewer_log_path = tempfile.mkstemp(prefix="myftp-web-", suffix=".log")
        self.addCleanup(os.remove, self.viewer_log_path)
        env = dict(os.environ, MYFTP_SANDBOX=sessions)
        with os.fdopen(fd, "wb") as log:
            self.viewer = subprocess.Popen(
                [sys.executable, VIEWER, "0"], env=env,
                stdout=subprocess.DEVNULL, stderr=log)
        self.addCleanup(self.stop_viewer)
        for _ in range(200):
            m = re.search(r"listening on :(\d+)", self.read_viewer_log())
            if m:
                self.web_port = int(m.group(1))
                return
            if self.viewer.poll() is not None:
                break
            time.sleep(0.05)
        self.fail(f"viewer did not start (exit {self.viewer.poll()}):\n{self.read_viewer_log()}")

    def read_viewer_log(self):
        with open(self.viewer_log_path, errors="replace") as f:
            return f.read()

    def stop_viewer(self):
        """Stop the viewer (idempotent) and keep its log in self.viewer_log."""
        if self.viewer.poll() is None:
            self.viewer.terminate()
            self.viewer.wait()
        self.viewer_log = self.read_viewer_log()

    def get(self, path):
        """Return (status, headers, body) without raising on HTTP errors."""
        url = f"http://{HOST}:{self.web_port}{path}"
        try:
            with urllib.request.urlopen(url, timeout=5) as res:
                return res.status, res.headers, res.read()
        except urllib.error.HTTPError as e:
            with e:
                return e.code, e.headers, e.read()


class ViewerTests(ViewerMixin, unittest.TestCase):
    def setUp(self):
        import shutil
        self.tmp = tempfile.mkdtemp(prefix="myftp-web-")
        self.addCleanup(shutil.rmtree, self.tmp, True)
        self.box = os.path.join(self.tmp, "session-" + TOKEN)
        os.makedirs(os.path.join(self.box, "docs"))
        with open(os.path.join(self.box, "hello.txt"), "w") as f:
            f.write("hello")
        with open(os.path.join(self.box, "docs", "page.html"), "w") as f:
            f.write("<script>alert(1)</script>")
        with open(os.path.join(self.box, "big.txt"), "w") as f:
            f.write("x" * 70_000)
        with open(os.path.join(self.tmp, "secret.txt"), "w") as f:
            f.write("outside")
        os.symlink(os.path.join(self.tmp, "secret.txt"), os.path.join(self.box, "leak.txt"))
        self.start_viewer(self.tmp)

    def test_listing(self):
        status, headers, body = self.get(f"/s/{TOKEN}/files")
        self.assertEqual(status, 200)
        data = json.loads(body)
        paths = [e["path"] for e in data["entries"]]
        self.assertEqual(paths, ["big.txt", "docs", "docs/page.html", "hello.txt"])
        self.assertEqual(data["used"], 5 + 25 + 70_000)
        self.assertNotIn("leak.txt", paths)

    def test_session_page_and_landing(self):
        for path in ("/", f"/s/{TOKEN}", "/app.js", "/style.css"):
            status, _, _ = self.get(path)
            self.assertEqual(status, 200, path)

    def test_security_headers(self):
        for path in ("/", f"/s/{TOKEN}/files", f"/s/{TOKEN}/raw/hello.txt", "/nope"):
            _, headers, _ = self.get(path)
            self.assertIn("default-src 'none'", headers["Content-Security-Policy"], path)
            self.assertEqual(headers["X-Content-Type-Options"], "nosniff")
            self.assertEqual(headers["Referrer-Policy"], "no-referrer")
            self.assertEqual(headers["Cache-Control"], "no-store")

    def test_download_is_an_attachment(self):
        status, headers, body = self.get(f"/s/{TOKEN}/raw/docs/page.html")
        self.assertEqual(status, 200)
        self.assertEqual(headers["Content-Type"], "application/octet-stream")
        self.assertTrue(headers["Content-Disposition"].startswith("attachment"))
        self.assertEqual(body, b"<script>alert(1)</script>")

    def listed(self, path):
        data = json.loads(self.get(f"/s/{TOKEN}/files")[2])
        return next(e for e in data["entries"] if e["path"] == path)

    def test_listed_urls_and_download_names(self):
        for name in ("한글 이름.txt", ' two  spaces "q" .txt', "100%25 #1?.txt", "a;b='c'\n.txt"):
            with self.subTest(name=name):
                path = os.path.join(self.box, "docs", name)
                with open(path, "w") as f:
                    f.write(name)
                url = self.listed(f"docs/{name}")["url"]
                self.assertTrue(url.startswith(f"/s/{TOKEN}/raw/docs/"), url)
                status, headers, body = self.get(url)
                self.assertEqual((status, body), (200, name.encode()))
                self.assertEqual(self.get(url + "?preview=1")[2], name.encode())
                m = re.fullmatch(r"attachment; filename=\"[A-Za-z0-9._-]+\"; filename\*=UTF-8''([A-Za-z0-9._~%-]+)",
                                 headers["Content-Disposition"])
                self.assertIsNotNone(m, headers["Content-Disposition"])
                self.assertEqual(unquote_to_bytes(m.group(1)).decode(), name)
        self.assertIsNone(self.listed("docs")["url"])

    def test_name_that_is_not_utf8(self):
        raw = b"caf\xe9 \xff.txt"
        try:
            with open(os.path.join(os.fsencode(self.box), raw), "w") as f:
                f.write("latin")
        except OSError:
            self.skipTest("this file system only takes UTF-8 names")
        url = self.listed(os.fsdecode(raw))["url"]
        self.assertEqual(url, f"/s/{TOKEN}/raw/caf%E9%20%FF.txt")
        status, headers, body = self.get(url)
        self.assertEqual((status, body), (200, b"latin"))
        self.assertTrue(headers["Content-Disposition"].endswith("''caf%EF%BF%BD%20%EF%BF%BD.txt"))

    def test_preview_is_plain_text_and_truncated(self):
        status, headers, body = self.get(f"/s/{TOKEN}/raw/docs/page.html?preview=1")
        self.assertEqual(status, 200)
        self.assertTrue(headers["Content-Type"].startswith("text/plain"))
        _, headers, body = self.get(f"/s/{TOKEN}/raw/big.txt?preview=1")
        self.assertEqual(len(body), 64 * 1024)
        self.assertEqual(headers["X-Truncated"], "1")

    def test_refuses_escapes(self):
        for rel in ("../secret.txt", "%2e%2e/secret.txt", "docs/../../secret.txt",
                    "leak.txt", "docs", "/etc/passwd", "nope.txt", "nul%00.txt"):
            status, _, body = self.get(f"/s/{TOKEN}/raw/{rel}")
            self.assertEqual(status, 404, rel)
            self.assertNotIn(b"outside", body)

    def test_refuses_bad_or_unknown_tokens(self):
        for token in ("ABCDEF0123456789ABCDEF0123456789", "1234", "..", TOKEN + "0"):
            self.assertEqual(self.get(f"/s/{token}/files")[0], 404, token)
        status, _, body = self.get(f"/s/{'f' * 32}/files")
        self.assertEqual(status, 404)
        self.assertEqual(json.loads(body), {"active": False})

    def test_ended_session_is_marked(self):
        with open(self.box + ".ended", "w") as f:
            f.write("1800000600\n")
        data = json.loads(self.get(f"/s/{TOKEN}/files")[2])
        self.assertFalse(data["active"])
        self.assertEqual(data["expiresAt"], 1_800_000_600)
        self.assertEqual(len(data["entries"]), 4)

    def share(self, name, lines):
        with open(os.path.join(self.tmp, name), "wb") as f:
            f.write(b"".join(line + b"\n" for line in lines))

    def files(self):
        return json.loads(self.get(f"/s/{TOKEN}/files")[2])

    def test_front_page_shows_only_how_many_are_online(self):
        page = self.get("/")[2].decode()
        self.assertNotIn("접속 중</span>", page)  # a server without accounts says nothing
        self.assertNotIn("<!--", page)
        self.share("session-online", [])
        self.assertIn('<span class="pill">지금 접속 중인 사람 없음</span>', self.get("/")[2].decode())
        self.share("session-online", [b"1800000000 jisoo", b"1800000001 minhyeong"])
        page = self.get("/")
        self.assertIn('<span class="pill live">● 지금 2명 접속 중</span>', page[2].decode())
        self.assertEqual(page[1]["Content-Length"], str(len(page[2])))
        without = self.get("/style.css")[2] + self.get("/app.js")[2]
        self.assertNotIn(b"1800000000", page[2] + without)
        self.assertNotIn('<span class="pill live">● 지금 2명 접속 중</span>'.encode(), without)

    def test_names_need_a_live_session(self):
        now = int(time.time())
        self.share("session-online", [b"%d demo" % (now - 300), b"%d demo" % (now - 90), b"%d jisoo" % now])
        self.share(f"session-{TOKEN}.user", [b"%d demo" % (now - 90)])
        data = self.files()
        self.assertEqual(data["user"], "demo")
        self.assertEqual([(p["name"], p["me"]) for p in data["online"]],
                         [("jisoo", False), ("demo", True), ("demo", False)])
        for person, seconds in zip(data["online"], (0, 90, 300)):
            self.assertAlmostEqual(person["seconds"], seconds, delta=5)

        for path in (f"/s/{'f' * 32}/files", "/s/online/files", "/s/online", "/session-online", "/online",
                     f"/s/{TOKEN}/raw/../session-online", f"/s/{TOKEN}.user/files", f"/s/{TOKEN}"):
            self.assertNotIn(b"jisoo", self.get(path)[2], path)

        with open(self.box + ".ended", "w") as f:
            f.write("1800000600\n")
        data = self.files()
        self.assertEqual(data["user"], "demo")
        self.assertNotIn("online", data)

    def test_two_logins_that_look_alike(self):
        self.share("session-online", [b"1700000000 demo", b"1700000000 demo"])
        self.share(f"session-{TOKEN}.user", [b"1700000000 demo"])
        self.assertEqual([p["me"] for p in self.files()["online"]], [True, False])

    def test_odd_online_files(self):
        data = self.files()
        self.assertIsNone(data["user"])
        self.assertNotIn("online", data)
        self.share("session-online", [b'9999999999 a "b" <i>\xff'])  # a clock set back, and a name from passwd
        self.assertEqual(self.files()["online"], [{"name": 'a "b" <i>\ufffd', "seconds": 0, "me": False}])
        self.share("session-online", [b"garbage"])
        self.share(f"session-{TOKEN}.user", [])
        data = self.files()
        self.assertEqual((data["active"], data["user"], "online" in data), (True, None, False))
        self.assertEqual(self.get("/")[0], 200)

    def test_sigterm_stops_the_viewer(self):
        # Exit status 0 rather than -SIGTERM proves the handler, which PID 1 in a container needs.
        with socket.create_connection((HOST, self.web_port), 5) as stalled:
            stalled.sendall(b"GET / HTTP/1.1\r\n")  # an unfinished request must not hold it up
            self.get("/")
            self.viewer.terminate()
            self.assertEqual(self.viewer.wait(5), 0)
        self.assertNotIn("Traceback", self.read_viewer_log())

    def test_access_log_has_no_token(self):
        self.get(f"/s/{TOKEN}/files")
        self.stop_viewer()
        self.assertIn("GET session 200", self.viewer_log)
        self.assertNotIn(TOKEN, self.viewer_log)


class LiveSessionTests(ViewerMixin, FtpTestCase):
    """The FTP server announces the link and the viewer follows the sandbox."""

    extra_env = {"MYFTP_SANDBOX": "{tmp}/sessions", "MYFTP_SANDBOX_GRACE": "60"}

    def setUp(self):
        self.web_url = None
        super().setUp()
        self.start_viewer(os.path.join(self.tmp, "sessions"))
        # Restart the FTP server so it announces this viewer's address.
        self.proc.terminate()
        self.proc.wait()
        self.extra_env = dict(self.extra_env, MYFTP_WEB_URL=f"http://{HOST}:{self.web_port}")
        self.assertTrue(self.start_server())

    def link(self, ftp, welcome):
        m = re.search(r"230-Watch your files live: http://[^/]+(/s/([0-9a-f]{32}))", welcome)
        self.assertIsNotNone(m, welcome)
        self.assertTrue(os.path.isdir(os.path.join(self.tmp, "sessions", "session-" + m.group(2))))
        return m.group(1)

    def login_with_link(self):
        import ftplib
        ftp = ftplib.FTP(timeout=15)
        ftp.connect(HOST, self.port)
        self.addCleanup(ftp.close)
        ftp.sendcmd("USER demo")
        welcome = ftp.sendcmd("PASS demo123")
        return ftp, self.link(ftp, welcome)

    def entries(self, path):
        status, _, body = self.get(path + "/files")
        return status, [e["path"] for e in json.loads(body).get("entries", [])]

    def test_uploads_appear_and_stay_after_logout(self):
        ftp, path = self.login_with_link()
        self.assertEqual(self.entries(path), (200, ["blob.bin"]))
        ftp.storbinary("STOR note.txt", io.BytesIO(b"hi there"))
        ftp.mkd("dir")
        self.assertEqual(self.entries(path), (200, ["blob.bin", "dir", "note.txt"]))
        self.assertEqual(self.get(path + "/raw/note.txt")[2], b"hi there")
        self.assertEqual(self.get(path + "/raw/blob.bin")[2], PAYLOAD)
        ftp.quit()
        for _ in range(100):
            status, _, body = self.get(path + "/files")
            data = json.loads(body)
            if not data["active"]:
                break
            time.sleep(0.05)
        self.assertEqual(status, 200)
        self.assertFalse(data["active"])
        self.assertAlmostEqual(data["expiresAt"], time.time() + 60, delta=5)
        self.assertEqual([e["path"] for e in data["entries"]], ["blob.bin", "dir", "note.txt"])
        self.assertEqual(self.get(path + "/raw/note.txt")[2], b"hi there")

    def test_killed_session_is_shown_as_ended(self):
        ftp, path = self.login_with_link()
        ftp.storbinary("STOR note.txt", io.BytesIO(b"hi there"))
        self.assertTrue(json.loads(self.get(path + "/files")[2])["active"])
        for _ in range(100):  # until the readiness probe of start_server is gone
            pids = child_pids(self.proc.pid)
            if len(pids) == 1:
                break
            time.sleep(0.05)
        (pid,) = pids
        os.kill(pid, signal.SIGKILL)
        for _ in range(100):
            data = json.loads(self.get(path + "/files")[2])
            if not data["active"]:
                break
            time.sleep(0.05)
        self.assertFalse(data["active"])
        self.assertAlmostEqual(data["expiresAt"], time.time() + 60, delta=5)
        self.assertEqual([e["path"] for e in data["entries"]], ["blob.bin", "note.txt"])

    def test_each_session_gets_its_own_link(self):
        _, first = self.login_with_link()
        _, second = self.login_with_link()
        self.assertNotEqual(first, second)

    def test_no_link_without_web_url(self):
        self.proc.terminate()
        self.proc.wait()
        self.extra_env = {"MYFTP_SANDBOX": "{tmp}/sessions"}
        self.assertTrue(self.start_server())
        self.assertNotIn("Watch your files", self.login().welcome or "")
        import ftplib
        ftp = ftplib.FTP(timeout=15)
        ftp.connect(HOST, self.port)
        self.addCleanup(ftp.close)
        ftp.sendcmd("USER demo")
        self.assertNotIn("Watch your files", ftp.sendcmd("PASS demo123"))


if __name__ == "__main__":
    unittest.main()
