"""End-to-end tests: run the real server and talk to it over TCP."""
import fcntl
import ftplib
import hashlib
import io
import os
import pty
import re
import select
import shutil
import signal
import socket
import subprocess
import tempfile
import termios
import threading
import time
import unittest

ROOT = os.path.dirname(os.path.dirname(os.path.abspath(__file__)))
SRV = os.path.join(ROOT, "srv")
CLI = os.path.join(ROOT, "cli")
HOST = "127.0.0.1"
USER, PASSWORD = "demo", "demo123"
PAYLOAD = os.urandom(300_000) + b"\r\n\n\r\x00" * 100


def free_port():
    with socket.socket() as s:
        s.bind((HOST, 0))
        return s.getsockname()[1]


def sha(data):
    return hashlib.sha256(data).hexdigest()


def passwd_entry(user, password, iterations=1000):
    """A passwd line; few iterations keep logins fast in sanitizer builds."""
    salt = os.urandom(16)
    digest = hashlib.pbkdf2_hmac("sha256", password.encode(), salt, iterations)
    return f"{user}:$pbkdf2-sha256${iterations}${salt.hex()}${digest.hex()}:1000:1000::/:/bin/sh\n"


class FtpTestCase(unittest.TestCase):
    extra_env = {}  # server environment on top of MYFTP_ROOT; values may use {tmp}

    def setUp(self):
        self.tmp = tempfile.mkdtemp(prefix="myftp-")
        self.conf = os.path.join(self.tmp, "conf")
        self.data = os.path.join(self.tmp, "data")
        self.local = os.path.join(self.tmp, "local")
        for d in (self.conf, self.data, self.local):
            os.mkdir(d)
        for name in ("access.txt", "motd"):
            shutil.copy(os.path.join(ROOT, name), self.conf)
        self.write_passwd(passwd_entry(USER, PASSWORD))
        with open(self.path("blob.bin"), "wb") as f:
            f.write(PAYLOAD)

        for _ in range(5):
            if self.start_server():
                return
        self.fail("server did not start")

    def start_server(self):
        # free_port() can race with other sockets, so retry if bind() fails.
        self.port = free_port()
        # Every test client comes from 127.0.0.1, so lift the per-IP limit by default.
        env = dict(os.environ, MYFTP_ROOT=self.data, MYFTP_MAX_CLIENTS="64",
                   MYFTP_MAX_PER_IP="64")
        env.update({k: v.format(tmp=self.tmp) for k, v in self.extra_env.items()})
        self.proc = subprocess.Popen(
            [SRV, str(self.port)], cwd=self.conf, env=env,
            stdout=subprocess.DEVNULL, stderr=subprocess.DEVNULL)
        for _ in range(100):
            if self.proc.poll() is not None:
                return False
            try:
                socket.create_connection((HOST, self.port), 0.2).close()
                return True
            except OSError:
                time.sleep(0.05)
        self.proc.kill()
        self.proc.wait()
        return False

    def tearDown(self):
        self.proc.terminate()
        self.proc.wait()
        shutil.rmtree(self.tmp, ignore_errors=True)

    def write_passwd(self, text):
        with open(os.path.join(self.conf, "passwd"), "w") as f:
            f.write(text)

    def path(self, name):
        return os.path.join(self.data, name)

    def read(self, name):
        with open(self.path(name), "rb") as f:
            return f.read()

    def login(self, passive=True):
        ftp = ftplib.FTP(timeout=15)
        ftp.connect(HOST, self.port)
        ftp.login(USER, PASSWORD)
        ftp.set_pasv(passive)
        self.addCleanup(ftp.close)
        return ftp

    def fetch(self, ftp, name, rest=None):
        chunks = []
        ftp.retrbinary(f"RETR {name}", chunks.append, rest=rest)
        return b"".join(chunks)


class DataChannelTests(FtpTestCase):
    def test_passive_download_is_byte_exact(self):
        self.assertEqual(sha(self.fetch(self.login(), "blob.bin")), sha(PAYLOAD))

    def test_active_download_is_byte_exact(self):
        self.assertEqual(sha(self.fetch(self.login(False), "blob.bin")), sha(PAYLOAD))

    def test_extended_passive(self):
        ftp = self.login()
        resp = ftp.sendcmd("EPSV")
        self.assertTrue(resp.startswith("229"), resp)
        port = int(re.search(r"\(\|\|\|(\d+)\|\)", resp).group(1))
        with socket.create_connection((HOST, port), 5) as data:
            ftp.sendcmd("TYPE I")
            ftp.putcmd("RETR blob.bin")
            self.assertTrue(ftp.getresp().startswith("150"))
            received = bytearray()
            while chunk := data.recv(65536):
                received += chunk
        self.assertTrue(ftp.getresp().startswith("226"))
        self.assertEqual(bytes(received), PAYLOAD)

    def test_passive_listing(self):
        lines = []
        ftp = self.login()
        ftp.retrlines("NLST", lines.append)
        self.assertIn("blob.bin", lines)

    def test_upload_round_trip(self):
        src = os.path.join(self.local, "up.bin")
        with open(src, "wb") as f:
            f.write(PAYLOAD)
        ftp = self.login()
        with open(src, "rb") as f:
            ftp.storbinary("STOR up.bin", f)
        self.assertEqual(self.read("up.bin"), PAYLOAD)

    def test_transfer_without_data_channel_is_rejected(self):
        with self.assertRaises(ftplib.error_temp) as ctx:
            self.login().sendcmd("RETR blob.bin")
        self.assertTrue(str(ctx.exception).startswith("425"))

    def test_session_survives_aborted_transfer(self):
        with open(self.path("big.bin"), "wb") as f:
            f.write(b"x" * 30_000_000)
        ftp = self.login()
        ftp.sendcmd("TYPE I")
        conn = ftp.transfercmd("RETR big.bin")
        conn.recv(1024)
        conn.close()
        with self.assertRaises(ftplib.error_perm) as ctx:
            ftp.getresp()
        self.assertTrue(str(ctx.exception).startswith("550"))
        self.assertEqual(ftp.sendcmd("NOOP")[:3], "200")

    def test_concurrent_clients(self):
        results = []

        def worker():
            ftp = self.login()
            results.append(self.fetch(ftp, "blob.bin"))

        threads = [threading.Thread(target=worker) for _ in range(8)]
        for t in threads:
            t.start()
        for t in threads:
            t.join()
        self.assertEqual(len(results), 8)
        self.assertTrue(all(r == PAYLOAD for r in results))


class RestartTests(FtpTestCase):
    def test_retr_from_offset(self):
        self.assertEqual(self.fetch(self.login(), "blob.bin", rest=123_456), PAYLOAD[123_456:])

    def test_retr_at_end_is_empty(self):
        self.assertEqual(self.fetch(self.login(), "blob.bin", rest=len(PAYLOAD)), b"")

    def test_retr_beyond_end_fails(self):
        with self.assertRaises(ftplib.error_perm):
            self.fetch(self.login(), "blob.bin", rest=len(PAYLOAD) + 1)

    def test_stor_resume_replaces_tail(self):
        with open(self.path("part.bin"), "wb") as f:
            f.write(PAYLOAD[:1000] + b"STALE" * 100)
        src = os.path.join(self.local, "part.bin")
        with open(src, "wb") as f:
            f.write(PAYLOAD[1000:])
        with open(src, "rb") as f:
            self.login().storbinary("STOR part.bin", f, rest=1000)
        self.assertEqual(self.read("part.bin"), PAYLOAD)

    def test_appe_appends(self):
        with open(self.path("log.txt"), "wb") as f:
            f.write(b"one")
        src = os.path.join(self.local, "more")
        with open(src, "wb") as f:
            f.write(b"two")
        with open(src, "rb") as f:
            self.login().storbinary("APPE log.txt", f)
        self.assertEqual(self.read("log.txt"), b"onetwo")

    def test_rest_is_cleared_by_other_commands(self):
        ftp = self.login()
        ftp.sendcmd("TYPE I")
        self.assertEqual(ftp.sendcmd("REST 100")[:3], "350")
        ftp.sendcmd("NOOP")
        self.assertEqual(self.fetch(ftp, "blob.bin"), PAYLOAD)

    def test_rest_is_single_use(self):
        ftp = self.login()
        self.assertEqual(self.fetch(ftp, "blob.bin", rest=10), PAYLOAD[10:])
        self.assertEqual(self.fetch(ftp, "blob.bin"), PAYLOAD)

    def test_rest_rejects_garbage_and_ascii(self):
        ftp = self.login()
        ftp.sendcmd("TYPE I")
        for bad in ("REST abc", "REST -1", "REST 12x", "REST"):
            with self.assertRaises(ftplib.error_perm):
                ftp.sendcmd(bad)
        ftp.sendcmd("TYPE A")
        with self.assertRaises(ftplib.error_perm):
            ftp.sendcmd("REST 5")


class PathConfinementTests(FtpTestCase):
    """The client must not reach anything outside MYFTP_ROOT (self.data)."""

    def setUp(self):
        super().setUp()
        self.secret = os.path.join(self.tmp, "secret.txt")
        with open(self.secret, "w") as f:
            f.write("outside")
        os.symlink(self.secret, self.path("leak.txt"))
        os.symlink(self.tmp, self.path("outdir"))
        os.mkdir(self.path("sub"))

    def assert_refused(self, ftp, cmd):
        with self.assertRaises(ftplib.error_perm, msg=cmd) as ctx:
            ftp.sendcmd(cmd)
        self.assertTrue(str(ctx.exception).startswith("550"), (cmd, ctx.exception))

    def test_pwd_is_relative_to_root(self):
        ftp = self.login()
        self.assertEqual(ftp.pwd(), "/")
        ftp.cwd("sub")
        self.assertEqual(ftp.pwd(), "/sub")
        ftp.cwd("/")
        self.assertEqual(ftp.pwd(), "/")

    def test_parent_of_root_is_root(self):
        ftp = self.login()
        ftp.cwd("..")
        self.assertEqual(ftp.pwd(), "/")
        ftp.sendcmd("CDUP")
        self.assertEqual(ftp.pwd(), "/")
        self.assertIn("blob.bin", ftp.nlst(".."))

    def test_absolute_path_maps_to_root(self):
        ftp = self.login()
        ftp.cwd("sub")
        self.assertEqual(sha(self.fetch(ftp, "/blob.bin")), sha(PAYLOAD))
        with self.assertRaises(ftplib.error_perm):
            self.fetch(ftp, self.secret)

    def test_cannot_read_outside_root(self):
        ftp = self.login()
        for name in ("../secret.txt", "../conf/passwd", "sub/../../secret.txt", "leak.txt"):
            with self.assertRaises(ftplib.error_perm, msg=name):
                self.fetch(ftp, name)
        ftp.sendcmd("TYPE I")
        self.assert_refused(ftp, "SIZE leak.txt")
        self.assert_refused(ftp, "MDTM ../secret.txt")

    def test_cannot_enter_or_list_outside_root(self):
        ftp = self.login()
        self.assert_refused(ftp, "CWD outdir")
        self.assertEqual(ftp.pwd(), "/")
        with self.assertRaises(ftplib.error_perm):
            ftp.nlst("outdir")
        with self.assertRaises(ftplib.error_perm):
            ftp.retrlines("LIST outdir", lambda line: None)

    def test_cannot_write_outside_root(self):
        ftp = self.login()
        # ".." at the root stays at the root, so this lands inside it.
        ftp.storbinary("STOR ../planted.txt", io.BytesIO(b"x"))
        self.assertEqual(self.read("planted.txt"), b"x")
        # outdir is a link to the parent of the root, so these would escape.
        with self.assertRaises(ftplib.error_perm):
            ftp.storbinary("STOR outdir/planted.txt", io.BytesIO(b"x"))
        with self.assertRaises(ftplib.error_perm):
            ftp.storbinary("STOR leak.txt", io.BytesIO(b"overwritten"))
        self.assert_refused(ftp, "MKD outdir/newdir")
        self.assert_refused(ftp, "DELE outdir/secret.txt")
        self.assert_refused(ftp, "RMD outdir/data")
        self.assert_refused(ftp, "RNFR outdir/secret.txt")
        ftp.sendcmd("RNFR blob.bin")
        self.assert_refused(ftp, "RNTO outdir/moved.bin")
        self.assertTrue(os.path.isdir(self.data))
        self.assertFalse(os.path.exists(os.path.join(self.tmp, "planted.txt")))
        self.assertFalse(os.path.exists(os.path.join(self.tmp, "newdir")))
        self.assertFalse(os.path.exists(os.path.join(self.tmp, "moved.bin")))
        with open(self.secret) as f:
            self.assertEqual(f.read(), "outside")

    def test_dele_removes_link_not_target(self):
        self.login().delete("leak.txt")
        self.assertFalse(os.path.lexists(self.path("leak.txt")))
        self.assertTrue(os.path.exists(self.secret))

    def test_operations_inside_root_still_work(self):
        ftp = self.login()
        ftp.mkd("sub/inner")
        ftp.storbinary("STOR sub/inner/a.txt", io.BytesIO(b"a"))
        ftp.rename("sub/inner/a.txt", "/sub/b.txt")
        self.assertEqual(self.read("sub/b.txt"), b"a")
        ftp.delete("sub/b.txt")
        ftp.rmd("/sub/inner")
        self.assertEqual(os.listdir(self.path("sub")), [])


class PortBounceTests(FtpTestCase):
    """PORT may only point back at the client itself (RFC 2577)."""

    def port_reply(self, ftp, arg):
        try:
            return ftp.sendcmd(f"PORT {arg}")
        except ftplib.Error as e:
            return str(e)

    def test_refuses_other_hosts(self):
        ftp = self.login(False)
        for arg in ("10,0,0,1,195,80", "192,168,0,1,195,80", "127,0,0,2,195,80"):
            self.assertTrue(self.port_reply(ftp, arg).startswith("500"), arg)

    def test_refuses_privileged_ports(self):
        ftp = self.login(False)
        for arg in ("127,0,0,1,0,21", "127,0,0,1,0,80", "127,0,0,1,3,255"):
            self.assertTrue(self.port_reply(ftp, arg).startswith("500"), arg)

    def test_rejects_malformed_arguments(self):
        ftp = self.login(False)
        for arg in ("127,0,0,1,256,1", "127,0,0,1,4", "127,0,0,1,4,0,9",
                    "127,0,0,1,-4,0", "127,0,0,1,4x,0", "1e1,0,0,1,4,0"):
            self.assertTrue(self.port_reply(ftp, arg).startswith("501"), arg)

    def test_refused_port_opens_no_channel(self):
        ftp = self.login(False)
        self.port_reply(ftp, "10,0,0,1,195,80")
        with self.assertRaises(ftplib.error_temp) as ctx:
            ftp.sendcmd("RETR blob.bin")
        self.assertTrue(str(ctx.exception).startswith("425"))

    def test_own_address_is_accepted(self):
        with socket.create_server((HOST, 0)) as listener:
            hi, lo = divmod(listener.getsockname()[1], 256)
            ftp = self.login(False)
            self.assertTrue(self.port_reply(ftp, f"127,0,0,1,{hi},{lo}").startswith("200"))


class SandboxTests(FtpTestCase):
    """Each session works on its own copy of MYFTP_ROOT, deleted at logout."""

    QUOTA = 1_000_000
    extra_env = {"MYFTP_SANDBOX": "{tmp}/sessions", "MYFTP_QUOTA": str(QUOTA),
                 "MYFTP_SANDBOX_GRACE": "0"}

    def sessions(self):
        return os.listdir(os.path.join(self.tmp, "sessions"))

    def wait_for_no_sessions(self):
        for _ in range(100):
            if not self.sessions():
                return
            time.sleep(0.05)
        self.fail(f"sandboxes left behind: {self.sessions()}")

    def test_sessions_start_from_the_template_and_are_isolated(self):
        a, b = self.login(), self.login()
        a.storbinary("STOR mine.txt", io.BytesIO(b"a"))
        a.delete("blob.bin")
        self.assertNotIn("mine.txt", b.nlst())
        self.assertEqual(sha(self.fetch(b, "blob.bin")), sha(PAYLOAD))
        self.assertEqual(self.read("blob.bin"), PAYLOAD)
        self.assertFalse(os.path.exists(self.path("mine.txt")))
        self.assertEqual(len(self.sessions()), 2)

    def test_sandbox_is_deleted_at_logout(self):
        ftp = self.login()
        ftp.storbinary("STOR mine.txt", io.BytesIO(b"a"))
        ftp.quit()
        other = self.login()
        other.close()
        self.wait_for_no_sessions()

    def test_upload_over_quota_is_refused(self):
        ftp = self.login()
        left = self.QUOTA - len(PAYLOAD)
        with self.assertRaises(ftplib.error_perm) as ctx:
            ftp.storbinary("STOR big.bin", io.BytesIO(os.urandom(left + 1)))
        self.assertTrue(str(ctx.exception).startswith("552"), ctx.exception)
        ftp.sendcmd("TYPE I")
        self.assertLessEqual(ftp.size("big.bin") + len(PAYLOAD), self.QUOTA)
        ftp.delete("big.bin")
        ftp.storbinary("STOR fits.bin", io.BytesIO(os.urandom(left)))
        self.assertEqual(ftp.size("fits.bin"), left)

    def test_entry_count_is_limited(self):
        ftp = self.login()
        with self.assertRaises(ftplib.error_perm) as ctx:
            for i in range(200):
                ftp.mkd(f"d{i}")
        self.assertTrue(str(ctx.exception).startswith("552"), ctx.exception)
        self.assertLessEqual(len(ftp.nlst()), 100)

    def test_stale_sandboxes_are_removed_at_start(self):
        stale = os.path.join(self.tmp, "sessions", "session-stale")
        os.mkdir(stale)
        self.proc.terminate()
        self.proc.wait()
        self.assertTrue(self.start_server())
        self.assertFalse(os.path.exists(stale))

    def test_sandbox_inside_root_is_rejected(self):
        self.proc.terminate()
        self.proc.wait()
        env = dict(os.environ, MYFTP_ROOT=self.data,
                   MYFTP_SANDBOX=os.path.join(self.data, "sessions"))
        proc = subprocess.run([SRV, str(free_port())], cwd=self.conf, env=env,
                              capture_output=True, timeout=5)
        self.assertNotEqual(proc.returncode, 0)


class SandboxGraceTests(FtpTestCase):
    """Ended sandboxes stay for the web view, within a time and count limit."""

    extra_env = {"MYFTP_SANDBOX": "{tmp}/sessions", "MYFTP_SANDBOX_GRACE": "60",
                 "MYFTP_SANDBOX_MAX_ENDED": "2"}

    def entries(self):
        return sorted(os.listdir(os.path.join(self.tmp, "sessions")))

    def session_and_quit(self, name):
        ftp = self.login()
        ftp.storbinary(f"STOR {name}", io.BytesIO(b"x"))
        ftp.quit()

    def wait_until(self, predicate, what):
        for _ in range(100):
            if predicate():
                return
            time.sleep(0.05)
        self.fail(f"{what}; sessions dir: {self.entries()}")

    def nudge(self):
        # The parent sweeps before waiting for each connection.
        socket.create_connection((HOST, self.port), 5).close()

    def test_sandbox_stays_after_logout(self):
        self.session_and_quit("kept.txt")
        self.wait_until(lambda: any(e.endswith(".ended") for e in self.entries()), "no marker")
        box = [e for e in self.entries() if not e.endswith(".ended")][0]
        self.assertIn("kept.txt", os.listdir(os.path.join(self.tmp, "sessions", box)))
        self.nudge()
        time.sleep(0.3)
        self.assertIn(box, self.entries())

    def test_expired_sandboxes_are_swept(self):
        self.proc.terminate()
        self.proc.wait()
        self.extra_env = dict(self.extra_env, MYFTP_SANDBOX_GRACE="1")
        self.assertTrue(self.start_server())
        self.session_and_quit("a.txt")
        time.sleep(1.2)
        self.nudge()
        self.wait_until(lambda: not any(e.startswith("session-") for e in self.entries()),
                        "expired sandbox not swept")

    def test_oldest_beyond_the_cap_are_swept(self):
        for name in ("first.txt", "second.txt", "third.txt"):
            self.session_and_quit(name)
            time.sleep(1.1)  # distinct marker times
        self.nudge()
        self.wait_until(lambda: len([e for e in self.entries() if e.endswith(".ended")]) == 2,
                        "cap not enforced")
        kept = [os.listdir(os.path.join(self.tmp, "sessions", e))
                for e in self.entries() if not e.endswith(".ended")]
        self.assertNotIn(["first.txt", "hello.txt"], [sorted(k) for k in kept])
        self.assertEqual(len(kept), 2)


class LimitTests(FtpTestCase):
    """Connection counts, idle control connections and stalled transfers."""

    def restart(self, **env):
        self.proc.terminate()
        self.proc.wait()
        self.extra_env = env
        self.assertTrue(self.start_server())

    def greeting(self):
        sock = socket.create_connection((HOST, self.port), 5)
        self.addCleanup(sock.close)
        return sock, sock.makefile("rb").readline().decode()

    def open_session(self):
        # A slot is freed only after the server reaps the session, which
        # includes the readiness probe of start_server, so retry briefly.
        for _ in range(100):
            sock, line = self.greeting()
            if line.startswith("220"):
                return sock
            sock.close()
            time.sleep(0.05)
        self.fail("no session slot became free")

    def test_per_ip_limit(self):
        self.restart(MYFTP_MAX_PER_IP="2")
        first = self.open_session()
        self.open_session()
        self.assertTrue(self.greeting()[1].startswith("421"))
        first.close()
        self.open_session()

    def test_total_limit(self):
        self.restart(MYFTP_MAX_CLIENTS="1")
        self.open_session()
        self.assertTrue(self.greeting()[1].startswith("421"))

    def test_idle_control_connection_is_closed(self):
        self.restart(MYFTP_IDLE_TIMEOUT="1")
        ftp = self.login()
        time.sleep(1.5)
        reply = ftp.getline()
        self.assertTrue(reply.startswith("421"), reply)
        self.assertEqual(ftp.sock.recv(1), b"")

    def test_stalled_upload_fails(self):
        self.restart(MYFTP_DATA_TIMEOUT="1")
        ftp = self.login()
        ftp.sendcmd("TYPE I")
        data = ftp.transfercmd("STOR stalled.bin")
        self.addCleanup(data.close)
        data.sendall(b"partial")
        time.sleep(1.5)
        reply = ftp.getline()
        self.assertTrue(reply.startswith("550"), reply)
        self.assertEqual(ftp.sendcmd("NOOP")[:3], "200")

    def test_failed_login_is_delayed(self):
        ftp = ftplib.FTP(timeout=15)
        ftp.connect(HOST, self.port)
        self.addCleanup(ftp.close)
        start = time.monotonic()
        with self.assertRaises(ftplib.Error):
            ftp.login(USER, "wrong")
        self.assertGreaterEqual(time.monotonic() - start, 0.9)


class PasswordTests(FtpTestCase):
    """Hashed passwd entries, login replies and the hashpw command."""

    def connect(self):
        ftp = ftplib.FTP(timeout=30)
        ftp.connect(HOST, self.port)
        self.addCleanup(ftp.close)
        return ftp

    def reply(self, ftp, cmd):
        try:
            return ftp.sendcmd(cmd)
        except ftplib.Error as e:
            return str(e)

    def attempt(self, user, password):
        """Log in on a new connection; return both replies and the time PASS took."""
        ftp = self.connect()
        first = self.reply(ftp, f"USER {user}")
        start = time.monotonic()
        return first, self.reply(ftp, f"PASS {password}"), time.monotonic() - start

    def hashpw(self, data):
        return subprocess.run([SRV, "hashpw"], input=data, capture_output=True, timeout=60)

    def assert_hash_of(self, field, password):
        m = re.fullmatch(r"\$pbkdf2-sha256\$(\d+)\$([0-9a-f]{32})\$([0-9a-f]{64})", field)
        self.assertIsNotNone(m, field)
        self.assertEqual(int(m.group(1)), 600_000)
        digest = hashlib.pbkdf2_hmac("sha256", password, bytes.fromhex(m.group(2)), 600_000)
        self.assertEqual(m.group(3), digest.hex())

    def test_published_vectors(self):
        out = os.path.join(self.tmp, "hash_vectors")
        src = os.path.join(ROOT, "src", "server")
        subprocess.run([*os.environ.get("CC", "cc").split(), "-O2", "-std=gnu11", "-Wall", "-Werror",
                        "-I", src, "-o", out, os.path.join(ROOT, "tests", "hash_vectors.c"),
                        os.path.join(src, "sha256.c")], check=True)
        done = subprocess.run([out], capture_output=True, text=True, timeout=60)
        self.assertEqual((done.returncode, done.stdout), (0, ""))

    def test_login_matches_hashlib(self):
        # Lengths around the HMAC block size, where long keys are hashed first.
        passwords = {f"u{n}": "k" * n for n in (1, 55, 56, 63, 64, 65, 200)}
        passwords["utf8"] = "\ube44\ubc00\ubc88\ud638"
        self.write_passwd("".join(passwd_entry(u, p, 1 + i) for i, (u, p) in enumerate(passwords.items())))
        for user, password in passwords.items():
            with self.subTest(user=user):
                ftp = self.connect()
                ftp.encoding = "utf-8"
                self.assertEqual(self.reply(ftp, f"USER {user}")[:3], "331")
                self.assertEqual(self.reply(ftp, f"PASS {password}")[:3], "230")
        self.assertEqual(self.attempt("u64", "k" * 65)[1][:3], "430")

    def test_repository_passwd_is_the_demo_password(self):
        with open(os.path.join(ROOT, "passwd")) as f:
            name, field = f.read().split(":")[:2]
        self.assertEqual(name, USER)
        self.assert_hash_of(field, PASSWORD.encode())

    def test_unknown_user_is_not_revealed(self):
        # The demo user has a cheaper hash than the other entry, which must not show either.
        self.write_passwd(passwd_entry(USER, PASSWORD, 1000) + passwd_entry("other", "x", 200_000))
        known = self.attempt(USER, "wrong")
        unknown = self.attempt("nobody", "wrong")
        self.assertEqual(known[0], "331 Password is required for demo.")
        self.assertEqual(unknown[0], "331 Password is required for nobody.")
        self.assertEqual(known[1], "430 Invalid username or password")
        self.assertEqual(unknown[1], known[1])
        costly = self.attempt("other", "wrong")[2]
        # Beyond the fixed 1 s delay, all three spend the 200,000 iterations.
        for name, took in (("known", known[2]), ("unknown", unknown[2])):
            self.assertGreater(took - 1, (costly - 1) / 3, name)

    def test_failures_add_up_across_user_commands(self):
        ftp = self.connect()
        for user, code in (("demo", "430"), ("nobody", "430"), ("demo", "530")):
            self.assertEqual(self.reply(ftp, f"USER {user}")[:3], "331")
            self.assertEqual(self.reply(ftp, "PASS wrong")[:3], code)
        self.assertEqual(ftp.sock.recv(1), b"")

    def test_login_still_works_after_two_failures(self):
        ftp = self.connect()
        self.reply(ftp, "USER demo")
        # The user stays selected after 430, as released clients repeat only PASS.
        self.assertEqual(self.reply(ftp, "PASS wrong")[:3], "430")
        self.assertEqual(self.reply(ftp, "PASS")[:3], "430")
        self.assertEqual(self.reply(ftp, f"PASS {PASSWORD}")[:3], "230")

    def test_pass_needs_a_user(self):
        ftp = self.connect()
        self.assertEqual(self.reply(ftp, f"PASS {PASSWORD}")[:3], "503")
        self.assertEqual(self.reply(ftp, "USER demo")[:3], "331")
        self.assertEqual(self.reply(ftp, "USER")[:3], "430")  # forgets the earlier name
        self.assertEqual(self.reply(ftp, f"PASS {PASSWORD}")[:3], "503")
        self.assertEqual(self.reply(ftp, "USER demo")[:3], "331")
        self.assertEqual(self.reply(ftp, f"PASS {PASSWORD}")[:3], "230")

    def test_refuses_to_start_on_bad_entries(self):
        good = passwd_entry(USER, PASSWORD)
        field = good.split(":")[1]
        _, scheme, count, salt, digest = field.split("$")
        bad = {
            "plaintext": "s3cret-pw",
            "empty": "",
            "other scheme": f"$6${salt}${digest}",
            "zero iterations": f"${scheme}$0${salt}${digest}",
            "too many iterations": f"${scheme}$5000001${salt}${digest}",
            "overflowing iterations": f"${scheme}$4294968296${salt}${digest}",
            "signed iterations": f"${scheme}$+{count}${salt}${digest}",
            "short salt": f"${scheme}${count}${salt[2:]}${digest}",
            "short hash": f"${scheme}${count}${salt}${digest[:-1]}",
            "long hash": f"${scheme}${count}${salt}${digest}0",
            "bad digit": f"${scheme}${count}${salt}${digest[:-1]}g",
        }
        lines = {why: f"bob:{f}:1:1\n" for why, f in bad.items()}
        lines["no colon"] = "s3cret-pw\n"
        lines["no name"] = f":{field}\n"
        lines["long name"] = f"{'n' * 64}:{field}\n"
        for why, line in lines.items():
            with self.subTest(why):
                self.write_passwd(good + "\n" + line)
                done = subprocess.run([SRV, str(free_port())], cwd=self.conf, timeout=10,
                                      capture_output=True, text=True)
                self.assertEqual(done.returncode, 1)
                self.assertIn("passwd line 3:", done.stderr)
                self.assertIn("srv hashpw", done.stderr)
                for part in ("s3cret-pw", "bob", salt[2:], digest[:-1]):
                    self.assertNotIn(part, done.stdout + done.stderr)
        os.remove(os.path.join(self.conf, "passwd"))
        done = subprocess.run([SRV, str(free_port())], cwd=self.conf, timeout=10, capture_output=True)
        self.assertEqual(done.returncode, 1)

    def test_entry_broken_while_running_cannot_log_in(self):
        self.write_passwd(f"{USER}:{PASSWORD}:1000:1000::/:/bin/sh\n" + passwd_entry("other", "x"))
        self.assertEqual(self.attempt(USER, PASSWORD)[1][:3], "430")
        self.assertEqual(self.attempt("other", "x")[1][:3], "230")

    def test_hashpw_reads_one_line(self):
        for data, password in ((b"pass word\nignored\n", b"pass word"), (b"no newline", b"no newline"),
                               (b"crlf\r\n", b"crlf")):
            done = self.hashpw(data)
            self.assertEqual((done.returncode, done.stderr), (0, b""))
            self.assertTrue(done.stdout.endswith(b"\n"))
            self.assert_hash_of(done.stdout.decode()[:-1], password)
        self.assertNotEqual(self.hashpw(b"same\n").stdout, self.hashpw(b"same\n").stdout)

    def test_hashpw_rejects_unusable_input(self):
        for data in (b"", b"\n", b"nul\0byte\n", b"x" * 1025 + b"\n"):
            done = self.hashpw(data)
            self.assertEqual((done.returncode, done.stdout), (1, b""), data[:10])

    def hashpw_on_terminal(self, *answers):
        """Answer the prompts of hashpw on a pseudo-terminal; return its exit status,
        stdout, everything the terminal showed and whether echo is on afterwards."""
        master, slave = pty.openpty()
        self.addCleanup(os.close, master)
        # The shell owns the terminal, so it is still there for stty after an interrupt.
        proc = subprocess.Popen(
            ["sh", "-c", 'trap : INT; "$0" hashpw; echo "status $?"; stty -a', SRV],
            stdin=slave, stdout=subprocess.PIPE, stderr=slave, text=True,
            preexec_fn=lambda: (os.setsid(), fcntl.ioctl(0, termios.TIOCSCTTY, 0)))
        os.close(slave)
        self.addCleanup(proc.stdout.close)
        self.addCleanup(proc.kill)
        shown = b""
        prompts = 0
        # Read like a terminal until the shell exits: restoring the mode waits for output.
        while select.select([master], [], [], 30)[0]:
            try:
                data = os.read(master, 1024)
            except OSError:              # how Linux reports that the other side is closed
                break
            if not data:
                break
            shown += data
            if shown.count(b"assword: ") > prompts:
                os.write(master, answers[prompts])
                prompts += 1
        out, _, rest = proc.communicate(timeout=30)[0].partition("status ")
        status, _, modes = rest.partition("\n")
        return int(status), out, shown, "echo" in modes.split()

    def test_hashpw_prompts_without_echo(self):
        code, out, shown, echo = self.hashpw_on_terminal(b"typed pw\n", b"typed pw\n")
        self.assertEqual((code, echo), (0, True))
        self.assert_hash_of(out.rstrip("\n"), b"typed pw")
        self.assertNotIn(b"typed", shown)

    def test_hashpw_refuses_a_mistyped_repeat(self):
        code, out, shown, echo = self.hashpw_on_terminal(b"typed pw\n", b"other pw\n")
        self.assertEqual((code, out, echo), (1, "", True))

    def test_hashpw_restores_the_terminal_on_interrupt(self):
        code, out, _, echo = self.hashpw_on_terminal(b"\x03")
        self.assertEqual((code, out, echo), (128 + signal.SIGINT, "", True))


class MetadataTests(FtpTestCase):
    def test_size(self):
        ftp = self.login()
        ftp.sendcmd("TYPE I")
        self.assertEqual(ftp.size("blob.bin"), len(PAYLOAD))

    def test_size_missing_file(self):
        ftp = self.login()
        ftp.sendcmd("TYPE I")
        with self.assertRaises(ftplib.error_perm):
            ftp.size("nope")

    def test_mdtm_is_utc(self):
        os.utime(self.path("blob.bin"), (1_700_000_000, 1_700_000_000))
        self.assertEqual(self.login().sendcmd("MDTM blob.bin"), "213 20231114221320")

    def test_feat_advertises_extensions(self):
        feat = self.login().sendcmd("FEAT")
        for name in ("EPSV", "PASV", "MDTM", "REST STREAM", "SIZE"):
            self.assertIn(name, feat)

    def test_unknown_command_gets_a_reply(self):
        with self.assertRaises(ftplib.error_perm) as ctx:
            self.login().sendcmd("XYZZY")
        self.assertTrue(str(ctx.exception).startswith("502"))

    def test_password_is_not_logged(self):
        self.login().quit()
        logs = [os.path.join(d, "logfile") for d in (self.conf, ROOT)]
        text = ""
        for log in logs:
            if os.path.exists(log):
                with open(log) as f:
                    text += f.read()
        self.assertIn("PASS ****", text)
        self.assertNotIn(PASSWORD, text)


class BundledClientTests(FtpTestCase):
    def run_cli(self, *commands):
        script = "\n".join([USER, PASSWORD, *commands, "quit", ""])
        done = subprocess.run(
            [CLI, HOST, str(self.port)], input=script, cwd=self.local,
            capture_output=True, text=True, errors="replace", timeout=30)
        return done.stdout + done.stderr

    def local_bytes(self, name):
        with open(os.path.join(self.local, name), "rb") as f:
            return f.read()

    def test_host_name_and_login_option(self):
        done = subprocess.run(
            [CLI, "-u", f"{USER}:{PASSWORD}", "localhost", str(self.port)],
            input="help\nls\nquit\n", cwd=self.local,
            capture_output=True, text=True, timeout=30)
        self.assertIn("230 User demo logged in.", done.stdout)
        self.assertIn("get <file>", done.stdout)
        self.assertIn("blob.bin", done.stdout)
        self.assertNotIn(PASSWORD, done.stdout)

    def test_wrong_login_option_exits(self):
        done = subprocess.run(
            [CLI, "-u", f"{USER}:wrong", HOST, str(self.port)], input="",
            capture_output=True, text=True, timeout=30)
        self.assertNotEqual(done.returncode, 0)
        self.assertNotIn("ftp>", done.stdout)

    def test_unknown_host_fails_cleanly(self):
        done = subprocess.run([CLI, "no-such-host.invalid", "21"], input="",
                              capture_output=True, text=True, timeout=30)
        self.assertNotEqual(done.returncode, 0)
        self.assertIn("Cannot connect", done.stderr)

    def test_keepalive_outlasts_idle_timeout(self):
        self.proc.terminate()
        self.proc.wait()
        self.extra_env = {"MYFTP_IDLE_TIMEOUT": "2"}
        self.assertTrue(self.start_server())
        cli = subprocess.Popen(
            [CLI, "-u", f"{USER}:{PASSWORD}", HOST, str(self.port)],
            stdin=subprocess.PIPE, stdout=subprocess.PIPE, stderr=subprocess.STDOUT,
            cwd=self.local, text=True, env=dict(os.environ, MYFTP_KEEPALIVE="1"))
        time.sleep(3.5)  # longer than the server's idle timeout, with no input
        out, _ = cli.communicate("pwd\nquit\n", timeout=30)
        self.assertNotIn("421", out)
        self.assertIn('257 "/" is current directory', out)

    def test_multiline_replies_stay_in_sync(self):
        # A scripted server answers with multi-line replies (RFC 959 "123-").
        script = [
            (None, "220-Welcome\r\n220-second line\r\n220 ready\r\n"),
            ("USER", "331 Password required\r\n"),
            ("PASS", "230-Extra info\r\n230-More info\r\n230 Logged in\r\n"),
            ("PWD", '257-Note\r\n257 "/" is current directory\r\n'),
            ("QUIT", "221 Bye\r\n"),
        ]
        received = []
        with socket.create_server((HOST, 0)) as listener:
            def serve():
                conn, _ = listener.accept()
                with conn, conn.makefile("rb") as rf:
                    for expect, reply in script:
                        if expect is not None:
                            line = rf.readline().decode().strip()
                            received.append(line)
                        conn.sendall(reply.encode())
            t = threading.Thread(target=serve, daemon=True)
            t.start()
            done = subprocess.run(
                [CLI, HOST, str(listener.getsockname()[1])],
                input=f"{USER}\n{PASSWORD}\npwd\nquit\n", cwd=self.local,
                capture_output=True, text=True, timeout=15)
            t.join(5)
        self.assertEqual([r.split()[0] for r in received], ["USER", "PASS", "PWD", "QUIT"])
        self.assertIn("230 Logged in", done.stdout)
        self.assertIn('257 "/" is current directory', done.stdout)
        self.assertIn("221 Bye", done.stdout)

    def test_get_passive_then_active(self):
        out = self.run_cli("get blob.bin", "passive off", "get blob.bin")
        self.assertIn("PASV", out)
        self.assertIn("PORT ", out)
        self.assertEqual(self.local_bytes("blob.bin"), PAYLOAD)

    def test_reget_continues_partial_download(self):
        with open(os.path.join(self.local, "blob.bin"), "wb") as f:
            f.write(PAYLOAD[:50_000])
        out = self.run_cli("reget blob.bin")
        self.assertIn("REST 50000", out)
        self.assertIn(f"OK. {len(PAYLOAD) - 50_000} bytes", out)
        self.assertEqual(self.local_bytes("blob.bin"), PAYLOAD)

    def test_reget_active_mode(self):
        with open(os.path.join(self.local, "blob.bin"), "wb") as f:
            f.write(PAYLOAD[:7])
        self.run_cli("passive off", "reget blob.bin")
        self.assertEqual(self.local_bytes("blob.bin"), PAYLOAD)

    def test_reget_complete_file_transfers_nothing(self):
        shutil.copy(self.path("blob.bin"), self.local)
        out = self.run_cli("reget blob.bin")
        self.assertIn("Already complete.", out)
        self.assertNotIn("RETR", out)

    def test_reput_continues_partial_upload(self):
        with open(os.path.join(self.local, "up.bin"), "wb") as f:
            f.write(PAYLOAD)
        with open(self.path("up.bin"), "wb") as f:
            f.write(PAYLOAD[:50_000])
        out = self.run_cli("reput up.bin")
        self.assertIn("REST 50000", out)
        self.assertEqual(self.read("up.bin"), PAYLOAD)

    def test_size_and_modtime(self):
        os.utime(self.path("blob.bin"), (1_700_000_000, 1_700_000_000))
        out = self.run_cli("size blob.bin", "modtime blob.bin")
        self.assertIn(f"213 {len(PAYLOAD)}", out)
        self.assertIn("213 20231114221320", out)


@unittest.skipUnless(shutil.which("curl"), "curl is not installed")
class CurlInteropTests(FtpTestCase):
    def curl(self, *args):
        url = f"ftp://{HOST}:{self.port}/"
        return subprocess.run(
            ["curl", "-sS", "--max-time", "20", "-u", f"{USER}:{PASSWORD}", *args[1:], url + args[0]],
            capture_output=True, cwd=self.local)

    def assert_download(self, *flags):
        out = os.path.join(self.local, "out.bin")
        done = self.curl("blob.bin", "-o", out, *flags)
        self.assertEqual(done.returncode, 0, done.stderr)
        with open(out, "rb") as f:
            self.assertEqual(f.read(), PAYLOAD)

    def test_epsv_download(self):
        self.assert_download()

    def test_pasv_download(self):
        self.assert_download("--disable-epsv")

    def test_active_download(self):
        self.assert_download("-P", HOST)

    def test_resume_download(self):
        with open(os.path.join(self.local, "out.bin"), "wb") as f:
            f.write(PAYLOAD[:12_345])
        self.assert_download("-C", "-")

    def test_upload(self):
        src = os.path.join(self.local, "src.bin")
        with open(src, "wb") as f:
            f.write(PAYLOAD)
        done = self.curl("up.bin", "-T", src)
        self.assertEqual(done.returncode, 0, done.stderr)
        self.assertEqual(self.read("up.bin"), PAYLOAD)

    def test_resume_upload(self):
        src = os.path.join(self.local, "src.bin")
        with open(src, "wb") as f:
            f.write(PAYLOAD)
        with open(self.path("up.bin"), "wb") as f:
            f.write(PAYLOAD[:9_999])
        done = self.curl("up.bin", "-T", src, "-C", "-")
        self.assertEqual(done.returncode, 0, done.stderr)
        self.assertEqual(self.read("up.bin"), PAYLOAD)


if __name__ == "__main__":
    unittest.main()
