"""End-to-end tests: run the real server and talk to it over TCP."""
import ftplib
import hashlib
import io
import os
import re
import resource
import shutil
import signal
import socket
import struct
import subprocess
import tempfile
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


class FtpTestCase(unittest.TestCase):
    extra_env = {}  # server environment on top of MYFTP_ROOT; values may use {tmp}

    def setUp(self):
        self.tmp = tempfile.mkdtemp(prefix="myftp-")
        self.conf = os.path.join(self.tmp, "conf")
        self.data = os.path.join(self.tmp, "data")
        self.local = os.path.join(self.tmp, "local")
        for d in (self.conf, self.data, self.local):
            os.mkdir(d)
        for name in ("passwd", "access.txt", "motd"):
            shutil.copy(os.path.join(ROOT, name), self.conf)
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

    def test_quoted_names_round_trip(self):
        # No spaces: the names only need the client's escapes.
        for name, typed in (('q"uote.txt', '"q\\"uote.txt"'), ("back\\slash.txt", '"back\\\\slash.txt"'),
                            ("don't.txt", "don't.txt"), ("한글.txt", '"한글.txt"')):
            with self.subTest(name=name):
                local = os.path.join(self.local, name)
                with open(local, "wb") as f:
                    f.write(PAYLOAD[:5000])
                self.run_cli(f"put {typed}")
                self.assertEqual(self.read(name), PAYLOAD[:5000])
                os.remove(local)
                self.run_cli(f"get {typed}", f"delete {typed}")
                self.assertEqual(self.local_bytes(name), PAYLOAD[:5000])
                self.assertFalse(os.path.exists(self.path(name)))

    def test_refused_login_starts_over(self):
        done = subprocess.run(
            [CLI, HOST, str(self.port)], input=f"{USER}\nwrong\n{USER}\n{PASSWORD}\npwd\nquit\n",
            capture_output=True, text=True, timeout=30)
        self.assertEqual(done.stdout.count("Name : "), 2)
        self.assertIn("230 User demo logged in.", done.stdout)
        self.assertIn("257", done.stdout)

    def test_failed_local_write_is_reported(self):
        def limit_file_size():
            signal.signal(signal.SIGXFSZ, signal.SIG_IGN)  # so write() fails with EFBIG
            resource.setrlimit(resource.RLIMIT_FSIZE, (100_000, 100_000))

        done = subprocess.run(
            [CLI, "-u", f"{USER}:{PASSWORD}", HOST, str(self.port)],
            input="get blob.bin\npwd\nquit\n", cwd=self.local, preexec_fn=limit_file_size,
            capture_output=True, text=True, timeout=30)
        self.assertIn("Error: cannot write local file", done.stderr)
        self.assertNotIn("OK.", done.stdout)
        self.assertIn("PWD\n257 ", done.stdout)

    def test_uncreatable_local_file_keeps_replies_in_sync(self):
        os.mkdir(os.path.join(self.local, "blob.bin"))
        out = self.run_cli("get blob.bin", "pwd")
        self.assertIn("Error: cannot create local file", out)
        self.assertIn("PWD\n257 ", out)


class ScriptedServer:
    """A small FTP server for one client session that records the exact command bytes.

    replies maps a verb to a reply, or to a function of (server, argument bytes) that
    returns one; a list gives successive replies, repeating the last. Without an entry,
    PASV and PORT set up a data channel and the other verbs get a plausible success.
    """

    DEFAULTS = {
        "USER": "331 Password required", "PASS": "230 Logged in", "QUIT": "221 Bye",
        "TYPE": "201 Type set", "RNFR": "350 Ready", "REST": "350 Restarting", "SIZE": "213 1",
    }

    def __init__(self, replies=None):
        self.replies = {k: list(v) if isinstance(v, list) else [v] for k, v in (replies or {}).items()}
        self.received = []       # complete lines as sent, with their line endings
        self.uploaded = None
        self.port_target = None  # from PORT, until a transfer connects to it
        self.pasv = None

    def __enter__(self):
        self.listener = socket.create_server((HOST, 0))
        self.port = self.listener.getsockname()[1]
        self.thread = threading.Thread(target=self.serve, daemon=True)
        self.thread.start()
        return self

    def __exit__(self, *exc):
        self.listener.close()
        self.thread.join(20)
        if self.pasv is not None:
            self.pasv.close()

    def verbs(self):
        return [line.split()[0].decode() for line in self.received]

    def after_login(self):
        """The received lines between PASS and QUIT."""
        return self.received[2:-1]

    def reply(self, text):
        self.conn.sendall(text.encode() + b"\r\n")

    def serve(self):
        self.conn, _ = self.listener.accept()
        self.conn.settimeout(30)
        with self.conn, self.conn.makefile("rb") as rf:
            self.reply("220 ready")
            for line in rf:
                self.received.append(line)
                verb, _, arg = line.rstrip(b"\r\n").partition(b" ")
                verb = verb.decode("ascii", "replace")
                script = self.replies.get(verb)
                if script:
                    answer = script.pop(0) if len(script) > 1 else script[0]
                else:
                    answer = getattr(self, "do_" + verb, self.DEFAULTS.get(verb, "200 ok"))
                if callable(answer):
                    answer = answer(self, arg) if script else answer(arg)
                if answer is not None:
                    self.reply(answer)
                if verb == "QUIT":
                    return

    def do_PASV(self, arg):
        self.pasv = socket.create_server((HOST, 0))
        hi, lo = divmod(self.pasv.getsockname()[1], 256)
        return f"227 Entering Passive Mode (127,0,0,1,{hi},{lo})."

    def do_PORT(self, arg):
        f = [int(x) for x in arg.split(b",")]
        self.port_target = (".".join(map(str, f[:4])), f[4] * 256 + f[5])
        return "200 PORT ok"

    def open_data(self):
        """Connect only now, after the transfer command, as many servers do."""
        if self.port_target is not None:
            target, self.port_target = self.port_target, None
            return socket.create_connection(target, 5)
        conn, _ = self.pasv.accept()
        self.pasv.close()
        self.pasv = None
        return conn

    def do_RETR(self, arg):
        self.reply("150 Opening data connection")
        with self.open_data() as data:
            data.sendall(PAYLOAD)
        return "226 Done"

    do_NLST = do_LIST = do_RETR

    def do_STOR(self, arg):
        self.reply("150 Opening data connection")
        with self.open_data() as data, data.makefile("rb") as rf:
            self.uploaded = rf.read()
        return "226 Done"


class ScriptedClientTests(unittest.TestCase):
    """The bundled client against scripted servers, checking the bytes it sends."""

    SWITCHED = "Switching to passive mode"

    def setUp(self):
        self.local = tempfile.mkdtemp(prefix="myftp-cli-")
        self.addCleanup(shutil.rmtree, self.local, True)

    def run_cli(self, server, *commands, login=(USER, PASSWORD), args=(), quit=True):
        script = "\n".join([*login, *commands, *(["quit"] if quit else []), ""])
        done = subprocess.run(
            [CLI, *args, HOST, str(server.port)], input=script.encode(), cwd=self.local,
            capture_output=True, timeout=40)
        self.returncode = done.returncode
        out = (done.stdout + done.stderr).decode("utf-8", "replace")
        self.assertNotIn("Sanitizer", out)
        return out

    def write_local(self, name, data=PAYLOAD):
        with open(os.path.join(self.local, name), "wb") as f:
            f.write(data)

    def read_local(self, name):
        with open(os.path.join(self.local, name), "rb") as f:
            return f.read()

    # Names

    def test_names_are_sent_byte_for_byte(self):
        cases = [
            ('cd "my dir"', "CWD my dir"),
            ("cd ..", "CDUP"),
            ("delete my\\ file.txt", "DELE my file.txt"),
            ('delete " lead  and trail "', "DELE  lead  and trail "),
            ('mkdir "q\\"x\\\\y"', 'MKD q"x\\y'),
            ('mkdir say\\"hi\\"', 'MKD say"hi"'),
            ("rmdir don't", "RMD don't"),
            ("rmdir a\\b", "RMD a\\b"),
            ('size "한글 이름.txt"', "SIZE 한글 이름.txt"),
            ('  modtime\ta" "b  ', "MDTM a b"),
            ('delete one "two 2"', "DELE one", "DELE two 2"),
            ('rename "a  b" c\\ d', "RNFR a  b", "RNTO c d"),
        ]
        with ScriptedServer() as server:
            self.run_cli(server, *(c[0] for c in cases))
        expected = [f"{line}\r\n".encode() for c in cases for line in c[1:]]
        self.assertEqual(server.after_login(), expected)

    def test_transfer_names_with_spaces(self):
        self.write_local("my up.bin")
        with ScriptedServer() as server:
            self.run_cli(server, 'get "some dir/my file.bin"', "put my\\ up.bin",
                         'ls -l "my dir"', "ls -a", "ls", 'dir "my dir"')
        sent = [line for line in server.after_login() if line != b"PASV\r\n"]
        self.assertEqual(sent, [
            b"RETR some dir/my file.bin\r\n", b"STOR my up.bin\r\n", b"NLST -l my dir\r\n",
            b"NLST -a\r\n", b"NLST\r\n", b"LIST my dir\r\n"])
        self.assertEqual(self.read_local("my file.bin"), PAYLOAD)
        self.assertEqual(server.uploaded, PAYLOAD)

    def test_resume_names_with_spaces(self):
        self.write_local("my up.bin", b"0123456789")
        with ScriptedServer({"SIZE": "213 4"}) as server:
            self.run_cli(server, 'reput "my up.bin"')
        self.assertEqual(server.after_login(), [
            b"SIZE my up.bin\r\n", b"PASV\r\n", b"REST 4\r\n", b"STOR my up.bin\r\n"])
        self.assertEqual(server.uploaded, b"456789")

    def test_unusable_input_sends_nothing(self):
        cases = {
            'delete "open quote': "unclosed quote",
            "delete " + " ".join(f"f{i}" for i in range(70)): "too many words",
            'delete good ""': "argument is empty",
            'rename good ""': "argument is empty",
            'ls -l ""': "argument is empty",
            'cd ""': "argument is empty",
            "delete a\rb": "line break",
            "delete a\0b": "NUL",
            "delete " + "x" * 4090: "too long",
            "rename good " + "x" * 5000: "too long",
            "reget " + "x" * 5000: "too long",
        }
        for command, message in cases.items():
            with self.subTest(command=command[:30]), ScriptedServer() as server:
                out = self.run_cli(server, command)
                self.assertEqual(server.after_login(), [])
                self.assertIn(message, out)

    def test_long_input_is_one_command(self):
        # The old client cut lines at 959 bytes and ran the rest as a second command.
        name = "x" * 954 + "delete blob"
        longest = "y" * (4096 - len("SIZE \r\n"))
        with ScriptedServer() as server:
            self.run_cli(server, f'size "{name}"', "size " + longest)
        self.assertEqual(server.after_login(),
                         [f"SIZE {name}\r\n".encode(), f"SIZE {longest}\r\n".encode()])

    def test_most_words_in_one_command(self):
        names = [f"f{i}" for i in range(62)]
        with ScriptedServer() as server:
            self.run_cli(server, "delete " + " ".join(names))
        self.assertEqual(server.after_login(), [f"DELE {n}\r\n".encode() for n in names])

    def test_login_option_cannot_inject_commands(self):
        for option, sent in ((f"{USER}\nMKD x:{PASSWORD}", 0), (f"{USER}:{PASSWORD}\nMKD x", 1),
                             (f"{USER}:{PASSWORD}\rMKD x", 1)):
            with self.subTest(option=option), ScriptedServer() as server:
                out = self.run_cli(server, login=(), args=("-u", option), quit=False)
                self.assertNotEqual(self.returncode, 0)
            self.assertEqual(server.received, [b"USER demo\r\n"][:sent])
            self.assertNotIn(PASSWORD, out)

    # Replies and login

    def test_overlong_replies_stay_in_sync(self):
        with ScriptedServer({"SIZE": "550 " + "n" * 5000 + ": no such file",
                             "PWD": "257-" + "m" * 5000 + "\r\n257 \"/here\""}) as server:
            out = self.run_cli(server, "size a", "pwd", "modtime b")
        self.assertEqual(server.verbs()[2:], ["SIZE", "PWD", "MDTM", "QUIT"])
        order = [out.index(s) for s in ("550 nnn", "PWD\n257-mmm", '257 "/here"',
                                        "MDTM b\n200 ok", "QUIT\n221 Bye")]
        self.assertEqual(order, sorted(order))

    def test_refused_login_asks_for_the_name_again(self):
        # Servers that refuse an unknown name at USER, and servers that always answer 331.
        for replies, login, expected in (
                ({"USER": ["430 Invalid", "331 ok"], "PASS": ["430 Invalid", "230 in"]},
                 ("nobody", "demo", "wrong", "demo", "my pass word"),
                 ["USER nobody", "USER demo", "PASS wrong", "USER demo", "PASS my pass word"]),
                ({"PASS": ["430 Invalid", "230 in"]}, ("nobody", "", "", "demo", "demo123"),
                 ["USER nobody", "PASS", "USER demo", "PASS demo123"])):
            with self.subTest(login=login), ScriptedServer(replies) as server:
                out = self.run_cli(server, "pwd", login=login)
                self.assertEqual([r.decode() for r in server.received],
                                 [f"{e}\r\n" for e in [*expected, "PWD", "QUIT"]])
                self.assertNotIn(login[-1], out)

    def test_login_ends_on_530(self):
        with ScriptedServer({"PASS": "530 Failed"}) as server:
            self.run_cli(server, "pwd")
        self.assertNotEqual(self.returncode, 0)
        self.assertEqual(server.verbs(), ["USER", "PASS"])

    # Active mode

    def test_active_server_that_connects_after_the_command(self):
        self.write_local("up.bin")
        with ScriptedServer() as server:
            out = self.run_cli(server, "passive off", "get blob.bin", "put up.bin")
        self.assertEqual(server.verbs()[2:], ["PORT", "RETR", "PORT", "STOR", "QUIT"])
        self.assertNotIn(self.SWITCHED, out)
        self.assertEqual(self.read_local("blob.bin"), PAYLOAD)
        self.assertEqual(server.uploaded, PAYLOAD)

    def test_active_server_that_connects_before_150(self):
        def retr(server, arg):
            with server.open_data() as data:
                server.reply("150 Opening data connection")
                data.sendall(PAYLOAD)
            return "226 Done"

        with ScriptedServer({"RETR": retr}) as server:
            out = self.run_cli(server, "passive off", "get blob.bin")
        self.assertNotIn(self.SWITCHED, out)
        self.assertEqual(self.read_local("blob.bin"), PAYLOAD)

    def test_refused_port_falls_back_to_passive(self):
        with ScriptedServer({"PORT": "500 Illegal PORT command."}) as server:
            out = self.run_cli(server, "passive off", "get blob.bin", "get blob.bin",
                               "passive off", "get blob.bin")
        self.assertEqual(server.verbs()[2:], ["PORT", "PASV", "RETR", "PASV", "RETR",
                                              "PORT", "PASV", "RETR", "QUIT"])
        self.assertEqual(out.count(self.SWITCHED), 2)
        self.assertEqual(self.read_local("blob.bin"), PAYLOAD)

    def failing_in_active_mode(self, verb, fail):
        """A reply function that calls fail for a PORT transfer and serves a PASV one."""
        def answer(server, arg):
            if server.port_target is not None:
                return fail(server)
            return getattr(server, "do_" + verb)(arg)
        return answer

    def test_425_falls_back_to_passive(self):
        def fail(server):
            server.port_target = None
            server.reply("150 Opening data connection")
            return "425 Cannot open data connection."

        self.write_local("up.bin")
        self.write_local("blob.bin", PAYLOAD[:1000])
        with ScriptedServer({"RETR": self.failing_in_active_mode("RETR", fail),
                             "STOR": self.failing_in_active_mode("STOR", fail),
                             "SIZE": "213 1000"}) as server:
            out = self.run_cli(server, "passive off", "put up.bin",
                               "passive off", "reput up.bin", "pwd")
        self.assertEqual(server.verbs()[2:], [
            "PORT", "STOR", "PASV", "STOR",
            "SIZE", "PORT", "REST", "STOR", "PASV", "REST", "STOR", "PWD", "QUIT"])
        self.assertEqual(out.count(self.SWITCHED), 2)
        self.assertIn(f"OK. {len(PAYLOAD)} bytes is sent.", out)
        self.assertEqual(server.uploaded, PAYLOAD[1000:])

    def test_reset_before_any_data_falls_back_to_passive(self):
        def fail(server):
            server.reply("150 Opening data connection")
            reset(server.open_data())
            return "426 Connection closed; transfer aborted."

        with ScriptedServer({"RETR": self.failing_in_active_mode("RETR", fail)}) as server:
            out = self.run_cli(server, "passive off", "get blob.bin")
        self.assertIn(self.SWITCHED, out)
        self.assertEqual(self.read_local("blob.bin"), PAYLOAD)

    def test_no_connection_falls_back_after_a_timeout(self):
        def fail(server):
            server.port_target = None
            server.reply("150 Opening data connection")  # and never connects

        # Both servers at once, because each costs the full 10 second wait.
        results = {}

        def session(late):
            local = os.path.join(self.local, str(late))
            os.mkdir(local)
            replies = {"RETR": self.failing_in_active_mode("RETR", fail)}
            if late:
                replies["PASV"] = lambda s, a: (s.reply("425 Too late."), s.do_PASV(a))[1]
            with ScriptedServer(replies) as server:
                start = time.monotonic()
                done = subprocess.run(
                    [CLI, "-u", "demo:demo123", HOST, str(server.port)], cwd=local,
                    input="passive off\nget blob.bin\npwd\nquit\n", capture_output=True,
                    text=True, timeout=40)
            with open(os.path.join(local, "blob.bin"), "rb") as f:
                results[late] = (server.verbs(), done.stdout, time.monotonic() - start, f.read())

        threads = [threading.Thread(target=session, args=(late,)) for late in (False, True)]
        for t in threads:
            t.start()
        for t in threads:
            t.join()
        for late in (False, True):
            verbs, out, seconds, data = results[late]
            self.assertEqual(verbs[2:], ["PORT", "RETR", "PASV", "RETR", "PWD", "QUIT"])
            self.assertIn(self.SWITCHED, out)
            self.assertIn("PWD\n200 ok", out)
            self.assertEqual(data, PAYLOAD)
            self.assertGreaterEqual(seconds, 9.9)
            self.assertLess(seconds, 20)

    def test_missing_file_does_not_switch_modes(self):
        with ScriptedServer({"RETR": "550 No such file"}) as server:
            out = self.run_cli(server, "passive off", "get nope", "get nope")
        self.assertEqual(server.verbs()[2:], ["PORT", "RETR", "PORT", "RETR", "QUIT"])
        self.assertNotIn(self.SWITCHED, out)
        self.assertFalse(os.path.exists(os.path.join(self.local, "nope")))

    def test_failed_passive_transfer_is_not_retried(self):
        def fail(server, arg):
            server.reply("150 Opening data connection")
            server.open_data().close()
            return "425 Cannot open data connection."

        with ScriptedServer({"RETR": fail}) as server:
            self.run_cli(server, "get blob.bin")
        self.assertEqual(server.verbs()[2:], ["PASV", "RETR", "QUIT"])

    def test_active_mode_ignores_other_hosts(self):
        def retr(server, arg):
            server.reply("150 Opening data connection")
            other = socket.create_connection(server.port_target, 5, source_address=("127.0.0.2", 0))
            with other:
                other.settimeout(5)
                self.assertEqual(other.recv(1), b"")  # closed by the client
            with server.open_data() as data:
                data.sendall(PAYLOAD)
            return "226 Done"

        try:
            with socket.socket() as probe:
                probe.bind(("127.0.0.2", 0))
        except OSError:
            self.skipTest("127.0.0.2 is not a local address here")
        with ScriptedServer({"RETR": retr}) as server:
            out = self.run_cli(server, "passive off", "get blob.bin")
        self.assertIn("not from the server", out)
        self.assertEqual(self.read_local("blob.bin"), PAYLOAD)

    # Transfer errors

    def test_broken_download_is_reported(self):
        def retr(server, arg):
            server.reply("150 Opening data connection")
            data = server.open_data()
            data.sendall(PAYLOAD[:1000])
            time.sleep(0.3)  # let the client read it before the reset
            reset(data)
            return "226 Done"  # wrong: the client saw the connection break

        with ScriptedServer({"RETR": retr}) as server:
            out = self.run_cli(server, "get blob.bin", "pwd")
        self.assertIn("Error: data connection failed", out)
        self.assertNotIn("OK.", out)
        self.assertIn("PWD\n200 ok", out)
        self.assertEqual(server.verbs()[2:], ["PASV", "RETR", "PWD", "QUIT"])


def reset(sock):
    """Close a TCP connection with RST instead of FIN."""
    sock.setsockopt(socket.SOL_SOCKET, socket.SO_LINGER, struct.pack("ii", 1, 0))
    sock.close()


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
