"""End-to-end tests: run the real server and talk to it over TCP."""
import ftplib
import hashlib
import io
import os
import re
import shutil
import signal
import socket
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


def child_pids(pid):
    """Return the PIDs of a process's children (the live sessions of a server)."""
    if not os.path.isdir("/proc/self"):
        done = subprocess.run(["pgrep", "-P", str(pid)], capture_output=True, text=True)
        return {int(p) for p in done.stdout.split()}
    children = set()
    for name in filter(str.isdigit, os.listdir("/proc")):
        try:
            with open(f"/proc/{name}/stat") as f:
                if int(f.read().rpartition(")")[2].split()[1]) == pid:
                    children.add(int(name))
        except OSError:
            pass  # that process is gone
    return children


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

        self.assertTrue(self.start_server(), "server did not start")

    def start_server(self):
        # free_port() can race with other sockets, so retry if bind() fails.
        return any(self.try_start_server() for _ in range(5))

    def try_start_server(self):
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
        for _ in range(100):  # the readiness probe of start_server had a sandbox too
            if len(self.sessions()) == 2:
                break
            time.sleep(0.05)
        self.assertEqual(len(self.sessions()), 2)

    def test_sandbox_is_deleted_at_logout(self):
        ftp = self.login()
        ftp.storbinary("STOR mine.txt", io.BytesIO(b"a"))
        ftp.quit()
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
        open(stale + ".ended", "w").close()
        self.proc.kill()  # a clean stop would delete them already
        self.proc.wait()
        self.assertTrue(self.start_server())
        self.assertFalse(os.path.exists(stale))
        self.assertFalse(os.path.exists(stale + ".ended"))

    def test_sandbox_inside_root_is_rejected(self):
        self.proc.terminate()
        self.proc.wait()
        env = dict(os.environ, MYFTP_ROOT=self.data,
                   MYFTP_SANDBOX=os.path.join(self.data, "sessions"))
        proc = subprocess.run([SRV, str(free_port())], cwd=self.conf, env=env,
                              capture_output=True, timeout=5)
        self.assertNotEqual(proc.returncode, 0)

    def test_relative_paths_work(self):
        self.proc.terminate()
        self.proc.wait()
        os.symlink(self.data, os.path.join(self.conf, "template"))
        os.symlink(os.path.join(self.tmp, "sessions"), os.path.join(self.conf, "boxes"))
        self.extra_env = dict(self.extra_env, MYFTP_SANDBOX="boxes", MYFTP_ROOT="template")
        self.assertTrue(self.start_server())
        ftp = self.login()
        ftp.storbinary("STOR mine.txt", io.BytesIO(b"a"))
        self.assertEqual(sorted(ftp.nlst()), ["blob.bin", "mine.txt"])
        self.assertFalse(os.path.exists(self.path("mine.txt")))
        ftp.quit()
        self.wait_for_no_sessions()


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
        box = [e for e in self.entries() if e.endswith(".ended")][0][:-len(".ended")]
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
        self.wait_until(lambda: [e.endswith(".ended") for e in self.entries()].count(True) == 2
                        and len(self.entries()) == 4, "cap not enforced")
        kept = [os.listdir(os.path.join(self.tmp, "sessions", e))
                for e in self.entries() if not e.endswith(".ended")]
        self.assertNotIn(["first.txt", "hello.txt"], [sorted(k) for k in kept])
        self.assertEqual(len(kept), 2)


class SessionEndTests(FtpTestCase):
    """The parent settles every sandbox itself, however the session or the server ends.

    None of these tests connects again after a session dies, and they give up
    before the 30-second sweep, so only the end of the process can trigger the cleanup.
    """

    extra_env = {"MYFTP_SANDBOX": "{tmp}/sessions", "MYFTP_SANDBOX_GRACE": "60",
                 "MYFTP_SANDBOX_MAX_ENDED": "4", "MYFTP_LOG": "{tmp}/log",
                 # In sanitizer builds, let signals and core limits work as in plain ones.
                 "ASAN_OPTIONS": "handle_segv=0:handle_abort=0:disable_coredump=0"}

    def setUp(self):
        super().setUp()
        self.settle()

    def entries(self):
        return sorted(os.listdir(os.path.join(self.tmp, "sessions")))

    def sessions(self):
        return child_pids(self.proc.pid)

    def log(self):
        with open(os.path.join(self.tmp, "log")) as f:
            return f.read()

    def wait_until(self, predicate, what):
        deadline = time.monotonic() + 15
        while time.monotonic() < deadline:
            if predicate():
                return
            time.sleep(0.02)
        self.fail(f"{what}; sessions dir: {self.entries()}")

    def settle(self):
        """Wait until the readiness probe of start_server is gone."""
        # Connections are accepted in order, so after this greeting the probe has a process.
        with socket.create_connection((HOST, self.port), 5) as sock:
            self.assertEqual(sock.recv(3), b"220")
        self.wait_until(lambda: not self.sessions() and not self.entries(),
                        "the readiness probe is still connected")

    def connect(self):
        """Open a session without logging in; return (ftp, pid, sandbox name)."""
        pids, boxes = self.sessions(), set(self.entries())
        ftp = ftplib.FTP(timeout=15)
        ftp.connect(HOST, self.port)  # returns after the greeting
        self.addCleanup(ftp.close)
        (pid,) = self.sessions() - pids
        (box,) = set(self.entries()) - boxes
        return ftp, pid, box

    def test_killed_session_is_marked_as_ended(self):
        for sig in (signal.SIGKILL, signal.SIGSEGV, signal.SIGABRT):
            with self.subTest(sig.name):
                ftp, pid, box = self.connect()
                ftp.login(USER, PASSWORD)
                ftp.storbinary("STOR note.txt", io.BytesIO(b"x"))
                os.kill(pid, sig)
                self.wait_until(lambda: box + ".ended" in self.entries(), "no marker")
                with open(os.path.join(self.tmp, "sessions", box + ".ended")) as f:
                    self.assertAlmostEqual(int(f.read()), time.time() + 60, delta=5)
                self.assertEqual(sorted(os.listdir(os.path.join(self.tmp, "sessions", box))),
                                 ["blob.bin", "note.txt"])
                self.assertIn(f"Session process {pid} was killed by signal {int(sig)}", self.log())
                self.assertNotIn(box.removeprefix("session-"), self.log())

    def test_cap_holds_for_killed_sessions(self):
        opened = [self.connect() for _ in range(6)]
        for ftp, _, _ in opened:
            ftp.login(USER, PASSWORD)
        for _, pid, _ in opened:
            os.kill(pid, signal.SIGKILL)
        self.wait_until(lambda: not self.sessions() and len(self.entries()) == 8,
                        "cap not enforced")
        boxes = [e for e in self.entries() if not e.endswith(".ended")]
        self.assertEqual(self.entries(), sorted(boxes + [b + ".ended" for b in boxes]))
        for _, _, box in opened:
            self.assertNotIn(box.removeprefix("session-"), self.log())

    def test_killed_before_login_leaves_nothing(self):
        ftp, pid, _ = self.connect()
        ftp.sendcmd(f"USER {USER}")
        os.kill(pid, signal.SIGKILL)
        self.wait_until(lambda: not self.entries(), "sandbox left behind")

    def test_killed_while_copying_leaves_nothing(self):
        size = 1 << 30
        with open(self.path("huge.bin"), "wb") as f:
            f.truncate(size)  # sparse: only the copy takes time and space
        ftp, pid, box = self.connect()
        ftp.sendcmd(f"USER {USER}")
        copy = os.path.join(self.tmp, "sessions", box, "huge.bin")
        ftp.putcmd(f"PASS {PASSWORD}")
        self.wait_until(lambda: os.path.exists(copy), "copy did not start")
        os.kill(pid, signal.SIGSTOP)
        self.assertLess(os.path.getsize(copy), size, "the copy finished too early to test")
        os.kill(pid, signal.SIGKILL)
        self.wait_until(lambda: not self.entries(), "sandbox left behind")

    def test_sessions_cannot_dump_core(self):
        import resource
        soft, hard = resource.getrlimit(resource.RLIMIT_CORE)
        self.addCleanup(resource.setrlimit, resource.RLIMIT_CORE, (soft, hard))
        resource.setrlimit(resource.RLIMIT_CORE, (hard, hard))
        self.proc.terminate()
        self.proc.wait()
        self.assertTrue(self.start_server())
        self.settle()
        ftp, pid, box = self.connect()
        ftp.login(USER, PASSWORD)
        if os.path.exists(f"/proc/{pid}/limits"):
            with open(f"/proc/{pid}/limits") as f:
                self.assertRegex(f.read(), r"Max core file size +0 +0 ")
        os.kill(pid, signal.SIGSEGV)
        self.wait_until(lambda: box + ".ended" in self.entries(), "no marker")
        self.assertEqual(os.listdir(os.path.join(self.tmp, "sessions", box)), ["blob.bin"])

    def test_stop_signals_end_everything_promptly(self):
        for sig in (signal.SIGTERM, signal.SIGINT):
            with self.subTest(sig.name):
                ended, _, box = self.connect()
                ended.login(USER, PASSWORD)
                ended.quit()
                self.wait_until(lambda: box + ".ended" in self.entries(), "no marker")
                live, _, _ = self.connect()
                live.login(USER, PASSWORD)
                pids = self.sessions()
                self.proc.send_signal(sig)
                self.assertEqual(self.proc.wait(timeout=5), 0)
                try:
                    self.assertEqual(live.sock.recv(1), b"")
                except ConnectionResetError:
                    pass
                for pid in pids:
                    with self.assertRaises(ProcessLookupError):
                        os.kill(pid, 0)
                self.assertEqual(self.entries(), [])
                self.assertTrue(self.log().endswith("Server is terminated\n"), self.log())
                self.assertTrue(self.start_server())
                self.settle()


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
