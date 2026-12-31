"""End-to-end tests: run the real server and talk to it over TCP."""
import calendar
import fcntl
import ftplib
import glob
import hashlib
import io
import os
import pty
import re
import resource
import select
import shutil
import signal
import socket
import struct
import subprocess
import sys
import tempfile
import termios
import threading
import time
import unittest
import urllib.parse

ROOT = os.path.dirname(os.path.dirname(os.path.abspath(__file__)))
SRV = os.path.join(ROOT, "srv")
CLI = os.path.join(ROOT, "cli")
HOST = "127.0.0.1"
HOST6 = "::1"
USER, PASSWORD = "demo", "demo123"
PAYLOAD = os.urandom(300_000) + b"\r\n\n\r\x00" * 100


def free_port():
    with socket.socket() as s:
        s.bind((HOST, 0))
        return s.getsockname()[1]


def can_bind(host):
    try:
        socket.create_server((host, 0), family=socket.AF_INET6 if ":" in host else socket.AF_INET).close()
        return True
    except OSError:
        return False


HAS_IPV6 = can_bind(HOST6)


def localhost_addresses():
    """The addresses of localhost, in the order a client tries them."""
    return [a[4][0] for a in socket.getaddrinfo("localhost", 21, type=socket.SOCK_STREAM)]


def link_local_address():
    """An fe80:: address of this machine with its scope, or None."""
    try:
        with open("/proc/net/if_inet6") as f:
            for address, *_, name in map(str.split, f):
                if address.startswith("fe80"):
                    return socket.inet_ntop(socket.AF_INET6, bytes.fromhex(address)) + "%" + name
    except OSError:
        return "fe80::1%lo0" if sys.platform == "darwin" else None
    return None


class StalledListener:
    """A port on which new connections are neither accepted nor refused, because its backlog is full."""

    def __init__(self, host, port=0):
        family = socket.AF_INET6 if ":" in host else socket.AF_INET
        self.sockets = [socket.create_server((host, port), family=family, backlog=1)]
        self.port = self.sockets[0].getsockname()[1]
        for _ in range(20):
            s = socket.socket(family)
            self.sockets.append(s)
            s.setblocking(False)
            s.connect_ex((host, self.port))
            if not select.select([], [s], [], 0.5)[1]:
                return
        self.close()
        raise RuntimeError("the backlog never filled up")

    def close(self):
        for s in self.sockets:
            s.close()

    def __enter__(self):
        return self

    def __exit__(self, *exc):
        self.close()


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


def run_refused(command, **kwargs):
    """Run a server that must refuse to start, on a free port added to the command.

    Some settings are checked only after bind(), and free_port() can race with other
    sockets, so retry if bind() fails first.
    """
    for _ in range(5):
        done = subprocess.run([*command, str(free_port())], capture_output=True, text=True, timeout=10, **kwargs)
        if "bind() error" not in done.stderr:
            break
    return done


def sha(data):
    return hashlib.sha256(data).hexdigest()


def passwd_entry(user, password, iterations=1000):
    """A passwd line; few iterations keep logins fast in sanitizer builds."""
    salt = os.urandom(16)
    digest = hashlib.pbkdf2_hmac("sha256", password.encode(), salt, iterations)
    return f"{user}:$pbkdf2-sha256${iterations}${salt.hex()}${digest.hex()}:1000:1000::/:/bin/sh\n"


class FtpTestCase(unittest.TestCase):
    extra_env = {}  # server environment on top of MYFTP_ROOT; values may use {tmp}
    wrapper = ()  # command prefix that starts the server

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

        self.assertTrue(self.start_server(), "server did not start")

    def start_server(self):
        # free_port() can race with other sockets, so retry if bind() fails.
        return any(self.try_start_server() for _ in range(5))

    def try_start_server(self):
        self.port = free_port()
        # Every test client comes from 127.0.0.1, so lift the per-IP limit by default.
        env = dict(os.environ, MYFTP_ROOT=self.data, MYFTP_MAX_CLIENTS="64",
                   MYFTP_MAX_PER_IP="64", MYFTP_BUSY_PER_IP="64")
        env.update({k: v.format(tmp=self.tmp) for k, v in self.extra_env.items()})
        self.proc = subprocess.Popen(
            [*self.wrapper, SRV, str(self.port)], cwd=self.conf, env=env,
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

    def login(self, passive=True, host=HOST):
        ftp = ftplib.FTP(timeout=15)
        ftp.connect(host, self.port)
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

    def test_ascii_download_converts_only_bare_newlines(self):
        # The last case has a CR and its LF in different reads of the server.
        cases = [b"a\nb\n", b"a\r\nb\r\n", b"a\rb", b"end\r", b"\r", b"\r\r\n", b"\r\rx", b"\n\r", b""]
        cases += [b"x" * n + end for n in range(4092, 4099) for end in (b"\r\nz", b"\rz", b"\nz", b"\r")]
        cases += [b"x" * n + end for n in range(8188, 8195) for end in (b"\r\nz", b"\rz", b"\nz", b"\r")]
        ftp = self.login()
        for data in cases:
            with open(self.path("text"), "wb") as f:
                f.write(data)
            ftp.sendcmd("TYPE A")
            got = io.BytesIO()
            with ftp.transfercmd("RETR text") as sock:
                while chunk := sock.recv(65536):
                    got.write(chunk)
            self.assertEqual(ftp.voidresp()[:3], "226")
            with self.subTest(length=len(data), end=data[-4:]):
                self.assertEqual(got.getvalue(), re.sub(rb"(?<!\r)\n", b"\r\n", data))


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


class ChangingTreeTests(FtpTestCase):
    """Paths must stay inside the root even if the tree changes after they are resolved."""

    def setUp(self):
        super().setUp()
        self.outside = os.path.join(self.tmp, "outside")
        os.mkdir(self.outside)
        for d in (self.outside, self.path("sub")):
            os.makedirs(d, exist_ok=True)
            with open(os.path.join(d, "x"), "w") as f:
                f.write(os.path.basename(d))
        os.symlink(self.outside, self.path("outdir"))

    def reply(self, ftp, cmd):
        try:
            return ftp.sendcmd(cmd)
        except ftplib.Error as e:
            return str(e)

    def test_rename_does_not_follow_a_directory_swapped_for_a_link(self):
        first, second = self.login(), self.login()
        first.sendcmd("RNFR sub/x")
        second.rename("sub", "moved")
        os.rename(self.path("outdir"), self.path("sub"))  # Landlock keeps clients from moving links
        self.assertTrue(self.reply(first, "RNTO stolen").startswith("550"))
        self.assertFalse(os.path.lexists(self.path("stolen")))
        self.assertTrue(os.path.exists(os.path.join(self.outside, "x")))
        self.assertEqual(self.read("moved/x"), b"sub")
        # The session still works.
        first.rename("moved/x", "y")
        self.assertEqual(self.read("y"), b"sub")

    @unittest.skipUnless(shutil.which("cc"), "needs a C compiler")
    def test_every_path_helper_refuses_a_swapped_link(self):
        # No client can time a swap inside one command, so call the helpers directly.
        probe = os.path.join(self.tmp, "probe")
        subprocess.run(
            ["cc", "-std=gnu11", "-Isrc/common", "-Isrc/server", "-o", probe,
             "tests/path_probe.c", "src/server/path.c"], cwd=ROOT, check=True)
        out = subprocess.run([probe], cwd=self.data, capture_output=True, text=True, timeout=15)
        self.assertEqual(out.returncode, 0, out.stdout + out.stderr)
        self.assertEqual(os.listdir(self.outside), ["x"])
        with open(os.path.join(self.outside, "x")) as f:
            self.assertEqual(f.read(), "outside")

    def test_links_inside_the_root_still_work(self):
        os.symlink("sub", self.path("alias"))
        os.symlink(self.path("sub/x"), self.path("absolute"))
        ftp = self.login()
        self.assertEqual(self.fetch(ftp, "alias/x"), b"sub")
        self.assertEqual(self.fetch(ftp, "absolute"), b"sub")
        self.assertEqual(ftp.size("absolute"), 3)
        ftp.storbinary("STOR alias/new", io.BytesIO(b"new"))
        self.assertEqual(self.read("sub/new"), b"new")
        ftp.cwd("alias")
        self.assertEqual(ftp.pwd(), "/sub")
        ftp.delete("new")
        self.assertFalse(os.path.exists(self.path("sub/new")))

    def test_shorter_upload_replaces_the_whole_file(self):
        self.login().storbinary("STOR blob.bin", io.BytesIO(b"short"))
        self.assertEqual(self.read("blob.bin"), b"short")

    @unittest.skipIf(os.geteuid() == 0, "root ignores directory permissions")
    def test_directory_without_read_permission_can_be_passed_through(self):
        os.chmod(self.path("sub"), 0o311)
        self.addCleanup(os.chmod, self.path("sub"), 0o755)
        ftp = self.login()
        self.assertEqual(self.fetch(ftp, "sub/x"), b"sub")
        ftp.cwd("sub")
        self.assertEqual(ftp.size("x"), 3)

    def test_fifo_is_refused_without_blocking(self):
        os.mkfifo(self.path("pipe"))
        ftp = self.login()
        ftp.sendcmd("TYPE I")
        for cmd in ("RETR pipe", "STOR pipe", "APPE pipe", "SIZE pipe", "MDTM pipe"):
            if cmd[:4] in ("RETR", "STOR", "APPE"):
                with socket.create_connection(ftp.makepasv(), 5):
                    self.assertTrue(self.reply(ftp, cmd).startswith("550"), cmd)
            else:
                self.assertTrue(self.reply(ftp, cmd).startswith("550"), cmd)
        self.assertEqual(self.fetch(ftp, "sub/x"), b"sub")


class DescriptorLeakTests(FtpTestCase):
    def setUp(self):
        # The server inherits this limit, so a leaked descriptor per command runs out quickly.
        limits = resource.getrlimit(resource.RLIMIT_NOFILE)
        resource.setrlimit(resource.RLIMIT_NOFILE, (64, limits[1]))
        try:
            super().setUp()
        finally:
            resource.setrlimit(resource.RLIMIT_NOFILE, limits)

    def test_commands_do_not_leak_descriptors(self):
        os.makedirs(self.path("a/b"))
        os.symlink("/", self.path("out"))
        os.mkfifo(self.path("pipe"))
        ftp = self.login()
        ftp.sendcmd("TYPE I")
        for _ in range(70):
            for cmd in ("CWD a/b", "CDUP", "CWD /", "CWD blob.bin", "MKD a/b/c", "MKD a/b/c",
                        "RNFR a/b/c", "RNTO a/d", "RNFR a/d", "RNTO a/b", "RMD a/d", "RMD a/d",
                        "DELE a/none", "SIZE blob.bin", "SIZE a/b", "MDTM blob.bin",
                        "RNFR out/x", "SIZE out/x"):
                try:
                    ftp.sendcmd(cmd)
                except ftplib.error_perm:
                    pass
            ftp.storbinary("STOR a/b/f", io.BytesIO(b"1"))
            ftp.storbinary("APPE a/b/f", io.BytesIO(b"2"))
            self.assertEqual(self.fetch(ftp, "a/b/f"), b"12")
            for name in ("pipe", "a/b", "out/x"):
                with self.assertRaises(ftplib.error_perm):
                    self.fetch(ftp, name)
                with self.assertRaises(ftplib.error_perm):
                    ftp.storbinary(f"STOR {name}", io.BytesIO(b"x"))


class SlashRootTests(FtpTestCase):
    extra_env = {"MYFTP_ROOT": "/"}

    def test_file_operations_with_slash_as_root(self):
        ftp = self.login()
        ftp.cwd("/")
        self.assertEqual(ftp.pwd(), "/")
        self.assertEqual(sha(self.fetch(ftp, self.path("blob.bin"))), sha(PAYLOAD))
        ftp.cwd(self.data)
        self.assertEqual(ftp.pwd(), os.path.realpath(self.data))
        ftp.sendcmd("MKD d")
        ftp.storbinary("STOR d/f", io.BytesIO(b"f"))
        ftp.rename("d/f", self.path("g"))
        ftp.rmd("d")
        self.assertEqual(self.read("g"), b"f")
        ftp.delete("g")
        self.assertEqual(os.listdir(self.data), ["blob.bin"])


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

    def test_refusal_names_the_address_to_use(self):
        self.assertEqual(self.port_reply(self.login(False), "10,0,0,1,195,80"),
                         "500 PORT must use your own address 127.0.0.1 and a port of 1024 or above; "
                         "behind NAT use PASV or EPSV.")

    def test_closed_port_gets_425(self):
        ftp = self.login(False)
        hi, lo = divmod(free_port(), 256)
        self.assertTrue(self.port_reply(ftp, f"127,0,0,1,{hi},{lo}").startswith("425"))
        self.assertEqual(ftp.sendcmd("NOOP")[:3], "200")

    def test_silent_port_gets_425_within_10_seconds(self):
        # A listener with a full backlog does not answer, like a firewall that drops packets.
        with socket.socket() as listener:
            listener.bind((HOST, 0))
            listener.listen(1)
            port = listener.getsockname()[1]
            for _ in range(8):
                filler = socket.socket()
                self.addCleanup(filler.close)
                filler.setblocking(False)
                filler.connect_ex((HOST, port))
            time.sleep(0.2)
            ftp = self.login(False)
            start = time.monotonic()
            reply = self.port_reply(ftp, f"127,0,0,1,{port // 256},{port % 256}")
        self.assertTrue(reply.startswith("425"), reply)
        self.assertLess(time.monotonic() - start, 12)  # macOS gives up by itself after 8
        self.assertEqual(ftp.sendcmd("NOOP")[:3], "200")

    @unittest.skipUnless(can_bind("127.0.0.2"), "needs a second loopback address")
    def test_data_connections_use_the_addresses_of_the_control_connection(self):
        ftp = self.login(host="127.0.0.2")
        with socket.create_server((HOST, 0)) as listener:
            hi, lo = divmod(listener.getsockname()[1], 256)
            self.assertTrue(self.port_reply(ftp, f"127,0,0,1,{hi},{lo}").startswith("200"))
            conn, peer = listener.accept()
            conn.close()
            self.assertEqual(peer[0], "127.0.0.2")
        port = int(re.search(r"\|(\d+)\|\)", ftp.sendcmd("EPSV")).group(1))
        with socket.create_connection(("127.0.0.2", port), 5, ("127.0.0.2", 0)) as stranger, \
                socket.create_connection(("127.0.0.2", port), 5, (HOST, 0)) as data:
            ftp.putcmd("NLST")
            self.assertTrue(ftp.getresp().startswith("150"))
            self.assertEqual(stranger.recv(100), b"")
            self.assertIn(b"blob.bin", data.makefile("rb").read())
        self.assertTrue(ftp.getresp().startswith("226"))


class GreetingTests(FtpTestCase):
    def test_time_and_zone_of_the_greeting_agree(self):
        for zone, name, hours in (("UTC0", "UTC", 0), ("KST-9", "KST", 9)):
            self.proc.terminate()
            self.proc.wait()
            self.extra_env = {"TZ": zone}
            self.assertTrue(self.start_server())
            with socket.create_connection((HOST, self.port), 5) as sock:
                line = sock.makefile("rb").readline().decode()
            shown = re.search(r", (\w{3} \w{3} \d\d [\d:]{8} \d{4}) (\w+)\) ready", line)
            self.assertIsNotNone(shown, line)
            self.assertEqual(shown[2], name)
            sent = calendar.timegm(time.strptime(shown[1])) - hours * 3600
            self.assertLess(abs(time.time() - sent), 60, line)


class AddressFamilyTests(FtpTestCase):
    """EPRT and EPSV on both families, and everything else over IPv6."""

    extra_env = {"MYFTP_LOG": "{tmp}/log"}

    def hosts(self):
        """Yield (host, protocol number, other protocol number) for each family of this machine."""
        yield HOST, "1", "2"
        if HAS_IPV6:
            yield HOST6, "2", "1"

    def reply(self, ftp, cmd):
        try:
            return ftp.sendcmd(cmd)
        except ftplib.Error as e:
            return str(e)

    def test_eprt(self):
        for host, proto, other in self.hosts():
            ftp = self.login(False, host)
            foreign = "2001:db8::1" if proto == "2" else "10.0.0.1"
            port = free_port()
            cases = {
                "500": [f"|{proto}|{foreign}|50000|", f"|{proto}|{host}|21|", f"|{proto}|{host}|1023|"],
                "522": [f"|{other}|{host}|50000|", "|2|::1|50000|" if proto == "1" else "|1|127.0.0.1|50000|",
                        f"|3|{host}|50000|"],
                "501": ["", "|", "||||", f"{proto} {host} 50000", f"|{proto}|{host}|50000", f"|{proto}|{host}|50000|x",
                        f"|{proto}|{host}|50000||", f"|{proto}|{host}||", f"|{proto}|{host}|0|",
                        f"|{proto}|{host}|65536|", f"|{proto}|{host}|4294967297|", f"|{proto}|{host}|-5000|",
                        f"|{proto}|{host}|50x|", f"|{proto}|localhost|50000|", f"|{proto}||50000|",
                        f"|x|{host}|50000|", f"||{host}|50000|",
                        f"|{proto}|{'127.0.0.1' if proto == '2' else '::1'}|50000|", "|" + "1" * 4000],
                "425": [f"|{proto}|{host}|{port}|"],
            }
            for code, args in cases.items():
                for arg in args:
                    with self.subTest(host=host, arg=arg[:40]):
                        self.assertEqual(self.reply(ftp, f"EPRT {arg}")[:3], code)
            self.assertEqual(self.reply(ftp, "RETR blob.bin")[:3], "425")
            for d in "|#!":
                with self.subTest(host=host, delimiter=d), \
                        socket.create_server((host, 0), family=ftp.af) as listener:
                    port = listener.getsockname()[1]
                    self.assertEqual(self.reply(ftp, "TYPE I")[0], "2")
                    self.assertEqual(self.reply(ftp, "REST 1000")[:3], "350")
                    self.assertEqual(self.reply(ftp, f"EPRT {d}{proto}{d}{host}{d}{port}{d}")[:3], "200")
                    self.assertEqual(self.reply(ftp, "RETR blob.bin")[:3], "150")
                    conn, peer = listener.accept()
                    with conn, conn.makefile("rb") as data:
                        self.assertEqual(peer[0], host)
                        self.assertEqual(data.read(), PAYLOAD[1000:])
                    self.assertEqual(ftp.getresp()[:3], "226")

    def test_epsv_arguments(self):
        for host, proto, other in self.hosts():
            ftp = self.login(host=host)
            for arg, code in ((f" {proto}", "229"), ("", "229"), (f" {other}", "522"), (" 3", "522")):
                with self.subTest(host=host, arg=arg):
                    reply = self.reply(ftp, f"EPSV{arg}")
                    self.assertEqual(reply[:3], code)
                    if code == "522":
                        self.assertIn(f"({proto})", reply)

    def test_epsv_all_refuses_every_other_setup_command(self):
        for host, proto, _ in self.hosts():
            for word in ("ALL", "all"):
                with self.subTest(host=host, word=word), \
                        socket.create_server((host, 0), family=socket.AF_INET6 if proto == "2" else socket.AF_INET) as s:
                    port = s.getsockname()[1]
                    ftp = self.login(host=host)
                    self.assertEqual(self.reply(ftp, f"EPSV {word}")[:3], "200")
                    for cmd in ("PASV", f"PORT 127,0,0,1,{port // 256},{port % 256}", f"EPRT |{proto}|{host}|{port}|"):
                        self.assertEqual(self.reply(ftp, cmd)[:3], "503", cmd)
                    ftp.sendcmd("TYPE I")
                    data_port = int(re.search(r"\|(\d+)\|\)", self.reply(ftp, "EPSV")).group(1))
                    with socket.create_connection((host, data_port), 5) as data:
                        ftp.sendcmd("RETR blob.bin")
                        self.assertEqual(data.makefile("rb").read(), PAYLOAD)
                    self.assertEqual(ftp.getresp()[:3], "226")
            # It ends with the session.
            self.assertEqual(self.fetch(self.login(host=host), "blob.bin"), PAYLOAD)

    @unittest.skipUnless(HAS_IPV6, "needs ::1")
    def test_ipv4_only_commands_are_refused_on_ipv6(self):
        ftp = self.login(host=HOST6)
        self.assertEqual(self.reply(ftp, "PASV"), "522 PASV supports only IPv4, use EPSV.")
        self.assertEqual(self.reply(ftp, "PORT 127,0,0,1,195,80"), "522 PORT supports only IPv4, use EPRT.")
        self.assertEqual(self.reply(ftp, "EPRT |2|2001:db8::1|50000|"),
                         "500 EPRT must use your own address ::1 and a port of 1024 or above; behind NAT use EPSV.")

    @unittest.skipUnless(HAS_IPV6, "needs ::1")
    def test_ftplib_over_ipv6(self):
        for passive in (True, False):
            with self.subTest(passive=passive):
                ftp = self.login(passive, HOST6)
                self.assertEqual(self.fetch(ftp, "blob.bin", rest=1234), PAYLOAD[1234:])
                ftp.storbinary("STOR up.bin", io.BytesIO(PAYLOAD))
                self.assertEqual(self.read("up.bin"), PAYLOAD)
                self.assertIn("up.bin", ftp.nlst())

    @unittest.skipUnless(HAS_IPV6, "needs ::1")
    def test_curl_over_ipv6(self):
        for flags in ((), ("-P", "-")):
            with self.subTest(flags=flags):
                done = subprocess.run(
                    ["curl", "-gsS", "--max-time", "20", "-u", f"{USER}:{PASSWORD}", *flags,
                     f"ftp://[::1]:{self.port}/blob.bin"], capture_output=True)
                self.assertEqual((done.returncode, done.stderr), (0, b""))
                self.assertEqual(done.stdout, PAYLOAD)

    def test_log_names_the_client_of_either_family(self):
        for host, _, _ in self.hosts():
            ftp = self.login(host=host)
            port = ftp.sock.getsockname()[1]
            ftp.quit()
            with open(os.path.join(self.tmp, "log")) as f:
                shown = f"[{host}]" if ":" in host else host
                self.assertIn(f" [{shown}:{port}] demo LOG_IN\n", f.read())

    def greeting(self, host):
        with socket.create_connection((host, self.port), 5) as sock:
            return sock.recv(3).decode()

    def test_access_rules(self):
        # rules, reply to 127.0.0.1, reply to ::1
        cases = [
            ("", "431", "431"),
            ("*.*.*.*", "220", "431"),
            ("127.*.*.1", "220", "431"),
            ("127.0.0.1", "220", "431"),
            ("127.0.0.2", "431", "431"),
            ("::/0", "431", "220"),
            ("::1", "431", "220"),
            ("0:0:0:0:0:0:0:1", "431", "220"),
            ("::2", "431", "431"),
            ("::2/127", "431", "431"),
            ("::/127", "431", "220"),
            ("::1/128", "431", "220"),
            ("0.0.0.0/0", "220", "431"),
            ("127.0.0.0/8", "220", "431"),
            ("127.0.0.2/31", "431", "431"),
            ("127.0.0.0/31", "220", "431"),
            ("10.0.0.0/8\n\n::3\n127.0.0.1/32\n::1", "220", "220"),
            ("::/129\n0.0.0.0/33\n::/\n0.0.0.0/\n/0\n::/-0\n::/0x\n::/ 0\n*.*.*.*/0\n:\n::/0000", "431", "431"),
        ]
        for rules, v4, v6 in cases:
            with open(os.path.join(self.conf, "access.txt"), "w") as f:
                f.write(rules + "\n")
            with self.subTest(rules=rules):
                self.assertEqual(self.greeting(HOST), v4)
                if HAS_IPV6:
                    self.assertEqual(self.greeting(HOST6), v6)

    @unittest.skipUnless(HAS_IPV6, "needs ::1")
    def test_port_taken_on_one_family_is_an_error(self):
        for family, host in ((socket.AF_INET, HOST), (socket.AF_INET6, HOST6)):
            with self.subTest(host=host), socket.socket(family) as taken:
                if family == socket.AF_INET6:
                    taken.setsockopt(socket.IPPROTO_IPV6, socket.IPV6_V6ONLY, 1)
                taken.bind(("", 0))
                taken.listen()
                done = subprocess.run([SRV, str(taken.getsockname()[1])], cwd=self.conf,
                                      capture_output=True, text=True, timeout=10)
                self.assertEqual((done.returncode, done.stderr), (1, "bind() error!!\n"))

    def test_address_helpers(self):
        out = os.path.join(self.tmp, "addr_check")
        subprocess.run([*os.environ.get("CC", "cc").split(), "-std=gnu11", "-Wall", "-Werror", "-Isrc/common",
                        "-o", out, "tests/addr_check.c", "src/common/addr.c"], cwd=ROOT, check=True)
        done = subprocess.run([out], capture_output=True, text=True, timeout=15)
        self.assertEqual((done.returncode, done.stdout), (0, ""))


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
        done = run_refused([SRV], cwd=self.conf, env=env)
        self.assertEqual(done.returncode, 1)
        self.assertIn("MYFTP_SANDBOX error", done.stderr)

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

    def greeting(self, host=HOST):
        sock = socket.create_connection((host, self.port), 5)
        self.addCleanup(sock.close)
        return sock, sock.makefile("rb").readline().decode()

    def open_session(self, host=HOST):
        # A slot is freed only after the server reaps the session, which
        # includes the readiness probe of start_server, so retry briefly.
        for _ in range(100):
            sock, line = self.greeting(host)
            if line.startswith("220"):
                return sock
            sock.close()
            time.sleep(0.05)
        self.fail("no session slot became free")

    def test_per_ip_limit(self):
        self.restart(MYFTP_MAX_PER_IP="2")
        first = self.open_session()
        self.open_session()
        self.assertEqual(self.greeting()[1], "421 Too many connections from your network, try again later.\r\n")
        first.close()
        self.open_session()

    def test_total_limit(self):
        self.restart(MYFTP_MAX_CLIENTS="1")
        self.open_session()
        self.assertEqual(self.greeting()[1], "421 The server is full, try again later.\r\n")

    def test_per_ip_limit_tightens_when_half_full(self):
        self.restart(MYFTP_MAX_CLIENTS="4", MYFTP_MAX_PER_IP="3", MYFTP_BUSY_PER_IP="1")
        first = self.open_session()
        self.open_session()
        self.assertIn("421 Too many connections from your network", self.greeting()[1])
        if HAS_IPV6:
            other = self.open_session(HOST6)
            self.assertIn("421 Too many connections from your network", self.greeting(HOST6)[1])
            other.close()
        first.close()
        self.open_session()

    def test_slots_are_shared_between_networks(self):
        out = os.path.join(self.tmp, "slot_check")
        sources = [s for s in glob.glob("src/server/*.c", root_dir=ROOT) if s != "src/server/main.c"]
        subprocess.run([*os.environ.get("CC", "cc").split(), "-std=gnu11", "-Wall", "-Werror",
                        "-Isrc/common", "-Isrc/server", "-o", out, "tests/slot_check.c", *sources,
                        *glob.glob("src/common/*.c", root_dir=ROOT)], cwd=ROOT, check=True)
        env = {k: v for k, v in os.environ.items() if not k.startswith("MYFTP_")}
        done = subprocess.run([out], env=env, capture_output=True, text=True, timeout=15)
        self.assertEqual((done.returncode, done.stdout), (0, ""))

    def test_login_deadline_holds_for_a_busy_client(self):
        self.restart(MYFTP_LOGIN_TIMEOUT="1")
        sock, _ = self.greeting()
        sock.settimeout(15)
        start = time.monotonic()

        def flood():
            try:
                while True:
                    sock.sendall(b"USER x\r\n" * 20)
            except OSError:
                pass  # the server closed the connection

        replies = []

        def read():
            try:
                while chunk := sock.recv(65536):
                    replies.append(chunk.count(b"331 "))
            except ConnectionError:
                pass  # closed with input of ours unread

        threads = [threading.Thread(target=f) for f in (flood, read)]
        for t in threads:
            t.start()
        # Time the session itself: macOS sometimes tells the client only 5 seconds after the server has closed.
        while child_pids(self.proc.pid) and time.monotonic() - start < 10:
            time.sleep(0.05)
        self.assertLess(time.monotonic() - start, 3)
        for t in threads:
            t.join()
        self.assertGreater(sum(replies), 20)

    def test_login_deadline_holds_for_a_client_that_never_reads(self):
        self.restart(MYFTP_LOGIN_TIMEOUT="1")
        sock, _ = self.greeting()
        sock.settimeout(0.5)
        # Until the server is stuck in a write or, with large buffers, has already hung up.
        with self.assertRaises((TimeoutError, ConnectionError)):
            while True:
                sock.sendall(b"USER x\r\n" * 1000)
        start = time.monotonic()
        while child_pids(self.proc.pid) and time.monotonic() - start < 15:
            time.sleep(0.05)
        self.assertLess(time.monotonic() - start, 5)

    def test_login_deadline_for_a_silent_client(self):
        self.restart(MYFTP_LOGIN_TIMEOUT="1")
        sock, _ = self.greeting()
        start = time.monotonic()
        self.assertEqual(sock.makefile("rb").read(), b"421 Login timeout, closing control connection.\r\n")
        self.assertAlmostEqual(time.monotonic() - start, 1, delta=0.9)

    def test_login_deadline_ends_with_the_login(self):
        self.restart(MYFTP_LOGIN_TIMEOUT="1")
        ftp = self.login()
        time.sleep(1.5)
        self.assertEqual(ftp.sendcmd("NOOP")[:3], "200")

    def test_slow_password_check_does_not_use_up_the_login_time(self):
        self.write_passwd(passwd_entry(USER, PASSWORD, 2_000_000))
        self.restart(MYFTP_LOGIN_TIMEOUT="1")
        ftp = ftplib.FTP(timeout=60)
        ftp.connect(HOST, self.port)
        self.addCleanup(ftp.close)
        start = time.monotonic()
        with self.assertRaises(ftplib.Error) as ctx:
            ftp.login(USER, "wrong")
        self.assertTrue(str(ctx.exception).startswith("430"), ctx.exception)
        self.assertGreater(time.monotonic() - start, 1.2)
        self.assertEqual(ftp.login(USER, PASSWORD)[:3], "230")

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


def build_c(out, *args):
    """Compile a helper program for a test."""
    subprocess.run(["cc", "-std=gnu11", "-Wall", "-Wextra", "-Isrc/common", "-Isrc/server",
                    "-o", out, *args], cwd=ROOT, check=True)


class ConfinementTests(FtpTestCase):
    """What the server does about MYFTP_CONFINE, with and without Landlock."""

    extra_env = {"MYFTP_LOG": "{tmp}/log", "MYFTP_SANDBOX": "{tmp}/sessions"}
    ACTIVE = "Sessions are confined with Landlock ABI "
    MISSING = "Landlock is not available"

    def log(self):
        with open(os.path.join(self.tmp, "log")) as f:
            return f.read()

    def restart(self, *wrapper, **env):
        self.proc.terminate()
        self.proc.wait()
        os.remove(os.path.join(self.tmp, "log"))
        self.wrapper = wrapper
        self.extra_env = dict(self.extra_env, **env)
        self.assertTrue(self.start_server())

    def refusal(self, *wrapper, **env):
        """Start a server that must refuse to run; return what it prints."""
        done = run_refused([*wrapper, SRV], cwd=self.conf, env=dict(
            os.environ, MYFTP_ROOT=self.data, MYFTP_LOG=os.path.join(self.tmp, "refused"), **env))
        self.assertEqual(done.returncode, 1, done.stderr)
        return done.stderr

    def blocker(self, first):
        """A command prefix that hides the Landlock system calls from first (444-446) on."""
        path = os.path.join(self.tmp, "blocker")
        if not os.path.exists(path):
            build_c(path, "tests/block_landlock.c")
        return path, str(first)

    def test_start_reports_the_confinement(self):
        log = self.log()
        self.assertEqual((self.ACTIVE in log) + (self.MISSING in log), 1, log)
        if os.environ.get("MYFTP_TEST_LANDLOCK"):  # set where Landlock must work
            self.assertIn(self.ACTIVE, log)

    def test_require(self):
        if self.ACTIVE in self.log():
            self.restart(MYFTP_CONFINE="require")
            self.assertEqual(self.login().nlst(), ["blob.bin"])
        else:
            self.assertIn("Landlock is required", self.refusal(MYFTP_CONFINE="require"))

    def test_other_values_are_refused(self):
        for value in ("", "off", "Require", "required", "auto "):
            with self.subTest(value):
                self.assertIn("must be auto or require", self.refusal(MYFTP_CONFINE=value))

    @unittest.skipUnless(sys.platform == "linux" and shutil.which("cc"), "needs Linux and cc")
    def test_without_landlock(self):
        blocker = self.blocker(444)
        self.assertIn("Landlock is required", self.refusal(*blocker, MYFTP_CONFINE="require"))
        self.restart(*blocker, MYFTP_CONFINE="auto")
        self.assertEqual(self.log().count(self.MISSING), 1)
        ftp = self.login()
        ftp.storbinary("STOR up.txt", io.BytesIO(b"x"))
        self.assertEqual(sorted(ftp.nlst()), ["blob.bin", "up.txt"])

    @unittest.skipUnless(sys.platform == "linux" and shutil.which("cc"), "needs Linux and cc")
    def test_session_that_cannot_be_confined_gets_421(self):
        if self.ACTIVE not in self.log():
            self.skipTest("needs Landlock")
        for mode in ("auto", "require"):
            self.restart(*self.blocker(446), MYFTP_CONFINE=mode)
            with socket.create_connection((HOST, self.port), 5) as sock:
                self.assertEqual(sock.makefile("rb").read(),
                                 b"421 Cannot start a session, try again later.\r\n")
            self.assertIn("Cannot confine a session", self.log())

    @unittest.skipUnless(sys.platform == "linux" and shutil.which("cc"), "needs Linux and cc")
    def test_forbidden_operations(self):
        probe = os.path.join(self.tmp, "probe")
        build_c(probe, "-Wl,--wrap=syscall", "tests/confine_probe.c", "src/server/confine.c",
                "src/server/reply.c", "src/common/io.c", "src/common/net.c",
                "src/common/tls.c")
        boxes = [os.path.join(self.tmp, "sessions", f"session-{n}") for n in "ab"]
        with open(os.path.join(self.conf, "accounts"), "w") as f:
            f.write("x")
        # 0 uses the real version; the others make the kernel look older.
        for abi, wrapper in ((0, ()), (2, ()), (3, ()), (5, ()), (1, ()), (0, self.blocker(444))):
            with self.subTest(abi=abi, blocked=bool(wrapper)):
                for box in boxes:
                    shutil.rmtree(box, ignore_errors=True)
                    os.mkdir(box)
                    with open(os.path.join(box, "secret"), "w") as f:
                        f.write("x")
                done = subprocess.run([*wrapper, probe, *boxes, str(abi)], cwd=self.conf,
                                      env=dict(os.environ, MYFTP_ROOT=self.data),
                                      capture_output=True, text=True, timeout=30)
                self.assertEqual(done.returncode, 0, done.stdout + done.stderr)
                landlock = self.ACTIVE in self.log() and abi != 1 and not wrapper
                self.assertIn("with Landlock" if landlock else "without Landlock", done.stdout)
                with open(os.path.join(boxes[1], "secret")) as f:
                    self.assertEqual(f.read(), "x")

    @unittest.skipUnless(sys.platform == "linux", "needs /proc")
    def test_out_of_memory_prefers_a_session(self):
        def score(pid):
            with open(f"/proc/{pid}/oom_score_adj") as f:
                return int(f.read())

        self.login()
        own = score(os.getpid())
        self.assertEqual(score(self.proc.pid), own)
        self.assertEqual({score(pid) for pid in child_pids(self.proc.pid)}, {min(own + 500, 1000)})

    def test_start_directory_as_root(self):
        # Without MYFTP_ROOT or sandboxes, clients share the directory that holds passwd.
        self.restart("env", "-u", "MYFTP_ROOT", "-u", "MYFTP_SANDBOX")
        ftp = self.login()
        self.assertEqual(sorted(ftp.nlst()), ["access.txt", "motd", "passwd"])
        ftp.mkd("d")
        ftp.storbinary("STOR f", io.BytesIO(b"f"))
        ftp.rename("f", "d/g")
        self.assertEqual(self.fetch(ftp, "d/g"), b"f")
        os.symlink("d/g", os.path.join(self.conf, "link"))
        if self.ACTIVE in self.log():
            with self.assertRaises(ftplib.error_perm):  # Landlock counts it as making a link
                ftp.rename("link", "renamed")
            ftp.delete("link")
        else:
            ftp.rename("link", "renamed")

    def test_sandbox_without_a_template(self):
        self.restart("env", "-u", "MYFTP_ROOT")
        ftp = self.login()
        self.assertEqual(ftp.nlst(), [])
        ftp.storbinary("STOR f", io.BytesIO(b"f"))
        self.assertEqual(self.fetch(ftp, "f"), b"f")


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
        for name in ("EPRT", "EPSV", "PASV", "MDTM", "REST STREAM", "SIZE"):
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


class RawSession:
    """A control connection that sends exact bytes and returns whole reply lines."""

    def __init__(self, port, login=True):
        self.sock = socket.create_connection((HOST, port), 10)
        self.file = self.sock.makefile("rb")
        self.reply()
        if login:
            self.send(f"USER {USER}")
            self.send(f"PASS {PASSWORD}")

    def reply(self):
        line = self.file.readline()
        assert line.endswith(b"\r\n"), line
        return line[:-2].decode()

    def send(self, line, end=b"\r\n"):
        self.sock.sendall((line if isinstance(line, bytes) else line.encode()) + end)
        return self.reply()

    def close(self):
        self.file.close()
        self.sock.close()


class NameTests(FtpTestCase):
    """The argument is everything after one space, byte for byte."""

    NAMES = ("my file.txt", " lead", "trail ", "a  b", "-al", "-al x", "한글 이름.txt", 'q"x', "#h?a%20.txt")

    def test_round_trip_leaves_similar_names_alone(self):
        for decoy in ("my", "lead", "trail", "a", "b", "x"):
            with open(self.path(decoy), "wb") as f:
                f.write(b"decoy")
        ftp = self.login()
        for name in self.NAMES:
            with self.subTest(name=name):
                body = name.encode() * 3
                ftp.storbinary(f"STOR {name}", io.BytesIO(body))
                self.assertEqual(self.read(name), body)
                self.assertEqual(self.fetch(ftp, name), body)
                self.assertEqual(ftp.size(name), len(body))
                self.assertIn(name, ftp.nlst())
                self.assertEqual(ftp.nlst("./" + name), ["./" + name])
                ftp.rename(name, name + " (2)")
                self.assertFalse(os.path.exists(self.path(name)))
                ftp.delete(name + " (2)")
                self.assertFalse(os.path.exists(self.path(name + " (2)")))
        for decoy in ("my", "lead", "trail", "a", "b", "x"):
            self.assertEqual(self.read(decoy), b"decoy")

    def test_directories_and_quoted_paths(self):
        ftp = self.login()
        for name in ("new dir", 'say "hi" ', " x"):
            with self.subTest(name=name):
                self.assertEqual(ftp.mkd(name), "/" + name)  # ftplib undoubles the quotes
                self.assertTrue(os.path.isdir(self.path(name)))
                ftp.cwd(name)
                self.assertEqual(ftp.pwd(), "/" + name)
                self.assertEqual(ftp.mkd("in ner"), f"/{name}/in ner")
                ftp.rmd("in ner")
                ftp.cwd("/")
                ftp.rmd(name)
                self.assertFalse(os.path.exists(self.path(name)))
        self.assertEqual(ftp.sendcmd('MKD q"d'), '257 "/q""d" created.')

    def test_password_with_spaces(self):
        with open(os.path.join(self.conf, "passwd"), "a") as f:
            f.write(passwd_entry("spacey", "my pass  word"))
        raw = RawSession(self.port, login=False)
        self.addCleanup(raw.close)
        raw.send("USER spacey")
        self.assertTrue(raw.send("PASS my pass word").startswith("430"))
        self.assertTrue(raw.send("PASS my pass  word").startswith("230"))

    def test_list_flags_do_not_depend_on_files(self):
        ftp = self.login()
        for name in ("-al", ".hidden"):
            ftp.storbinary(f"STOR {name}", io.BytesIO(b"x"))
        lines = []
        ftp.retrlines("LIST -al", lines.append)
        self.assertTrue(any(line.endswith(" blob.bin") for line in lines), lines)
        self.assertNotIn(".hidden", ftp.nlst())
        self.assertIn(".hidden", ftp.nlst("-a"))
        self.assertIn(".hidden", ftp.nlst("-a /"))
        ftp.mkd("a b")
        ftp.storbinary("STOR a b/c d", io.BytesIO(b"x"))
        self.assertEqual(ftp.nlst("a b"), ["c d"])
        lines = []
        ftp.retrlines("NLST -la a b", lines.append)
        self.assertTrue(any(line.endswith(" c d") for line in lines), lines)

    @unittest.skipUnless(shutil.which("curl"), "curl is not installed")
    def test_curl_round_trip(self):
        src = os.path.join(self.local, "src")
        for name in self.NAMES:
            with self.subTest(name=name):
                url = f"ftp://{HOST}:{self.port}/" + urllib.parse.quote(name, safe="")
                curl = ["curl", "-sS", "--max-time", "20", "-u", f"{USER}:{PASSWORD}"]
                with open(src, "w") as f:
                    f.write(name)
                subprocess.run([*curl, "-T", src, url], check=True, capture_output=True)
                self.assertEqual(self.read(name), name.encode())
                got = subprocess.run([*curl, url], check=True, capture_output=True).stdout
                self.assertEqual(got, name.encode())


class CommandLineTests(FtpTestCase):
    """Reading, checking and logging one command line."""

    extra_env = {"MYFTP_LOG": "{tmp}/log"}
    MAX_LINE = 4096  # with CRLF

    def raw(self, login=True):
        raw = RawSession(self.port, login)
        self.addCleanup(raw.close)
        return raw

    def log(self):
        with open(os.path.join(self.tmp, "log"), "rb") as f:
            return f.read()

    def test_overlong_line_gets_one_500_and_is_not_run(self):
        raw = self.raw()
        with open(self.path("victim"), "wb") as f:
            f.write(b"x")
        # Cut at the limit or at a read boundary, these would name "victim".
        for line in ("DELE " + "/" * (self.MAX_LINE - 13) + "victim-keep.txt",
                     "DELE " + "/" * (self.MAX_LINE - 11) + "victim",
                     "x" * self.MAX_LINE + "DELE victim",
                     "x" * 20_000 + "\rDELE victim"):
            self.assertEqual(raw.send(line), "500 Command line too long.")
            self.assertEqual(raw.send("NOOP"), "200 NOOP ok.")
        self.assertEqual(self.read("victim"), b"x")

    def test_longest_line_is_run(self):
        raw = self.raw()
        with open(self.path("victim"), "wb") as f:
            f.write(b"x")
        longest = "NOOP " + "x" * (self.MAX_LINE - 7)
        self.assertEqual(raw.send(longest), "200 NOOP ok.")
        self.assertTrue(raw.send(longest + "x").startswith("500"))

    def test_overlong_password_is_not_run_or_logged(self):
        raw = self.raw(login=False)
        raw.send(f"USER {USER}")
        self.assertTrue(raw.send("PASS " + "s3cret" * 1000).startswith("500"))
        self.assertTrue(raw.send(f"PASS {PASSWORD}").startswith("230"))
        self.assertNotIn(b"s3cret", self.log())

    def test_lines_may_arrive_in_pieces_or_together(self):
        raw = self.raw()
        raw.sock.sendall(b"NOOP\r\nPWD\r\nNO")
        self.assertEqual(raw.reply(), "200 NOOP ok.")
        self.assertTrue(raw.reply().startswith("257"))
        time.sleep(0.1)
        self.assertEqual(raw.send("OP"), "200 NOOP ok.")
        self.assertEqual(raw.send("noop", end=b"\n"), "200 NOOP ok.")

    def test_nul_and_stray_cr_are_refused(self):
        raw = self.raw()
        for name in ("foo", "bar"):
            with open(self.path(name), "wb") as f:
                f.write(b"x")
        for line in (b"DELE foo\0bar.txt", b"DELE bar\rbaz", b"DELE foo\0", b"DELE foo\r", b"\0"):
            self.assertTrue(raw.send(line).startswith("501"), line)
        self.assertEqual(self.read("foo") + self.read("bar"), b"xx")

    def test_refused_line_clears_rest(self):
        ftp = self.login()
        ftp.sendcmd("TYPE I")
        ftp.sendcmd("REST 100")
        with self.assertRaises(ftplib.error_perm):
            ftp.sendcmd("NOOP\0")
        self.assertEqual(self.fetch(ftp, "blob.bin"), PAYLOAD)

    def test_long_name_still_gets_a_whole_reply(self):
        raw = self.raw()
        for name in ("x" * 4080, "한" * 1300, "a" + "한" * 1300):
            reply = raw.send("DELE " + name)  # asserts CRLF and valid UTF-8
            self.assertTrue(reply.startswith("550 " + name[:290]))
            self.assertLess(len(reply.encode()), 1000)
            self.assertEqual(raw.send("NOOP"), "200 NOOP ok.")
        self.assertTrue(all(len(line) < 1024 for line in self.log().split(b"\n")))
        self.assertIn(b"DELE xxx", self.log())

    def test_password_never_reaches_the_log(self):
        for line in (f"PASS {PASSWORD}", f" PASS {PASSWORD}", f"pass {PASSWORD}",
                     f"  PaSs {PASSWORD}", f"PASS  {PASSWORD}", f"PASS\t{PASSWORD}",
                     f"\tPASS {PASSWORD}", f"PASS {PASSWORD}\0", f"PASS{PASSWORD}"):
            raw = self.raw(login=False)
            raw.send(f"USER {USER}")
            raw.send(line)
        raw = self.raw()
        raw.send(f"pass {PASSWORD}")  # also after login
        log = self.log()
        self.assertIn(b"PASS ****", log)
        self.assertNotIn(PASSWORD.encode(), log.lower())

    def test_control_bytes_are_masked_in_the_log(self):
        raw = self.raw()
        raw.send("DELE a\x1b[2Jb\tc\x7f")
        raw.send("NOOP")  # a reply is logged only after it is sent
        log = self.log()
        self.assertIn(b"DELE a?[2Jb?c?\n", log)
        self.assertIn(b"550 a?[2Jb?c?: Can't find", log)
        self.assertNotIn(b"\x1b", log)

    def test_spaces_around_non_name_arguments_are_ignored(self):
        raw = self.raw()
        self.assertTrue(raw.send("TYPE  I ").startswith("201"))
        self.assertTrue(raw.send("REST 10  ").startswith("350"))
        self.assertTrue(raw.send("EPSV 1 ").startswith("229"))
        self.assertTrue(raw.send("EPSV  ").startswith("229"))
        self.assertTrue(raw.send("PWD ").startswith("257"))

    def test_log_is_opened_once(self):
        # Sessions write to the parent's descriptor, so the file may even move.
        moved = os.path.join(self.tmp, "moved")
        os.rename(os.path.join(self.tmp, "log"), moved)
        self.raw().send("NOOP")
        with open(moved) as f:
            self.assertIn(" demo NOOP\n", f.read())  # logged before the reply is sent
        self.assertFalse(os.path.exists(os.path.join(self.tmp, "log")))

    @unittest.skipUnless(os.path.exists("/sys/class/net/lo/speed"),
                         "needs a regular file that fails to read")
    def test_file_read_error_is_not_reported_as_complete(self):
        self.proc.terminate()
        self.proc.wait()
        self.extra_env = dict(self.extra_env, MYFTP_ROOT="/sys/class/net/lo")
        self.assertTrue(self.start_server())
        for mode in ("I", "A"):
            ftp = self.login()
            ftp.sendcmd(f"TYPE {mode}")
            conn = ftp.transfercmd("RETR speed")  # the loopback interface has none
            self.assertEqual(conn.recv(10), b"")
            conn.close()
            with self.assertRaises(ftplib.error_perm) as ctx:
                ftp.getresp()
            self.assertTrue(str(ctx.exception).startswith("550"), ctx.exception)


class ListingTests(FtpTestCase):
    """LIST and NLST: every entry, in ls -l format, with nothing from outside the root."""

    # type and permissions, links, owner, group, size, month, day, time or year, name
    LINE = re.compile(r"([-dlpscb])([-r][-w][-x]){3} +(\d+) (\S+) (\S+) (\d+) "
                      r"([A-Z][a-z]{2}) ([ \d]\d) (\d\d:\d\d| \d{4}) (.+)")

    def raw_listing(self, ftp, cmd):
        with ftp.transfercmd(cmd) as conn:
            data = b"".join(iter(lambda: conn.recv(65536), b""))
        self.assertTrue(ftp.voidresp().startswith("226"))
        self.assertTrue(data == b"" or data.endswith(b"\r\n"), data[-80:])
        self.assertEqual(data.count(b"\n"), data.count(b"\r\n"))
        return [os.fsdecode(line) for line in data.split(b"\r\n")[:-1]]

    def entries(self, ftp, cmd):
        found = {}
        for line in self.raw_listing(ftp, cmd):
            m = self.LINE.fullmatch(line)
            self.assertIsNotNone(m, line)
            found[m[10]] = {"type": m[1], "links": int(m[3]), "size": int(m[6]), "date": (m[7], m[8], m[9])}
        return found

    def make_files(self, directory, names):
        os.mkdir(self.path(directory))
        for name in names:
            open(self.path(os.path.join(directory, name)), "w").close()

    def test_long_format(self):
        year = time.localtime().tm_year
        os.mkdir(self.path("my dir"))
        old = time.mktime((year - 2, 3, 5, 12, 0, 0, 0, 0, -1))
        os.utime(self.path("blob.bin"), (old, old))
        os.link(self.path("blob.bin"), self.path("two  names"))
        with open(self.path("new.txt"), "w") as f:
            f.write("12345")
        with open(self.path("future"), "w"):
            pass
        os.utime(self.path("future"), (time.time() + 86400 * 30,) * 2)
        ftp = self.login()
        for mode in ("A", "I"):
            ftp.sendcmd("TYPE " + mode)
            found = self.entries(ftp, "LIST")
            self.assertEqual(set(found), {".", "..", "my dir", "blob.bin", "two  names", "new.txt", "future"})
            self.assertEqual(found["my dir"]["type"], "d")
            self.assertEqual(found["two  names"], {"type": "-", "links": 2, "size": len(PAYLOAD),
                                                   "date": ("Mar", " 5", f" {year - 2}")})
            self.assertEqual(found["new.txt"]["size"], 5)
            self.assertIn(":", found["new.txt"]["date"][2])
            self.assertNotIn(":", found["future"]["date"][2])

    def test_list_of_one_file(self):
        with open(self.path("my file.txt"), "w") as f:
            f.write("123")
        ftp = self.login()
        for cmd in ("LIST my file.txt", "NLST -l my file.txt"):
            found = self.entries(ftp, cmd)
            self.assertEqual(list(found), ["my file.txt"])
            self.assertEqual(found["my file.txt"]["size"], 3)
        self.assertEqual(self.raw_listing(ftp, "NLST -a my file.txt"), ["my file.txt"])

    def test_missing_directory_fails_before_150(self):
        with self.assertRaises(ftplib.error_perm) as ctx:
            self.login().transfercmd("LIST no such dir")
        self.assertIn("no such dir", str(ctx.exception))

    @unittest.skipIf(os.geteuid() == 0, "root can read every directory")
    def test_unreadable_directory_fails(self):
        os.mkdir(self.path("closed"))
        open(self.path("closed/f"), "w").close()
        self.addCleanup(os.chmod, self.path("closed"), 0o700)
        ftp = self.login()
        os.chmod(self.path("closed"), 0)
        with self.assertRaises(ftplib.error_perm):
            ftp.transfercmd("NLST closed")
        os.chmod(self.path("closed"), 0o400)  # names can be read, attributes cannot
        self.assertEqual(ftp.nlst("closed"), ["f"])
        with self.assertRaises(ftplib.error_perm):
            ftp.retrlines("LIST closed", lambda line: None)
        self.assertEqual(ftp.sendcmd("NOOP")[:3], "200")

    def test_links_show_only_targets_inside_the_root(self):
        secret = os.path.join(self.tmp, "secret")
        with open(secret, "w") as f:
            f.write("x" * 54321)
        os.mkdir(self.path("real"))
        os.mkdir(self.path("links"))
        os.symlink("../real", self.path("links/dir"))
        os.symlink("../blob.bin", self.path("links/file"))
        os.symlink("file", self.path("links/chain"))
        os.symlink(secret, self.path("links/outside"))
        os.symlink("../..", self.path("links/outdir"))
        os.symlink("nowhere", self.path("links/dangling"))
        os.symlink("loop", self.path("links/loop"))
        ftp = self.login()
        found = self.entries(ftp, "LIST links")
        self.assertEqual({n: e["type"] for n, e in found.items()},
                         {".": "d", "..": "d", "dir": "d", "file": "-", "chain": "-",
                          "outside": "l", "outdir": "l", "dangling": "l", "loop": "l"})
        self.assertEqual(found["file"]["size"], len(PAYLOAD))
        self.assertEqual(found["chain"]["size"], len(PAYLOAD))
        self.assertEqual(found["outside"]["size"], len(secret))  # the link's own size
        ftp.cwd("links/dir")
        self.assertEqual(ftp.pwd(), "/real")

    def test_parent_of_root_is_not_shown(self):
        os.utime(self.tmp, (0, 0))
        found = self.entries(self.login(), "LIST")
        self.assertEqual(found[".."], found["."])

    def test_control_bytes_in_names_are_masked(self):
        self.make_files("odd", ["a\nb", "c\r\nd", "e\x1b[2J\x7f", "한글 이름"])
        ftp = self.login()
        names = ["a?b", "c??d", "e?[2J?", "한글 이름"]
        self.assertEqual(self.raw_listing(ftp, "NLST odd"), names)
        self.assertEqual(set(self.entries(ftp, "LIST odd")), {".", "..", *names})
        os.rename(self.path("odd"), self.path("x\r\n230 y"))
        os.symlink("x\r\n230 y", self.path("link"))
        ftp.cwd("link")
        self.assertEqual(ftp.sendcmd("PWD"), '257 "/x??230 y" is current directory')

    def test_many_and_long_names_are_all_sent_in_order(self):
        names = [f"n{i:04d}-" + "x" * 100 for i in range(1500)]  # over the old 1024 and 64KB
        self.make_files("many", names)
        ftp = self.login()
        self.assertEqual(self.raw_listing(ftp, "NLST many"), names)
        self.assertEqual(list(self.entries(ftp, "LIST many")), [".", "..", *names])

    def test_more_names_than_one_sorted_run(self):
        self.proc.terminate()
        self.proc.wait()
        self.extra_env = {"MYFTP_DATA_TIMEOUT": "3"}
        self.assertTrue(self.start_server())
        run = 16384
        names = [f"{i:05d}-" + "x" * 240 for i in range(run + 100)]
        self.make_files("huge", names)
        ftp = self.login()
        listed = self.raw_listing(ftp, "NLST huge")
        self.assertEqual(sorted(listed), names)
        self.assertEqual(listed[:run], sorted(listed[:run]))
        self.assertEqual(listed[run:], sorted(listed[run:]))
        self.assertEqual(sorted(self.entries(ftp, "LIST huge")), [".", "..", *names])

        # The client closes the data connection midway.
        with ftp.transfercmd("LIST huge") as conn:
            conn.recv(1024)
        with self.assertRaises(ftplib.error_perm) as ctx:
            ftp.getresp()
        self.assertTrue(str(ctx.exception).startswith("550"), ctx.exception)
        self.assertEqual(ftp.sendcmd("NOOP")[:3], "200")

        # The client never reads. The listing is larger than the socket buffers.
        with socket.socket() as conn:
            conn.setsockopt(socket.SOL_SOCKET, socket.SO_RCVBUF, 4096)
            conn.settimeout(10)
            conn.connect(ftp.makepasv())
            self.assertTrue(ftp.sendcmd("LIST huge").startswith("150"))
            with self.assertRaises(ftplib.error_perm) as ctx:
                ftp.getresp()
            self.assertTrue(str(ctx.exception).startswith("550"), ctx.exception)
        self.assertEqual(ftp.sendcmd("NOOP")[:3], "200")


class BundledClientTests(FtpTestCase):
    def run_cli(self, *commands, host=HOST):
        script = "\n".join([USER, PASSWORD, *commands, "quit", ""])
        done = subprocess.run(
            [CLI, host, str(self.port)], input=script, cwd=self.local,
            capture_output=True, text=True, errors="replace", timeout=30)
        return done.stdout + done.stderr

    def local_bytes(self, name):
        with open(os.path.join(self.local, name), "rb") as f:
            return f.read()

    def transfer_over(self, host, address):
        """Transfer in both modes through host, whose address is the given IPv6 address."""
        with open(os.path.join(self.local, "up.bin"), "wb") as f:
            f.write(PAYLOAD)
        for mode, setup in ("on", "EPSV\n229 "), ("off", f"EPRT |2|{address}|"):
            with self.subTest(host=host, passive=mode):
                out = self.run_cli(f"passive {mode}", "ls", "get blob.bin", "put up.bin", host=host)
                self.assertEqual(out.count(setup), 3, out)
                self.assertEqual(out.count("226 "), 3, out)
                self.assertNotIn("Switching to passive mode", out)
                self.assertNotIn("Error", out)
                self.assertEqual(self.local_bytes("blob.bin"), PAYLOAD)
                self.assertEqual(self.read("up.bin"), PAYLOAD)
            os.unlink(os.path.join(self.local, "blob.bin"))
            os.unlink(self.path("up.bin"))

    @unittest.skipUnless(HAS_IPV6, "needs ::1")
    def test_ipv6(self):
        self.transfer_over(HOST6, HOST6)

    def test_link_local_address(self):
        host = link_local_address()
        if not HAS_IPV6 or host is None:
            self.skipTest("this machine has no link-local address")
        self.transfer_over(host, host.partition("%")[0])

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

    def test_names_with_spaces_round_trip(self):
        name = " two  spaces .bin"  # leading and repeated spaces must survive
        with open(os.path.join(self.local, name), "wb") as f:
            f.write(PAYLOAD)
        out = self.run_cli('mkdir "my dir"', 'cd "my dir"', f'put "{name}"', f'size "{name}"',
                           f'rename "{name}" back\\ again', 'get "back again"', 'delete "back again"',
                           "cd ..", 'rmdir "my dir"')
        self.assertIn(f"213 {len(PAYLOAD)}", out)
        self.assertEqual(self.local_bytes("back again"), PAYLOAD)
        self.assertFalse(os.path.exists(self.path("my dir")), out)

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


class LostSessionChecks:
    """How the client behaves at its prompt when the server ends the session; test_tls.py repeats this over TLS."""

    client_args = ()

    def start_client(self, stdin=subprocess.PIPE, **env):
        cli = subprocess.Popen(
            [CLI, *self.client_args, "-u", f"{USER}:{PASSWORD}", HOST, str(self.port)],
            stdin=stdin, stdout=subprocess.PIPE, stderr=subprocess.STDOUT, cwd=self.local, text=True,
            env=dict(os.environ, **env))
        self.addCleanup(cli.stdout.close)
        self.addCleanup(cli.wait)
        self.addCleanup(cli.kill)
        if cli.stdin:
            self.addCleanup(cli.stdin.close)
        shown = ""
        while not shown.endswith("ftp> "):
            byte = cli.stdout.read(1)
            self.assertTrue(byte, shown)
            shown += byte
        return cli

    def rest_of(self, cli):
        """Everything the client shows until it ends by itself, although its input stays open."""
        timer = threading.Timer(15, cli.kill)
        timer.start()
        try:
            out = cli.stdout.read()
        finally:
            timer.cancel()
        self.assertEqual(cli.wait(), 1, out)
        self.assertEqual(out.count("Disconnected: "), 1, out)
        self.assertNotIn("ftp>", out)
        self.assertNotIn("Error", out)
        return out

    def restart_with_idle_timeout(self):
        self.proc.terminate()
        self.proc.wait()
        self.extra_env = dict(self.extra_env, MYFTP_IDLE_TIMEOUT="2")
        self.assertTrue(self.start_server())

    def test_idle_timeout_is_explained_at_once(self):
        self.restart_with_idle_timeout()
        out = self.rest_of(self.start_client(MYFTP_KEEPALIVE="1", MYFTP_KEEPALIVE_MAX="1"))
        self.assertTrue(out.startswith("\n421 Idle timeout"), out)
        self.assertIn("\nDisconnected: no input for over 0 minutes. Run the command again to reconnect.\n", out)

    def test_idle_timeout_while_keepalive_should_run(self):
        # As after the computer slept: the timeout is not the user's 30 minutes.
        self.restart_with_idle_timeout()
        out = self.rest_of(self.start_client())
        self.assertTrue(out.startswith("\n421 Idle timeout"), out)
        self.assertIn("Disconnected: the server closed the connection.\n", out)

    def test_server_that_stops(self):
        cli = self.start_client(MYFTP_KEEPALIVE="1", MYFTP_KEEPALIVE_MAX="1")
        time.sleep(1.5)
        self.proc.terminate()
        self.assertIn("Disconnected: the server closed the connection.\n", self.rest_of(cli))

    def test_unfinished_input_is_dropped(self):
        # What is left in the terminal would go to the shell.
        master, slave = pty.openpty()
        self.addCleanup(os.close, master)
        self.addCleanup(os.close, slave)
        cli = self.start_client(stdin=slave)
        os.write(master, b"delete important")
        time.sleep(0.3)
        self.proc.terminate()
        self.rest_of(cli)
        os.write(master, b"\n")
        self.assertTrue(select.select([slave], [], [], 5)[0])
        self.assertEqual(os.read(slave, 100), b"\n")


class LostSessionTests(LostSessionChecks, FtpTestCase):
    pass


class ScriptedServer:
    """A small FTP server for one client session that records the exact command bytes.

    replies maps a verb to a reply, or to a function of (server, argument bytes) that
    returns one; a list gives successive replies, repeating the last. Without an entry,
    PASV, EPSV, PORT and EPRT set up a data channel and the other verbs get a plausible success.
    """

    DEFAULTS = {
        "USER": "331 Password required", "PASS": "230 Logged in", "QUIT": "221 Bye",
        "TYPE": "201 Type set", "RNFR": "350 Ready", "REST": "350 Restarting", "SIZE": "213 1",
    }

    def __init__(self, replies=None, host=HOST):
        self.host = host
        self.replies = {k: list(v) if isinstance(v, list) else [v] for k, v in (replies or {}).items()}
        self.received = []       # complete lines as sent, with their line endings
        self.uploaded = None
        self.port_target = None  # from PORT or EPRT, until a transfer connects to it
        self.pasv = None

    def listen(self):
        family = socket.AF_INET6 if ":" in self.host else socket.AF_INET
        return socket.create_server((self.host, 0), family=family)

    def __enter__(self):
        self.listener = self.listen()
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
                if not self.run(line):
                    return

    def run(self, line):
        """Record and answer one command line. Returns False after QUIT."""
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
        return verb != "QUIT"

    def do_PASV(self, arg):
        self.pasv = self.listen()
        hi, lo = divmod(self.pasv.getsockname()[1], 256)
        return f"227 Entering Passive Mode (127,0,0,1,{hi},{lo})."

    def do_EPSV(self, arg):
        self.pasv = self.listen()
        return f"229 Entering Extended Passive Mode (|||{self.pasv.getsockname()[1]}|)."

    def do_EPRT(self, arg):
        _, _, address, port, _ = arg.decode().split("|")
        self.port_target = (address, int(port))
        return "200 EPRT ok"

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


class ScriptedClientCase(unittest.TestCase):
    """Runs the bundled client against scripted servers."""

    SWITCHED = "Switching to passive mode"

    def setUp(self):
        self.local = tempfile.mkdtemp(prefix="myftp-cli-")
        self.addCleanup(shutil.rmtree, self.local, True)

    def run_cli(self, server, *commands, login=(USER, PASSWORD), args=(), quit=True,
                host=None):
        script = "\n".join([*login, *commands, *(["quit"] if quit else []), ""])
        done = subprocess.run(
            [CLI, *args, host or server.host, str(server.port)], input=script.encode(), cwd=self.local,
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

    def start_cli(self, *args):
        cli = subprocess.Popen(
            [CLI, *args], stdin=subprocess.PIPE, stdout=subprocess.PIPE, stderr=subprocess.STDOUT,
            cwd=self.local,  # SIGINT may be ignored here, which a child would inherit
            preexec_fn=lambda: signal.signal(signal.SIGINT, signal.SIG_DFL))
        self.addCleanup(cli.stdout.close)
        self.addCleanup(cli.stdin.close)
        self.addCleanup(cli.wait)
        self.addCleanup(cli.kill)
        return cli

    def interrupt_after(self, server, verb, cli, *commands):
        """Give commands to a client and, once it waits for something after verb, press Ctrl-C."""
        cli.stdin.write("".join(c + "\n" for c in commands).encode())
        cli.stdin.flush()
        deadline = time.monotonic() + 10
        while verb not in server.verbs() and time.monotonic() < deadline:
            time.sleep(0.05)
        time.sleep(0.5)
        self.assertIsNone(cli.poll())
        cli.send_signal(signal.SIGINT)
        cli.wait(4)


class ScriptedClientTests(ScriptedClientCase):
    """The bundled client against scripted servers, checking the bytes it sends."""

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

    # The end of the session

    def assert_ends_session(self, server, out, verbs):
        self.assertEqual(self.returncode, 1, out)
        self.assertEqual(server.verbs()[2:], verbs)
        self.assertIn("Disconnected: the server closed the connection.\n", out)
        self.assertEqual(out.count("ftp> "), 1, out)
        for wrong in "Error", "passive off", self.SWITCHED:
            self.assertNotIn(wrong, out)

    def test_421_ends_the_session_whatever_the_command(self):
        cases = [("ls", ["PASV"]), ("get a", ["PASV", "RETR"]), ("delete a b", ["DELE"]), ("cd a", ["CWD"]),
                 ("rename a b", ["RNFR"]), ("size a", ["SIZE"]), ("bin", ["TYPE"]), ("who", ["SITE"])]
        for command, verbs in cases:
            with self.subTest(command=command), ScriptedServer({verbs[-1]: "421 Idle timeout"}) as server:
                out = self.run_cli(server, command, "pwd")
                self.assertIn("421 Idle timeout\n", out)
                self.assert_ends_session(server, out, verbs)

    def test_421_in_active_mode_does_not_switch_to_passive(self):
        for verb, verbs in ("PORT", ["PORT"]), ("RETR", ["PORT", "RETR"]):
            with self.subTest(verb=verb), ScriptedServer({verb: "421 Idle timeout"}) as server:
                self.run_cli(server, "passive off", "get a", "pwd")
                self.assertEqual((self.returncode, server.verbs()[2:]), (1, verbs))

    def test_connection_that_ends_without_a_reply(self):
        def hang_up(server, arg):
            server.conn.shutdown(socket.SHUT_RDWR)

        for command, verb in ("pwd", "PWD"), ("ls", "PASV"), ("who", "SITE"):
            with self.subTest(command=command), ScriptedServer({verb: hang_up}) as server:
                self.assert_ends_session(server, self.run_cli(server, command, "size a"), [verb])

    def test_quit_without_a_reply_is_no_error(self):
        with ScriptedServer({"QUIT": lambda server, arg: None}) as server:
            out = self.run_cli(server, "pwd")
        self.assertEqual(self.returncode, 0, out)
        self.assertNotIn("Disconnected", out)

    def test_other_replies_at_the_prompt_do_not_end_the_session(self):
        with ScriptedServer({"PASS": "230 Logged in"}) as server:
            cli = self.start_cli("-u", f"{USER}:{PASSWORD}", HOST, str(server.port))
            time.sleep(0.5)
            server.reply("200-Maintenance\r\n200 at noon")
            time.sleep(0.5)
            out = cli.communicate(b"pwd\nquit\n", timeout=10)[0].decode()
        self.assertEqual(cli.returncode, 0, out)
        self.assertIn("ftp> \n200-Maintenance\n200 at noon\nftp> PWD\n200 ok\n", out)

    # Addresses

    def test_localhost_with_a_server_on_one_family(self):
        for host in localhost_addresses():
            with self.subTest(host=host), ScriptedServer(host=host) as server:
                out = self.run_cli(server, "get blob.bin", host="localhost")
                self.assertEqual(self.returncode, 0, out)
                self.assertEqual(server.verbs()[2:], ["EPSV" if ":" in host else "PASV", "RETR", "QUIT"])
                self.assertEqual(self.read_local("blob.bin"), PAYLOAD)

    def test_every_failed_address_is_reported(self):
        done = subprocess.run([CLI, "localhost", str(free_port())], input="",
                              capture_output=True, text=True, timeout=30)
        self.assertNotEqual(done.returncode, 0)
        self.assertIn("Cannot connect to localhost", done.stderr)
        for address in localhost_addresses():
            self.assertIn(f"  {address}: Connection refused\n", done.stderr)

    def test_silent_address_gives_way_to_the_next(self):
        first, *others = localhost_addresses()
        if not others:
            self.skipTest("localhost has one address")
        with ScriptedServer(host=others[0]) as server, StalledListener(first, server.port):
            start = time.monotonic()
            self.run_cli(server, "pwd", host="localhost")
            seconds = time.monotonic() - start
        self.assertEqual(server.verbs(), ["USER", "PASS", "PWD", "QUIT"])
        self.assertGreaterEqual(seconds, 4.9)
        self.assertLess(seconds, 10)

    def test_interrupt_ends_a_connection_attempt(self):
        with StalledListener(HOST) as silent:
            cli = self.start_cli(HOST, str(silent.port))
            time.sleep(1)
            self.assertIsNone(cli.poll())
            cli.send_signal(signal.SIGINT)
            cli.wait(3)

    def test_interrupt_ends_a_passive_connection_attempt(self):
        with StalledListener(HOST) as silent:
            hi, lo = divmod(silent.port, 256)
            with ScriptedServer({"PASV": f"227 Passive (127,0,0,1,{hi},{lo})."}) as server:
                cli = self.start_cli("-u", f"{USER}:{PASSWORD}", HOST, str(server.port))
                self.interrupt_after(server, "PASV", cli, "ls")
            self.assertEqual(server.verbs()[2:], ["PASV", "QUIT"])

    # Passive mode

    def test_unanswered_passive_connection_times_out(self):
        # Both families at once, because each costs up to 10 seconds.
        results = {}

        def session(host):
            with StalledListener(host) as silent:
                hi, lo = divmod(silent.port, 256)
                with ScriptedServer({"PASV": f"227 Passive (127,0,0,1,{hi},{lo}).",
                                     "EPSV": f"229 Passive (|||{silent.port}|)"}, host) as server:
                    start = time.monotonic()
                    done = subprocess.run(
                        [CLI, "-u", f"{USER}:{PASSWORD}", host, str(server.port)], cwd=self.local,
                        input="ls\npwd\nquit\n", capture_output=True, text=True, timeout=40)
                    results[host] = (server, done, time.monotonic() - start)

        hosts = [HOST, HOST6] if HAS_IPV6 else [HOST]
        threads = [threading.Thread(target=session, args=(host,)) for host in hosts]
        for t in threads:
            t.start()
        for t in threads:
            t.join()
        for host in hosts:
            server, done, seconds = results[host]
            self.assertEqual(server.verbs()[2:], ["EPSV" if ":" in host else "PASV", "PWD", "QUIT"])
            self.assertIn("Error: cannot open the data connection: ", done.stderr)
            self.assertIn("timed out", done.stderr)
            # The macOS kernel gives up on a loopback connection by itself after about 8 seconds.
            self.assertGreaterEqual(seconds, 5 if sys.platform == "darwin" else 9.9)
            self.assertLess(seconds, 20)

    @unittest.skipUnless(HAS_IPV6, "needs ::1")
    def test_malformed_epsv_replies_are_refused(self):
        # A client that accepts one of these connects to the open port and sends NLST.
        with socket.create_server((HOST6, 0), family=socket.AF_INET6) as open_port:
            port = open_port.getsockname()[1]
            bad = [f"229 {text}" for text in (
                f"port {port}", "()", "(", "(|||", "(||||)", "(|||0|)", "(|||-1|)", "(|||65536|)",
                f"(|||{port + 65536}|)", f"(|||{port + 2**32}|)", f"(|||{port})", f"(|||{port}|",
                f"(|||{port}!)", f"(||!{port}|)", f"(|!|{port}|)", f"(|2|::1|{port}|)",
                f"(||| {port}|)", f"(|||+{port}|)", f"(   {port} )", f"(111{port}1)", f"(|||{port}||)",
                "(" + "|" * 2000)]

            def other_delimiter(server, arg):
                return server.do_EPSV(arg).replace("|", "!")

            with ScriptedServer({"EPSV": [*bad, other_delimiter]}, HOST6) as server:
                out = self.run_cli(server, *["ls"] * len(bad), "get blob.bin")
        self.assertEqual(server.verbs()[2:], ["EPSV"] * (len(bad) + 1) + ["RETR", "QUIT"])
        self.assertEqual(out.count("announced no usable data port"), len(bad))
        self.assertEqual(self.read_local("blob.bin"), PAYLOAD)

    @unittest.skipUnless(HAS_IPV6, "needs ::1")
    def test_server_without_epsv(self):
        for reply in "500 Unknown command", "502 Not implemented", "227 Passive (127,0,0,1,200,1)":
            with self.subTest(reply=reply), ScriptedServer({"EPSV": reply}, HOST6) as server:
                out = self.run_cli(server, "ls", "passive off", "get blob.bin", "pwd")
                self.assertIn("the server refused EPSV", out)
                self.assertEqual(server.verbs()[2:], ["EPSV", "EPRT", "RETR", "PWD", "QUIT"])
                self.assertEqual(self.read_local("blob.bin"), PAYLOAD)

    @unittest.skipUnless(HAS_IPV6, "needs ::1")
    def test_refused_eprt_falls_back_to_epsv(self):
        for reply in "500 Illegal EPRT command", "502 Not implemented", "522 Use (1)":
            with self.subTest(reply=reply), ScriptedServer({"EPRT": reply}, HOST6) as server:
                out = self.run_cli(server, "passive off", "get blob.bin", "get blob.bin")
                self.assertEqual(server.verbs()[2:], ["EPRT", "EPSV", "RETR", "EPSV", "RETR", "QUIT"])
                self.assertEqual(out.count(self.SWITCHED), 1)
                self.assertEqual(self.read_local("blob.bin"), PAYLOAD)

    @unittest.skipUnless(HAS_IPV6, "needs ::1")
    def test_server_without_eprt_and_epsv(self):
        with ScriptedServer({"EPRT": "502 No", "EPSV": "502 No"}, HOST6) as server:
            out = self.run_cli(server, "passive off", "ls", "pwd")
        self.assertEqual(server.verbs()[2:], ["EPRT", "EPSV", "PWD", "QUIT"])
        self.assertIn("the server refused EPSV", out)
        self.assertIn("PWD\n200 ok", out)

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

        # All servers at once, because each costs the full 10 second wait.
        results = {}

        def session(host, late):
            local = os.path.join(self.local, f"{host}-{late}")
            os.mkdir(local)
            replies = {"RETR": self.failing_in_active_mode("RETR", fail)}
            if late:
                replies["PASV"] = lambda s, a: (s.reply("425 Too late."), s.do_PASV(a))[1]
                replies["EPSV"] = lambda s, a: (s.reply("425 Too late."), s.do_EPSV(a))[1]
            with ScriptedServer(replies, host) as server:
                start = time.monotonic()
                done = subprocess.run(
                    [CLI, "-u", "demo:demo123", host, str(server.port)], cwd=local,
                    input="passive off\nget blob.bin\npwd\nquit\n", capture_output=True,
                    text=True, timeout=40)
            with open(os.path.join(local, "blob.bin"), "rb") as f:
                results[host, late] = (server.verbs(), done.stdout, time.monotonic() - start, f.read())

        cases = [(host, late) for host in ([HOST, HOST6] if HAS_IPV6 else [HOST])
                 for late in (False, True)]
        threads = [threading.Thread(target=session, args=case) for case in cases]
        for t in threads:
            t.start()
        for t in threads:
            t.join()
        for case in cases:
            verbs, out, seconds, data = results[case]
            active, passive = ("EPRT", "EPSV") if case[0] == HOST6 else ("PORT", "PASV")
            self.assertEqual(verbs[2:], [active, "RETR", passive, "RETR", "PWD", "QUIT"])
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
