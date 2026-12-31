"""Tests for explicit FTPS. They need a server built with make TLS=1 and are skipped otherwise,
unless MYFTP_TEST_TLS is set, which makes a missing TLS build or openssl command a failure."""
import ftplib
import io
import os
import re
import select
import shutil
import socket
import ssl
import subprocess
import tempfile
import threading
import time
import unittest
import unittest.mock
import warnings

from test_ftp import (CLI, HOST, HOST6, HAS_IPV6, PASSWORD, PAYLOAD, ROOT, SRV, USER, FtpTestCase, LostSessionChecks,
                      RawSession, ScriptedClientCase, ScriptedServer, free_port, reset)

TEXT = b"line\n" * 40_000
NOT_ENCRYPTED = "Not encrypted: passwords and files are sent in clear. Use -t for TLS.\n"


def built_with_tls():
    """Ask srv itself: it refuses to start either way, but only a build without TLS says so."""
    env = dict(os.environ, MYFTP_TLS_CERT="/nonexistent", MYFTP_TLS_KEY="/nonexistent",
               MYFTP_LOG=os.devnull)
    done = subprocess.run([SRV, str(free_port())], cwd=ROOT, env=env, capture_output=True, text=True, timeout=10)
    return "built without TLS" not in done.stderr


def make_cert(folder, name="ftp", names="DNS:localhost,IP:127.0.0.1,IP:::1"):
    """Create a self-signed certificate, by default for the loopback addresses; returns the paths of it and its key."""
    cert, key = (os.path.join(folder, f"{name}.{ext}") for ext in ("crt", "key"))
    subprocess.run(["openssl", "req", "-x509", "-newkey", "rsa:2048", "-nodes", "-days", "2",
                    "-subj", "/CN=localhost", "-keyout", key, "-out", cert,
                    "-addext", f"subjectAltName={names}"],
                   check=True, capture_output=True)
    return cert, key


class WithoutTlsTests(FtpTestCase):
    """A server without a certificate, in either build."""

    def test_auth_gets_502_and_the_session_goes_on(self):
        raw = RawSession(self.port, login=False)
        self.addCleanup(raw.close)
        for line in ("AUTH TLS", "AUTH SSL", "PBSZ 0", "PROT P"):
            self.assertEqual(raw.send(line)[:3], "502", line)
        self.assertEqual(raw.send(f"USER {USER}")[:3], "331")
        self.assertEqual(raw.send(f"PASS {PASSWORD}")[:3], "230")
        self.assertEqual(raw.send("AUTH TLS")[:3], "502")

    def test_feat_does_not_offer_tls(self):
        ftp = ftplib.FTP(timeout=15)
        self.addCleanup(ftp.close)
        ftp.connect(HOST, self.port)
        feat = ftp.sendcmd("FEAT")  # also before login
        self.assertIn(" EPSV", feat)
        self.assertNotIn("AUTH", feat)

    def test_opportunistic_curl_falls_back(self):
        done = subprocess.run(["curl", "-sS", "--max-time", "20", "--ssl", "-u", f"{USER}:{PASSWORD}",
                               f"ftp://{HOST}:{self.port}/blob.bin"], capture_output=True)
        self.assertEqual((done.returncode, done.stdout == PAYLOAD), (0, True), done.stderr)

    def test_settings_need_a_tls_build(self):
        if built_with_tls():
            self.skipTest("srv is built with TLS")
        for name in ("MYFTP_TLS_CERT", "MYFTP_TLS_KEY", "MYFTP_TLS_REQUIRED"):
            env = dict(os.environ, MYFTP_LOG=os.path.join(self.tmp, "log"), **{name: "1"})
            done = subprocess.run([SRV, str(free_port())], cwd=self.conf, env=env,
                                  capture_output=True, text=True, timeout=10)
            self.assertEqual(done.returncode, 1, name)
            self.assertIn("built without TLS", done.stderr)

    def run_cli(self, *args):
        return subprocess.run([CLI, *args, "-u", f"{USER}:{PASSWORD}", HOST, str(self.port)], input="pwd\nquit\n",
                              capture_output=True, text=True, timeout=30)

    def test_client_says_that_a_session_is_not_encrypted(self):
        done = self.run_cli()
        self.assertEqual((done.returncode, done.stderr), (0, NOT_ENCRYPTED))
        self.assertIn("230 ", done.stdout)

    def test_client_without_tls_refuses_to_connect(self):
        if built_with_tls():
            self.skipTest("cli is built with TLS")
        for args in ("-t",), ("-C", "/nonexistent"):
            done = self.run_cli(*args)
            self.assertEqual((done.returncode, done.stdout), (1, ""))
            self.assertIn("this client was built without TLS", done.stderr)


class RecordSession:
    """A TLS control connection whose encrypted bytes the test sends itself."""

    def __init__(self, port, context):
        raw = RawSession(port, login=False)
        self.sock = raw.sock
        assert raw.send("AUTH TLS").startswith("234")
        self.incoming, self.outgoing = ssl.MemoryBIO(), ssl.MemoryBIO()
        self.tls = context.wrap_bio(self.incoming, self.outgoing, server_hostname=HOST)
        self.retry(self.tls.do_handshake)

    def retry(self, step):
        while True:
            try:
                result = step()
                self.flush()
                return result
            except ssl.SSLWantReadError:
                self.flush()
                data = self.sock.recv(65536)
                if data:
                    self.incoming.write(data)
                else:
                    self.incoming.write_eof()

    def flush(self):
        data = self.outgoing.read()
        if data:  # macOS refuses even an empty send once the server has closed, though its reply can still be read
            self.sock.sendall(data)

    def record(self, data):
        """Encrypt data into one record without sending it."""
        self.tls.write(data)
        return self.outgoing.read()

    def reply(self):
        line = b""
        while not line.endswith(b"\r\n"):
            line += self.retry(lambda: self.tls.read(1))
        return line.decode()


class NeedsTls:
    """Skips the tests of a class without a TLS build, and makes a certificate for them."""

    @classmethod
    def setUpClass(cls):
        cls.missing = None
        if not built_with_tls():
            cls.missing = "srv is built without TLS"
        elif shutil.which("openssl") is None:
            cls.missing = "needs the openssl command"
        if cls.missing:
            return
        folder = tempfile.mkdtemp(prefix="myftp-cert-")
        cls.addClassCleanup(shutil.rmtree, folder)
        cls.cert, cls.key = make_cert(folder)

    def need_tls(self):
        if self.missing and os.environ.get("MYFTP_TEST_TLS"):
            self.fail(self.missing)
        if self.missing:
            self.skipTest(self.missing)


class TlsTestCase(NeedsTls, FtpTestCase):
    def setUp(self):
        self.need_tls()
        self.extra_env = {"MYFTP_LOG": "{tmp}/log", "MYFTP_SANDBOX": "{tmp}/sessions",
                          "MYFTP_WEB_URL": "http://web", "MYFTP_TLS_CERT": self.cert,
                          "MYFTP_TLS_KEY": self.key, **self.extra_env}
        super().setUp()

    def restart(self, **env):
        self.proc.terminate()
        self.proc.wait()
        self.extra_env = dict(self.extra_env, **env)
        self.assertTrue(self.start_server())

    def log(self):
        with open(os.path.join(self.tmp, "log")) as f:
            return f.read()

    def wait_for_log(self, text, count=1):
        for _ in range(100):
            if self.log().count(text) >= count:
                return
            time.sleep(0.05)
        self.fail(f"{text!r} is not in the log:\n{self.log()}")

    def context(self, cert=None):
        return ssl.create_default_context(cafile=cert or self.cert)

    def login(self, passive=True, host=HOST, private=True, context=None):
        ftp = ftplib.FTP_TLS(timeout=15, context=context or self.context())
        self.addCleanup(ftp.close)
        ftp.connect(host, self.port)
        ftp.login(USER, PASSWORD)  # sends AUTH TLS first
        self.assertIsInstance(ftp.sock, ssl.SSLSocket)
        if private:
            ftp.prot_p()
        ftp.set_pasv(passive)
        return ftp


class TransferTests(TlsTestCase):
    """What the plain tests check, over TLS and with sandboxes."""

    def round_trip(self, ftp):
        self.assertEqual(self.fetch(ftp, "blob.bin"), PAYLOAD)
        ftp.storbinary("STOR up.bin", io.BytesIO(PAYLOAD))
        self.assertEqual(self.fetch(ftp, "up.bin"), PAYLOAD)
        ftp.storbinary("STOR empty", io.BytesIO(b""))
        self.assertEqual(self.fetch(ftp, "empty"), b"")
        self.assertEqual(sorted(ftp.nlst()), ["blob.bin", "empty", "up.bin"])
        lines = []
        ftp.dir(lines.append)
        self.assertEqual(len(lines), 5)  # with . and ..

    def test_passive(self):
        self.round_trip(self.login())

    def test_active(self):
        self.round_trip(self.login(passive=False))

    def test_tls_1_2(self):
        context = self.context()
        context.maximum_version = ssl.TLSVersion.TLSv1_2
        self.round_trip(self.login(context=context))
        self.round_trip(self.login(passive=False, context=context))

    @unittest.skipUnless(HAS_IPV6, "needs IPv6")
    def test_ipv6(self):
        self.round_trip(self.login(host=HOST6))
        self.round_trip(self.login(host=HOST6, passive=False))

    def test_clear_data_connections(self):
        ftp = self.login(private=False)
        self.round_trip(ftp)
        ftp.prot_p()
        self.round_trip(ftp)
        ftp.prot_c()
        self.round_trip(ftp)

    def test_resume(self):
        ftp = self.login()
        self.assertEqual(self.fetch(ftp, "blob.bin", rest=123_456), PAYLOAD[123_456:])
        ftp.storbinary("STOR part", io.BytesIO(PAYLOAD[:1000]))
        ftp.storbinary("STOR part", io.BytesIO(PAYLOAD[1000:]), rest=1000)
        self.assertEqual(self.fetch(ftp, "part"), PAYLOAD)

    def test_ascii(self):
        ftp = self.login()
        ftp.storlines("STOR text", io.BytesIO(TEXT))
        self.assertEqual(self.fetch(ftp, "text"), TEXT)
        lines = []
        ftp.retrlines("RETR text", lines.append)
        self.assertEqual("".join(line + "\n" for line in lines).encode(), TEXT)

    def test_ascii_download_is_not_one_record_per_byte(self):
        ftp = self.login()
        ftp.storbinary("STOR text", io.BytesIO(TEXT))
        ftp.sendcmd("TYPE A")
        port = ftplib.parse229(ftp.sendcmd("EPSV"), ftp.sock.getpeername())[1]
        incoming, outgoing = ssl.MemoryBIO(), ssl.MemoryBIO()
        tls = self.context().wrap_bio(incoming, outgoing, server_hostname=HOST)
        received = 0
        text = b""
        with socket.create_connection((HOST, port), 10) as sock:
            self.assertEqual(ftp.sendcmd("RETR text")[:3], "150")
            done = False
            while not done:
                try:
                    if tls.version() is None:
                        tls.do_handshake()
                    chunk = tls.read(65536)
                    text += chunk
                    done = not chunk
                except ssl.SSLWantReadError:
                    sock.sendall(outgoing.read())
                    data = sock.recv(65536)
                    self.assertTrue(data)
                    received += len(data)
                    incoming.write(data)
        self.assertEqual(ftp.getresp()[:3], "226")
        self.assertEqual(text, TEXT.replace(b"\n", b"\r\n"))
        self.assertLess(received, len(text) * 1.1)

    def test_data_connection_can_resume_the_control_session(self):
        for version in (ssl.TLSVersion.TLSv1_2, ssl.TLSVersion.TLSv1_3):
            with self.subTest(version):
                context = self.context()
                context.minimum_version = context.maximum_version = version
                ftp = self.login(context=context)
                session = ftp.sock.session
                self.assertTrue(session.has_ticket)
                for _ in range(2):
                    port = ftplib.parse229(ftp.sendcmd("EPSV"), ftp.sock.getpeername())[1]
                    with socket.create_connection((HOST, port), 10) as sock:
                        self.assertEqual(ftp.sendcmd("RETR blob.bin")[:3], "150")
                        with context.wrap_socket(sock, server_hostname=HOST, session=session) as tls:
                            self.assertTrue(tls.session_reused)
                            with tls.makefile("rb") as f:
                                self.assertEqual(f.read(), PAYLOAD)
                    self.assertEqual(ftp.getresp()[:3], "226")

                # Another server process must not accept the ticket, but still serve the client.
                raw = RawSession(self.port, login=False)
                self.addCleanup(raw.close)
                raw.send("AUTH TLS")
                with context.wrap_socket(raw.sock, server_hostname=HOST, session=session) as tls:
                    self.assertFalse(tls.session_reused)
                    tls.sendall(b"QUIT\r\n")
                    self.assertEqual(tls.recv(100)[:3], b"221")


class CurlTlsTests(TlsTestCase):
    def curl(self, path, *args):
        done = subprocess.run(
            ["curl", "-sS", "--max-time", "20", "--ssl-reqd", "--cacert", self.cert,
             "-u", f"{USER}:{PASSWORD}", *args, f"ftp://{HOST}:{self.port}/{path}"],
            capture_output=True, cwd=self.local)
        self.assertEqual(done.returncode, 0, done.stderr)
        return done.stdout

    def setUp(self):
        self.extra_env = {"MYFTP_SANDBOX": ""}  # each curl is a session of its own
        super().setUp()

    def test_download(self):
        for flags in ((), ("--disable-epsv",), ("-P", HOST)):
            with self.subTest(flags):
                self.assertEqual(self.curl("blob.bin", *flags), PAYLOAD)

    def test_listing(self):
        self.assertEqual(self.curl("", "--list-only").split(), [b"blob.bin"])
        self.assertIn(b"blob.bin", self.curl(""))

    def test_upload(self):
        src = os.path.join(self.local, "src.bin")
        with open(src, "wb") as f:
            f.write(PAYLOAD)
        for flags in ((), ("-P", HOST)):
            with self.subTest(flags):
                self.curl("up.bin", "-T", src, *flags)
                self.assertEqual(self.read("up.bin"), PAYLOAD)
        with open(self.path("up.bin"), "wb") as f:
            f.write(PAYLOAD[:9_999])
        self.curl("up.bin", "-T", src, "-C", "-")
        self.assertEqual(self.read("up.bin"), PAYLOAD)

    def test_resume_download(self):
        out = os.path.join(self.local, "out.bin")
        with open(out, "wb") as f:
            f.write(PAYLOAD[:12_345])
        self.curl("blob.bin", "-o", out, "-C", "-")
        with open(out, "rb") as f:
            self.assertEqual(f.read(), PAYLOAD)


class CommandTests(TlsTestCase):
    def test_replies(self):
        raw = RawSession(self.port, login=False)
        self.addCleanup(raw.close)
        for line, code in (("AUTH", "501"), ("AUTH SSL", "504"), ("PBSZ 0", "503"), ("PROT P", "503")):
            self.assertEqual(raw.send(line)[:3], code, line)

        ftp = ftplib.FTP_TLS(timeout=15, context=self.context())
        self.addCleanup(ftp.close)
        ftp.connect(HOST, self.port)
        self.assertIn("\n AUTH TLS\n PBSZ\n PROT\n", ftp.sendcmd("FEAT"))
        self.assertEqual(ftp.auth()[:3], "234")
        self.assertIn("\n AUTH TLS\n PBSZ\n PROT\n", ftp.sendcmd("FEAT"))

        def code(line):
            try:
                return ftp.sendcmd(line)[:3]
            except ftplib.Error as error:
                return str(error)[:3]

        self.assertEqual([code(line) for line in ("AUTH TLS", "PROT P", "PBSZ x", "PBSZ 0", "PROT S", "PROT E",
                                                  "PROT X", "PROT", "prot p", "PROT C")],
                         ["503", "503", "501", "200", "536", "536", "504", "504", "200", "200"])
        ftp.login(USER, PASSWORD)
        self.assertEqual([code(line) for line in ("AUTH TLS", "PBSZ 0", "PROT P", "CCC", "NOOP")],
                         ["503", "200", "200", "502", "200"])

    def test_auth_after_a_plain_login(self):
        raw = RawSession(self.port)
        self.addCleanup(raw.close)
        raw.sock.settimeout(5)
        self.assertEqual(raw.reply()[:4], "230 ")  # after the line with the web link
        self.assertEqual(raw.send("AUTH TLS")[:3], "503")
        self.assertEqual(raw.send("NOOP")[:3], "200")

    def test_nothing_sent_with_auth_is_run(self):
        raw = RawSession(self.port, login=False)
        self.addCleanup(raw.close)
        self.assertEqual(raw.send("AUTH TLS\r\nUSER injected")[:3], "421")
        self.assertEqual(raw.file.read(), b"")

        # The same, sent when the server is already waiting for the handshake.
        raw = RawSession(self.port, login=False)
        self.addCleanup(raw.close)
        self.assertEqual(raw.send("AUTH TLS")[:3], "234")
        raw.sock.sendall(b"USER injected\r\n")
        try:
            self.assertNotIn(b"331", raw.file.read())
        except ConnectionResetError:
            pass  # closed without reading everything
        self.assertNotIn("injected", self.log())

    def test_two_commands_in_one_record(self):
        ftp = self.login()
        ftp.sock.sendall(b"NOOP\r\nPWD\r\nNO")
        self.assertEqual(ftp.getresp()[:3], "200")
        self.assertEqual(ftp.getresp()[:3], "257")
        ftp.sock.sendall(b"OP\r\n")
        self.assertEqual(ftp.getresp()[:3], "200")

    def test_record_longer_than_the_command_buffer(self):
        # Most of the record is decrypted but unread, which poll() on the socket cannot see.
        ftp = self.login()
        ftp.sock.sendall(b"NOOP\r\n" * 2700)
        for _ in range(2700):
            self.assertEqual(ftp.getresp()[:3], "200")

    def test_auth_keeps_the_count_of_failed_logins_but_not_the_user(self):
        raw = RawSession(self.port, login=False)
        self.addCleanup(raw.close)
        for _ in range(2):
            raw.send(f"USER {USER}")
            self.assertEqual(raw.send("PASS wrong")[:3], "430")
        raw.send(f"USER {USER}")
        raw.send("AUTH TLS")
        with self.context().wrap_socket(raw.sock, server_hostname=HOST) as tls, tls.makefile("rb") as f:
            tls.sendall(f"PASS {PASSWORD}\r\n".encode())
            self.assertEqual(f.readline()[:3], b"503")
            tls.sendall(f"USER {USER}\r\nPASS wrong\r\n".encode())
            self.assertEqual(f.readline()[:3], b"331")
            self.assertEqual(f.readline()[:3], b"530")
            self.assertEqual(f.read(), b"")

    def test_secrets_stay_out_of_the_log(self):
        ftp = ftplib.FTP_TLS(timeout=15, context=self.context())
        self.addCleanup(ftp.close)
        ftp.connect(HOST, self.port)
        ftp.auth()
        ftp.sendcmd(f"USER {USER}")
        welcome = ftp.sendcmd(f"PASS {PASSWORD}")
        # Not simply the first sandbox: that of the connection which waited for the server may still be there.
        token = re.search(r"^230-Watch your files live: http://web/s/([0-9a-f]{32})\n", welcome).group(1)
        self.assertIn(f"session-{token}", os.listdir(os.path.join(self.tmp, "sessions")))
        log = self.log()
        self.assertIn("PASS ****", log)
        for secret in (PASSWORD, token, "PRIVATE KEY"):
            self.assertNotIn(secret, log)


class RequiredTests(TlsTestCase):
    extra_env = {"MYFTP_TLS_REQUIRED": "1"}

    def test_login_in_clear_is_refused(self):
        raw = RawSession(self.port, login=False)
        self.addCleanup(raw.close)
        for _ in range(4):  # not counted as failed logins
            self.assertEqual(raw.send(f"USER {USER}")[:3], "530")
        self.assertEqual(raw.send(f"PASS {PASSWORD}")[:3], "503")
        self.assertEqual(raw.send("AUTH TLS")[:3], "234")

    def test_transfers_in_clear_are_refused(self):
        ftp = self.login(private=False)
        for command in ("RETR blob.bin", "STOR up", "APPE up", "LIST", "NLST"):
            ftp.sendcmd("EPSV")
            with self.assertRaisesRegex(ftplib.error_perm, "^521"):
                ftp.sendcmd(command)
        ftp.prot_p()
        self.assertEqual(ftp.nlst(), ["blob.bin"])


class HostileClientTests(TlsTestCase):
    def data_socket(self, ftp, command):
        """Start a transfer; returns the data connection before its handshake."""
        ftp.sendcmd("TYPE I")
        port = ftplib.parse229(ftp.sendcmd("EPSV"), ftp.sock.getpeername())[1]
        sock = socket.create_connection((HOST, port), 15)
        self.addCleanup(sock.close)
        self.assertEqual(ftp.sendcmd(command)[:3], "150")
        return sock

    def test_upload_cut_off_is_not_complete(self):
        ftp = self.login()
        for version in (ssl.TLSVersion.TLSv1_2, ssl.TLSVersion.TLSv1_3):
            with self.subTest(version):
                context = self.context()
                context.maximum_version = version
                tls = context.wrap_socket(self.data_socket(ftp, "STOR cut"), server_hostname=HOST)
                tls.sendall(b"x" * 1000)
                tls.close()  # a FIN without close_notify, as an attacker could send
                with self.assertRaisesRegex(ftplib.error_perm, "^550"):
                    ftp.getresp()
        self.assertEqual(ftp.sendcmd("NOOP")[:3], "200")

    def test_close_notify_is_sent_only_after_success(self):
        self.restart(MYFTP_DATA_TIMEOUT="1", MYFTP_QUOTA=str(40_000_000))
        ftp = self.login()
        ftp.storbinary("STOR big", io.BytesIO(bytes(30_000_000)))

        def read_all(tls):
            while tls.recv(65536):
                pass

        with self.context().wrap_socket(self.data_socket(ftp, "RETR blob.bin"), server_hostname=HOST,
                                        suppress_ragged_eofs=False) as tls:
            read_all(tls)
        self.assertEqual(ftp.getresp()[:3], "226")
        with self.context().wrap_socket(self.data_socket(ftp, "RETR big"), server_hostname=HOST,
                                        suppress_ragged_eofs=False) as tls:
            with self.assertRaisesRegex(ftplib.error_perm, "^550"):
                ftp.getresp()  # the server gave up on a client that does not read
            with self.assertRaises(OSError):
                read_all(tls)

    def test_over_quota_upload_reports_552(self):
        self.restart(MYFTP_SANDBOX="{tmp}/sandboxes", MYFTP_QUOTA="200000")
        ftp = self.login()
        # ftplib reads the reply only if the data connection ended cleanly.
        with self.assertRaisesRegex(ftplib.error_perm, "^552"):
            ftp.storbinary("STOR big", io.BytesIO(bytes(3_000_000)))
        self.assertEqual(ftp.sendcmd("NOOP")[:3], "200")

    def test_data_handshake_failure_gets_425(self):
        ftp = self.login()
        sock = self.data_socket(ftp, "RETR blob.bin")
        sock.sendall(b"this is not TLS\r\n")
        with self.assertRaisesRegex(ftplib.error_temp, "^425"):
            ftp.getresp()
        self.assertEqual(self.fetch(ftp, "blob.bin"), PAYLOAD)

    def test_part_of_a_record_does_not_stop_the_idle_timeout(self):
        self.restart(MYFTP_IDLE_TIMEOUT="2")
        raw = RecordSession(self.port, self.context())
        self.addCleanup(raw.sock.close)
        for line in (f"USER {USER}", f"PASS {PASSWORD}"):
            raw.sock.sendall(raw.record(line.encode() + b"\r\n"))
            reply = raw.reply()
        self.assertEqual(reply[:4], "230-")
        self.assertEqual(raw.reply()[:4], "230 ")
        self.check_trickle(raw)

    def test_part_of_a_record_does_not_stop_the_login_timeout(self):
        self.restart(MYFTP_LOGIN_TIMEOUT="2")
        raw = RecordSession(self.port, self.context())
        self.addCleanup(raw.sock.close)
        raw.sock.sendall(raw.record(f"USER {USER}\r\n".encode()))
        self.assertEqual(raw.reply()[:3], "331")  # also takes in the session tickets sent before it
        self.check_trickle(raw)

    def check_trickle(self, raw):
        """Send a part of a record slowly; the server must still give up after 2 seconds in total."""
        start = time.monotonic()
        # Up to 10 seconds of input, but none once the server has answered and closed.
        for byte in raw.record(b"x" * 1000)[:200]:
            raw.sock.sendall(bytes([byte]))
            if select.select([raw.sock], [], [], 0.05)[0]:
                break
        self.assertEqual(raw.reply()[:3], "421")
        self.assertTrue(1.5 < time.monotonic() - start < 6, time.monotonic() - start)

    def test_handshake_respects_the_login_timeout(self):
        self.restart(MYFTP_LOGIN_TIMEOUT="1")
        raw = RawSession(self.port, login=False)
        self.addCleanup(raw.close)
        raw.send("AUTH TLS")
        start = time.monotonic()
        self.assertEqual(raw.file.read(), b"")
        self.assertLess(time.monotonic() - start, 3)

    def test_handshakes_take_10_seconds_at_most(self):
        """Also for a client that keeps sending a little."""
        ftp = self.login()
        raw = RawSession(self.port, login=False)
        self.addCleanup(raw.close)
        raw.send("AUTH TLS")
        start = time.monotonic()
        socks = [raw.sock, self.data_socket(ftp, "RETR blob.bin")]
        hello = b"\x16\x03\x01\x02\x00\x01\x00\x01\xfc\x03\x03" + bytes(500)
        stop = threading.Event()

        def trickle(sock):
            for byte in hello:
                try:
                    sock.sendall(bytes([byte]))
                except OSError:
                    return
                if stop.wait(0.2):
                    return

        threads = [threading.Thread(target=trickle, args=(sock,)) for sock in socks]
        for t in threads:
            t.start()
        try:
            with self.assertRaisesRegex(ftplib.error_temp, "^425"):
                ftp.getresp()
            self.wait_for_log("TLS control connection: handshake: timed out")
            self.assertTrue(9 < time.monotonic() - start < 13, time.monotonic() - start)
        finally:
            stop.set()
            for t in threads:
                t.join()
        self.assertEqual(ftp.sendcmd("NOOP")[:3], "200")

    def handshake(self, context):
        raw = RawSession(self.port, login=False)
        self.addCleanup(raw.close)
        raw.send("AUTH TLS")
        return context.wrap_socket(raw.sock, server_hostname=HOST)

    def test_alpn(self):
        for offered, chosen in ((["ftp"], "ftp"), (["http/1.1", "ftp"], "ftp"), (["h2", "http/1.1"], None)):
            with self.subTest(offered):
                context = self.context()
                context.set_alpn_protocols(offered)
                if chosen is None:
                    with self.assertRaises(ssl.SSLError):
                        self.handshake(context)
                    self.wait_for_log("TLS control connection: handshake: ")
                else:
                    with self.handshake(context) as tls:
                        self.assertEqual(tls.selected_alpn_protocol(), chosen)

    def test_old_versions_are_refused(self):
        context = self.context()
        with warnings.catch_warnings():
            warnings.simplefilter("ignore", DeprecationWarning)
            context.minimum_version = ssl.TLSVersion.TLSv1
            context.maximum_version = ssl.TLSVersion.TLSv1_1
            context.set_ciphers("ALL:@SECLEVEL=0")
        with self.assertRaises(OSError):
            self.handshake(context)
        self.wait_for_log("TLS control connection: handshake: unsupported protocol")

    def test_renegotiation_is_refused(self):
        ftp = self.login()  # the server still answers others
        with subprocess.Popen(["openssl", "s_client", "-starttls", "ftp", "-tls1_2", "-connect",
                               f"{HOST}:{self.port}"], stdin=subprocess.PIPE, stdout=subprocess.PIPE,
                              stderr=subprocess.STDOUT) as client:
            self.wait_for_log("AUTH TLS", 2)
            time.sleep(0.5)
            client.stdin.write(b"R\n")
            client.stdin.flush()
            time.sleep(0.5)
            out = client.communicate(b"QUIT\r\n", timeout=15)[0]
        self.assertIn(b"RENEGOTIATING", out)
        self.assertIn(b"no renegotiation", out)
        self.assertEqual(ftp.sendcmd("NOOP")[:3], "200")


class CertificateTests(TlsTestCase):
    def setUp(self):
        self.need_tls()
        self.live = tempfile.mkdtemp(prefix="myftp-live-")
        self.addCleanup(shutil.rmtree, self.live)
        self.next = make_cert(self.live, "next")
        for path, name in ((self.cert, "ftp.crt"), (self.key, "ftp.key")):
            shutil.copy(path, os.path.join(self.live, name))
        self.extra_env = {"MYFTP_TLS_CERT": os.path.join(self.live, "ftp.crt"),
                          "MYFTP_TLS_KEY": os.path.join(self.live, "ftp.key")}
        super().setUp()

    def replace(self, source, name):
        shutil.copy(source, os.path.join(self.live, "tmp"))
        os.rename(os.path.join(self.live, "tmp"), os.path.join(self.live, name))

    def test_renewed_certificate_is_picked_up(self):
        old = self.login()
        self.replace(self.next[1], "ftp.key")
        for _ in range(2):  # the pair does not match yet, so the old one is served
            self.login().quit()
        self.assertEqual(self.log().count("Cannot load the changed TLS certificate"), 1)
        self.replace(self.next[0], "ftp.crt")
        renewed = self.login(context=self.context(self.next[0]))
        self.assertEqual(self.fetch(renewed, "blob.bin"), PAYLOAD)
        self.assertEqual(self.log().count("TLS certificate is reloaded"), 1)
        # A session from before keeps its certificate, also for new data connections.
        self.assertEqual(self.fetch(old, "blob.bin"), PAYLOAD)

    def test_missing_files_do_not_stop_a_running_server(self):
        for name in ("ftp.crt", "ftp.key"):
            os.remove(os.path.join(self.live, name))
        self.assertEqual(self.fetch(self.login(), "blob.bin"), PAYLOAD)
        self.assertIn("Cannot load the changed TLS certificate", self.log())

    def test_sessions_do_not_open_the_files(self):
        self.login()
        for name in ("ftp.crt", "ftp.key"):
            os.chmod(os.path.join(self.live, name), 0)
        self.assertEqual(self.fetch(self.login(), "blob.bin"), PAYLOAD)

    def test_wrong_settings_stop_the_start(self):
        locked = os.path.join(self.live, "locked.key")
        subprocess.run(["openssl", "rsa", "-aes256", "-passout", "pass:secret", "-in", self.key, "-out", locked],
                       check=True, capture_output=True)
        missing = os.path.join(self.live, "missing")
        for env, message in (
                ({"MYFTP_TLS_CERT": self.cert}, "set both"),
                ({"MYFTP_TLS_KEY": self.key}, "set both"),
                ({"MYFTP_TLS_CERT": missing, "MYFTP_TLS_KEY": self.key}, "certificate: No such file"),
                ({"MYFTP_TLS_CERT": self.cert, "MYFTP_TLS_KEY": missing}, "private key: No such file"),
                ({"MYFTP_TLS_CERT": self.cert, "MYFTP_TLS_KEY": self.next[1]}, "private key: "),
                ({"MYFTP_TLS_CERT": self.cert, "MYFTP_TLS_KEY": locked}, "private key: "),
                ({"MYFTP_TLS_REQUIRED": "1"}, "needs MYFTP_TLS_CERT"),
                ({"MYFTP_TLS_REQUIRED": "yes"}, "must be 0 or 1")):
            with self.subTest(message, env=env):
                done = subprocess.run(
                    [SRV, str(free_port())], cwd=self.conf, stdin=subprocess.DEVNULL, capture_output=True,
                    text=True, timeout=10,
                    env=dict({k: v for k, v in os.environ.items() if not k.startswith("MYFTP_")},
                             MYFTP_LOG=os.path.join(self.tmp, "refused"), **env))
                self.assertEqual(done.returncode, 1)
                self.assertIn(message, done.stderr)


class ClientTests(TlsTestCase):
    """The bundled client against srv."""

    def run_cli(self, *commands, host=HOST, args=None):
        done = subprocess.run(
            [CLI, *(args or ("-C", self.cert)), "-u", f"{USER}:{PASSWORD}", host, str(self.port)],
            input="\n".join([*commands, "quit", ""]), cwd=self.local, capture_output=True, text=True, timeout=40)
        self.returncode = done.returncode
        out = done.stdout + done.stderr
        self.assertNotIn("Sanitizer", out)
        self.assertNotIn(PASSWORD, out)
        return out

    def local_file(self, name, data=None):
        path = os.path.join(self.local, name)
        if data is not None:
            with open(path, "wb") as f:
                f.write(data)
        with open(path, "rb") as f:
            return f.read()

    def test_transfers(self):
        for host in ("localhost", HOST, HOST6) if HAS_IPV6 else (HOST,):
            for mode in "on", "off":
                with self.subTest(host=host, passive=mode):
                    self.local_file("up.bin", PAYLOAD)
                    self.local_file("down.bin", b"")
                    out = self.run_cli(f"passive {mode}", "ls", "dir", "put up.bin", "rename up.bin down.bin",
                                       "get down.bin", "get blob.bin", host=host)
                    self.assertEqual(self.returncode, 0)
                    self.assertEqual(out.count("226 "), 5, out)
                    self.assertNotIn("Error", out)
                    self.assertNotIn("Switching", out)
                    self.assertNotIn("Not encrypted", out)
                    self.assertEqual(self.local_file("down.bin"), PAYLOAD)
                    self.assertEqual(self.local_file("blob.bin"), PAYLOAD)
        self.assertNotIn("TLS data connection:", self.log())

    def test_resume(self):
        for mode in "on", "off":
            with self.subTest(passive=mode):
                self.local_file("blob.bin", PAYLOAD[:1000])
                self.local_file("up.bin", PAYLOAD[:2000])
                self.run_cli(f"passive {mode}", "reget blob.bin", "put up.bin", "rename up.bin part")
                self.assertEqual(self.local_file("blob.bin"), PAYLOAD)
        # reput needs both parts in one session, because each session has its own files
        self.local_file("blob.bin", PAYLOAD + b"more")
        out = self.run_cli("reput blob.bin", "size blob.bin")
        self.assertIn("OK. 4 bytes is sent.", out)
        self.assertIn(f"213 {len(PAYLOAD) + 4}", out)

    def test_ascii(self):
        self.local_file("text", TEXT)
        out = self.run_cli("ascii", "put text", "rename text back", "get back", "bin", "size back")
        self.assertEqual(self.local_file("back").replace(b"\r\n", b"\n"), TEXT)
        self.assertEqual(out.count("226 "), 2)

    def test_server_that_requires_tls(self):
        self.restart(MYFTP_TLS_REQUIRED="1")
        self.assertEqual(self.run_cli("passive off", "ls", "passive on", "ls").count("226 "), 2)

    def test_keepalive(self):
        self.restart(MYFTP_IDLE_TIMEOUT="2")
        with subprocess.Popen([CLI, "-C", self.cert, "-u", f"{USER}:{PASSWORD}", HOST, str(self.port)],
                              stdin=subprocess.PIPE, stdout=subprocess.PIPE, stderr=subprocess.STDOUT,
                              text=True, env=dict(os.environ, MYFTP_KEEPALIVE="1")) as cli:
            time.sleep(3.5)  # longer than the server's idle timeout, with no input
            out = cli.communicate("pwd\nquit\n", timeout=30)[0]
        self.assertNotIn("421", out)
        self.assertIn('257 "/"', out)

    def test_system_list_from_the_environment(self):
        for path, ok in (self.cert, True), ("/nonexistent", False):
            with self.subTest(path=path), unittest.mock.patch.dict(os.environ, SSL_CERT_FILE=path):
                out = self.run_cli("pwd", args=("-t",))
                self.assertEqual((self.returncode == 0, "230 " in out), (ok, ok), out)
                self.assertEqual("SSL_CERT_FILE" in out, not ok)
                self.assertEqual("Connected" in out, ok)

    def test_unusable_ca_file(self):
        for path in "/nonexistent", self.key:
            out = self.run_cli("pwd", args=("-C", path))
            self.assertEqual(self.returncode, 1)
            self.assertIn(path, out)
            self.assertNotIn("Connected", out)


class LostSessionTlsTests(LostSessionChecks, TlsTestCase):
    @property
    def client_args(self):
        return "-C", self.cert


class TlsScriptedServer(ScriptedServer):
    """The scripted server with TLS from Python's ssl module, which knows nothing of tls.c.

    Like vsftpd it refuses data connections that do not resume the control session, and it sends
    session tickets on them, which a client that only uploads never asked for.
    """

    class Socket(ssl.SSLSocket):
        def __exit__(self, kind, *exc):
            if kind is None:
                self.unwrap()  # sends close_notify and waits for the client's
            self.close()

    def __init__(self, cert, replies=None, host=HOST, after_234=b"", data_cert=None, version=None):
        super().__init__(replies, host)
        self.after_234 = after_234
        self.context = self.make_context(cert, version)
        self.data_context = self.make_context(data_cert, version) if data_cert else self.context
        self.need_reuse = data_cert is None
        self.reused = []
        self.error = None

    def make_context(self, cert, version):
        context = ssl.SSLContext(ssl.PROTOCOL_TLS_SERVER)
        context.load_cert_chain(*cert)
        context.sslsocket_class = self.Socket
        if version:
            context.maximum_version = version
        return context

    def wrap(self, sock, context):
        return context.wrap_socket(sock, server_side=True, suppress_ragged_eofs=False)

    def serve(self):
        self.conn, _ = self.listener.accept()
        self.conn.settimeout(30)
        self.reply("220 ready")
        try:
            line = b""
            while byte := self.conn.recv(1):
                line += byte
                if byte == b"\n":
                    if not self.run(line):
                        break
                    line = b""
        except OSError as e:
            self.error = e
        self.conn.close()

    def do_AUTH(self, arg):
        self.conn.sendall(b"234 go ahead\r\n" + self.after_234)
        self.conn = self.wrap(self.conn, self.context)

    def open_data(self):
        data = self.wrap(super().open_data(), self.data_context)
        self.reused.append(data.session_reused)
        if self.need_reuse and not data.session_reused:
            data.close()
            raise OSError("the data connection does not resume the control session")
        return data


class ScriptedTlsTests(NeedsTls, ScriptedClientCase):
    """The bundled client against servers that misbehave, and against another TLS server."""

    LOGIN = ["AUTH", "PBSZ", "PROT", "USER", "PASS"]

    def setUp(self):
        self.need_tls()
        super().setUp()

    def run_tls(self, server, *commands, cert=None, host=None):
        out = self.run_cli(server, *commands, login=(), host=host,
                           args=("-C", cert or self.cert, "-u", f"{USER}:{PASSWORD}"))
        self.assertNotIn(PASSWORD, out)
        self.assertNotIn("Not encrypted", out)
        return out

    def server(self, replies=None, cert=None, **options):
        return TlsScriptedServer(cert or (self.cert, self.key), replies, **options)

    def other_cert(self, names="DNS:localhost,IP:127.0.0.1"):
        return make_cert(self.local, "other", names)

    def assert_no_login(self, server, out):
        self.assertNotEqual(self.returncode, 0, out)
        self.assertFalse({"USER", "PASS"} & set(server.verbs()), server.received)
        self.assertIn("Error: ", out)

    # Another implementation

    def test_data_connections_resume_the_control_session(self):
        self.write_local("up.bin")
        for version in ssl.TLSVersion.TLSv1_2, ssl.TLSVersion.TLSv1_3:
            for host, mode, setup in ((HOST, "on", "PASV"), (HOST, "off", "PORT"), (HOST6, "on", "EPSV"),
                                      (HOST6, "off", "EPRT")):
                if host == HOST6 and not HAS_IPV6:
                    continue
                with self.subTest(version=version, setup=setup), self.server(host=host, version=version) as server:
                    out = self.run_tls(server, f"passive {mode}", "get blob.bin", "put up.bin", "ls")
                    self.assertEqual(server.verbs(), [*self.LOGIN, setup, "RETR", setup, "STOR", setup, "NLST", "QUIT"])
                    self.assertEqual(server.received[1:3], [b"PBSZ 0\r\n", b"PROT P\r\n"])
                    self.assertEqual(server.reused, [True] * 3)
                    self.assertIsNone(server.error)
                    self.assertEqual(out.count("226 Done\nOK."), 3)
                    self.assertEqual(self.read_local("blob.bin"), PAYLOAD)
                    self.assertEqual(server.uploaded, PAYLOAD)

    def test_slow_server_gets_the_whole_upload(self):
        # The tickets it sent are still unread when the client is done, so just closing would reset the connection.
        def stor(server, arg):
            server.reply("150 ok")
            with server.open_data() as data:
                time.sleep(0.5)
                with data.makefile("rb") as rf:
                    server.uploaded = rf.read()
            return "226 Done"

        self.write_local("up.bin")
        with self.server({"STOR": stor}) as server:
            out = self.run_tls(server, "put up.bin")
        self.assertIn(f"OK. {len(PAYLOAD)} bytes is sent.", out)
        self.assertIsNone(server.error)
        self.assertEqual(server.uploaded, PAYLOAD)

    def test_refused_port_falls_back_to_encrypted_passive_mode(self):
        with self.server({"PORT": "500 no"}) as server:
            out = self.run_tls(server, "passive off", "get blob.bin")
        self.assertIn(self.SWITCHED, out)
        self.assertEqual(server.verbs(), [*self.LOGIN, "PORT", "PASV", "RETR", "QUIT"])
        self.assertEqual(server.reused, [True])
        self.assertEqual(self.read_local("blob.bin"), PAYLOAD)

    # Before login

    def test_server_without_tls_gets_no_login(self):
        for replies in {"AUTH": "502 Not implemented"}, {"AUTH": "530 Log in first"}, {}:
            with self.subTest(replies=replies), ScriptedServer(replies) as server:
                out = self.run_tls(server, "pwd")
                self.assertEqual(server.received, [b"AUTH TLS\r\n"])
                self.assert_no_login(server, out)
                self.assertIn("does not offer TLS", out)

    def test_server_that_does_not_encrypt_data_gets_no_login(self):
        for replies, verbs in (({"PROT": "536 no"}, ["AUTH", "PBSZ", "PROT"]), ({"PBSZ": "502 no"}, ["AUTH", "PBSZ"])):
            with self.subTest(replies=replies), self.server(replies) as server:
                out = self.run_tls(server, "pwd")
                self.assertEqual(server.verbs(), verbs)
                self.assert_no_login(server, out)

    def test_untrusted_certificate_gets_no_login(self):
        with self.server() as server:
            out = self.run_tls(server, "pwd", cert=self.other_cert()[0])
        self.assertEqual(server.verbs(), ["AUTH"])
        self.assert_no_login(server, out)
        self.assertIn("certificate is not trusted", out)

    def test_certificate_for_another_name_gets_no_login(self):
        for names, host, message in (("DNS:example.com", "localhost", "hostname mismatch"),
                                     ("DNS:localhost", HOST, "IP address mismatch"),
                                     ("DNS:127.0.0.1", HOST, "IP address mismatch"),
                                     ("IP:127.0.0.2", HOST, "IP address mismatch"),
                                     ("DNS:l*", "localhost", "hostname mismatch")):
            cert = self.other_cert(names)
            with self.subTest(names=names, host=host), self.server(cert=cert) as server:
                out = self.run_tls(server, "pwd", cert=cert[0], host=host)
                self.assertEqual(server.verbs(), ["AUTH"])
                self.assert_no_login(server, out)
                self.assertIn(message, out)

    def test_certificate_for_an_address_or_a_name(self):
        for names, host in ("IP:127.0.0.1", HOST), ("DNS:localhost", "localhost"), ("DNS:localhost", "localhost."):
            cert = self.other_cert(names)
            with self.subTest(names=names, host=host), self.server(cert=cert) as server:
                self.run_tls(server, "pwd", cert=cert[0], host=host)
                self.assertEqual(server.verbs(), [*self.LOGIN, "PWD", "QUIT"])

    def test_bytes_injected_after_234_are_not_used(self):
        with self.server(after_234=b"200 injected\r\n200 injected\r\n331 injected\r\n230 injected\r\n") as server:
            out = self.run_tls(server, "pwd")
        self.assertEqual(server.verbs(), ["AUTH"])
        self.assertNotIn("injected", out)
        self.assert_no_login(server, out)

    def test_silent_handshake_times_out(self):
        def auth(server, arg):
            server.reply("234 go ahead")
            time.sleep(12)
            raise OSError("no handshake")

        with self.server({"AUTH": auth}) as server:
            start = time.monotonic()
            out = self.run_tls(server, "pwd")
            seconds = time.monotonic() - start
        self.assert_no_login(server, out)
        self.assertIn("handshake: timed out", out)
        self.assertGreaterEqual(seconds, 9.9)
        self.assertLess(seconds, 11.9)

    # Data connections

    def test_truncated_download_is_an_error(self):
        for sent in PAYLOAD[:1000], b"":
            def retr(server, arg):
                server.reply("150 ok")
                data = server.open_data()
                data.sendall(sent)
                data.close()  # without close_notify
                return "226 Done"

            with self.subTest(sent=len(sent)), self.server({"RETR": retr}) as server:
                out = self.run_tls(server, "get blob.bin", "pwd")
                self.assertIn("Error: data connection failed", out)
                self.assertNotIn("OK.", out)
                self.assertIn("PWD\n200 ok", out)
                self.assertEqual(server.verbs()[-4:], ["PASV", "RETR", "PWD", "QUIT"])

    def test_data_connection_to_another_server_is_refused(self):
        other = self.other_cert()
        for mode, setup in ("on", "PASV"), ("off", "PORT"):
            def retr(server, arg):
                server.reply("150 ok")
                try:
                    server.open_data()
                except OSError:
                    return "425 TLS failed"
                return "226 Done"

            with self.subTest(setup=setup), self.server({"RETR": retr}, data_cert=other) as server:
                out = self.run_tls(server, f"passive {mode}", "get blob.bin", "pwd")
                self.assertIn("no secure data connection: the server's certificate is not trusted", out)
                self.assertNotIn(self.SWITCHED, out)
                self.assertIn("PWD\n200 ok", out)
                self.assertEqual(server.verbs(), [*self.LOGIN, setup, "RETR", "PWD", "QUIT"])
                self.assertFalse(os.path.exists(os.path.join(self.local, "blob.bin")))

    def test_plain_data_connection_is_refused(self):
        def answer(server, arg):
            server.reply("150 ok")
            with ScriptedServer.open_data(server) as data:
                server.uploaded = data.recv(65536)  # the client's hello; no part of the upload may follow
                data.sendall(b"not encrypted")
                try:
                    while more := data.recv(65536):
                        server.uploaded += more
                except OSError:
                    pass  # the client closed it without reading everything
            return "226 Done"

        self.write_local("up.bin")
        with self.server({"RETR": answer, "STOR": answer}) as server:
            out = self.run_tls(server, "get blob.bin", "put up.bin")
        self.assertEqual(out.count("no secure data connection"), 2)
        self.assertNotIn("OK.", out)
        self.assertNotIn(PAYLOAD[:16], server.uploaded)
        self.assertFalse(os.path.exists(os.path.join(self.local, "blob.bin")))

    def test_reset_download_is_an_error(self):
        def retr(server, arg):
            server.reply("150 ok")
            data = server.open_data()
            data.sendall(PAYLOAD[:1000])
            time.sleep(0.3)
            reset(data)
            return "226 Done"

        with self.server({"RETR": retr}) as server:
            out = self.run_tls(server, "get blob.bin")
        self.assertIn("Error: data connection failed", out)
        self.assertNotIn("OK.", out)

    # Ctrl-C

    def start_tls(self, server):
        return self.start_cli("-C", self.cert, "-u", f"{USER}:{PASSWORD}", HOST, str(server.port))

    def test_interrupt_ends_every_wait(self):
        def no_handshake(server, arg):
            server.reply("234 go ahead")
            time.sleep(3)
            raise OSError("no handshake")

        def no_data(server, arg):
            server.reply("150 ok")
            server.data = server.open_data()
            self.addCleanup(server.data.close)
            server.data.sendall(b"part")

        for verb, reply, commands, last in (("AUTH", no_handshake, [], "AUTH"),       # handshake
                                            ("SIZE", lambda s, a: None, ["size x"], "QUIT"),  # reply
                                            ("RETR", no_data, ["get x"], "QUIT")):    # data
            with self.subTest(verb=verb), self.server({verb: reply}) as server:
                self.interrupt_after(server, verb, self.start_tls(server), *commands)
            self.assertEqual(server.verbs()[-1], last)

    def test_interrupt_ends_a_blocked_upload(self):
        def stor(server, arg):
            server.reply("150 ok")
            server.data = server.open_data()  # never read
            self.addCleanup(server.data.close)

        self.write_local("big.bin", bytes(30_000_000))
        with self.server({"STOR": stor}) as server:
            self.interrupt_after(server, "STOR", self.start_tls(server), "put big.bin")
        self.assertEqual(server.verbs()[-1], "QUIT")


if __name__ == "__main__":
    unittest.main()
