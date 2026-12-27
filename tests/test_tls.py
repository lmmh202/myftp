"""Tests for explicit FTPS. They need a server built with make TLS=1 and are skipped otherwise,
unless MYFTP_TEST_TLS is set, which makes a missing TLS build or openssl command a failure."""
import ftplib
import io
import os
import shutil
import socket
import ssl
import subprocess
import tempfile
import threading
import time
import unittest
import warnings

from test_ftp import HOST, HOST6, HAS_IPV6, PASSWORD, PAYLOAD, ROOT, SRV, USER, FtpTestCase, RawSession, free_port

TEXT = b"line\n" * 40_000


def built_with_tls():
    """Ask srv itself: it refuses to start either way, but only a build without TLS says so."""
    env = dict(os.environ, MYFTP_TLS_CERT="/nonexistent", MYFTP_TLS_KEY="/nonexistent",
               MYFTP_LOG=os.devnull)
    done = subprocess.run([SRV, str(free_port())], cwd=ROOT, env=env, capture_output=True, text=True, timeout=10)
    return "built without TLS" not in done.stderr


def make_cert(folder, name="ftp"):
    """Create a self-signed certificate for the loopback addresses; returns the paths of it and its key."""
    cert, key = (os.path.join(folder, f"{name}.{ext}") for ext in ("crt", "key"))
    subprocess.run(["openssl", "req", "-x509", "-newkey", "rsa:2048", "-nodes", "-days", "2",
                    "-subj", "/CN=localhost", "-keyout", key, "-out", cert,
                    "-addext", "subjectAltName=DNS:localhost,IP:127.0.0.1,IP:::1"],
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
        self.sock.sendall(self.outgoing.read())

    def record(self, data):
        """Encrypt data into one record without sending it."""
        self.tls.write(data)
        return self.outgoing.read()

    def reply(self):
        line = b""
        while not line.endswith(b"\r\n"):
            line += self.retry(lambda: self.tls.read(1))
        return line.decode()


class TlsTestCase(FtpTestCase):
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
        token = os.listdir(os.path.join(self.tmp, "sessions"))[0].removeprefix("session-")
        self.assertIn(f"230-Watch your files live: http://web/s/{token}\n", welcome)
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
        self.check_trickle(raw)

    def check_trickle(self, raw):
        """Send a part of a record slowly; the server must still give up after 2 seconds in total."""
        start = time.monotonic()
        for byte in raw.record(b"x" * 100)[:30]:
            raw.sock.sendall(bytes([byte]))
            time.sleep(0.05)
        self.assertEqual(raw.reply()[:3], "421")
        self.assertLess(time.monotonic() - start, 3.2)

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


if __name__ == "__main__":
    unittest.main()
