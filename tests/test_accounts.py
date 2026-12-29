"""Tests for registered accounts and SITE WHO. All but a few need a TLS build, as registration does."""
import ftplib
import glob
import hashlib
import os
import re
import shutil
import signal
import subprocess
import sys
import threading
import time
import unittest

from test_ftp import HOST, HOST6, HAS_IPV6, PASSWORD, ROOT, SRV, USER, FtpTestCase, RawSession, child_pids, free_port, passwd_entry
from test_tls import TlsTestCase

SECRET = "correct horse"


def account(name, password=SECRET, iterations=1000):
    return ":".join(passwd_entry(name, password, iterations).split(":")[:2]) + ":2026-12-29\n"


class AccountCase(TlsTestCase):
    extra_env = {"MYFTP_ACCOUNTS": "{tmp}/accounts", "MYFTP_ATTEMPTS_PER_IP": "1000",
                 "MYFTP_SIGNUPS_PER_IP": "1000"}

    def accounts(self, text=None):
        path = os.path.join(self.tmp, "accounts")
        if text is not None:
            with open(path, "w") as f:
                f.write(text)
        with open(path) as f:
            return f.read()

    def connect(self, tls=True, host=HOST):
        ftp = ftplib.FTP_TLS(timeout=30, context=self.context())
        self.addCleanup(ftp.close)
        ftp.connect(host, self.port)
        if tls:
            ftp.auth()
        return ftp

    def reply(self, ftp, cmd):
        try:
            return ftp.sendcmd(cmd)
        except ftplib.Error as e:
            return str(e)

    def register(self, name, password=SECRET, ftp=None):
        ftp = ftp or self.connect()
        self.assertEqual(self.reply(ftp, f"USER {name}")[:3], "331")
        return ftp, self.reply(ftp, f"SITE REGISTER {password}")

    def sign_in(self, name, password=SECRET):
        ftp = self.connect()
        self.assertEqual(self.reply(ftp, f"USER {name}")[:3], "331")
        return ftp, self.reply(ftp, f"PASS {password}")

    def who(self, ftp):
        lines = ftp.sendcmd("SITE WHO").split("\n")
        self.assertEqual((lines[0], lines[-1]), (f"200-{len(lines) - 2} online", "200 End."))
        entries = [re.fullmatch(r" (.+) (\d+)", line).groups() for line in lines[1:-1]]
        self.assertEqual([int(s) for _, s in entries], sorted(int(s) for _, s in entries))
        return sorted(name for name, _ in entries)

    def wait_for_who(self, ftp, names):
        for _ in range(100):
            if self.who(ftp) == names:
                return
            time.sleep(0.05)
        self.assertEqual(self.who(ftp), names)


class AccountTests(AccountCase):
    def test_register_logs_in_and_survives_a_restart(self):
        ftp, reply = self.register("min_h-1", "  spaces and 비밀 ")
        self.assertRegex(reply, r"(?s)^230-Watch your files live: .*\n230 User min_h-1 logged in\.$")
        self.assertEqual(ftp.pwd(), "/")
        m = re.fullmatch(r"min_h-1:\$pbkdf2-sha256\$600000\$([0-9a-f]{32})\$([0-9a-f]{64}):\d{4}-\d\d-\d\d\n",
                         self.accounts())
        digest = hashlib.pbkdf2_hmac("sha256", "  spaces and 비밀 ".encode(), bytes.fromhex(m[1]), 600_000)
        self.assertEqual(m[2], digest.hex())
        self.assertEqual(os.stat(os.path.join(self.tmp, "accounts")).st_mode & 0o777, 0o600)
        self.restart()
        self.assertEqual(self.sign_in("min_h-1", "  spaces and 비밀 ")[1][:3], "230")
        self.assertEqual(self.sign_in("min_h-1", "spaces and 비밀")[1][:3], "430")
        self.assertEqual(self.sign_in(USER, PASSWORD)[1][:3], "230")

    def test_names_that_cannot_be_registered(self):
        self.accounts(account("taken"))
        for name, code in (("taken", "550"), (USER, "550"), ("ab", "501"), ("a" * 21, "501"), ("Upper", "501"),
                           ("a b c", "501"), ("a:b", "501"), ("../x", "501"), ("한글이름", "501")):
            with self.subTest(name=name):
                self.assertEqual(self.register(name)[1][:3], code)
        self.assertEqual(self.accounts().count("\n"), 1)

    def test_passwords_that_cannot_be_registered(self):
        ftp, reply = self.register("someone", "1234567")
        self.assertEqual(reply[:3], "501")
        self.assertEqual(self.reply(ftp, "SITE REGISTER")[:3], "501")
        self.assertEqual(self.reply(ftp, "SITE REGISTER " + "x" * 1025)[:3], "501")
        self.assertRaises((EOFError, OSError), ftp.sendcmd, "NOOP")  # the third refusal ends the session
        self.assertEqual(self.accounts(), "")

    def test_same_name_at_the_same_time(self):
        clients = [self.connect() for _ in range(6)]
        for ftp in clients:
            self.reply(ftp, "USER rival")
        replies = []
        threads = [threading.Thread(target=lambda f=ftp: replies.append(self.reply(f, f"SITE REGISTER {SECRET}")[:3]))
                   for ftp in clients]
        for t in threads:
            t.start()
        for t in threads:
            t.join()
        self.assertEqual(sorted(replies), ["230"] + ["550"] * 5)
        self.assertEqual(self.accounts().count("rival:"), 1)

    def test_clear_connections_are_for_demo_only(self):
        self.accounts(account("member"))
        ftp = self.connect(tls=False)
        replies = {self.reply(ftp, f"USER {name}") for name in ("member", "nobody")}
        self.assertEqual(replies, {"530 TLS is required for this account, send AUTH TLS first."})
        self.assertEqual(self.reply(ftp, f"PASS {SECRET}")[:3], "503")
        self.assertEqual(self.reply(ftp, f"SITE REGISTER {SECRET}")[:3], "530")
        self.assertEqual(self.reply(ftp, f"USER {USER}")[:3], "331")
        self.assertEqual(self.reply(ftp, f"SITE REGISTER {SECRET}")[:3], "530")
        self.assertEqual(self.reply(ftp, "USER member")[:3], "530")
        self.assertEqual(self.reply(ftp, f"PASS {PASSWORD}")[:3], "503")  # demo is no longer selected
        self.assertEqual(self.reply(ftp, f"USER {USER}")[:3], "331")
        self.assertEqual(self.reply(ftp, f"PASS {PASSWORD}")[:3], "230")

    def test_site_outside_its_place(self):
        ftp = self.connect()
        self.assertEqual(self.reply(ftp, f"SITE REGISTER {SECRET}")[:3], "503")  # no USER
        self.assertEqual(self.reply(ftp, "SITE WHO")[:3], "530")
        ftp, _ = self.register("member")
        self.assertEqual(self.reply(ftp, f"SITE REGISTER {SECRET}")[:3], "503")
        for cmd in ("SITE", "SITE CHMOD 777 x", "SITE WHOM", "SITE REGISTERED"):
            self.assertEqual(self.reply(ftp, cmd)[:3], "502", cmd)
        self.assertEqual(self.who(ftp), ["member"])
        self.assertIn(" SITE REGISTER\n SITE WHO\n", ftp.sendcmd("FEAT"))

    def test_unknown_names_cost_as_much_as_accounts(self):
        self.accounts(account("member", iterations=600_000))
        took = []
        for name in ("member", "nobody"):
            ftp = self.connect()
            self.assertEqual(self.reply(ftp, f"USER {name}"), f"331 Password is required for {name}.")
            start = time.monotonic()
            self.assertEqual(self.reply(ftp, "PASS wrong"), "430 Invalid username or password")
            took.append(time.monotonic() - start - 1)
        self.assertGreater(min(took), max(took) / 3)

    def test_who(self):
        member, _ = self.register("member")
        self.assertEqual(self.who(member), ["member"])
        demo = self.connect(tls=False)
        demo.login(USER, PASSWORD, secure=False)
        self.connect()  # not logged in, so not listed
        self.assertEqual(self.who(demo), [USER, "member"])
        before = child_pids(self.proc.pid)
        victim, _ = self.register("victim")
        self.assertEqual(self.who(member), [USER, "member", "victim"])
        os.kill((child_pids(self.proc.pid) - before).pop(), signal.SIGKILL)
        self.wait_for_who(member, [USER, "member"])
        demo.quit()
        self.wait_for_who(member, ["member"])

    @unittest.skipUnless(sys.platform == "darwin" and shutil.which("lsof"), "needs macOS and lsof")
    def test_a_session_holds_no_socket_of_another(self):
        for _ in range(3):
            self.connect()
        for pid in child_pids(self.proc.pid):
            out = subprocess.run(["lsof", "-a", "-p", str(pid), "-U", "-d", "3-999"], capture_output=True, text=True).stdout
            self.assertEqual(len(out.splitlines()), 2, out)  # a header and its own end
        out = subprocess.run(["lsof", "-p", str(self.proc.pid)], capture_output=True, text=True).stdout
        self.assertNotIn("/accounts", out)

    def test_who_lists_more_than_one_page(self):
        clients = [self.connect(tls=False) for _ in range(35)]
        for ftp in clients:
            ftp.login(USER, PASSWORD, secure=False)
        self.assertEqual(self.who(clients[0]), [USER] * 35)

    def test_secrets_stay_out_of_the_log_and_of_who(self):
        ftp, reply = self.register("member")
        token = re.search(r"/s/([0-9a-f]{32})", reply)[1]
        for line in (f"SITE  REGISTER {SECRET}", f"SITE\tREGISTER {SECRET}", f"site register {SECRET}"):
            self.reply(ftp, line)
        answer = ftp.sendcmd("SITE WHO")
        self.wait_for_log("SITE WHO")
        for text in (self.log(), answer):
            for secret in (SECRET, token, "pbkdf2"):
                self.assertNotIn(secret, text)
        self.assertNotIn(HOST, answer)
        self.assertIn("SITE ****", self.log())
        self.assertIn("LOG_REGISTER", self.log())

    def test_deleted_account_cannot_log_in(self):
        self.accounts(account("first") + account("second"))
        self.assertEqual(self.sign_in("first")[1][:3], "230")
        self.accounts(account("second").rstrip("\n"))  # as an editor may leave it
        self.assertEqual(self.sign_in("first")[1][:3], "430")
        self.assertEqual(self.register("third")[1][:3], "230")
        self.assertEqual([line.split(":")[0] for line in self.accounts().splitlines()], ["second", "third"])

    @unittest.skipUnless(HAS_IPV6, "needs IPv6")
    def test_ipv6(self):
        self.assertEqual(self.register("member", ftp=self.connect(host=HOST6))[1][:3], "230")

    def test_limits_per_network(self):
        out = os.path.join(self.tmp, "account_check")
        sources = [s for s in glob.glob("src/server/*.c", root_dir=ROOT)
                   if s not in ("src/server/main.c", "src/server/accounts.c")]
        # main.c has the one function that accounts.c needs from it.
        subprocess.run([*os.environ.get("CC", "cc").split(), "-std=gnu11", "-Wall", "-Werror", "-Isrc/common",
                        "-Isrc/server", "-Dmain=srv_main", "-c", "-o", out + ".o", "src/server/main.c"],
                       cwd=ROOT, check=True)
        subprocess.run([*os.environ.get("CC", "cc").split(), "-std=gnu11", "-Wall", "-Werror", "-Isrc/common",
                        "-Isrc/server", "-o", out, "tests/account_check.c", out + ".o", *sources,
                        *glob.glob("src/common/*.c", root_dir=ROOT)], cwd=ROOT, check=True)
        done = subprocess.run([out], capture_output=True, text=True, timeout=15)
        self.assertEqual((done.returncode, done.stdout), (0, ""))


class AccountLimitTests(AccountCase):
    def test_signups(self):
        self.restart(MYFTP_SIGNUPS_PER_IP="2")
        self.assertEqual(self.register("one1")[1][:3], "230")
        self.assertEqual(self.register("one1")[1][:3], "550")  # does not count
        self.assertEqual(self.register("two2")[1][:3], "230")
        self.assertEqual(self.register("three3")[1][:3], "450")
        self.assertEqual(self.sign_in("one1")[1][:3], "230")

    def test_total(self):
        self.restart(MYFTP_MAX_ACCOUNTS="1")
        self.assertEqual(self.register("one1")[1][:3], "230")
        self.assertEqual(self.register("two2")[1][:3], "450")

    def test_failed_logins(self):
        self.accounts(account("member"))
        self.restart(MYFTP_ATTEMPTS_PER_IP="3")
        for _ in range(4):  # successful ones do not count
            self.assertEqual(self.sign_in("member")[1][:3], "230")
        ftp, reply = self.sign_in("member", "wrong")
        self.assertEqual(reply[:3], "430")
        self.assertEqual(self.reply(ftp, "PASS wrong")[:3], "430")
        self.assertEqual(self.sign_in("nobody")[1][:3], "430")
        for name in ("member", "nobody"):
            self.assertEqual(self.sign_in(name)[1][:3], "421")
        self.assertEqual(self.register("other")[1][:3], "450")
        self.assertEqual(self.sign_in(USER, PASSWORD)[1][:3], "230")

    def test_a_success_gives_back_only_its_own_attempt(self):
        self.accounts(account("member") + account("attacker"))
        self.restart(MYFTP_ATTEMPTS_PER_IP="3")
        for _ in range(2):
            self.assertEqual(self.sign_in("member", "wrong")[1][:3], "430")
            self.assertEqual(self.sign_in("attacker")[1][:3], "230")
        self.assertEqual(self.sign_in("member", "wrong")[1][:3], "430")
        self.assertEqual(self.sign_in("attacker")[1][:3], "421")

    def test_a_demo_login_gives_back_no_attempt(self):
        self.accounts(account("member"))
        self.restart(MYFTP_ATTEMPTS_PER_IP="2")
        for _ in range(2):
            ftp, reply = self.sign_in("member", "wrong")
            self.assertEqual(reply[:3], "430")
            self.assertEqual(self.reply(ftp, f"USER {USER}")[:3], "331")
            self.assertEqual(self.reply(ftp, f"PASS {PASSWORD}")[:3], "230")
        self.assertEqual(self.sign_in("member")[1][:3], "421")


class AccountStartTests(AccountCase):
    def start(self, **env):
        env = dict(os.environ, MYFTP_ROOT=self.data, MYFTP_LOG=os.path.join(self.tmp, "log2"),
                   MYFTP_TLS_CERT=self.cert, MYFTP_TLS_KEY=self.key, **env)
        return subprocess.run([SRV, str(free_port())], cwd=self.conf, env=env, capture_output=True, text=True,
                              timeout=10)

    def test_bad_settings(self):
        with open(os.path.join(self.tmp, "bad"), "w") as f:
            f.write(account("fine") + "bob:s3cret-pw:2026-12-29\n" + account("last"))
        for path, error in ((os.path.join(self.data, "accounts"), "inside the directory"),
                            (os.path.join(self.tmp, "none", "accounts"), "cannot open"),
                            (os.path.join(self.tmp, "bad"), "line 2 ")):
            with self.subTest(path=path):
                done = self.start(MYFTP_ACCOUNTS=path)
                self.assertEqual(done.returncode, 1)
                self.assertIn(error, done.stderr)
                self.assertNotIn("s3cret", done.stderr)

    def test_a_line_cut_off_by_a_crash_is_removed(self):
        self.accounts(account("first") + account("second")[:40])
        self.restart()
        self.assertEqual(self.accounts().count("\n"), 1)
        self.assertEqual(self.register("second")[1][:3], "230")
        self.assertEqual(self.sign_in("first")[1][:3], "230")


class WithoutAccountsTests(FtpTestCase):
    def test_site_is_unknown(self):
        raw = RawSession(self.port)
        self.addCleanup(raw.close)
        for line in ("SITE WHO", f"SITE REGISTER {SECRET}"):
            self.assertEqual(raw.send(line), "502 Command not implemented.")
        raw = RawSession(self.port, login=False)
        self.addCleanup(raw.close)
        self.assertEqual(raw.send("USER nobody")[:3], "331")
        self.assertEqual(raw.send(f"SITE REGISTER {SECRET}"), "530 Failed to log-in")

    def test_accounts_need_a_certificate(self):
        env = dict(os.environ, MYFTP_ACCOUNTS=os.path.join(self.tmp, "accounts"), MYFTP_ROOT=self.data)
        done = subprocess.run([SRV, str(free_port())], cwd=self.conf, env=env, capture_output=True, text=True,
                              timeout=10)
        self.assertEqual(done.returncode, 1)
        self.assertIn("MYFTP_ACCOUNTS error: it needs MYFTP_TLS_CERT", done.stderr)
