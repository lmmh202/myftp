"""Tests for registered accounts and SITE WHO. All but a few need a TLS build, as registration does."""
import ftplib
import fcntl
import glob
import hashlib
import json
import os
import pty
import re
import select
import shutil
import signal
import subprocess
import sys
import termios
import threading
import time
import unittest

from test_ftp import (CLI, HOST, HOST6, HAS_IPV6, PASSWORD, ROOT, SRV, USER, FtpTestCase, RawSession,
                      ScriptedClientCase, ScriptedServer, child_pids, free_port, passwd_entry)
from test_tls import TlsTestCase, built_with_tls
from test_web import ViewerMixin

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


class WebOnlineTests(ViewerMixin, AccountCase):
    """What the server tells the web view about who is online."""

    def setUp(self):
        super().setUp()
        self.sessions = os.path.join(self.tmp, "sessions")
        self.start_viewer(self.sessions)

    def names(self, token):
        data = json.loads(self.get(f"/s/{token}/files")[2])
        people = data.get("online")
        return data.get("user"), people and sorted((p["name"], p["me"]) for p in people)

    def wait_for(self, value, get):
        for _ in range(100):
            if get() == value:
                return
            time.sleep(0.05)
        self.assertEqual(get(), value)

    def front_page(self):
        m = re.search(r"지금 (\d+)명 접속 중|지금 접속 중인 사람 없음", self.get("/")[2].decode())
        return m and int(m[1] or 0)

    def token(self, reply):
        return re.search(r"/s/([0-9a-f]{32})", reply)[1]

    def test_logins_and_ends(self):
        self.assertEqual(self.front_page(), 0)
        member, reply = self.register("member")
        mine = self.token(reply)
        self.assertEqual(self.names(mine), ("member", [("member", True)]))
        before = child_pids(self.proc.pid)
        demo = self.connect(tls=False)
        demo.sendcmd(f"USER {USER}")
        self.assertEqual(self.front_page(), 1)  # not logged in yet
        other = self.token(demo.sendcmd(f"PASS {PASSWORD}"))
        self.assertEqual(self.front_page(), 2)
        self.assertEqual(self.names(mine), ("member", [(USER, False), ("member", True)]))
        self.assertEqual(self.names(other), (USER, [(USER, True), ("member", False)]))

        os.kill((child_pids(self.proc.pid) - before).pop(), signal.SIGKILL)
        self.wait_for((USER, None), lambda: self.names(other))
        self.assertEqual(self.names(mine), ("member", [("member", True)]))
        member.quit()
        self.wait_for(0, self.front_page)
        self.assertEqual(self.names(mine), ("member", None))

    def test_shared_files(self):
        _, reply = self.register("member")
        path = os.path.join(self.sessions, "session-online")
        with open(path) as f:
            text = f.read()
        self.assertRegex(text, r"^\d+ member\n$")
        self.assertAlmostEqual(int(text.split()[0]), time.time(), delta=10)
        with open(os.path.join(self.sessions, f"session-{self.token(reply)}.user")) as f:
            self.assertEqual(f.read(), text)
        self.assertEqual(os.stat(path).st_mode & 0o777, 0o600)
        self.assertFalse([name for name in os.listdir(self.sessions) if name.endswith(".new")])
        self.proc.terminate()
        self.proc.wait()
        self.assertEqual(os.listdir(self.sessions), [])
        self.assertIsNone(self.front_page())

    def test_names_go_with_the_sandbox(self):
        for grace in ("0", "1"):
            with self.subTest(grace=grace):
                self.restart(MYFTP_SANDBOX_GRACE=grace)
                ftp, _ = self.sign_in(USER, PASSWORD)
                self.wait_for(3, lambda: len(os.listdir(self.sessions)))
                ftp.quit()
                self.wait_for(0, self.front_page)
                time.sleep(float(grace) + 0.1)
                self.connect()  # wakes the server, which sweeps
                self.wait_for(["session-online"], lambda: [
                    name for name in os.listdir(self.sessions) if not os.path.isdir(os.path.join(self.sessions, name))])

    def test_a_killed_server_leaves_nothing_behind_for_the_next(self):
        self.register("member")
        self.assertEqual(self.front_page(), 1)
        self.proc.kill()
        self.restart()
        self.assertEqual(self.front_page(), 0)
        self.wait_for(["session-online"], lambda: os.listdir(self.sessions))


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


class Terminal:
    """A program on a pseudo-terminal of its own, below a shell that survives its signals."""

    def __init__(self, *args, env=None):
        self.master, slave = pty.openpty()
        self.proc = subprocess.Popen(
            ["sh", "-c", 'trap : INT; "$@"; echo "exit-status $?"; stty -a', "sh", *args], env=env,
            stdin=slave, stdout=slave, stderr=slave,
            preexec_fn=lambda: (signal.signal(signal.SIGINT, signal.SIG_DFL), os.setsid(), fcntl.ioctl(0, termios.TIOCSCTTY, 0)))
        os.close(slave)
        self.shown = ""

    def read(self):
        """Add what the terminal shows next; False at its end or after 30 s of silence."""
        try:
            data = os.read(self.master, 4096) if select.select([self.master], [], [], 30)[0] else b""
        except OSError:  # how Linux reports the end
            data = b""
        self.shown += data.decode("utf-8", "replace")
        return bool(data)

    def answer(self, prompt, keys):
        """Wait until the text after the last answer ends with a prompt, then type."""
        while not self.shown.endswith(prompt):
            if not self.read():
                raise AssertionError(f"no {prompt!r} in {self.shown!r}")
        os.write(self.master, keys.encode())
        self.shown += "\0"  # so that the same prompt is waited for again

    def finish(self):
        """Return the exit status and whether echo is on afterwards."""
        while self.read():
            pass
        status, _, modes = self.shown.rpartition("exit-status ")[2].partition("\r\n")
        return int(status), "echo" in modes.split()

    def close(self):
        self.proc.kill()
        self.proc.wait()
        os.close(self.master)


class ClientAccountTests(AccountCase):
    """The start menu and the who command of the bundled client."""

    def run_cli(self, *lines, args=("-m", "-u", f"{USER}:{PASSWORD}")):
        done = subprocess.run([CLI, "-C", self.cert, *args, HOST, str(self.port)], input="\n".join([*lines, ""]),
                              capture_output=True, text=True, timeout=40)
        self.returncode = done.returncode
        out = done.stdout + done.stderr
        self.assertNotIn("Sanitizer", out)
        self.assertNotIn(SECRET, out)
        self.assertNotIn(PASSWORD, out)
        return out

    def test_sign_up_then_log_in(self):
        out = self.run_cli("2", "member", SECRET, SECRET, "pwd", "quit")
        self.assertEqual(self.returncode, 0, out)
        self.assertRegex(out, r"230 User member logged in\.\nSITE WHO\nOnline now \(1\): member \ds\n")
        self.assertIn("SITE REGISTER ********\n", out)
        self.assertIn('257 "/"', out)
        out = self.run_cli("1", "member", SECRET, "quit")
        self.assertEqual(self.returncode, 0, out)
        self.assertIn("230 User member logged in.", out)

    def test_demo(self):
        out = self.run_cli("3", "quit")
        self.assertEqual(self.returncode, 0, out)
        self.assertIn(f"230 User {USER} logged in.", out)
        out = self.run_cli("3", args=("-m",))  # there is no demo account without -u
        self.assertEqual(self.returncode, 1)
        self.assertIn("Type 1 or 2.\n", out)
        self.assertNotIn("Connected", out)

    def test_refusals_lead_back_to_the_menu(self):
        self.accounts(account("taken"))
        out = self.run_cli("2", "taken", "x" * 8, "x" * 8, "1", "taken", "wrong", "1", "taken", SECRET, "quit")
        self.assertEqual(self.returncode, 0, out)
        steps = ["550 That name is taken.", "3) Try the demo", "430 Invalid username or password",
                 "3) Try the demo", "230 User taken logged in."]
        for step in steps:
            self.assertIn(step, out)
            out = out.partition(step)[2]

    def test_unusable_input_is_asked_for_again_without_connecting(self):
        out = self.run_cli("", "4", "11", "2", "ab", "Upper", "x" * 21, "fine", "short", SECRET, "different", SECRET)
        self.assertEqual(self.returncode, 1)
        self.assertEqual([out.count(s) for s in ("Type 1, 2 or 3.", "cannot be used", "too short", "not the same")],
                         [3, 3, 1, 1])
        self.assertNotIn("Connected", out)
        self.assertEqual(self.accounts(), "")

    def test_who_command(self):
        other = self.connect(tls=False)
        other.login(USER, PASSWORD, secure=False)
        out = self.run_cli("who", "who x", "quit", args=("-u", f"{USER}:{PASSWORD}"))
        self.assertEqual(out.count("Online now"), 1)  # not by itself without -m
        self.assertRegex(out, rf"Online now \(2\): {USER} \ds, {USER} \ds\n")
        self.assertIn("Error: argument is not required", out)

    def terminal(self, *args, **kwargs):
        t = Terminal(*args, **kwargs)
        self.addCleanup(t.close)
        return t

    def test_passwords_are_not_shown(self):
        t = self.terminal(CLI, "-C", self.cert, "-m", HOST, str(self.port))
        t.answer("Choose: ", "2\n")
        t.answer("and -): ", "member\n")
        t.answer("characters): ", SECRET + "\n")
        t.answer("Repeat password: ", SECRET + "\n")
        t.answer("ftp> ", "quit\n")
        self.assertEqual(t.finish(), (0, True))
        self.assertIn("member\r\n", t.shown)
        self.assertNotIn(SECRET, t.shown)

        t = self.terminal(CLI, "-C", self.cert, HOST, str(self.port))  # nor without the menu
        t.answer("Name : ", "member\n")
        t.answer("Password: ", SECRET + "\n")
        t.answer("ftp> ", "quit\n")
        self.assertEqual(t.finish(), (0, True))
        self.assertNotIn(SECRET, t.shown)

    def test_ctrl_c_at_a_password_turns_echo_back_on(self):
        for connected in False, True:
            with self.subTest(connected=connected):
                t = self.terminal(CLI, "-C", self.cert, *(() if connected else ("-m",)), HOST, str(self.port))
                if connected:
                    t.answer("Name : ", "member\n")
                else:
                    t.answer("Choose: ", "1\n")
                    t.answer("Name : ", "member\n")
                t.answer("Password: ", "typ\x03")
                status, echo = t.finish()
                self.assertNotEqual(status, 0)
                self.assertTrue(echo)

    def test_ctrl_z_at_a_password_does_not_stop_the_client(self):
        self.accounts(account("member"))
        t = self.terminal(CLI, "-C", self.cert, HOST, str(self.port))
        t.answer("Name : ", "member\n")
        # Ctrl-Z and Ctrl-Y (a second stop key on macOS) are ordinary characters, erased again here.
        t.answer("Password: ", SECRET[:3] + "\x1a\x19\x7f\x7f" + SECRET[3:] + "\n")
        t.answer("ftp> ", "quit\n")
        self.assertEqual(t.finish(), (0, True))
        self.assertIn("230 User member logged in.", t.shown)
        self.assertNotIn(SECRET[3:], t.shown)

    @unittest.skipUnless(shutil.which("node"), "needs node")
    def test_npm_wrapper_shows_the_menu_only_on_a_terminal(self):
        scope = os.path.join(self.tmp, "node_modules", "@lmmh202")
        shutil.copytree(os.path.join(ROOT, "npm", "ftp"), os.path.join(scope, "ftp"))
        for name in "ftp-darwin", "ftp-linux-x64", "ftp-linux-arm64":
            os.makedirs(os.path.join(scope, name, "bin"))
            with open(os.path.join(scope, name, "bin", "myftp"), "w") as f:
                f.write('#!/bin/sh\necho "args: $*"\n')
        wrapper = ("node", os.path.join(scope, "ftp", "bin", "lmmh202-ftp.js"))
        demo = "-u demo:demo123 ftp.hyeong.space 2121"
        t = self.terminal(*wrapper)
        self.assertEqual(t.finish()[0], 0)
        self.assertIn(f"args: -m {demo}\r\n", t.shown)
        for args, want in ((), f"-t {demo}"), (("-t", "host"), "-t host"):
            done = subprocess.run([*wrapper, *args], stdin=subprocess.DEVNULL, capture_output=True, text=True)
            self.assertEqual((done.returncode, done.stdout), (0, f"args: {want}\n"))


class OtherServerTests(ScriptedClientCase):
    """The bundled client against servers without accounts, or with unusual answers."""

    def test_who(self):
        for reply, want in (("502 No SITE", "502 No SITE\n"), ("200 Hello", "200 Hello\n"),
                            ("200-Other\r\n text\r\n200 End", "200-Other\n text\n200 End\n"),
                            ("200-1 online\r\n odd\r\n200 End.", "Online now (1): odd\n"),
                            ("200-4 online\r\n a b 59\r\n c 60\r\n d 3600\r\n e 86400\r\n200 End.",
                             "Online now (4): a b 59s, c 1m, d 1h, e 1d\n")):
            with self.subTest(reply=reply), ScriptedServer({"SITE": reply}) as server:
                out = self.run_cli(server, "who", "pwd")
                self.assertIn("SITE WHO\n" + want + "ftp> PWD\n", out)  # the replies stay in step
                self.assertEqual(server.after_login(), [b"SITE WHO\r\n", b"PWD\r\n"])

    def test_menu_never_sends_anything_in_clear(self):
        with ScriptedServer({"AUTH": "502 No TLS"}) as server:
            out = self.run_cli(server, login=("2", "member", SECRET, SECRET), args=("-m",))
        self.assertEqual(self.returncode, 1)
        if built_with_tls():
            self.assertEqual(server.received, [b"AUTH TLS\r\n"])
        else:
            self.assertIn("this client was built without TLS", out)
            self.assertEqual(server.received, [])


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
