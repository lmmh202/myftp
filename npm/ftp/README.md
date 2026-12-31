# @lmmh202/ftp

Interactive client for **myftp**, an FTP server written in C with POSIX sockets. Running it connects to the public server, where you can sign up or try the demo account, see who else is online, upload, download and watch your files live in the browser.

```sh
npx @lmmh202/ftp
```

```text
1) Log in   2) Sign up   3) Try the demo
Choose: 2
New name (3-20 of a-z, 0-9, _ and -): jisoo
...
230-Watch your files live: https://ftp.hyeong.space/s/<your session token>
230 User jisoo logged in.
SITE WHO
Online now (3): jisoo 0s, minhyeong 4m, demo 12m
ftp> who
ftp> put notes.txt
ftp> mkdir photos
ftp> ls
ftp> help
```

Put quotes around a name that contains spaces, or escape each space with a backslash. Inside quotes, write `\"` for a quote and `\\` for a backslash. A name that starts with `-` needs `./` in front.

```text
ftp> get "my file.txt"
ftp> rename my\ file.txt "new name.txt"
ftp> delete ./-old.txt
```

Open the link from the `230-` line to see each change within two seconds. Every login gets its own sandbox (10MB, 100 entries), deleted 10 minutes after you quit, also when you use an account of your own. The connection is encrypted with TLS, but this is a demo server, so do not upload anything private.

- Your name and online time are visible to everyone who is logged in. Your files and address are not.
- Use a password that you use nowhere else. Only a hash of it is stored, and a lost one cannot be recovered.
- A session ends after more than 30 minutes without input. The client then says so and exits. Run it again to reconnect.
- When the input is not a terminal, as in a script, the client logs in to the demo account without asking.

To connect elsewhere, pass the client's own arguments:

```sh
npx @lmmh202/ftp [-t] [-m] [-C cafile] [-u user[:password]] <host> [port]
```

- `-t` requires TLS (explicit FTPS, `AUTH TLS`) on every connection. If the server does not offer it, or its certificate is not trusted or not issued for `<host>`, the client exits before sending a name or password. It never falls back to plain text. Without `-t` nothing is encrypted, and the client says so.
- `-m` asks whether to log in or sign up before it connects, and implies `-t`. Signing up works only on a myftp server that allows it.
- `-C cafile` also trusts the certificates in a PEM file, such as that of a self-signed server, and implies `-t`.

Trusted certificates come from the system. If none are found, or to use another list, set `SSL_CERT_FILE`.

The package runs a prebuilt native binary of the C client: macOS (arm64, x64) and Linux (x64, arm64, static). It includes OpenSSL (Apache-2.0) and, on Linux, musl (MIT), so nothing else has to be installed. Their licenses are in the platform package (`OPENSSL-LICENSE.txt`, `MUSL-LICENSE.txt`). On Windows, use WSL.
