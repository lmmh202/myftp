# @lmmh202/ftp

Interactive client for **myftp**, an FTP server written in C with POSIX sockets. Running it logs in to the public demo and keeps the session open, so you can upload, download and watch your files live in the browser.

```sh
npx @lmmh202/ftp
```

```text
230-Watch your files live: https://ftp.hyeong.space/s/<your session token>
230 User demo logged in.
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

Open the link from the `230-` line to see each change within two seconds. Every login gets its own sandbox (10MB, 100 entries) that nobody else can see, deleted 10 minutes after you quit. The demo connection is encrypted with TLS, but the demo account is public, so do not upload anything private.

To connect elsewhere, pass the client's own arguments:

```sh
npx @lmmh202/ftp [-t] [-C cafile] [-u user[:password]] <host> [port]
```

- `-t` requires TLS (explicit FTPS, `AUTH TLS`) on every connection. If the server does not offer it, or its certificate is not trusted or not issued for `<host>`, the client exits before sending a name or password. It never falls back to plain text. Without `-t` nothing is encrypted, and the client says so.
- `-C cafile` also trusts the certificates in a PEM file, such as that of a self-signed server, and implies `-t`.

Trusted certificates come from the system. If none are found, or to use another list, set `SSL_CERT_FILE`.

The package runs a prebuilt native binary of the C client: macOS (arm64, x64) and Linux (x64, arm64, static). It includes OpenSSL (Apache-2.0) and, on Linux, musl (MIT), so nothing else has to be installed. Their licenses are in the platform package (`OPENSSL-LICENSE.txt`, `MUSL-LICENSE.txt`). On Windows, use WSL.
