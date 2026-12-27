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

Open the link from the `230-` line to see each change within two seconds. Every login gets its own sandbox (10MB, 100 entries) that nobody else can see, deleted 10 minutes after you quit. Traffic is not encrypted, so do not upload anything private.

To connect elsewhere, pass the client's own arguments: `npx @lmmh202/ftp [-u user[:password]] <host> [port]`.

The package runs a prebuilt native binary of the C client: macOS (arm64, x64) and Linux (x64, arm64, static). On Windows, use WSL.
