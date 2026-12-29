#!/usr/bin/env node
// Runs the prebuilt C client (src/client) for this platform, installed as an optional dependency.
// Without arguments it connects to the public server over TLS: on a terminal it asks whether to
// log in, sign up or try the demo account, otherwise it uses the demo account, so that scripts
// keep working. Any arguments go to the client as is:
//   lmmh202-ftp [-t] [-m] [-C cafile] [-u user[:password]] <host> [port]
"use strict";

const { spawnSync } = require("node:child_process");
const fs = require("node:fs");

const PACKAGES = {
  "darwin-arm64": "@lmmh202/ftp-darwin",
  "darwin-x64": "@lmmh202/ftp-darwin",
  "linux-arm64": "@lmmh202/ftp-linux-arm64",
  "linux-x64": "@lmmh202/ftp-linux-x64",
};
const DEMO = [process.stdin.isTTY ? "-m" : "-t", "-u", "demo:demo123", "ftp.hyeong.space", "2121"];

function fail(message) {
  console.error(`lmmh202-ftp: ${message}`);
  process.exit(1);
}

const target = `${process.platform}-${process.arch}`;
const pkg = PACKAGES[target];
if (!pkg) {
  fail(`no prebuilt client for ${target}.${process.platform === "win32" ? " On Windows, run it inside WSL." : ""}`);
}

let binary;
try {
  binary = require.resolve(`${pkg}/bin/myftp`);
} catch {
  fail(`${pkg} is missing. Reinstall without --omit=optional (or --no-optional).`);
}
try {
  fs.accessSync(binary, fs.constants.X_OK);
} catch {
  fs.chmodSync(binary, 0o755); // some installers drop the executable bit
}

// Ctrl+C belongs to the client, which sends QUIT before exiting; keep this process alive until then.
process.on("SIGINT", () => {});

const args = process.argv.slice(2);
const result = spawnSync(binary, args.length > 0 ? args : DEMO, { stdio: "inherit" });
if (result.error) {
  fail(result.error.message);
}
process.exit(result.status ?? 1);
