// Sets one version on every package and pins the platform packages to it:
//   node npm/set-version.mjs 0.1.0
import { readFileSync, writeFileSync } from "node:fs";

const version = process.argv[2];
if (!/^\d+\.\d+\.\d+(-[0-9A-Za-z.-]+)?$/.test(version ?? "")) {
  console.error("usage: node npm/set-version.mjs <semver>");
  process.exit(1);
}
const dirs = ["ftp", "platforms/ftp-darwin", "platforms/ftp-linux-x64", "platforms/ftp-linux-arm64"];
for (const dir of dirs) {
  const file = new URL(`./${dir}/package.json`, import.meta.url);
  const pkg = JSON.parse(readFileSync(file, "utf8"));
  pkg.version = version;
  for (const name of Object.keys(pkg.optionalDependencies ?? {})) {
    pkg.optionalDependencies[name] = version;
  }
  writeFileSync(file, `${JSON.stringify(pkg, null, 2)}\n`);
}
console.log(`set ${dirs.length} packages to ${version}`);
