#!/usr/bin/env bash
# Builds the C client into one npm platform package as bin/myftp:
#   darwin       universal arm64 + x64 binary (run on macOS)
#   linux-x64    static musl binary, built in Alpine with Docker
#   linux-arm64  same for arm64 (needs QEMU when the host is x64)
set -euo pipefail
target=${1:?usage: npm/build-client.sh darwin|linux-x64|linux-arm64}
root=$(cd "$(dirname "$0")/.." && pwd)
out=$root/npm/platforms/ftp-$target/bin
mkdir -p "$out"

case $target in
  darwin)
    make -C "$root" clean >/dev/null
    make -C "$root" cli CFLAGS="-O2 -std=gnu11 -arch arm64 -arch x86_64 -mmacosx-version-min=11.0"
    install -m 0755 "$root/cli" "$out/myftp"
    strip "$out/myftp"
    ;;
  linux-x64 | linux-arm64)
    platform=linux/$([ "$target" = linux-x64 ] && echo amd64 || echo arm64)
    # Build from committed-looking sources only, in a copy, so host objects never leak in.
    tar -C "$root" -cf - Makefile src |
      docker run --rm -i --platform "$platform" -v "$out:/out" alpine:3.22.8 sh -ec '
        apk add --no-cache build-base >/dev/null
        mkdir /build && cd /build && tar -xf -
        make cli CFLAGS="-O2 -std=gnu11" LDFLAGS="-static" >/dev/null
        strip cli && install -m 0755 cli /out/myftp'
    ;;
  *)
    echo "unknown target: $target" >&2
    exit 1
    ;;
esac
file "$out/myftp"
