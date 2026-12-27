#!/usr/bin/env bash
# Builds the C client with TLS into one npm platform package as bin/myftp:
#   darwin       universal arm64 + x64 binary (run on macOS), OpenSSL linked statically
#   linux-x64    static musl binary, built in Alpine with Docker
#   linux-arm64  same for arm64 (needs QEMU when the host is x64)
# Fixes in OpenSSL reach npm users only through a new release: raise the version and
# hash below for macOS, and the Alpine image for Linux.
set -euo pipefail
target=${1:?usage: npm/build-client.sh darwin|linux-x64|linux-arm64}
root=$(cd "$(dirname "$0")/.." && pwd)
package=$root/npm/platforms/ftp-$target
out=$package/bin
cache=$root/npm/.cache
mkdir -p "$out"

# The newest 3.5 LTS release (supported until 2030); the hash is in the .sha256 file next to it on
# https://github.com/openssl/openssl/releases, linked from https://openssl-library.org/source/
openssl_version=3.5.10
openssl_sha256=809c73022dfbda5dc7c6c6908cb838d59cbbace61c02f4e6b5cbf0b3c456ca03

# Download OpenSSL once and check it every time. Sets $openssl_dir to static universal libraries.
build_openssl() {
  local tarball=$cache/openssl-$openssl_version.tar.gz arch lib
  openssl_dir=$cache/openssl-$openssl_version-darwin
  mkdir -p "$cache"
  if [ ! -f "$tarball" ]; then
    curl -fsSL --retry 3 -o "$tarball.part" \
      "https://github.com/openssl/openssl/releases/download/openssl-$openssl_version/openssl-$openssl_version.tar.gz"
    mv "$tarball.part" "$tarball"
  fi
  if ! echo "$openssl_sha256  $tarball" | shasum -a 256 -c - >/dev/null; then
    echo "$tarball does not have the expected SHA-256; delete it to download it again" >&2
    exit 1
  fi
  if (cd "$openssl_dir" 2>/dev/null && shasum -a 256 -c libraries.sha256 >/dev/null 2>&1); then
    return
  fi

  work=$(mktemp -d "$cache/build.XXXXXX")   # global, because the trap runs after this function
  trap 'rm -rf "$work"' EXIT
  for arch in arm64 x86_64; do
    mkdir "$work/$arch"
    tar -xzf "$tarball" -C "$work/$arch" --strip-components 1
    # No shared libraries, plug-ins or openssl.cnf: the client must not depend on this machine.
    (cd "$work/$arch" &&
      ./Configure "darwin64-$arch-cc" no-shared no-module no-dso no-engine no-autoload-config \
        no-tests no-apps no-docs --openssldir=/etc/ssl -mmacosx-version-min=11.0 &&
      make -j"$(sysctl -n hw.ncpu)" build_libs) >"$work/$arch.log" 2>&1 ||
      { tail -20 "$work/$arch.log" >&2; exit 1; }
  done
  diff -r "$work/arm64/include/openssl" "$work/x86_64/include/openssl" >&2
  cmp "$work/arm64/LICENSE.txt" "$package/OPENSSL-LICENSE.txt"

  rm -rf "$openssl_dir"
  mkdir -p "$openssl_dir/lib"
  cp -R "$work/arm64/include" "$openssl_dir/include"
  for lib in libssl.a libcrypto.a; do
    lipo -create "$work/arm64/$lib" "$work/x86_64/$lib" -output "$openssl_dir/lib/$lib"
  done
  (cd "$openssl_dir" && shasum -a 256 lib/*.a >libraries.sha256)
}

case $target in
  darwin)
    build_openssl
    make -C "$root" clean >/dev/null
    make -C "$root" cli TLS=1 OPENSSL_DIR="$openssl_dir" LDFLAGS="-Wl,-dead_strip" \
      CFLAGS="-O2 -std=gnu11 -arch arm64 -arch x86_64 -mmacosx-version-min=11.0" >/dev/null
    install -m 0755 "$root/cli" "$out/myftp"
    strip "$out/myftp"
    if otool -L "$out/myftp" | grep -v "^$out/myftp" | grep -v "^[[:space:]]*/usr/lib/"; then
      echo "the binary needs libraries that other machines do not have" >&2
      exit 1
    fi
    ;;
  linux-x64 | linux-arm64)
    platform=linux/$([ "$target" = linux-x64 ] && echo amd64 || echo arm64)
    # Build from committed-looking sources only, in a copy, so host objects never leak in.
    tar -C "$root" -cf - Makefile src |
      docker run --rm -i --platform "$platform" -v "$out:/out" alpine:3.22.8 sh -ec '
        apk add --no-cache build-base openssl-dev openssl-libs-static >/dev/null
        # MUSL-LICENSE.txt is the COPYRIGHT file of this musl release; replace it when the version changes.
        apk info -e "musl-dev=~1.2.5" >/dev/null || { echo "MUSL-LICENSE.txt is for musl 1.2.5" >&2; exit 1; }
        mkdir /build && cd /build && tar -xf -
        make cli TLS=1 CFLAGS="-O2 -std=gnu11" LDFLAGS="-static" >/dev/null
        strip cli && install -m 0755 cli /out/myftp
        apk info -e -v openssl-libs-static musl-dev'
    ;;
  *)
    echo "unknown target: $target" >&2
    exit 1
    ;;
esac
file "$out/myftp"
