#!/usr/bin/env bash
# Deploys the committed HEAD to the OCI instance (lmmh202/infra) over SSH: copies it to /opt/myftp/src,
# builds the arm64 images there and restarts the containers. PASV replies announce the address of ftp.hyeong.space.
#   deploy/deploy.sh [ssh-host]
set -euo pipefail
host=${1:-oci-osaka}
domain=ftp.hyeong.space
root=$(cd "$(dirname "$0")/.." && pwd)

# Only committed files are sent, so the image tag always names what was built.
git -C "$root" diff --quiet HEAD || { echo "commit or stash local changes first" >&2; exit 1; }
tag=$(git -C "$root" rev-parse --short=12 HEAD)
pasv=$(dig +short A "$domain" | tail -1)
[[ $pasv =~ ^[0-9]+(\.[0-9]+){3}$ ]] || { echo "cannot resolve $domain" >&2; exit 1; }

ssh "$host" 'sudo mkdir -p /opt/myftp && sudo chown ubuntu:ubuntu /opt/myftp'
git -C "$root" archive --format=tar HEAD |
  ssh "$host" 'set -e; cd /opt/myftp; rm -rf src.new; mkdir src.new; tar -x -C src.new; rm -rf src; mv src.new src'
ssh "$host" "set -e
cd /opt/myftp/src
export IMAGE_TAG=$tag MYFTP_PASV_ADDR=$pasv
docker compose -f docker-compose.prod.yml up -d --build
docker compose -f docker-compose.prod.yml ps --format '{{.Name}} {{.Image}} {{.Status}}'
# Keep the three newest images of each service for rollback.
for repo in myftp myftp-web; do
  docker images \$repo --format '{{.CreatedAt}} {{.Tag}}' | sort -r | tail -n +4 | awk '{print \$NF}' |
    xargs -r -I{} docker rmi \$repo:{} >/dev/null
done"
echo "deployed $tag; try: curl -u demo:demo123 ftp://$domain:2121/hello.txt"
