#!/usr/bin/env bash
# Deploys the committed HEAD to the OCI instance (lmmh202/infra) over SSH: copies it to /opt/stacks/myftp,
# builds the arm64 images there and restarts the containers. PASV replies announce the address of ftp.hyeong.space.
# The directory is a Dockge stack: compose.yaml (docker-compose.prod.yml) and .env (IMAGE_TAG, MYFTP_PASV_ADDR),
# so Dockge can restart or rebuild it.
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

ssh "$host" 'sudo mkdir -p /opt/stacks && sudo chown ubuntu:ubuntu /opt/stacks'
# The development docker-compose.yml is dropped so that compose.yaml is the only compose file in the stack.
git -C "$root" archive --format=tar HEAD |
  ssh "$host" "set -e; cd /opt/stacks; rm -rf myftp.new; mkdir myftp.new; tar -x -C myftp.new
cd myftp.new; mv docker-compose.prod.yml compose.yaml; rm docker-compose.yml
printf 'IMAGE_TAG=%s\\nMYFTP_PASV_ADDR=%s\\n' $tag $pasv >.env
cd ..; rm -rf myftp; mv myftp.new myftp"
ssh "$host" "set -e
cd /opt/stacks/myftp
# --pull picks up fixed base images; the OpenSSL package is installed again on top of a new one.
docker compose build --pull
docker compose up -d
docker compose ps --format '{{.Name}} {{.Image}} {{.Status}}'
# Keep the three images of each service that were deployed last, for rollback. That is the time
# they were tagged: a service that did not change is built from the cache and keeps its creation time.
for repo in myftp myftp-web; do
  docker images \$repo --format '{{.Repository}}:{{.Tag}}' |
    xargs -rI{} docker image inspect --format '{{.Metadata.LastTagTime.Unix}} {}' {} |
    sort -rn | tail -n +4 | cut -d' ' -f2 | xargs -r docker rmi >/dev/null
done"
echo "deployed $tag; try: curl -u demo:demo123 ftp://$domain:2121/hello.txt"
