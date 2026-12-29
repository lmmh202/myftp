FROM debian:bookworm-slim AS build
RUN apt-get update && apt-get install -y --no-install-recommends gcc libc6-dev libssl-dev make
WORKDIR /src
COPY Makefile ./
COPY src ./src
RUN make TLS=1 srv cli

FROM debian:bookworm-slim
RUN apt-get update && apt-get install -y --no-install-recommends libssl3 \
    && rm -rf /var/lib/apt/lists/*
# A fixed unprivileged user, so tmpfs mounts in compose can be owned by its UID.
RUN groupadd --system --gid 10001 ftp \
    && useradd --system --uid 10001 --gid ftp --no-create-home --shell /usr/sbin/nologin ftp
WORKDIR /etc/myftp
COPY --from=build /src/srv /src/cli /usr/local/bin/
COPY passwd access.txt motd ./
# /data is the read-only template that every session sandbox starts from.
# /var/lib/myftp is for the accounts file, if MYFTP_ACCOUNTS is set.
RUN mkdir -p /data /sessions /var/log/myftp /var/lib/myftp \
    && echo "Hello from myftp" > /data/hello.txt \
    && chown ftp:ftp /sessions /var/log/myftp /var/lib/myftp \
    && chmod 0700 /var/lib/myftp
ENV MYFTP_ROOT=/data MYFTP_SANDBOX=/sessions MYFTP_LOG=/var/log/myftp/logfile \
    MYFTP_PASV_MIN=30000 MYFTP_PASV_MAX=30019
USER ftp
EXPOSE 2121 30000-30019
CMD ["srv", "2121"]
