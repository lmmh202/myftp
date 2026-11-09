FROM debian:bookworm-slim AS build
RUN apt-get update && apt-get install -y --no-install-recommends gcc libc6-dev make
WORKDIR /src
COPY Makefile cli.c ./
COPY src ./src
RUN make srv cli

FROM debian:bookworm-slim
WORKDIR /etc/myftp
COPY --from=build /src/srv /src/cli /usr/local/bin/
COPY passwd access.txt motd ./
RUN mkdir -p /data && echo "Hello from myftp" > /data/hello.txt
ENV MYFTP_ROOT=/data MYFTP_PASV_MIN=30000 MYFTP_PASV_MAX=30009
EXPOSE 2121 30000-30009
CMD ["srv", "2121"]
