# myftp

C와 POSIX 소켓 API로 작성한 FTP 서버와 클라이언트입니다. 기본 빌드는 외부 라이브러리를 쓰지 않고, TLS가 필요할 때만 OpenSSL과 함께 빌드합니다. `curl`, Python `ftplib` 같은 표준 클라이언트와 호환됩니다.

시스템 프로그래밍 수업 과제로 만든 FTP 구현을 확장한 프로젝트입니다.

## 주요 기능

- 클라이언트마다 프로세스를 `fork`하는 동시 접속 서버
- Active(`PORT`, `EPRT`), Passive(`PASV`, `EPSV`) 데이터 채널
- IPv4와 IPv6 접속
- TLS 암호화 접속(`AUTH TLS`, 서버, 선택 빌드)
- `REST` / `APPE` 기반 다운로드·업로드 이어받기
- `SIZE`, `MDTM`, `FEAT`, `NOOP`, `SYST`
- ASCII/Binary 전송, 디렉터리 조작, IP 접근 제어, 세션 로그
- Linux와 macOS 빌드, Docker 데모

## 빠른 시작

설치 없이 실서버 데모에 접속해 세션을 유지할 수 있습니다 (Node.js 18 이상, macOS, Linux).

```sh
npx @lmmh202/ftp      # 데모 계정으로 자동 로그인, 세션 링크 출력
```

직접 빌드해 실행할 수도 있습니다.

```sh
make
./srv 2121            # 터미널 1
./cli -u demo:demo123 localhost 2121  # 터미널 2
```

```text
ftp> size blob.bin
ftp> reget blob.bin   # 로컬 파일 크기부터 이어서 다운로드
ftp> reput blob.bin   # 서버 파일 크기부터 이어서 업로드
ftp> passive off      # Active 방식으로 전환, 연결에 실패하면 자동으로 Passive로 돌아감
ftp> size "my file.txt"  # 공백이 있는 이름은 따옴표로 묶거나 my\ file.txt로 입력
```

서버에서 TLS를 쓰려면 OpenSSL과 함께 빌드하고 인증서를 지정합니다. macOS에서는 Homebrew의 `openssl@3`을, Ubuntu와 Debian에서는 `libssl-dev`를 먼저 설치해야 합니다.

```sh
make TLS=1
openssl req -x509 -newkey rsa:2048 -nodes -days 30 -subj /CN=localhost \
  -addext subjectAltName=DNS:localhost -keyout /tmp/ftp.key -out /tmp/ftp.crt
MYFTP_TLS_CERT=/tmp/ftp.crt MYFTP_TLS_KEY=/tmp/ftp.key ./srv 2121
curl --ssl-reqd --cacert /tmp/ftp.crt -u demo:demo123 ftp://localhost:2121/
```

Docker로 실행한 뒤 표준 클라이언트로 접속할 수 있습니다.

```sh
docker compose up --build
curl -u demo:demo123 ftp://127.0.0.1:2121/hello.txt
curl -u demo:demo123 -C - -o hello.txt ftp://127.0.0.1:2121/hello.txt
```

실서버(OCI)에도 같은 데모가 떠 있습니다. 세션마다 격리된 공간이라 자유롭게 올리고 지워도 되며, 접속을 끊고 10분 뒤에 사라집니다 (세션당 10MB). 브라우저는 FTP를 지원하지 않으므로 curl이나 FileZilla 같은 FTP 클라이언트를 사용하세요. 로그인 응답(`230-`, curl에서는 `-v`로 확인)에 담긴 세션 전용 링크를 브라우저로 열면, 올리거나 지운 파일이 실시간으로 반영되는 모습을 볼 수 있습니다. 접속을 끊은 뒤에도 삭제 전 10분 동안은 결과를 볼 수 있습니다 (안내 페이지: https://ftp.hyeong.space).

```sh
curl -u demo:demo123 ftp://ftp.hyeong.space:2121/hello.txt               # 다운로드
curl -v -u demo:demo123 ftp://ftp.hyeong.space:2121/hello.txt            # 주고받는 FTP 명령까지 출력
curl -u demo:demo123 --list-only ftp://ftp.hyeong.space:2121/            # 목록
curl -u demo:demo123 -T notes.txt ftp://ftp.hyeong.space:2121/           # 업로드
npx @lmmh202/ftp                                                         # 한 세션에서 여러 명령
```

## 동작 구조

```mermaid
sequenceDiagram
    participant C as Client
    participant S as Server (forked child)
    C->>S: PASV
    S-->>C: 227 (h1,h2,h3,h4,p1,p2)
    C->>S: 데이터 포트에 TCP 연결
    C->>S: REST 50000
    S-->>C: 350 Restarting at 50000
    C->>S: RETR blob.bin
    S-->>C: 150 Opening data connection
    S->>C: 오프셋 이후 데이터 (데이터 채널)
    S-->>C: 226 Complete transmission
```

구현에서 신경 쓴 부분은 다음과 같습니다.

- 전송이 끊겨도 `SIGPIPE`로 세션이 종료되지 않고 `550`을 응답합니다.
- Passive 포트에는 제어 연결과 같은 IP의 클라이언트만 연결할 수 있습니다.
- 데이터 채널과 `REST` 오프셋은 한 번의 전송에만 적용됩니다.
- `STOR` 이어쓰기는 오프셋 뒤에 남은 오래된 데이터를 잘라냅니다.
- 미구현 명령에는 `502`로 응답해 클라이언트가 멈추지 않습니다.
- 명령 뒤의 공백 하나를 뺀 나머지를 그대로 이름으로 받아, 공백이나 따옴표가 든 파일 이름도 처리합니다. `LIST`, `NLST`는 첫 단어가 `-`와 `a`, `l`로만 되어 있을 때만 옵션으로 보며, 이름이 `-al`인 파일은 `./-al`로 지정합니다.
- `LIST`는 표준 `ls -l` 형식으로 응답합니다. 심볼릭 링크는 대상이 루트 안에 있으면 대상의 정보를, 아니면 링크 자체의 정보만 보여 줍니다.
- CRLF를 포함해 4096바이트를 넘는 명령은 일부만 실행하지 않고 `500`으로, NUL이나 줄 중간의 CR이 든 명령은 `501`로 거부합니다.
- 로그에 비밀번호를 기록하지 않습니다.
- 모든 경로를 `MYFTP_ROOT` 기준으로 해석하고, `..`나 심볼릭 링크로 루트 밖에 접근하는 요청을 `550`으로 거부합니다.
- 파일을 열거나 바꿀 때는 루트 디렉터리의 디스크립터에서 시작해 한 단계씩 링크를 따라가지 않고 내려갑니다. 경로를 확인한 뒤 다른 세션이 폴더를 링크로 바꿔도 루트 밖으로 나가지 않고 `550`을 응답합니다.
- Linux에서는 세션 프로세스가 첫 명령을 받기 전에 Landlock으로 스스로를 제한해 자기 세션 폴더(없으면 `MYFTP_ROOT`)와 읽기 전용인 원본, 설정 파일만 열 수 있습니다. 다른 세션의 폴더를 보거나 프로그램을 실행할 수 없고, 새 프로세스를 만들거나 다른 세션의 메모리를 읽는 것도 막습니다.
- 메모리가 부족하면 커널이 부모보다 세션 프로세스를 먼저 종료하도록 설정합니다 (Linux).
- 일반 파일만 전송합니다. FIFO나 장치 파일은 `550`으로 거부해 세션이 멈추지 않습니다.
- `PORT`와 `EPRT`는 제어 연결과 같은 IP의 1024 이상 포트만 허용해 FTP bounce를 막습니다 (RFC 2577). 받은 주소는 비교에만 쓰고 실제 연결은 제어 연결의 상대 주소로 하며, 10초 안에 연결되지 않으면 `425`를 응답합니다.
- IPv4와 IPv6를 소켓 두 개로 따로 받습니다. IPv6에서는 `EPSV`와 `EPRT`를 쓰며 (RFC 2428), IPv4 주소만 담을 수 있는 `PASV`와 `PORT`에는 `522`를 응답합니다. 한쪽 주소 체계가 없는 호스트에서는 나머지 하나로만 동작합니다.
- `MYFTP_SANDBOX`를 지정하면 로그인마다 `MYFTP_ROOT`를 복사한 전용 폴더를 만들어, 다른 사람이 올린 파일은 보이지 않고 원본도 바뀌지 않습니다. 이 폴더는 접속이 끝나고 `MYFTP_SANDBOX_GRACE`초(기본 10분) 뒤에 지워지며, 남겨 두는 종료 세션은 최근 20개로 제한됩니다. 폴더 정리는 부모 프로세스가 맡으므로 세션 프로세스가 비정상 종료되어도 똑같이 처리되고, 로그인을 마치기 전에 끝난 세션의 폴더는 바로 지워집니다. 용량(`552`)과 파일·폴더 수(100개)도 제한됩니다.
- 동시 접속은 전체 20개, 네트워크(IPv4 주소 하나 또는 IPv6 /64)당 6개까지 받고, 절반 이상 차면 새 접속은 이미 3개 이상 쓰는 네트워크에서 받지 않습니다. IPv6 /48 하나는 전체의 절반까지만 쓸 수 있습니다. 한도를 넘으면 서버가 찬 것인지 네트워크 한도인지 구분해 `421`로 거절합니다.
- 접속 후 60초 안에 로그인하지 않거나(서버가 비밀번호를 확인하는 시간은 제외), 명령 없이 300초가 지나거나, 데이터 전송이 60초 멈추면 연결을 끊습니다. 로그인에 실패하면 1초 지연한 뒤 응답하고, 한 연결에서 세 번 실패하면 연결을 끊습니다.
- 비밀번호는 직접 구현한 PBKDF2-HMAC-SHA256(솔트 16바이트, 60만 회) 해시로만 저장하고 상수 시간에 비교합니다. 없는 사용자에게도 같은 응답을 같은 계산량으로 보내 사용자 이름이 드러나지 않습니다.
- `make TLS=1` 빌드에 인증서를 지정하면 `AUTH TLS`로 제어 연결을, `PROT P`로 데이터 연결을 암호화합니다 (RFC 4217, TLS 1.2 이상). `AUTH SSL`에는 연결을 끊지 않고 `504`를 응답하고, `FEAT`는 로그인 전에도 받습니다.
- `AUTH`와 함께 평문으로 끼워 보낸 명령은 실행하지 않고 연결을 끊습니다. TLS 핸드셰이크는 전체 10초로 제한하고, 레코드를 일부만 보내며 시간을 끌어도 유휴·로그인 제한 시간이 그대로 적용됩니다.
- TLS 업로드가 종료 알림(`close_notify`) 없이 끊기면 `550`을 응답하고, 서버도 다운로드와 목록을 끝까지 보냈을 때만 종료 알림을 보내 잘린 파일이 온전한 것처럼 보이지 않습니다.
- ALPN 목록에 `ftp`가 없는 TLS 클라이언트는 거부해, 같은 도메인의 웹 서비스로 가려던 브라우저가 FTP 서버로 유도되는 공격(ALPACA)을 막습니다.
- 인증서와 키는 부모 프로세스만 읽고, 파일이 바뀌면 재시작 없이 새 세션부터 적용합니다. 새 파일을 읽지 못하거나 둘이 맞지 않으면 기존 인증서를 계속 씁니다.
- `SIGTERM`이나 `SIGINT`를 받으면 진행 중인 세션을 끊고 세션별 폴더를 모두 지운 뒤 바로 종료합니다.

## 설정

서버는 실행 디렉터리의 `passwd`, `access.txt`, `motd`를 읽습니다.

`access.txt`에는 접속을 허용할 주소를 한 줄에 하나씩 적습니다. `192.168.*.*` 같은 IPv4 패턴, IPv4·IPv6 주소, `10.0.0.0/8`이나 `2001:db8::/32` 같은 CIDR을 쓸 수 있습니다. `*.*.*.*`는 IPv4만 뜻하므로, IPv6 접속을 받으려면 `::/0` 같은 줄이 있어야 합니다.

`passwd`는 한 줄에 `이름:해시:...` 형식이고, 해시는 `srv hashpw`로 만듭니다. 평문이나 잘못된 항목이 있으면 서버가 줄 번호를 알리고 시작하지 않습니다.

```sh
./srv hashpw    # 비밀번호를 물어보고 $pbkdf2-sha256$600000$<솔트>$<해시>를 출력
```

| 환경 변수 | 설명 |
| --- | --- |
| `MYFTP_ROOT` | 클라이언트가 접근할 수 있는 최상위 디렉터리, `PWD`에서는 `/`로 보임 (없으면 서버 실행 디렉터리) |
| `MYFTP_PASV_MIN`, `MYFTP_PASV_MAX` | Passive 포트 범위 |
| `MYFTP_PASV_ADDR` | `PASV` 응답에 알릴 IPv4 주소 (NAT, Docker) |
| `MYFTP_SANDBOX` | 세션별 격리 폴더를 만들 디렉터리. 지정하면 `MYFTP_ROOT`는 복사할 원본으로만 쓰임 (`MYFTP_ROOT` 안에는 둘 수 없음) |
| `MYFTP_QUOTA` | 세션별 격리 폴더의 용량, 바이트 단위 (기본 10MB) |
| `MYFTP_SANDBOX_GRACE`, `MYFTP_SANDBOX_MAX_ENDED` | 접속 종료 후 격리 폴더를 남겨 두는 시간(초, 0이면 즉시 삭제)과 개수 (기본 600, 20) |
| `MYFTP_WEB_URL` | 세션 전용 웹 링크의 주소. 지정하면 로그인 응답에 `<주소>/s/<토큰>`을 알려 줌 (`MYFTP_SANDBOX` 필요) |
| `MYFTP_CONFINE` | Landlock을 쓸 수 없을 때의 동작. `auto`(기본)는 로그에 한 줄 남기고 계속하며, `require`는 시작하지 않음. 다른 값이면 시작하지 않음 |
| `MYFTP_TLS_CERT`, `MYFTP_TLS_KEY` | PEM 형식의 인증서(체인 포함)와 암호 없는 개인 키 경로. 둘 다 지정해야 TLS를 쓸 수 있고, 읽지 못하거나 TLS 없이 빌드한 서버면 시작하지 않음. 키는 `MYFTP_ROOT` 밖에 두어야 함 |
| `MYFTP_TLS_REQUIRED` | `1`이면 TLS 없는 로그인(`530`)과 데이터 전송(`521`)을 거부 (기본 `0`) |
| `MYFTP_LOG` | 로그 파일 경로 (기본은 `srv` 실행 파일 옆의 `logfile`). 시작할 때 한 번만 열므로 파일을 교체하면 서버를 다시 시작해야 함 |
| `MYFTP_MAX_CLIENTS`, `MYFTP_MAX_PER_IP` | 전체, 네트워크(IPv4 주소 또는 IPv6 /64)별 동시 접속 수 (기본 20, 6) |
| `MYFTP_BUSY_PER_IP` | 전체의 절반 이상이 찼을 때의 네트워크별 동시 접속 수 (기본 3, `MYFTP_MAX_PER_IP`보다 크면 무시) |
| `MYFTP_LOGIN_TIMEOUT` | 접속부터 로그인까지 허용하는 시간, 초 단위 (기본 60) |
| `MYFTP_IDLE_TIMEOUT`, `MYFTP_DATA_TIMEOUT` | 제어 연결 유휴, 데이터 전송 정체 허용 시간, 초 단위 (기본 300, 60) |

## 배포

Docker 이미지는 root가 아닌 사용자로 실행되며, 세션별 격리 공간이 기본으로 켜져 있습니다. TLS도 포함해 빌드합니다. `docker-compose.prod.yml`은 여기에 더해 읽기 전용 파일 시스템, 커널 권한 제거, 메모리·CPU·프로세스 수 제한을 적용하고, 세션 폴더를 tmpfs에 둡니다. `MYFTP_CONFINE: require`도 지정하므로 호스트 커널에서 Landlock을 쓸 수 있어야 합니다 (Linux 5.19 이상, `/sys/kernel/security/lsm`에 `landlock` 포함). TLS 인증서는 호스트의 `/opt/myftp-certs`(소유자 `root:10001`, 권한 `0750`)에서 읽으므로, 배포하기 전에 `ftp.crt`(`0444`)와 `ftp.key`(`0400`)를 소유자 `10001:10001`로 넣어 두어야 합니다.

```sh
deploy/deploy.sh   # 커밋된 HEAD를 SSH로 OCI 인스턴스에 보내 그곳에서 빌드하고 재시작
```

FTP 컨테이너의 Docker 네트워크에는 IPv6가 켜져 있어 서버가 IPv6 클라이언트의 실제 주소를 봅니다 (Docker 27 이상). 포트 2121과 30000-30019 개방, `ftp.hyeong.space` DNS 레코드, HTTPS 리버스 프록시(Caddy)는 `lmmh202/infra`에서 관리합니다.

### 세션 웹 뷰 (`web/`)

Python 표준 라이브러리만 쓰는 작은 웹 서비스가 세션 폴더를 읽기 전용으로 보여 줍니다. 세션 폴더 이름은 `/dev/urandom`으로 만든 128비트 토큰이라, 로그인 응답으로 링크를 받은 사람만 해당 세션을 볼 수 있습니다.

- 세션 목록을 제공하지 않고, 경로의 각 단계에서 `..`과 심볼릭 링크를 거부합니다.
- 업로드된 파일은 미리보기(`text/plain`, 64KB)나 첨부 파일 다운로드로만 내보내, 내 도메인에서 HTML이나 스크립트가 실행되지 않습니다.
- 모든 응답에 CSP, `Referrer-Policy: no-referrer`, `Cache-Control: no-store`를 붙이고, 접속 로그와 FTP 로그에 토큰을 남기지 않습니다.

### npm 배포 (`npm/`)

자체 C 클라이언트를 플랫폼별로 미리 컴파일해 npm에 올립니다. `@lmmh202/ftp`는 실행 시 맞는 바이너리를 고르는 작은 JS 래퍼이고, 바이너리는 `optionalDependencies`인 `@lmmh202/ftp-darwin`(arm64·x64 유니버설), `@lmmh202/ftp-linux-x64`, `@lmmh202/ftp-linux-arm64`(musl 정적 링크)에 들어 있습니다. `v*` 태그를 푸시하면 `.github/workflows/release.yml`이 빌드하고 게시합니다 (저장소 시크릿 `NPM_TOKEN` 필요).

```sh
npm/build-client.sh darwin|linux-x64|linux-arm64   # 로컬에서 바이너리 빌드
git tag v0.1.0 && git push origin v0.1.0           # 게시
```

## 테스트

```sh
make test          # TLS 테스트는 건너뜀
make test TLS=1    # TLS 테스트까지 실행 (openssl 명령 필요)
```

실제 서버를 띄워 `ftplib`, `curl`, 자체 클라이언트로 검증하는 종단 간 테스트 74개가 있습니다. 바이트 단위 무결성, 세 가지 데이터 채널 방식, 이어받기 경계값, 동시 접속, 전송 중단, 루트 밖 경로 차단, FTP bounce 차단, 세션 격리와 용량 제한, 접속 수와 시간 제한, 세션 웹 뷰의 경로 차단과 보안 헤더를 확인합니다.

## 프로토콜 특성

- Active 모드는 서버가 클라이언트로 접속하는 방식이라 NAT나 방화벽 뒤에서는 동작하지 않습니다. 자체 클라이언트는 실패하면 Passive로 자동 전환합니다.

## 한계

인터넷에 공개할 때는 `MYFTP_SANDBOX`를 켜고 컨테이너 안에서 실행하며, 평문 접속을 허용하는 동안에는 데모 전용 계정만 사용해야 합니다.

- TLS는 `make TLS=1` 빌드에서 지원하며, 공개 데모는 호환성을 위해 평문 접속도 허용합니다. 평문으로 접속하면 비밀번호와 파일 내용이 네트워크에 그대로 드러납니다. `MYFTP_TLS_REQUIRED=1`은 이런 로그인을 거부하지만, 클라이언트가 응답을 확인하지 않고 먼저 보낸 비밀번호까지 막지는 못합니다.
- 자체 클라이언트(`cli`, npm)는 아직 TLS로 접속하지 못합니다.
- TLS 업로드를 `close_notify` 없이 끝내는 클라이언트는 파일을 모두 보냈어도 `550`을 받습니다.
- OpenSSL의 보안 수정은 이미지를 다시 빌드해야 적용됩니다.
- 비밀번호 해시(PBKDF2)는 메모리를 많이 쓰는 방식이 아니어서, `passwd`가 유출되면 짧은 비밀번호는 GPU로 추측할 수 있습니다.
- 로그인마다 해시 계산에 CPU를 쓰므로, CPU 제한이 작은 환경에서 로그인이 한꺼번에 몰리면 응답이 몇 초씩 늦어집니다.
- 세션 프로세스가 취약점으로 장악되면 Landlock이 있어도 외부와 내부 네트워크에 연결하고, `passwd`의 해시와 부모에게서 물려받은 메모리(TLS 개인 키가 들어 있고, 다른 세션의 폴더 이름이 남아 있을 수 있음)를 읽고, 다른 파일의 크기 같은 정보를 확인하고, 로그를 고칠 수 있습니다. 커널 취약점도 막지 못합니다.
- macOS와 5.19보다 오래된 Linux에는 쓸 수 있는 Landlock이 없어 경로 처리와 프로세스 제한만 적용됩니다. 이때 장악된 세션은 서버와 같은 사용자의 파일을 모두 열 수 있습니다.
- `MYFTP_SANDBOX`를 쓰지 않으면 모든 세션이 `MYFTP_ROOT`를 함께 씁니다. Landlock이 켜져 있으면 그 안의 심볼릭 링크와 FIFO는 이름을 바꿀 수 없습니다 (`550`).
- 서버를 root로 실행하면 세션도 root 권한을 가집니다. 막지는 않고 로그에 경고만 남깁니다.
- 이름에 줄바꿈이 있는 파일과 511바이트를 넘는 경로는 처리하지 않습니다.
- 디렉터리 목록은 모든 항목을 보내지만, 16384개를 넘으면 전체가 아니라 16384개씩 나누어 정렬합니다. 이름에 든 제어 문자는 `?`로 표시합니다.
- 서버는 같은 IPv4 주소(NAT) 뒤의 사용자들을 구분할 수 없으므로, 이들은 접속 한도를 함께 나눠 씁니다. 여러 네트워크에서 동시에 접속하면 서버를 가득 채울 수 있고, 로그인한 세션은 명령을 계속 보내는 한 끊기지 않습니다.
- 부모 프로세스가 강제 종료되면(`SIGKILL` 등) 격리 폴더가 남으며, 다음 서버 시작 때 정리됩니다. 컨테이너 밖에서는 진행 중인 세션도 끊기지 않습니다.
