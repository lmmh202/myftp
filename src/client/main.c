// program startup and shutdown

#include "control.h"

/** Record SIGINT for cleanup in the main loop. */
void onSigint(int signo) {
    (void)signo;
    gSigint = 1;
}

/** Send QUIT on the control socket, best effort, before exit. */
void cleanupSendQuit(void) {
    char lineBuf[BUF_SIZE];

    if (gSockfd >= 0) {
        writeStr("QUIT\n");
        writeFull(gSockfd, "QUIT\r\n", 6);
        if (readReply(gSockfd, lineBuf, sizeof(lineBuf)) >= 0) {
            printReplyLine(lineBuf);
        }
        shutdown(gSockfd, SHUT_RDWR);
        close(gSockfd);
        gSockfd = -1;
    }
}

/** Resolve host (a name or an IPv4 address) and connect to it. Returns the socket or -1. */
static int connectTo(const char *host, const char *port) {
    struct addrinfo hints;
    struct addrinfo *res;
    struct addrinfo *ai;
    int fd = -1;

    memset(&hints, 0, sizeof(hints));
    hints.ai_family = AF_INET;       // the data channel code is IPv4-only
    hints.ai_socktype = SOCK_STREAM;
    if (getaddrinfo(host, port, &hints, &res) != 0) {
        return -1;
    }
    for (ai = res; ai != NULL; ai = ai->ai_next) {
        if ((fd = socket(ai->ai_family, ai->ai_socktype, ai->ai_protocol)) < 0) {
            continue;
        }
        if (connect(fd, ai->ai_addr, ai->ai_addrlen) == 0) {
            break;
        }
        close(fd);
        fd = -1;
    }
    freeaddrinfo(res);
    return fd;
}

/**
 * Wait for user input, sending NOOP every KEEPALIVE_S seconds (MYFTP_KEEPALIVE
 * overrides it) so the server's idle timeout does not end the session, for up
 * to KEEPALIVE_MAX_S of silence.
 * Returns 1 when input is ready, 0 on SIGINT, -1 if the server is gone.
 */
static int waitForInput(void) {
    struct pollfd pfd;
    char lineBuf[BUF_SIZE];
    const char *env = getenv("MYFTP_KEEPALIVE");
    int interval = (env != NULL && atoi(env) > 0) ? atoi(env) : KEEPALIVE_S;
    int idle = 0;
    int n;

    pfd.fd = STDIN_FILENO;
    pfd.events = POLLIN;
    while (1) {
        n = poll(&pfd, 1, idle < KEEPALIVE_MAX_S ? interval * 1000 : -1);
        if (n > 0) {
            return 1;
        }
        if (n < 0) {
            if (errno == EINTR && !gSigint) {
                continue;
            }
            return gSigint ? 0 : 1;
        }
        idle += interval;
        if (writeFull(gSockfd, "NOOP\r\n", 6) < 0 ||
            readReply(gSockfd, lineBuf, sizeof(lineBuf)) < 0 || getReplyCode(lineBuf) != 200) {
            writeError("\nConnection closed by the server.\n");
            return -1;
        }
    }
}

/** Connect to the server, log in, and run the interactive command loop. */
int main(int argc, char **argv) {
    struct sigaction sa;
    char lineBuf[BUF_SIZE];
    char connMsg[BUF_SIZE];
    static char *input;              // command line, grown by getline and kept until exit
    static size_t inputCap;
    char *tokv[MAX_TOKENS];          // tokenizeLine output, pointing into input
    char *user = NULL;               // from -u user[:password]
    char *pass = NULL;
    const char *port;
    int uargc;
    int rc;
    int code;
    int opt;

    while ((opt = getopt(argc, argv, "u:")) != -1) {
        if (opt != 'u') {
            argc = 0;                // force the usage message
            break;
        }
        user = optarg;
        if ((pass = strchr(user, ':')) != NULL) {
            *pass++ = '\0';
        }
    }
    if (argc - optind < 1 || argc - optind > 2) {
        writeError("Usage: cli [-u user[:password]] <host> [port]\n");
        return 1;
    }
    port = (argc - optind == 2) ? argv[optind + 1] : "21";

    // Unbuffered, so polling the descriptor never misses lines already read into stdio.
    setvbuf(stdin, NULL, _IONBF, 0);
    signal(SIGPIPE, SIG_IGN);

    memset(&sa, 0, sizeof(sa));
    sa.sa_handler = onSigint;
    sigemptyset(&sa.sa_mask);
    if (sigaction(SIGINT, &sa, NULL) < 0) {
        writeError("sigaction() error\n");
        return 1;
    }

    if ((gSockfd = connectTo(argv[optind], port)) < 0) {
        snprintf(connMsg, sizeof(connMsg), "Cannot connect to %s port %s.\n", argv[optind], port);
        writeError(connMsg);
        return 1;
    }

    snprintf(connMsg, sizeof(connMsg), "Connected to %s.\n", argv[optind]);
    writeStr(connMsg);

    if (readReply(gSockfd, lineBuf, sizeof(lineBuf)) < 0) {
        close(gSockfd);
        gSockfd = -1;
        return 1;
    }
    printReplyLine(lineBuf);
    code = getReplyCode(lineBuf);
    if (code != 220) {
        close(gSockfd);
        gSockfd = -1;
        return 1;
    }

    if (ftpLogin(user, pass) < 0) {
        shutdown(gSockfd, SHUT_RDWR);
        close(gSockfd);
        gSockfd = -1;
        return 1;
    }
    writeStr("Type \"help\" for commands.\n");

    while (1) {
        if (gSigint) {
            cleanupSendQuit();
            return 0;
        }

        if (write(STDOUT_FILENO, "ftp> ", 5) != 5) {
            break;
        }

        rc = waitForInput();
        if (rc == 0) {
            cleanupSendQuit();
            return 0;
        }
        if (rc < 0) {
            break;
        }
        rc = readInput(&input, &inputCap);
        if (rc < 0) {
            if (gSigint) {
                cleanupSendQuit();
                return 0;
            }
            break;
        }
        if (rc == 0) {
            continue;
        }

        uargc = tokenizeLine(input, tokv, MAX_TOKENS);
        if (uargc == TOKEN_UNCLOSED) {
            writeError("Error: unclosed quote\n");
        } else if (uargc == TOKEN_TOO_MANY) {
            writeError("Error: too many words\n");
        }
        if (uargc <= 0) {
            continue;
        }

        rc = dispatchUserCmd(uargc, tokv);
        if (rc == 2) {
            shutdown(gSockfd, SHUT_RDWR);
            close(gSockfd);
            gSockfd = -1;
            return 0;
        }
    }

    if (gSockfd >= 0) {
        shutdown(gSockfd, SHUT_RDWR);
        close(gSockfd);
        gSockfd = -1;
    }
    return 0;
}
