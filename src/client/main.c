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
        writeFull(gSockfd, "QUIT\n", 5);
        if (readReply(gSockfd, lineBuf, sizeof(lineBuf)) >= 0) {
            printReplyLine(lineBuf);
        }
        shutdown(gSockfd, SHUT_RDWR);
        close(gSockfd);
        gSockfd = -1;
    }
}

/** Connect to the server, log in, and run the interactive command loop. */
int main(int argc, char **argv) {
    int sockfd;                      // TCP socket before copied to gSockfd
    struct sockaddr_in servaddr;
    struct sigaction sa;
    char lineBuf[BUF_SIZE];
    char connMsg[BUF_SIZE];
    char inputBuf[BUF_SIZE - 64];    // room for verbs when building commands
    char workBuf[BUF_SIZE];
    char *tokv[MAX_TOKENS];          // tokenizeLine output pointers
    int uargc;
    int rc;
    int code;

    if (argc != 3) {
        writeError("Usage: ./cli <server_ip> <port>\n");
        return 1;
    }

    signal(SIGPIPE, SIG_IGN);

    memset(&sa, 0, sizeof(sa));
    sa.sa_handler = onSigint;
    sigemptyset(&sa.sa_mask);
    if (sigaction(SIGINT, &sa, NULL) < 0) {
        writeError("sigaction() error\n");
        return 1;
    }

    sockfd = socket(PF_INET, SOCK_STREAM, 0);
    if (sockfd < 0) {
        writeError("socket() error!!\n");
        return 1;
    }

    memset(&servaddr, 0, sizeof(servaddr));
    servaddr.sin_family = PF_INET;
    servaddr.sin_port = htons((unsigned short)atoi(argv[2]));
    if (inet_pton(PF_INET, argv[1], &servaddr.sin_addr) <= 0) {
        writeError("invalid server address\n");
        close(sockfd);
        return 1;
    }

    if (connect(sockfd, (struct sockaddr *)&servaddr, sizeof(servaddr)) < 0) {
        writeError("connect() error!!\n");
        close(sockfd);
        return 1;
    }

    gSockfd = sockfd;

    snprintf(connMsg, sizeof(connMsg), "Connected to %s.\n", argv[1]);
    writeStr(connMsg);

    if (readReply(gSockfd, lineBuf, sizeof(lineBuf)) < 0) {
        close(sockfd);
        gSockfd = -1;
        return 1;
    }
    printReplyLine(lineBuf);
    code = getReplyCode(lineBuf);
    if (code == 431) {
        close(sockfd);
        gSockfd = -1;
        return 1;
    }
    if (code != 220) {
        close(sockfd);
        gSockfd = -1;
        return 1;
    }

    if (ftpLogin() < 0) {
        shutdown(sockfd, SHUT_RDWR);
        close(sockfd);
        gSockfd = -1;
        return 1;
    }

    while (1) {
        if (gSigint) {
            cleanupSendQuit();
            return 0;
        }

        if (write(STDOUT_FILENO, "ftp> ", 5) != 5) {
            break;
        }

        if (fgets(inputBuf, (int)sizeof(inputBuf), stdin) == NULL) {
            if (gSigint) {
                cleanupSendQuit();
                return 0;
            }
            break;
        }

        memset(workBuf, 0, sizeof(workBuf));
        strncpy(workBuf, inputBuf, sizeof(workBuf) - 1);
        uargc = tokenizeLine(workBuf, tokv, MAX_TOKENS);
        if (uargc == 0) {
            continue;
        }

        rc = dispatchUserCmd(uargc, tokv);
        if (rc == 2) {
            shutdown(gSockfd, SHUT_RDWR);
            close(gSockfd);
            gSockfd = -1;
            return 0;
        } else if (rc != 0) {
            continue;
        }
    }

    shutdown(sockfd, SHUT_RDWR);
    close(sockfd);
    gSockfd = -1;
    return 0;
}
