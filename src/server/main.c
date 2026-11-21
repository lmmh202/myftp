// process startup and signal handlers

#include "session.h"

/** Reap terminated child processes. */
void sigchldHandler(int signo) {
    pid_t p;

    (void)signo;
    while ((p = waitpid(-1, NULL, WNOHANG)) > 0) {
    }
}

/** Log server termination and exit. */
void sigintHandler(int signo) {
    (void)signo;
    logEvent("Server is terminated");
    if (gListenfd >= 0) {
        close(gListenfd);
        gListenfd = -1;
    }
    _exit(0);
}

/** Accept clients and fork a process for each session. */
int main(int argc, char **argv) {
    int connfd;
    struct sockaddr_in servaddr;
    struct sockaddr_in cliaddr;
    socklen_t clilen;
    pid_t pid;
    int opt;

    if (argc != 2) {
        writeStrFd(STDERR_FILENO, "Usage: ./srv <port>\n");
        return 1;
    }

    signal(SIGPIPE, SIG_IGN);        // aborted transfers must not kill the session

    if (signal(SIGCHLD, sigchldHandler) == SIG_ERR) {
        writeStrFd(STDERR_FILENO, "signal SIGCHLD error\n");
        return 1;
    }

    if (signal(SIGINT, sigintHandler) == SIG_ERR) {
        writeStrFd(STDERR_FILENO, "signal SIGINT error\n");
        return 1;
    }

    gListenfd = socket(PF_INET, SOCK_STREAM, 0);
    if (gListenfd < 0) {
        writeStrFd(STDERR_FILENO, "socket() error!!\n");
        return 1;
    }

    opt = 1;
    setsockopt(gListenfd, SOL_SOCKET, SO_REUSEADDR, &opt, sizeof(opt));

    memset(&servaddr, 0, sizeof(servaddr));
    servaddr.sin_family = PF_INET;
    servaddr.sin_addr.s_addr = htonl(INADDR_ANY);
    servaddr.sin_port = htons((unsigned short)atoi(argv[1]));

    if (bind(gListenfd, (struct sockaddr *)&servaddr, sizeof(servaddr)) < 0) {
        writeStrFd(STDERR_FILENO, "bind() error!!\n");
        close(gListenfd);
        return 1;
    }

    if (listen(gListenfd, SOMAXCONN) < 0) {
        writeStrFd(STDERR_FILENO, "listen() error!!\n");
        close(gListenfd);
        return 1;
    }

    initLogPath();
    if (initSandboxes() < 0) {
        writeStrFd(STDERR_FILENO, "MYFTP_SANDBOX error: cannot create it, or it is inside MYFTP_ROOT\n");
        close(gListenfd);
        return 1;
    }
    logEvent("Server is started");

    while (1) {
        clilen = sizeof(cliaddr);
        connfd = accept(gListenfd, (struct sockaddr *)&cliaddr, &clilen);
        if (connfd < 0) {
            if (errno == EINTR) {
                continue;
            }
            continue;
        }

        pid = fork();
        if (pid < 0) {
            close(connfd);
            continue;
        }

        if (pid == 0) {
            close(gListenfd);
            processClientSession(connfd, &cliaddr);
            _exit(0);
        }

        close(connfd);
    }

    close(gListenfd);
    return 0;
}
