// process startup and signal handlers

#include "session.h"

// Live sessions, so the parent can enforce connection limits. A slot with
// pid 0 is free. The SIGCHLD handler frees slots; main blocks SIGCHLD while
// it reads or fills them.
static struct {
    pid_t pid;
    in_addr_t ip;
} sChildren[MAX_CLIENTS_CAP];

/** Return a positive integer from an environment variable, or def. */
int envPositive(const char *name, int def) {
    const char *v = getenv(name);
    int n = (v != NULL) ? atoi(v) : 0;

    return n > 0 ? n : def;
}

/** Reap terminated child processes and free their session slots. */
void sigchldHandler(int signo) {
    pid_t p;
    int i;
    int savedErrno = errno;

    (void)signo;
    while ((p = waitpid(-1, NULL, WNOHANG)) > 0) {
        for (i = 0; i < MAX_CLIENTS_CAP; i++) {
            if (sChildren[i].pid == p) {
                sChildren[i].pid = 0;
            }
        }
    }
    errno = savedErrno;
}

/**
 * Find a free session slot for a client, or return -1 if the server or that
 * IP already has the maximum number of sessions. Call with SIGCHLD blocked.
 */
static int reserveSlot(in_addr_t ip) {
    int maxClients = envPositive("MYFTP_MAX_CLIENTS", DEFAULT_MAX_CLIENTS);
    int maxPerIp = envPositive("MYFTP_MAX_PER_IP", DEFAULT_MAX_PER_IP);
    int total = 0;
    int sameIp = 0;
    int freeSlot = -1;
    int i;

    for (i = 0; i < MAX_CLIENTS_CAP; i++) {
        if (sChildren[i].pid == 0) {
            if (freeSlot < 0) {
                freeSlot = i;
            }
            continue;
        }
        total++;
        if (sChildren[i].ip == ip) {
            sameIp++;
        }
    }
    if (total >= maxClients || sameIp >= maxPerIp) {
        return -1;
    }
    return freeSlot;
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
    int slot;
    sigset_t chld;
    sigset_t prev;

    if (argc != 2) {
        writeStrFd(STDERR_FILENO, "Usage: ./srv <port>\n       ./srv hashpw\n");
        return 1;
    }
    if (strcmp(argv[1], "hashpw") == 0) {
        return hashPasswordMain();
    }
    if (checkPasswdFile() < 0) {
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
    sigemptyset(&chld);
    sigaddset(&chld, SIGCHLD);

    while (1) {
        struct pollfd pfd = { .fd = gListenfd, .events = POLLIN };

        // Wake up at least every SWEEP_INTERVAL_MS to delete expired sandboxes.
        sweepSandboxes();
        if (poll(&pfd, 1, SWEEP_INTERVAL_MS) <= 0) {
            continue;                // timeout, or EINTR from SIGCHLD
        }
        clilen = sizeof(cliaddr);
        connfd = accept(gListenfd, (struct sockaddr *)&cliaddr, &clilen);
        if (connfd < 0) {
            continue;
        }

        sigprocmask(SIG_BLOCK, &chld, &prev);
        slot = reserveSlot(cliaddr.sin_addr.s_addr);
        if (slot < 0) {
            sigprocmask(SIG_SETMASK, &prev, NULL);
            writeStrFd(connfd, "421 Too many connections, try again later.\r\n");
            close(connfd);
            continue;
        }

        pid = fork();
        if (pid == 0) {
            sigprocmask(SIG_SETMASK, &prev, NULL);
            close(gListenfd);
            processClientSession(connfd, &cliaddr);
            _exit(0);
        }
        if (pid > 0) {
            sChildren[slot].pid = pid;
            sChildren[slot].ip = cliaddr.sin_addr.s_addr;
        }
        sigprocmask(SIG_SETMASK, &prev, NULL);

        close(connfd);
    }

    close(gListenfd);
    return 0;
}
