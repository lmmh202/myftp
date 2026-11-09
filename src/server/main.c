// process startup and signal handlers

#include "session.h"

///////////////////////////////////////////////////////////////////////////////
// sigchldHandler                                                            //
// ========================================================================= //
// Input: int signo -> signal number                                         //
// Output: None                                                              //
// Purpose: Reap zombie child processes                                        //
///////////////////////////////////////////////////////////////////////////////
void sigchldHandler(int signo) {
    pid_t p;

    (void)signo;
    while ((p = waitpid(-1, NULL, WNOHANG)) > 0) {
        // child process reaped
    } // end of while
} // end of sigchldHandler

///////////////////////////////////////////////////////////////////////////////
// sigintHandler                                                             //
// ========================================================================= //
// Input: int signo -> signal number                                         //
// Output: None                                                              //
// Purpose: Log server termination and exit                                    //
///////////////////////////////////////////////////////////////////////////////
void sigintHandler(int signo) {
    (void)signo;
    logEvent("Server is terminated");
    if (gListenfd >= 0) {
        close(gListenfd);
        gListenfd = -1;
    } // end of if
    _exit(0);
} // end of sigintHandler

///////////////////////////////////////////////////////////////////////////////
// main                                                                      //
// ========================================================================= //
// Input: argv[1] = listen port                                               //
// Output: int - 0 success, 1 fail                                             //
// Purpose: Concurrent FTP server (fork per client)                          //
///////////////////////////////////////////////////////////////////////////////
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
    } // end of if

    signal(SIGPIPE, SIG_IGN);        // aborted transfers must not kill the session

    if (signal(SIGCHLD, sigchldHandler) == SIG_ERR) {
        writeStrFd(STDERR_FILENO, "signal SIGCHLD error\n");
        return 1;
    } // end of if

    if (signal(SIGINT, sigintHandler) == SIG_ERR) {
        writeStrFd(STDERR_FILENO, "signal SIGINT error\n");
        return 1;
    } // end of if

    gListenfd = socket(PF_INET, SOCK_STREAM, 0);
    if (gListenfd < 0) {
        writeStrFd(STDERR_FILENO, "socket() error!!\n");
        return 1;
    } // end of if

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
    } // end of if

    if (listen(gListenfd, SOMAXCONN) < 0) {
        writeStrFd(STDERR_FILENO, "listen() error!!\n");
        close(gListenfd);
        return 1;
    } // end of if

    initLogPath();
    logEvent("Server is started");

    while (1) {
        clilen = sizeof(cliaddr);
        connfd = accept(gListenfd, (struct sockaddr *)&cliaddr, &clilen);
        if (connfd < 0) {
            if (errno == EINTR) {
                continue;
            } // end of if
            continue;
        } // end of if

        pid = fork();
        if (pid < 0) {
            close(connfd);
            continue;
        } // end of if

        if (pid == 0) {
            close(gListenfd);
            processClientSession(connfd, &cliaddr);
            _exit(0);
        } // end of if

        close(connfd);
    } // end of while

    close(gListenfd);
    return 0;
} // end of main
