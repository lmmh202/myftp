#ifndef MYFTP_NET_H
#define MYFTP_NET_H

#include <signal.h>
#include <stddef.h>
#include <sys/types.h>
#include "tls.h"

// All bytes of a control or data connection go through these functions, which
// find out from the descriptor how to send them. Use them only for sockets.

void netSetInterrupt(const volatile sig_atomic_t *flag);
int netInterrupted(void);
long long monotonicMs(void);
ssize_t netRead(int fd, void *buf, size_t len);
ssize_t netReadWithin(int fd, void *buf, size_t len, long long timeoutMs);
int netWriteFull(int fd, const void *buf, size_t len);
int netPending(int fd);
int netStartTls(int fd, struct tlsConn *conn);
int netIsTls(int fd);
int netFinish(int fd, long long timeoutMs);
int netClose(int fd, int clean);

#endif // MYFTP_NET_H
