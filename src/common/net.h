#ifndef MYFTP_NET_H
#define MYFTP_NET_H

#include <signal.h>
#include <stddef.h>
#include <sys/types.h>
#include "tls.h"

// All bytes of a control or data connection go through these functions, which
// find out from the descriptor how to send them. Use them only for sockets.

void net_set_interrupt(const volatile sig_atomic_t *flag);
int net_interrupted(void);
long long monotonic_ms(void);
ssize_t net_read(int fd, void *buf, size_t len);
ssize_t net_read_within(int fd, void *buf, size_t len, long long timeout_ms);
int net_write_full(int fd, const void *buf, size_t len);
int net_pending(int fd);
int net_start_tls(int fd, struct tls_conn *conn);
int net_is_tls(int fd);
int net_finish(int fd, long long timeout_ms);
int net_close(int fd, int clean);

#endif // MYFTP_NET_H
