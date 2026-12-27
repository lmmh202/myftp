#ifndef MYFTP_TLS_H
#define MYFTP_TLS_H

#include <stddef.h>
#include <sys/types.h>

// TLS with OpenSSL, which only tls.c knows about. Without MYFTP_TLS (make TLS=1)
// tlsBuilt() returns 0 and nothing here can be started. Once a handshake is done,
// give the connection to netStartTls and use the net.h functions.

struct tlsConn;                      // one connection after its handshake

int tlsBuilt(void);
const char *tlsError(void);
int tlsLoadServer(const char *certFile, const char *keyFile);
int tlsLoadClient(const char *caFile);
struct tlsConn *tlsAccept(int fd, int isData, long long timeoutMs);
struct tlsConn *tlsConnect(int fd, const char *host, int isData, long long timeoutMs);
ssize_t tlsRead(struct tlsConn *conn, void *buf, size_t len, int wait);
int tlsWriteFull(struct tlsConn *conn, const void *buf, size_t len);
int tlsPending(const struct tlsConn *conn);
int tlsShutdown(struct tlsConn *conn);
void tlsFree(struct tlsConn *conn);

#endif // MYFTP_TLS_H
