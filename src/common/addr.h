#ifndef MYFTP_ADDR_H
#define MYFTP_ADDR_H

#include <netinet/in.h>
#include <stddef.h>
#include <sys/socket.h>

// Every address is a sockaddr_storage holding an AF_INET or AF_INET6 address.

socklen_t addrLen(const struct sockaddr_storage *a);
unsigned short addrPort(const struct sockaddr_storage *a);
void setAddrPort(struct sockaddr_storage *a, unsigned short port);
int samePrefix(const struct sockaddr_storage *a, const struct sockaddr_storage *b, unsigned int bits);
int sameHost(const struct sockaddr_storage *a, const struct sockaddr_storage *b);
int parseAddr(const char *text, struct sockaddr_storage *out);
void addrToStr(const struct sockaddr_storage *a, char *out, size_t outSz);
int connectAddr(const struct sockaddr_storage *to, const struct sockaddr_storage *from, int timeoutMs);

#endif // MYFTP_ADDR_H
