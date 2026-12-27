#ifndef MYFTP_SHA256_H
#define MYFTP_SHA256_H

#include <stddef.h>
#include <stdint.h>

#define SHA256_BLOCK_LEN 64
#define SHA256_LEN 32

struct sha256 {
    uint32_t state[8];
    uint64_t total;                  // bytes hashed so far
    unsigned char buf[SHA256_BLOCK_LEN];  // partial block of total % 64 bytes
};

// An HMAC key as the two hash states left after the key pads, so that each
// message costs only its own blocks.
struct hmacKey {
    struct sha256 inner;
    struct sha256 outer;
};

void sha256Init(struct sha256 *ctx);
void sha256Update(struct sha256 *ctx, const void *data, size_t len);
void sha256Final(struct sha256 *ctx, unsigned char out[SHA256_LEN]);
void hmacInit(struct hmacKey *key, const void *secret, size_t len);
void hmacFinal(const struct hmacKey *key, struct sha256 *msg, unsigned char out[SHA256_LEN]);
void pbkdf2Sha256(const void *password, size_t passwordLen, const void *salt, size_t saltLen,
                  uint32_t iterations, unsigned char out[SHA256_LEN]);

#endif // MYFTP_SHA256_H
