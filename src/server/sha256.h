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
struct hmac_key {
    struct sha256 inner;
    struct sha256 outer;
};

void sha256_init(struct sha256 *ctx);
void sha256_update(struct sha256 *ctx, const void *data, size_t len);
void sha256_final(struct sha256 *ctx, unsigned char out[SHA256_LEN]);
void hmac_init(struct hmac_key *key, const void *secret, size_t len);
void hmac_final(const struct hmac_key *key, struct sha256 *msg, unsigned char out[SHA256_LEN]);
void pbkdf2_sha256(const void *password, size_t password_len, const void *salt, size_t salt_len,
                   uint32_t iterations, unsigned char out[SHA256_LEN]);

#endif // MYFTP_SHA256_H
