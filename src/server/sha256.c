// SHA-256 (FIPS 180-4), HMAC (RFC 2104) and PBKDF2 (RFC 8018)

#include "sha256.h"

#include <string.h>

static const uint32_t k_init[8] = {
    0x6a09e667, 0xbb67ae85, 0x3c6ef372, 0xa54ff53a, 0x510e527f, 0x9b05688c, 0x1f83d9ab, 0x5be0cd19,
};

static const uint32_t k_round[64] = {
    0x428a2f98, 0x71374491, 0xb5c0fbcf, 0xe9b5dba5, 0x3956c25b, 0x59f111f1, 0x923f82a4, 0xab1c5ed5,
    0xd807aa98, 0x12835b01, 0x243185be, 0x550c7dc3, 0x72be5d74, 0x80deb1fe, 0x9bdc06a7, 0xc19bf174,
    0xe49b69c1, 0xefbe4786, 0x0fc19dc6, 0x240ca1cc, 0x2de92c6f, 0x4a7484aa, 0x5cb0a9dc, 0x76f988da,
    0x983e5152, 0xa831c66d, 0xb00327c8, 0xbf597fc7, 0xc6e00bf3, 0xd5a79147, 0x06ca6351, 0x14292967,
    0x27b70a85, 0x2e1b2138, 0x4d2c6dfc, 0x53380d13, 0x650a7354, 0x766a0abb, 0x81c2c92e, 0x92722c85,
    0xa2bfe8a1, 0xa81a664b, 0xc24b8b70, 0xc76c51a3, 0xd192e819, 0xd6990624, 0xf40e3585, 0x106aa070,
    0x19a4c116, 0x1e376c08, 0x2748774c, 0x34b0bcb5, 0x391c0cb3, 0x4ed8aa4a, 0x5b9cca4f, 0x682e6ff3,
    0x748f82ee, 0x78a5636f, 0x84c87814, 0x8cc70208, 0x90befffa, 0xa4506ceb, 0xbef9a3f7, 0xc67178f2,
};

/** Rotate a word right by n bits (0 < n < 32). */
static inline uint32_t rotr(uint32_t x, int n) {
    return (x >> n) | (x << (32 - n));
}

/** Read a big-endian word. */
static uint32_t load_word(const unsigned char *p) {
    return ((uint32_t)p[0] << 24) | ((uint32_t)p[1] << 16) | ((uint32_t)p[2] << 8) | p[3];
}

/** Write a big-endian word. */
static void store_word(unsigned char *p, uint32_t v) {
    p[0] = (unsigned char)(v >> 24);
    p[1] = (unsigned char)(v >> 16);
    p[2] = (unsigned char)(v >> 8);
    p[3] = (unsigned char)v;
}

// One round. The caller rotates the names a..h instead of moving the values.
#define ROUND(a, b, c, d, e, f, g, h, i) do { \
        uint32_t t = h + (rotr(e, 6) ^ rotr(e, 11) ^ rotr(e, 25)) + \
                     (g ^ (e & (f ^ g))) + k_round[i] + w[i]; \
        d += t; \
        h = t + (rotr(a, 2) ^ rotr(a, 13) ^ rotr(a, 22)) + ((a & b) | (c & (a | b))); \
    } while (0)

/** Mix one block, given as 16 words, into the state. */
static void compress(uint32_t state[8], const uint32_t block[16]) {
    uint32_t w[64];
    uint32_t a = state[0], b = state[1], c = state[2], d = state[3];
    uint32_t e = state[4], f = state[5], g = state[6], h = state[7];
    int i;

    memcpy(w, block, 16 * sizeof(w[0]));
    for (i = 16; i < 64; i++) {
        uint32_t s0 = rotr(w[i - 15], 7) ^ rotr(w[i - 15], 18) ^ (w[i - 15] >> 3);
        uint32_t s1 = rotr(w[i - 2], 17) ^ rotr(w[i - 2], 19) ^ (w[i - 2] >> 10);
        w[i] = w[i - 16] + s0 + w[i - 7] + s1;
    }

    for (i = 0; i < 64; i += 8) {
        ROUND(a, b, c, d, e, f, g, h, i);
        ROUND(h, a, b, c, d, e, f, g, i + 1);
        ROUND(g, h, a, b, c, d, e, f, i + 2);
        ROUND(f, g, h, a, b, c, d, e, i + 3);
        ROUND(e, f, g, h, a, b, c, d, i + 4);
        ROUND(d, e, f, g, h, a, b, c, i + 5);
        ROUND(c, d, e, f, g, h, a, b, i + 6);
        ROUND(b, c, d, e, f, g, h, a, i + 7);
    }

    state[0] += a;
    state[1] += b;
    state[2] += c;
    state[3] += d;
    state[4] += e;
    state[5] += f;
    state[6] += g;
    state[7] += h;
}

/** Mix the full block in ctx->buf into the state. */
static void compress_buf(struct sha256 *ctx) {
    uint32_t block[16];
    int i;

    for (i = 0; i < 16; i++) {
        block[i] = load_word(ctx->buf + i * 4);
    }
    compress(ctx->state, block);
}

/** Start a new hash. */
void sha256_init(struct sha256 *ctx) {
    memcpy(ctx->state, k_init, sizeof(ctx->state));
    ctx->total = 0;
}

/** Add len bytes to a hash. */
void sha256_update(struct sha256 *ctx, const void *data, size_t len) {
    const unsigned char *p = data;

    while (len > 0) {
        size_t used = (size_t)(ctx->total % SHA256_BLOCK_LEN);
        size_t n = SHA256_BLOCK_LEN - used;

        if (n > len) {
            n = len;
        }
        memcpy(ctx->buf + used, p, n);
        ctx->total += n;
        p += n;
        len -= n;
        if (used + n == SHA256_BLOCK_LEN) {
            compress_buf(ctx);
        }
    }
}

/** Pad the message and write its hash. */
void sha256_final(struct sha256 *ctx, unsigned char out[SHA256_LEN]) {
    static const unsigned char pad[SHA256_BLOCK_LEN] = { 0x80 };
    uint64_t bits = ctx->total * 8;
    size_t used = (size_t)(ctx->total % SHA256_BLOCK_LEN);
    unsigned char len_buf[8];
    int i;

    // 0x80 and zeros up to 8 bytes before a block end, where the length goes.
    sha256_update(ctx, pad, (used < 56 ? 56 : 120) - used);
    store_word(len_buf, (uint32_t)(bits >> 32));
    store_word(len_buf + 4, (uint32_t)bits);
    sha256_update(ctx, len_buf, sizeof(len_buf));
    for (i = 0; i < 8; i++) {
        store_word(out + i * 4, ctx->state[i]);
    }
}

/** Prepare an HMAC key: hash both key pads once. */
void hmac_init(struct hmac_key *key, const void *secret, size_t len) {
    unsigned char pad[SHA256_BLOCK_LEN] = { 0 };
    int i;

    if (len > sizeof(pad)) {         // long keys are replaced by their hash
        struct sha256 h;

        sha256_init(&h);
        sha256_update(&h, secret, len);
        sha256_final(&h, pad);
    } else {
        memcpy(pad, secret, len);
    }

    for (i = 0; i < SHA256_BLOCK_LEN; i++) {
        pad[i] ^= 0x36;
    }
    sha256_init(&key->inner);
    sha256_update(&key->inner, pad, sizeof(pad));
    for (i = 0; i < SHA256_BLOCK_LEN; i++) {
        pad[i] ^= 0x36 ^ 0x5c;
    }
    sha256_init(&key->outer);
    sha256_update(&key->outer, pad, sizeof(pad));
}

/** Finish an HMAC. The caller added the message to msg, a copy of key->inner. */
void hmac_final(const struct hmac_key *key, struct sha256 *msg, unsigned char out[SHA256_LEN]) {
    struct sha256 outer = key->outer;

    sha256_final(msg, out);
    sha256_update(&outer, out, SHA256_LEN);
    sha256_final(&outer, out);
}

/**
 * Derive a 32-byte key, which is exactly the first PBKDF2 output block:
 * U1 = HMAC(salt || 1), Un = HMAC(Un-1), result = U1 ^ U2 ^ ...
 */
void pbkdf2_sha256(const void *password, size_t password_len, const void *salt, size_t salt_len,
                   uint32_t iterations, unsigned char out[SHA256_LEN]) {
    static const unsigned char block_index[4] = { 0, 0, 0, 1 };
    struct hmac_key key;
    struct sha256 msg;
    uint32_t u[8];
    uint32_t sum[8];
    uint32_t block[16] = { 0 };
    uint32_t n;
    int i;

    hmac_init(&key, password, password_len);
    msg = key.inner;
    sha256_update(&msg, salt, salt_len);
    sha256_update(&msg, block_index, sizeof(block_index));
    hmac_final(&key, &msg, out);
    for (i = 0; i < 8; i++) {
        u[i] = load_word(out + i * 4);
        sum[i] = u[i];
    }

    // From here every hash is one pad block plus one 32-byte message, so the
    // second block's padding is fixed and the values can stay as words.
    block[8] = 0x80000000;
    block[15] = (SHA256_BLOCK_LEN + SHA256_LEN) * 8;
    for (n = 1; n < iterations; n++) {
        memcpy(block, u, sizeof(u));
        memcpy(u, key.inner.state, sizeof(u));
        compress(u, block);
        memcpy(block, u, sizeof(u));
        memcpy(u, key.outer.state, sizeof(u));
        compress(u, block);
        for (i = 0; i < 8; i++) {
            sum[i] ^= u[i];
        }
    }

    for (i = 0; i < 8; i++) {
        store_word(out + i * 4, sum[i]);
    }
}
