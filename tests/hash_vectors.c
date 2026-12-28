// Published test vectors for src/server/sha256.c, built and run by test_ftp.py.
// SHA-256: FIPS 180-4 examples. HMAC: RFC 4231. PBKDF2: RFC 7914 section 11,
// whose 64-byte outputs are cut to the first 32 bytes, the length used here.

#include "sha256.h"

#include <stdio.h>
#include <string.h>

static int s_failed;

/** Compare a result with the expected hex, which may be shorter (RFC 4231 case 5). */
static void check(const char *name, const unsigned char *got, const char *want) {
    char hex[SHA256_LEN * 2 + 1];
    int i;

    for (i = 0; i < SHA256_LEN; i++) {
        snprintf(hex + i * 2, 3, "%02x", got[i]);
    }
    if (strncmp(hex, want, strlen(want)) != 0) {
        printf("%s: got %s, want %s\n", name, hex, want);
        s_failed = 1;
    }
}

/** Check one hash, adding the message chunk bytes at a time, repeated times over. */
static void check_sha(const char *name, const char *msg, int repeat, size_t chunk, const char *want) {
    struct sha256 h;
    unsigned char out[SHA256_LEN];
    size_t len = strlen(msg);
    size_t off;

    sha256_init(&h);
    while (repeat-- > 0) {
        for (off = 0; off < len; off += chunk) {
            sha256_update(&h, msg + off, len - off < chunk ? len - off : chunk);
        }
    }
    sha256_final(&h, out);
    check(name, out, want);
}

/** Check one HMAC. */
static void check_hmac(const char *name, const void *key, size_t key_len, const void *data, size_t len,
                       const char *want) {
    struct hmac_key k;
    struct sha256 msg;
    unsigned char out[SHA256_LEN];

    hmac_init(&k, key, key_len);
    msg = k.inner;
    sha256_update(&msg, data, len);
    hmac_final(&k, &msg, out);
    check(name, out, want);
}

int main(void) {
    const char *two = "abcdbcdecdefdefgefghfghighijhijkijkljklmklmnlmnomnopnopq";
    const char *four = "abcdefghbcdefghicdefghijdefghijkefghijklfghijklmghijklmn"
                       "hijklmnoijklmnopjklmnopqklmnopqrlmnopqrsmnopqrstnopqrstu";
    const char *long_key = "Test Using Larger Than Block-Size Key - Hash Key First";
    const char *long_data = "This is a test using a larger than block-size key and a larger than "
                           "block-size data. The key needs to be hashed before being used by the "
                           "HMAC algorithm.";
    unsigned char key[131];
    unsigned char data[50];
    unsigned char out[SHA256_LEN];
    size_t chunk;
    int i;

    for (chunk = 1; chunk <= 112; chunk += 37) {
        check_sha("sha empty", "", 1, chunk,
                  "e3b0c44298fc1c149afbf4c8996fb92427ae41e4649b934ca495991b7852b855");
        check_sha("sha abc", "abc", 1, chunk,
                  "ba7816bf8f01cfea414140de5dae2223b00361a396177a9cb410ff61f20015ad");
        check_sha("sha 448 bits", two, 1, chunk,
                  "248d6a61d20638b8e5c026930c3e6039a33ce45964ff2167f6ecedd419db06c1");
        check_sha("sha 896 bits", four, 1, chunk,
                  "cf5b16a778af8380036ce59e7b0492370b249b11e8f07a51afac45037afee9d1");
    }
    check_sha("sha million a", "aaaaaaaaaa", 100000, 10,
              "cdc76e5c9914fb9281a1c7e284d73e67f1809a48a497200e046d39ccc7112cd0");

    memset(key, 0x0b, sizeof(key));
    check_hmac("hmac 1", key, 20, "Hi There", 8,
               "b0344c61d8db38535ca8afceaf0bf12b881dc200c9833da726e9376c2e32cff7");
    check_hmac("hmac 2", "Jefe", 4, "what do ya want for nothing?", 28,
               "5bdcc146bf60754e6a042426089575c75a003f089d2739839dec58b964ec3843");
    memset(key, 0xaa, sizeof(key));
    memset(data, 0xdd, sizeof(data));
    check_hmac("hmac 3", key, 20, data, sizeof(data),
               "773ea91e36800e46854db8ebd09181a72959098b3ef8c122d9635514ced565fe");
    for (i = 0; i < 25; i++) {
        key[i] = (unsigned char)(i + 1);
    }
    memset(data, 0xcd, sizeof(data));
    check_hmac("hmac 4", key, 25, data, sizeof(data),
               "82558a389a443c0ea4cc819899f2083a85f0faa3e578f8077a2e3ff46729665b");
    memset(key, 0x0c, sizeof(key));
    check_hmac("hmac 5", key, 20, "Test With Truncation", 20, "a3b6167473100ee06e0c796c2955552b");
    memset(key, 0xaa, sizeof(key));
    check_hmac("hmac 6", key, 131, long_key, strlen(long_key),
               "60e431591ee0b67f0d8a26aacbf5b77f8e0bc6213728c5140546040f0ee37f54");
    check_hmac("hmac 7", key, 131, long_data, strlen(long_data),
               "9b09ffa71b942fcb27635fbcd5b0e944bfdc63644f0713938a7f51535c3a35e2");

    pbkdf2_sha256("passwd", 6, "salt", 4, 1, out);
    check("pbkdf2 1", out, "55ac046e56e3089fec1691c22544b605f94185216dde0465e68b9d57c20dacbc");
    pbkdf2_sha256("Password", 8, "NaCl", 4, 80000, out);
    check("pbkdf2 80000", out, "4ddcd8f60b98be21830cee5ef22701f9641a4418d04c0414aeff08876b34ab56");
    return s_failed;
}
