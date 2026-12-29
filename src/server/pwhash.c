// password hashes in the passwd file, and the "srv hashpw" command that makes them

#include "session.h"

#include <termios.h>
#ifdef __APPLE__
#include <sys/random.h>             // getentropy, which glibc has in unistd.h
#endif

#define PW_PREFIX "$pbkdf2-sha256$"

static struct termios s_saved_tty;   // terminal modes to restore after the password prompt

/** Fill out with at most 256 random bytes from the kernel, without a file that Landlock would deny. */
int random_bytes(unsigned char *out, size_t len) {
    return getentropy(out, len);
}

/** Write len bytes as lowercase hex; out needs len * 2 + 1 bytes. */
void to_hex(const unsigned char *raw, size_t len, char *out) {
    size_t i;

    out[0] = '\0';
    for (i = 0; i < len; i++) {
        snprintf(out + i * 2, 3, "%02x", raw[i]);
    }
}

/** Return the value of a hex digit, or -1. */
static int hex_value(char c) {
    if (c >= '0' && c <= '9') {
        return c - '0';
    }
    if (c >= 'a' && c <= 'f') {
        return c - 'a' + 10;
    }
    return -1;
}

/** Read exactly len bytes of lowercase hex; returns the end, or NULL. */
static const char *from_hex(const char *p, unsigned char *out, size_t len) {
    size_t i;

    for (i = 0; i < len; i++) {
        int hi = hex_value(p[0]);
        int lo = hi < 0 ? -1 : hex_value(p[1]);

        if (lo < 0) {
            return NULL;
        }
        out[i] = (unsigned char)(hi * 16 + lo);
        p += 2;
    }
    return p;
}

/**
 * Parse a $pbkdf2-sha256$<iterations>$<salt>$<hash> field that ends at ':' or
 * the end of the line. The iteration limit keeps a typo from hanging logins.
 */
int parse_pw_hash(const char *field, struct pw_hash *out) {
    const char *p = field + strlen(PW_PREFIX);

    if (strncmp(field, PW_PREFIX, strlen(PW_PREFIX)) != 0 || *p == '0') {
        return -1;
    }
    out->iterations = 0;
    for (; *p >= '0' && *p <= '9'; p++) {
        out->iterations = out->iterations * 10 + (uint32_t)(*p - '0');
        if (out->iterations > PW_MAX_ITERATIONS) {
            return -1;
        }
    }
    if (out->iterations == 0 || *p != '$' ||
        (p = from_hex(p + 1, out->salt, sizeof(out->salt))) == NULL || *p != '$' ||
        (p = from_hex(p + 1, out->hash, sizeof(out->hash))) == NULL) {
        return -1;
    }
    return (*p == '\0' || strchr(":\r\n", *p) != NULL) ? 0 : -1;
}

/** Hash a password with a new random salt. */
int make_pw_hash(const char *password, struct pw_hash *out) {
    out->iterations = PW_ITERATIONS;
    if (random_bytes(out->salt, sizeof(out->salt)) < 0) {
        return -1;
    }
    pbkdf2_sha256(password, strlen(password), out->salt, sizeof(out->salt), out->iterations, out->hash);
    return 0;
}

/** Write a hash as the field that parse_pw_hash reads; PW_FIELD_LEN bytes are enough. */
void format_pw_hash(const struct pw_hash *pw, char *out, size_t out_sz) {
    char salt_hex[PW_SALT_LEN * 2 + 1];
    char hash_hex[SHA256_LEN * 2 + 1];

    to_hex(pw->salt, sizeof(pw->salt), salt_hex);
    to_hex(pw->hash, sizeof(pw->hash), hash_hex);
    snprintf(out, out_sz, PW_PREFIX "%u$%s$%s", (unsigned)pw->iterations, salt_hex, hash_hex);
}

/**
 * Return whether a password has the given hash. Always spends cost iterations
 * (at least pw->iterations) and compares every byte, so the time taken does
 * not depend on the entry or on how much of the hash matches.
 */
int pw_hash_match(const struct pw_hash *pw, uint32_t cost, const char *password) {
    unsigned char hash[SHA256_LEN];
    unsigned char unused[SHA256_LEN];
    uint32_t used = pw->iterations;
    volatile unsigned char diff = 0;
    size_t i;

    if (used == 0) {                 // the dummy for an unknown user
        used = cost;
    }
    pbkdf2_sha256(password, strlen(password), pw->salt, sizeof(pw->salt), used, hash);
    if (used < cost) {
        pbkdf2_sha256(password, strlen(password), pw->salt, sizeof(pw->salt), cost - used, unused);
    }
    for (i = 0; i < sizeof(hash); i++) {
        diff |= hash[i] ^ pw->hash[i];
    }
    return diff == 0;
}

/** Turn echo back on, then let the signal end the process as usual. */
static void prompt_signal_handler(int signo) {
    tcsetattr(STDIN_FILENO, TCSANOW, &s_saved_tty);
    signal(signo, SIG_DFL);
    raise(signo);                    // delivered when this handler returns
}

/** Read one password line from stdin without its line ending; NULL if there is none. */
static char *read_password_line(const char *prompt) {
    char *line = NULL;
    size_t cap = 0;
    ssize_t len;

    fputs(prompt, stderr);
    len = getline(&line, &cap, stdin);
    if (len > 0 && line[len - 1] == '\n') {
        line[--len] = '\0';
    }
    if (len > 0 && line[len - 1] == '\r') {
        line[--len] = '\0';
    }
    // FTP sends the password in one line, so it cannot hold these bytes.
    if (len <= 0 || len > PW_MAX_LEN || strlen(line) != (size_t)len || strchr(line, '\r') != NULL) {
        free(line);
        return NULL;
    }
    return line;
}

/** Ask for a password twice on the terminal with echo off; NULL on failure. */
static char *prompt_password(void) {
    struct termios quiet;
    char *first;
    char *second = NULL;

    if (tcgetattr(STDIN_FILENO, &s_saved_tty) < 0) {
        return NULL;
    }
    signal(SIGINT, prompt_signal_handler);
    signal(SIGTERM, prompt_signal_handler);
    signal(SIGHUP, prompt_signal_handler);
    signal(SIGQUIT, prompt_signal_handler);
    quiet = s_saved_tty;
    quiet.c_lflag &= ~(tcflag_t)ECHO;
    quiet.c_lflag |= ECHONL;
    if (tcsetattr(STDIN_FILENO, TCSAFLUSH, &quiet) < 0) {
        return NULL;                 // never read a password with echo on
    }

    first = read_password_line("Password: ");
    if (first != NULL) {
        second = read_password_line("Repeat password: ");
    }

    tcsetattr(STDIN_FILENO, TCSAFLUSH, &s_saved_tty);
    if (first != NULL && (second == NULL || strcmp(first, second) != 0)) {
        free(first);
        first = NULL;
    }
    free(second);
    return first;
}

/** Run "srv hashpw": read a password and print the hash field for passwd. */
int hash_password_main(void) {
    struct pw_hash pw;
    char field[PW_FIELD_LEN];
    char *password = isatty(STDIN_FILENO) ? prompt_password() : read_password_line("");

    if (password == NULL) {
        fprintf(stderr, "hashpw: no usable password (it must be the same both times, "
                "one line and at most %d bytes)\n", PW_MAX_LEN);
        return 1;
    }
    if (make_pw_hash(password, &pw) < 0) {
        fprintf(stderr, "hashpw: cannot get random bytes\n");
        free(password);
        return 1;
    }
    free(password);
    format_pw_hash(&pw, field, sizeof(field));
    printf("%s\n", field);
    return fflush(stdout) == 0 ? 0 : 1;
}
