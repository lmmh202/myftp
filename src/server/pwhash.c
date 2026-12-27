// password hashes in the passwd file, and the "srv hashpw" command that makes them

#include "session.h"

#include <termios.h>

#define PW_PREFIX "$pbkdf2-sha256$"

static struct termios sSavedTty;     // terminal modes to restore after the password prompt

/** Fill out with random bytes from the kernel. */
int randomBytes(unsigned char *out, size_t len) {
    size_t got = 0;
    ssize_t n;
    int fd = open("/dev/urandom", O_RDONLY);

    if (fd < 0) {
        return -1;
    }
    while (got < len && (n = read(fd, out + got, len - got)) > 0) {
        got += (size_t)n;
    }
    close(fd);
    return got == len ? 0 : -1;
}

/** Write len bytes as lowercase hex; out needs len * 2 + 1 bytes. */
void toHex(const unsigned char *raw, size_t len, char *out) {
    size_t i;

    out[0] = '\0';
    for (i = 0; i < len; i++) {
        snprintf(out + i * 2, 3, "%02x", raw[i]);
    }
}

/** Return the value of a hex digit, or -1. */
static int hexValue(char c) {
    if (c >= '0' && c <= '9') {
        return c - '0';
    }
    if (c >= 'a' && c <= 'f') {
        return c - 'a' + 10;
    }
    return -1;
}

/** Read exactly len bytes of lowercase hex; returns the end, or NULL. */
static const char *fromHex(const char *p, unsigned char *out, size_t len) {
    size_t i;

    for (i = 0; i < len; i++) {
        int hi = hexValue(p[0]);
        int lo = hi < 0 ? -1 : hexValue(p[1]);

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
int parsePwHash(const char *field, struct pwHash *out) {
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
        (p = fromHex(p + 1, out->salt, sizeof(out->salt))) == NULL || *p != '$' ||
        (p = fromHex(p + 1, out->hash, sizeof(out->hash))) == NULL) {
        return -1;
    }
    return (*p == '\0' || strchr(":\r\n", *p) != NULL) ? 0 : -1;
}

/**
 * Return whether a password has the given hash. Always spends cost iterations
 * (at least pw->iterations) and compares every byte, so the time taken does
 * not depend on the entry or on how much of the hash matches.
 */
int pwHashMatch(const struct pwHash *pw, uint32_t cost, const char *password) {
    unsigned char hash[SHA256_LEN];
    unsigned char unused[SHA256_LEN];
    uint32_t used = pw->iterations;
    volatile unsigned char diff = 0;
    size_t i;

    if (used == 0) {                 // the dummy for an unknown user
        used = cost;
    }
    pbkdf2Sha256(password, strlen(password), pw->salt, sizeof(pw->salt), used, hash);
    if (used < cost) {
        pbkdf2Sha256(password, strlen(password), pw->salt, sizeof(pw->salt), cost - used, unused);
    }
    for (i = 0; i < sizeof(hash); i++) {
        diff |= hash[i] ^ pw->hash[i];
    }
    return diff == 0;
}

/** Turn echo back on, then let the signal end the process as usual. */
static void promptSignalHandler(int signo) {
    tcsetattr(STDIN_FILENO, TCSANOW, &sSavedTty);
    signal(signo, SIG_DFL);
    raise(signo);                    // delivered when this handler returns
}

/** Read one password line from stdin without its line ending; NULL if there is none. */
static char *readPasswordLine(const char *prompt) {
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
static char *promptPassword(void) {
    struct termios quiet;
    char *first;
    char *second = NULL;

    if (tcgetattr(STDIN_FILENO, &sSavedTty) < 0) {
        return NULL;
    }
    signal(SIGINT, promptSignalHandler);
    signal(SIGTERM, promptSignalHandler);
    signal(SIGHUP, promptSignalHandler);
    signal(SIGQUIT, promptSignalHandler);
    quiet = sSavedTty;
    quiet.c_lflag &= ~(tcflag_t)ECHO;
    quiet.c_lflag |= ECHONL;
    if (tcsetattr(STDIN_FILENO, TCSAFLUSH, &quiet) < 0) {
        return NULL;                 // never read a password with echo on
    }

    first = readPasswordLine("Password: ");
    if (first != NULL) {
        second = readPasswordLine("Repeat password: ");
    }

    tcsetattr(STDIN_FILENO, TCSAFLUSH, &sSavedTty);
    if (first != NULL && (second == NULL || strcmp(first, second) != 0)) {
        free(first);
        first = NULL;
    }
    free(second);
    return first;
}

/** Run "srv hashpw": read a password and print the hash field for passwd. */
int hashPasswordMain(void) {
    unsigned char salt[PW_SALT_LEN];
    unsigned char hash[SHA256_LEN];
    char saltHex[PW_SALT_LEN * 2 + 1];
    char hashHex[SHA256_LEN * 2 + 1];
    char *password = isatty(STDIN_FILENO) ? promptPassword() : readPasswordLine("");

    if (password == NULL) {
        fprintf(stderr, "hashpw: no usable password (it must be the same both times, "
                "one line and at most %d bytes)\n", PW_MAX_LEN);
        return 1;
    }
    if (randomBytes(salt, sizeof(salt)) < 0) {
        fprintf(stderr, "hashpw: cannot read /dev/urandom\n");
        free(password);
        return 1;
    }
    pbkdf2Sha256(password, strlen(password), salt, sizeof(salt), PW_ITERATIONS, hash);
    free(password);
    toHex(salt, sizeof(salt), saltHex);
    toHex(hash, sizeof(hash), hashHex);
    printf(PW_PREFIX "%d$%s$%s\n", PW_ITERATIONS, saltHex, hashHex);
    return fflush(stdout) == 0 ? 0 : 1;
}
