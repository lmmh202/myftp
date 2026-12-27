// login, IP access control and welcome message

#include "session.h"

/** Compare one IP octet with a pattern octet that may be a wildcard. */
int ipOctetMatch(const char *patternOct, const char *clientOct) {
    if (patternOct[0] == '*' && patternOct[1] == '\0') {  // wildcard octet
        return 1;
    }
    return (strcmp(patternOct, clientOct) == 0);
}

/** Match a client IPv4 address against a dotted pattern with per-octet wildcards. */
int ipPatternMatch(const char *pattern, const char *clientIp) {
    char patCopy[64];
    char cliCopy[64];
    char *patTok[4];
    char *cliTok[4];
    int i;

    strncpy(patCopy, pattern, sizeof(patCopy) - 1);
    patCopy[sizeof(patCopy) - 1] = '\0';
    strncpy(cliCopy, clientIp, sizeof(cliCopy) - 1);
    cliCopy[sizeof(cliCopy) - 1] = '\0';

    patTok[0] = strtok(patCopy, ".");
    patTok[1] = strtok(NULL, ".");
    patTok[2] = strtok(NULL, ".");
    patTok[3] = strtok(NULL, ".");

    cliTok[0] = strtok(cliCopy, ".");
    cliTok[1] = strtok(NULL, ".");
    cliTok[2] = strtok(NULL, ".");
    cliTok[3] = strtok(NULL, ".");

    if (patTok[0] == NULL || patTok[1] == NULL || patTok[2] == NULL ||
        patTok[3] == NULL || cliTok[0] == NULL || cliTok[1] == NULL ||
        cliTok[2] == NULL || cliTok[3] == NULL) {  // not dotted IPv4
        return 0;
    }

    for (i = 0; i < 4; i++) {
        if (!ipOctetMatch(patTok[i], cliTok[i])) {
            return 0;
        }
    }
    return 1;
}

/**
 * Match a client against one access.txt line: an address or CIDR block of
 * either family, or a dotted IPv4 pattern. A malformed line matches nobody.
 */
static int accessLineMatch(char *line, const struct sockaddr_storage *client) {
    struct sockaddr_storage addr;
    char clientIp[INET6_ADDRSTRLEN];
    char *bits = strchr(line, '/');

    if (bits != NULL) {
        *bits++ = '\0';
        return parseAddr(line, &addr) == 0 && bits[0] != '\0' && strlen(bits) <= 3 &&
               strspn(bits, "0123456789") == strlen(bits) &&
               samePrefix(&addr, client, (unsigned int)atoi(bits));
    }
    if (strchr(line, ':') != NULL) {
        return parseAddr(line, &addr) == 0 && sameHost(&addr, client);
    }
    addrToStr(client, clientIp, sizeof(clientIp));
    return client->ss_family == AF_INET && ipPatternMatch(line, clientIp);
}

/** Return whether a client address is allowed by access.txt. */
int checkClientAccess(const struct sockaddr_storage *client) {
    FILE *fp;
    char lineBuf[128];
    size_t lineLen;

    fp = fopen("access.txt", "r");
    if (fp == NULL) {
        return 0;
    }

    while (fgets(lineBuf, (int)sizeof(lineBuf), fp) != NULL) {
        lineLen = strlen(lineBuf);
        while (lineLen > 0 &&
               (lineBuf[lineLen - 1] == '\n' || lineBuf[lineLen - 1] == '\r')) {
            lineBuf[lineLen - 1] = '\0';
            lineLen--;
        }

        if (lineBuf[0] == '\0') {
            continue;
        }

        if (accessLineMatch(lineBuf, client)) {
            fclose(fp);
            return 1;
        }
    }

    fclose(fp);
    return 0;
}

/**
 * Split a passwd line (name:hash:...) in place and parse its hash field.
 * Returns -1 for anything but a usable entry, such as a plaintext password.
 */
static int parsePasswdLine(char *line, struct pwHash *pw) {
    char *nameEnd = strchr(line, ':');

    if (nameEnd == NULL || nameEnd == line || nameEnd - line >= USER_NAME_LEN) {
        return -1;
    }
    *nameEnd = '\0';
    return parsePwHash(nameEnd + 1, pw);
}

/** Return whether a passwd line is blank. */
static int isBlankLine(const char *line) {
    return line[strspn(line, " \t\r\n")] == '\0';
}

/**
 * Check every entry of ./passwd at startup. Problems are reported by line
 * number only, because the line may hold a plaintext password.
 */
int checkPasswdFile(void) {
    FILE *fp = fopen("passwd", "r");
    char *line = NULL;
    size_t cap = 0;
    struct pwHash pw;
    int lineNo = 0;
    int bad = 0;

    if (fp == NULL) {
        fprintf(stderr, "cannot read passwd in the current directory\n");
        return -1;
    }
    while (getline(&line, &cap, fp) > 0) {
        lineNo++;
        if (!isBlankLine(line) && parsePasswdLine(line, &pw) < 0) {
            fprintf(stderr, "passwd line %d: not a valid name:hash entry. "
                    "Run \"srv hashpw\" to make the hash; plaintext passwords are not accepted.\n",
                    lineNo);
            bad = 1;
        }
    }
    free(line);
    fclose(fp);
    return bad ? -1 : 0;
}

/**
 * Return whether a username and password match the passwd file. The whole file
 * is read and the same number of iterations is spent whoever the user is, so
 * that the time taken does not tell which users exist.
 */
int userMatch(const char *user, const char *passwd) {
    FILE *fp = fopen("passwd", "r");
    char *line = NULL;
    size_t cap = 0;
    struct pwHash pw;
    struct pwHash found = { 0 };     // stays a dummy for an unknown user
    uint32_t cost = 0;               // highest iteration count in the file
    int known = 0;
    int match;

    while (fp != NULL && getline(&line, &cap, fp) > 0) {
        if (parsePasswdLine(line, &pw) < 0) {
            continue;
        }
        if (pw.iterations > cost) {
            cost = pw.iterations;
        }
        if (!known && strcmp(line, user) == 0) {
            found = pw;
            known = 1;
        }
    }
    free(line);
    if (fp != NULL) {
        fclose(fp);
    }

    match = pwHashMatch(&found, cost > 0 ? cost : PW_ITERATIONS, passwd);
    return known && match;
}

/** Build the welcome message from motd, substituting the current time for %s. */
int readMotdWelcome(char *out, size_t outSz) {
    FILE *fp;
    char lineBuf[512];
    char timeBuf[64];
    struct tm *tmInfo;
    time_t now;
    char *pct;
    size_t prefixLen;

    fp = fopen("motd", "r");
    if (fp == NULL) {
        return -1;
    }

    if (fgets(lineBuf, (int)sizeof(lineBuf), fp) == NULL) {
        fclose(fp);
        return -1;
    }
    fclose(fp);

    {
        size_t ll = strlen(lineBuf);
        while (ll > 0 && (lineBuf[ll - 1] == '\n' || lineBuf[ll - 1] == '\r')) {
            lineBuf[ll - 1] = '\0';
            ll--;
        }
    }

    now = time(NULL);
    tmInfo = localtime(&now);
    if (tmInfo == NULL) {
        return -1;
    }
    strftime(timeBuf, sizeof(timeBuf), "%a %b %d %H:%M:%S %Y", tmInfo);
    strncat(timeBuf, " KST", sizeof(timeBuf) - strlen(timeBuf) - 1);

    pct = strstr(lineBuf, "%s");
    if (pct == NULL) {
        strncpy(out, lineBuf, outSz - 1);
        out[outSz - 1] = '\0';
        return 0;
    }

    prefixLen = (size_t)(pct - lineBuf);
    if (prefixLen + strlen(timeBuf) >= outSz) {
        return -1;
    }

    memcpy(out, lineBuf, prefixLen);
    out[prefixLen] = '\0';
    strncat(out, timeBuf, outSz - strlen(out) - 1);
    strncat(out, pct + 2, outSz - strlen(out) - 1);
    return 0;
}

/** Count and answer a failed login. Returns -1 when the session must end. */
static int failLogin(int connfd) {
    gSession.authFailCount++;
    sleep(AUTH_FAIL_DELAY_S);        // slow down password guessing
    if (gSession.authFailCount >= AUTH_MAX_FAILS) {
        sendReply(connfd, 530, "Failed to log-in");
        logClient(gSession.clientUser, "LOG_FAIL");
        return -1;
    }
    sendReply(connfd, 430, "Invalid username or password");
    return 0;
}

/** Process a command received before login. */
int handleAuthCmd(int connfd, char *cmd, char *arg1) {
    char msg[BUF_SIZE];

    if (strcmp(cmd, "USER") == 0) {
        if (tlsMissing(connfd)) {
            sendReply(connfd, 530, "TLS is required, send AUTH TLS first.");
            return 0;
        }
        // Never reveal here whether the user exists, and never reset
        // authFailCount: it limits the guesses of the whole connection.
        snprintf(gSession.clientUser, sizeof(gSession.clientUser), "%s", arg1 != NULL ? arg1 : "");
        if (gSession.clientUser[0] == '\0') {
            return failLogin(connfd);
        }
        snprintf(msg, sizeof(msg), "Password is required for %s.", gSession.clientUser);
        sendReply(connfd, 331, msg);
        return 0;
    }

    if (strcmp(cmd, "PASS") == 0) {
        if (gSession.clientUser[0] == '\0') {
            sendReply(connfd, 503, "Send USER first.");
            return 0;
        }
        if (arg1 == NULL) {
            arg1 = "";
        }

        if (userMatch(gSession.clientUser, arg1) == 1) {
            const char *root = getenv("MYFTP_ROOT");

            if ((root != NULL && chdir(root) < 0) || enterSandbox() < 0 ||
                initSessionRoot() < 0) {
                sendReply(connfd, 530, "Failed to log-in");
                logClient(gSession.clientUser, "LOG_FAIL");
                return -1;
            }
            // The session link goes straight to the socket: logging it would leak the token.
            const char *web = getenv("MYFTP_WEB_URL");
            const char *token = sandboxToken();
            if (web != NULL && web[0] != '\0' && token != NULL) {
                snprintf(msg, sizeof(msg), "230-Watch your files live: %s/s/%s\r\n", web, token);
                netWriteFull(connfd, msg, strlen(msg));
            }
            snprintf(msg, sizeof(msg), "User %s logged in.", gSession.clientUser);
            sendReply(connfd, 230, msg);
            logClient(gSession.clientUser, "LOG_IN");
            gSession.loggedIn = 1;
            gSession.sessionStart = time(NULL);
            return 1;
        }

        return failLogin(connfd);
    }

    if (strcmp(cmd, "FEAT") == 0) {
        execFeat(connfd);
        return 0;
    }

    if (strcmp(cmd, "AUTH") == 0) {
        return execAuth(connfd, trimArg(arg1));
    }

    if (strcmp(cmd, "PBSZ") == 0) {
        execPbsz(connfd, trimArg(arg1));
        return 0;
    }

    if (strcmp(cmd, "PROT") == 0) {
        execProt(connfd, trimArg(arg1));
        return 0;
    }

    if (strcmp(cmd, "QUIT") == 0) {
        sendReply(connfd, 221, "Goodbye.");
        return -1;
    }

    // Not 502: a browser sent here by another site must not get through its headers.
    sendReply(connfd, 530, "Failed to log-in");
    return -1;
}
