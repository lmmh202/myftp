// login, IP access control and welcome message

#include "session.h"

/** Compare one IP octet with a pattern octet that may be a wildcard. */
int ipOctetMatch(const char *patternOct, const char *clientOct) {
    if (patternOct[0] == '*' && patternOct[1] == '\0') {  // wildcard octet
        return 1;
    }
    return (strcmp(patternOct, clientOct) == 0);
}

/** Match a client IP against a dotted pattern with per-octet wildcards. */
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

/** Return whether a client IP is allowed by access.txt. */
int checkClientAccess(const char *clientIp) {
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

        if (ipPatternMatch(lineBuf, clientIp)) {
            fclose(fp);
            return 1;
        }
    }

    fclose(fp);
    return 0;
}

/** Look up user in ./passwd (name:password:...); returns 1 and copies password. */
static int lookupUser(const char *user, char *passOut, size_t passSz) {
    FILE *fp;
    char line[512];
    int found;

    fp = fopen("passwd", "r");
    if (fp == NULL) {
        return 0;
    }

    found = 0;
    while (!found && fgets(line, sizeof(line), fp) != NULL) {
        char *nameEnd = strchr(line, ':');
        char *pass;
        char *passEnd;

        if (nameEnd == NULL) {
            continue;
        }
        *nameEnd = '\0';
        if (strcmp(line, user) != 0) {
            continue;
        }
        pass = nameEnd + 1;
        passEnd = pass + strcspn(pass, ":\r\n");
        *passEnd = '\0';
        snprintf(passOut, passSz, "%s", pass);
        found = 1;
    }

    fclose(fp);
    return found;
}

/** Return whether a username appears in the passwd file. */
int userExists(const char *user) {
    char pass[256];

    return lookupUser(user, pass, sizeof(pass));
}

/** Return whether a username and password match the passwd file. */
int userMatch(const char *user, const char *passwd) {
    char pass[256];

    return lookupUser(user, pass, sizeof(pass)) && strcmp(pass, passwd) == 0;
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

/** Process a command received before login. */
int handleAuthCmd(int connfd, char *cmd, char *arg1) {
    char msg[BUF_SIZE];
    static char pendingUser[USER_NAME_LEN]; // USER name until matching PASS

    if (strcmp(cmd, "USER") == 0) {
        if (arg1 == NULL || strlen(arg1) == 0) {
            gSession.authFailCount++;
            sleep(AUTH_FAIL_DELAY_S);  // slow down password guessing
            if (gSession.authFailCount >= 3) {
                sendReply(connfd, 530, "Failed to log-in");
                logClient(gSession.clientUser, "LOG_FAIL");
                return -1;
            }
            sendReply(connfd, 430, "Invalid username or password");
        } else {
            strncpy(pendingUser, arg1, USER_NAME_LEN - 1);
            pendingUser[USER_NAME_LEN - 1] = '\0';
            strncpy(gSession.clientUser, pendingUser, USER_NAME_LEN - 1);
            gSession.clientUser[USER_NAME_LEN - 1] = '\0';

            if (userExists(pendingUser)) {
                gSession.authFailCount = 0;
                snprintf(msg, sizeof(msg), "Password is required for %s.",
                         pendingUser);
                sendReply(connfd, 331, msg);
            } else {
                gSession.authFailCount++;
                sleep(AUTH_FAIL_DELAY_S);  // slow down password guessing
                if (gSession.authFailCount >= 3) {
                    sendReply(connfd, 530, "Failed to log-in");
                    logClient(gSession.clientUser, "LOG_FAIL");
                    return -1;
                }
                sendReply(connfd, 430, "Invalid username or password");
            }
        }
        return 0;
    }

    if (strcmp(cmd, "PASS") == 0) {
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
                writeFull(connfd, msg, strlen(msg));
            }
            snprintf(msg, sizeof(msg), "User %s logged in.", gSession.clientUser);
            sendReply(connfd, 230, msg);
            logClient(gSession.clientUser, "LOG_IN");
            gSession.loggedIn = 1;
            gSession.sessionStart = time(NULL);
            return 1;
        }

        gSession.authFailCount++;
        sleep(AUTH_FAIL_DELAY_S);  // slow down password guessing
        if (gSession.authFailCount >= 3) {
            sendReply(connfd, 530, "Failed to log-in");
            logClient(gSession.clientUser, "LOG_FAIL");
            return -1;
        }
        sendReply(connfd, 430, "Invalid username or password");
        return 0;
    }

    if (strcmp(cmd, "QUIT") == 0) {
        sendReply(connfd, 221, "Goodbye.");
        return -1;
    }

    sendReply(connfd, 530, "Failed to log-in");
    return -1;
}
