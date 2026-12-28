// working directory and file operations

#include "session.h"

/**
 * Quote a path for a 257 reply, doubling any double quote inside it (RFC 959).
 * Returns -1 if it does not fit.
 */
static int quote_path(const char *path, char *out, size_t out_sz) {
    size_t n = 0;

    out[n++] = '"';
    for (; *path != '\0'; path++) {
        if (n + 4 > out_sz) {
            return -1;
        }
        if (*path == '"') {
            out[n++] = '"';
        }
        out[n++] = *path;
    }
    out[n++] = '"';
    out[n] = '\0';
    return 0;
}

/** Report the working directory, relative to the root, with a 257 reply. */
int exec_pwd(int connfd) {
    char cwd_buf[PATH_LEN];
    char quoted[MAX_REPLY_TEXT - 32];
    char msg[BUF_SIZE];

    if (virtual_cwd(cwd_buf, sizeof(cwd_buf)) < 0 || quote_path(cwd_buf, quoted, sizeof(quoted)) < 0) {
        return send_550_not_found(connfd, ".");
    }

    snprintf(msg, sizeof(msg), "%s is current directory", quoted);
    return send_reply(connfd, 257, msg);
}

/** Change the working directory. */
int exec_cwd(int connfd, char *path) {
    char real[PATH_LEN];

    if (path == NULL || strlen(path) == 0) {
        return send_550_not_found(connfd, "");
    }

    if (resolve_path(path, PATH_FOLLOW, real, sizeof(real)) < 0 || chdir_resolved(real) < 0) {
        return send_550_not_found(connfd, path);
    }

    return send_reply(connfd, 250, "CWD command succeeds.");
}

/** Move to the parent directory, staying at the root when already there. */
int exec_cdup(int connfd) {
    char real[PATH_LEN];

    if (resolve_path("..", PATH_FOLLOW, real, sizeof(real)) < 0 || chdir_resolved(real) < 0) {
        return send_550_not_found(connfd, "..");
    }

    return send_reply(connfd, 250, "CWD command performed successfully.");
}

/** Create a directory and report its path from the root with a 257 reply. */
int exec_mkd(int connfd, char *dir_name) {
    char msg[BUF_SIZE];
    char quoted[MAX_REPLY_TEXT - 32];
    char real[PATH_LEN];

    if (dir_name == NULL || strlen(dir_name) == 0) {
        snprintf(msg, sizeof(msg), ": can't create directory.");
        return send_reply(connfd, 550, msg);
    }

    if (!sandbox_can_create()) {
        return send_reply(connfd, 552, "Exceeded storage allocation.");
    }

    if (resolve_path(dir_name, PATH_ENTRY, real, sizeof(real)) < 0 ||
        quote_path(real + strlen(g_session.root), quoted, sizeof(quoted)) < 0 ||
        mkdir_resolved(real, 0755) < 0) {
        snprintf(msg, sizeof(msg), "%s: can't create directory.", dir_name);
        return send_reply(connfd, 550, msg);
    }

    snprintf(msg, sizeof(msg), "%s created.", quoted);
    return send_reply(connfd, 257, msg);
}

/** Delete a file, or a symbolic link itself rather than its target. */
int exec_dele(int connfd, char *file_name) {
    char real[PATH_LEN];

    if (file_name == NULL || strlen(file_name) == 0) {
        return send_550_not_found(connfd, "");
    }

    if (resolve_path(file_name, PATH_ENTRY, real, sizeof(real)) < 0 || unlink_resolved(real, 0) < 0) {
        return send_550_not_found(connfd, file_name);
    }

    return send_reply(connfd, 250, "DELE command performed successfully.");
}

/** Remove a directory. */
int exec_rmd(int connfd, char *dir_name) {
    char msg[BUF_SIZE];
    char real[PATH_LEN];

    if (dir_name == NULL || strlen(dir_name) == 0) {
        snprintf(msg, sizeof(msg), ": can't remove directory");
        return send_reply(connfd, 550, msg);
    }

    if (resolve_path(dir_name, PATH_ENTRY, real, sizeof(real)) < 0 ||
        unlink_resolved(real, AT_REMOVEDIR) < 0) {
        snprintf(msg, sizeof(msg), "%s: can't remove directory", dir_name);
        return send_reply(connfd, 550, msg);
    }

    return send_reply(connfd, 250, "RMD command performed successfully.");
}

/** Store the source path of a rename. */
int exec_rnfr(int connfd, char *name) {
    struct stat st;

    g_session.waiting_rnto = 0;
    if (name == NULL || strlen(name) == 0) {
        return send_550_not_found(connfd, "");
    }

    if (resolve_path(name, PATH_ENTRY, g_session.rnfr_buf, sizeof(g_session.rnfr_buf)) < 0 ||
        stat_resolved(g_session.rnfr_buf, &st) < 0) {
        return send_550_not_found(connfd, name);
    }

    g_session.waiting_rnto = 1;

    return send_reply(connfd, 350, "File exists, ready to rename.");
}

/** Rename the path stored by RNFR to a new name. */
int exec_rnto(int connfd, char *new_name) {
    char msg[BUF_SIZE];
    char real[PATH_LEN];
    struct stat st;
    int waiting = g_session.waiting_rnto;

    g_session.waiting_rnto = 0;
    if (!waiting || new_name == NULL || strlen(new_name) == 0) {
        snprintf(msg, sizeof(msg), "%s: can't be renamed.", new_name != NULL ? new_name : "");
        return send_reply(connfd, 550, msg);
    }

    if (resolve_path(new_name, PATH_ENTRY, real, sizeof(real)) < 0 ||
        stat_resolved(real, &st) == 0 || rename_resolved(g_session.rnfr_buf, real) < 0) {
        snprintf(msg, sizeof(msg), "%s: can't be renamed.", new_name);
        return send_reply(connfd, 550, msg);
    }

    memset(g_session.rnfr_buf, 0, sizeof(g_session.rnfr_buf));

    return send_reply(connfd, 250, "RNTO command succeeds.");
}
