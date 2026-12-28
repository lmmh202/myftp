// NLST and LIST

#include "session.h"

/** Compare two filenames for an ascending sort. */
int cmp_str(const void *a, const void *b) {
    return strcmp(*(const char **)a, *(const char **)b);
}

// Listing bytes waiting to be sent, so that each line is not its own packet.
static struct {
    char buf[LIST_OUT_SIZE];
    size_t len;
} s_out;

/** Send the buffered listing bytes on the data connection. */
static int list_flush(void) {
    size_t len = s_out.len;

    s_out.len = 0;
    return len == 0 ? 0 : net_write_full(g_session.data_connfd, s_out.buf, len);
}

/** Queue one listing line, ending it with CRLF and masking control bytes in it. */
static int list_line(const char *line) {
    size_t len = strlen(line);

    if (s_out.len + len + 3 > sizeof(s_out.buf) && list_flush() < 0) {
        return -1;
    }
    memcpy(s_out.buf + s_out.len, line, len + 1);
    mask_control(s_out.buf + s_out.len);
    memcpy(s_out.buf + s_out.len + len, "\r\n", 2);
    s_out.len += len + 2;
    return 0;
}

/** Return the ls-style letter for a file type. */
static char type_char(mode_t mode) {
    if (S_ISDIR(mode)) {
        return 'd';
    }
    if (S_ISLNK(mode)) {
        return 'l';
    }
    if (S_ISFIFO(mode)) {
        return 'p';
    }
    if (S_ISSOCK(mode)) {
        return 's';
    }
    if (S_ISCHR(mode)) {
        return 'c';
    }
    return S_ISBLK(mode) ? 'b' : '-';
}

/** Convert a file mode to an ls-style permission string. */
void get_perm_str(const struct stat *st, char *perm_buf) {
    perm_buf[0] = type_char(st->st_mode);
    perm_buf[1] = (st->st_mode & S_IRUSR) ? 'r' : '-';
    perm_buf[2] = (st->st_mode & S_IWUSR) ? 'w' : '-';
    perm_buf[3] = (st->st_mode & S_IXUSR) ? 'x' : '-';
    perm_buf[4] = (st->st_mode & S_IRGRP) ? 'r' : '-';
    perm_buf[5] = (st->st_mode & S_IWGRP) ? 'w' : '-';
    perm_buf[6] = (st->st_mode & S_IXGRP) ? 'x' : '-';
    perm_buf[7] = (st->st_mode & S_IROTH) ? 'r' : '-';
    perm_buf[8] = (st->st_mode & S_IWOTH) ? 'w' : '-';
    perm_buf[9] = (st->st_mode & S_IXOTH) ? 'x' : '-';
    perm_buf[10] = '\0';
}

/** Resolve the owner and group names for a long listing. */
void fill_owner_group_names(const struct stat *st, char *user_buf, size_t user_buf_sz,
                            char *grp_buf, size_t grp_buf_sz) {
    struct passwd *pw;
    struct group *gr;

    pw = getpwuid(st->st_uid);
    if (pw != NULL) {
        strncpy(user_buf, pw->pw_name, user_buf_sz - 1);
        user_buf[user_buf_sz - 1] = '\0';
    } else {
        int_to_str((long long)st->st_uid, user_buf);
    }

    gr = getgrgid(st->st_gid);
    if (gr != NULL) {
        strncpy(grp_buf, gr->gr_name, grp_buf_sz - 1);
        grp_buf[grp_buf_sz - 1] = '\0';
    } else {
        int_to_str((long long)st->st_gid, grp_buf);
    }
}

/** Format a modification time as ls does: the year replaces the time in old or future dates. */
static void format_list_time(time_t mtime, char *buf, size_t buf_sz) {
    time_t now = time(NULL);
    struct tm *tm_info = localtime(&mtime);
    int recent = mtime <= now && now - mtime < LIST_RECENT_S;

    if (tm_info == NULL || strftime(buf, buf_sz, recent ? "%b %e %H:%M" : "%b %e  %Y", tm_info) == 0) {
        snprintf(buf, buf_sz, "Jan  1  1970");
    }
}

/** Format one entry as an ls -l line, without the line ending. */
void format_long_list_line(const struct stat *st, const char *name, char *buf, size_t buf_sz) {
    static char user_buf[256];
    static char grp_buf[256];
    static uid_t uid;
    static gid_t gid;
    static int cached = 0;
    char perm_buf[11];
    char time_buf[32];

    // Name lookups are slow and most entries share one owner, so keep the last answer.
    if (!cached || st->st_uid != uid || st->st_gid != gid) {
        fill_owner_group_names(st, user_buf, sizeof(user_buf), grp_buf, sizeof(grp_buf));
        uid = st->st_uid;
        gid = st->st_gid;
        cached = 1;
    }
    get_perm_str(st, perm_buf);
    format_list_time(st->st_mtime, time_buf, sizeof(time_buf));
    snprintf(buf, buf_sz, "%s %llu %s %s %lld %s %s", perm_buf, (unsigned long long)st->st_nlink,
             user_buf, grp_buf, (long long)st->st_size, time_buf, name);
}

/**
 * Read up to LIST_SORT_MAX more names. Returns the number read (0 at the end
 * of the directory) or -1, in which case no name is left allocated.
 */
static int read_names(DIR *dp, int show_hidden, char **names) {
    struct dirent *de;
    int count = 0;

    while (count < LIST_SORT_MAX) {
        errno = 0;
        if ((de = readdir(dp)) == NULL) {
            if (errno == 0) {
                return count;
            }
            break;
        }
        if (!show_hidden && de->d_name[0] == '.') {
            continue;
        }
        if ((names[count] = strdup(de->d_name)) == NULL) {
            break;
        }
        count++;
    }
    if (count == LIST_SORT_MAX) {
        return count;
    }
    while (count > 0) {
        free(names[--count]);
    }
    return -1;
}

/** Send one entry of the directory at the resolved path dir; one deleted since it was read is skipped. */
static int send_entry(DIR *dp, const char *dir, const char *name, int long_fmt) {
    char buf[LIST_LINE_SIZE];
    struct stat st;

    if (!long_fmt) {
        return list_line(name);      // RFC 959 NLST: one bare name per line
    }
    if (stat_entry(dirfd(dp), dir, name, &st) < 0) {
        return errno == ENOENT ? 0 : -1;
    }
    format_long_list_line(&st, name, buf, sizeof(buf));
    return list_line(buf);
}

/**
 * Send a directory over the data connection. Up to LIST_SORT_MAX entries come
 * out sorted; a larger directory is sent complete, in sorted runs of that size,
 * so memory stays bounded.
 */
static int send_directory(DIR *dp, const char *dir, int show_hidden, int long_fmt) {
    char **names = malloc(LIST_SORT_MAX * sizeof(*names));
    int count;
    int i;
    int rc = 0;

    if (names == NULL) {
        return -1;
    }
    while (rc == 0 && (count = read_names(dp, show_hidden, names)) != 0) {
        if (count < 0) {
            rc = -1;
            break;
        }
        qsort(names, (size_t)count, sizeof(char *), cmp_str);
        for (i = 0; i < count; i++) {
            if (rc == 0) {
                rc = send_entry(dp, dir, names[i], long_fmt);
            }
            free(names[i]);
        }
    }
    free(names);
    return rc == 0 ? list_flush() : -1;
}

/**
 * Split "-al path" into flags and path. Only a first word made of 'a' and 'l'
 * is a flag, whatever exists on disk; a file named "-al" is reached as "./-al".
 */
static char *parse_list_arg(char *arg, int *hidden, int *long_fmt) {
    size_t n;
    char *p;

    if (arg == NULL || arg[0] != '-') {
        return arg;
    }
    n = 1 + strspn(arg + 1, "al");
    if (n == 1 || (arg[n] != ' ' && arg[n] != '\0')) {
        return arg;
    }
    for (p = arg + 1; p < arg + n; p++) {
        *hidden |= *p == 'a';
        *long_fmt |= *p == 'l';
    }
    return arg[n] == ' ' ? arg + n + 1 : NULL;
}

/** Send an NLST or LIST listing over the data channel. */
int exec_dir_list_xfer(int connfd, char *arg, int is_list) {
    int show_hidden = is_list;
    int long_fmt = is_list;
    const char *name;
    char real[PATH_LEN];
    char buf[LIST_LINE_SIZE];
    struct stat st;
    DIR *dp = NULL;
    int fd;
    int rc;

    if (!data_channel_ready()) {
        return send_reply(connfd, 425, "Use PORT or PASV first.");
    }

    name = parse_list_arg(arg, &show_hidden, &long_fmt);
    if (name == NULL || name[0] == '\0') {
        name = ".";
    }
    // Opened before 150, so an unreadable directory fails without a data connection.
    if (resolve_path(name, PATH_FOLLOW, real, sizeof(real)) < 0 || stat_resolved(real, &st) < 0) {
        return send_550_no_such_path(connfd, name);
    }
    if (S_ISDIR(st.st_mode)) {
        fd = open_dir_resolved(real);
        if (fd < 0 || (dp = fdopendir(fd)) == NULL) {
            if (fd >= 0) {
                close(fd);
            }
            return send_550_no_such_path(connfd, name);
        }
    }

    if (send_reply(connfd, 150, "Opening data connection for directory list.") < 0 ||
        attach_data_conn() < 0) {
        if (dp != NULL) {
            closedir(dp);
        }
        return send_reply(connfd, 425, "Cannot open data connection.");
    }

    s_out.len = 0;
    if (dp != NULL) {
        rc = send_directory(dp, real, show_hidden, long_fmt);
        closedir(dp);
    } else {
        if (long_fmt) {
            format_long_list_line(&st, name, buf, sizeof(buf));
        }
        rc = list_line(long_fmt ? buf : name) < 0 ? -1 : list_flush();
    }

    if (rc == 0) {
        rc = finish_data_conn();
    } else {
        close_data_conn();
    }
    return send_reply(connfd, rc < 0 ? 550 : 226,
                      rc < 0 ? "Failed transmission." : "Complete transmission.");
}
