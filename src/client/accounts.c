// the start menu (cli -m), registration and the list of who is online

#include "control.h"

#define NAME_MIN 3                   // the server's rules, checked here to save a connection
#define NAME_LEN_MAX 20
#define PASSWORD_MIN 8

/** Read a new account's name into l. Returns 1, 0 for a name to ask for again, or -1. */
static int ask_new_name(struct login *l) {
    size_t len;
    int rc;

    write_str("New name (3-20 of a-z, 0-9, _ and -): ");
    if ((rc = read_input(&l->name, &l->name_cap)) <= 0) {
        return rc;
    }
    len = strlen(l->name);
    if (len < NAME_MIN || len > NAME_LEN_MAX ||
        strspn(l->name, "abcdefghijklmnopqrstuvwxyz0123456789_-") != len) {
        write_error("That name cannot be used.\n");
        return 0;
    }
    return 1;
}

/** Read a new password twice into l. Returns 1, 0 to ask again, or -1. */
static int ask_new_password(struct login *l) {
    char *repeat = NULL;
    size_t cap = 0;
    int rc = read_password("New password (8 or more characters): ", &l->pass, &l->pass_cap);

    if (rc <= 0) {
        return rc;
    }
    if (strlen(l->pass) < PASSWORD_MIN) {
        write_error("That password is too short.\n");
        return 0;
    }
    rc = read_password("Repeat password: ", &repeat, &cap);
    if (rc == 1 && strcmp(l->pass, repeat) != 0) {
        write_error("The passwords are not the same.\n");
        rc = 0;
    }
    free(repeat);
    return rc;
}

/**
 * Before connecting, because the server gives only a minute to log in: ask how
 * to log in, and for the name and password. Returns 0, or -1 at the end of input.
 */
int ask_login(struct login *l, int has_demo) {
    char *line = NULL;
    size_t cap = 0;
    int rc = 1;

    l->choice = 0;
    while (l->choice == 0 && rc >= 0) {
        write_str(has_demo ? "\n1) Log in   2) Sign up   3) Try the demo\nChoose: "
                           : "\n1) Log in   2) Sign up\nChoose: ");
        if ((rc = read_input(&line, &cap)) == 1) {
            if (strlen(line) == 1 && line[0] >= '1' && line[0] <= (has_demo ? '3' : '2')) {
                l->choice = line[0];
            } else {
                write_error(has_demo ? "Type 1, 2 or 3.\n" : "Type 1 or 2.\n");
            }
        }
    }
    free(line);
    if (rc < 0 || l->choice == CHOICE_DEMO) {
        return rc < 0 ? -1 : 0;
    }

    if (l->choice == CHOICE_SIGN_UP) {
        write_str("Your name and online time are visible to other users. A lost password cannot be recovered.\n");
        do {
            rc = ask_new_name(l);
        } while (rc == 0);
        while (rc >= 0 && (rc = ask_new_password(l)) != 1) {
        }
        return rc < 0 ? -1 : 0;
    }
    do {
        write_str("Name : ");
        rc = read_input(&l->name, &l->name_cap);
    } while (rc == 0 || (rc == 1 && l->name[0] == '\0'));
    while (rc >= 0 && (rc = read_password("Password: ", &l->pass, &l->pass_cap)) != 1) {
    }
    return rc < 0 ? -1 : 0;
}

/** Make an account, which also logs in. Returns 0, or -1 if it was refused. */
int ftp_register(const char *name, const char *pass) {
    char line[FTP_LINE_CAP];

    if (format_ftp_line(line, sizeof(line), "USER", name) < 0 || send_ftp_line(line) != 331 ||
        format_ftp_line(line, sizeof(line), "SITE REGISTER", pass) < 0) {
        return -1;
    }
    write_str("SITE REGISTER ********\n");
    if (net_write_full(g_sockfd, line, strlen(line)) < 0) {
        return -1;
    }
    return read_reply_code() == 230 ? 0 : -1;
}

/** Format a number of seconds as its largest unit, such as 5s, 12m, 3h or 2d. */
static void format_age(long long s, char *out, size_t cap) {
    if (s < 60) {
        snprintf(out, cap, "%llds", s);
    } else if (s < 60 * 60) {
        snprintf(out, cap, "%lldm", s / 60);
    } else if (s < 24 * 60 * 60) {
        snprintf(out, cap, "%lldh", s / (60 * 60));
    } else {
        snprintf(out, cap, "%lldd", s / (24 * 60 * 60));
    }
}

/** Print one "name seconds" line of the list, or the line as it is if it has another form. */
static void print_online(char *line, int is_first) {
    char *name = line + strspn(line, " ");
    char *age = strrchr(name, ' ');
    char text[32];

    if (age != NULL && age[1] >= '0' && age[1] <= '9') {
        format_age(atoll(age + 1), text, sizeof(text));
        *age = '\0';
        age = text;
    } else {
        age = NULL;
    }
    write_str(is_first ? "" : ", ");
    write_str(name);
    if (age != NULL) {
        write_str(" ");
        write_str(age);
    }
}

/** Ask with SITE WHO who is logged in, and print it on one line. Returns 0 or 1. */
int show_online(void) {
    char line[BUF_SIZE];
    char head[64];
    int count = 0;
    int is_first = 1;

    if (start_ftp_line("SITE WHO\r\n") < 0 || read_line(g_sockfd, line, sizeof(line)) < 0) {
        write_error("Error: socket I/O failed\n");
        return 1;
    }
    if (sscanf(line, "200-%d online", &count) != 1) {
        // Another server, or a refusal: show whatever it says.
        if (read_reply_rest(g_sockfd, line, sizeof(line)) < 0) {
            write_error("Error: socket I/O failed\n");
            return 1;
        }
        print_reply_line(line);
        return 1;
    }
    snprintf(head, sizeof(head), "Online now (%d): ", count);
    write_str(head);
    while (1) {
        if (read_line(g_sockfd, line, sizeof(line)) < 0) {
            write_error("\nError: socket I/O failed\n");
            return 1;
        }
        if (strncmp(line, "200 ", 4) == 0) {
            write_str("\n");
            return 0;
        }
        print_online(line, is_first);
        is_first = 0;
    }
}
