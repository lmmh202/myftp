// Checks how accounts.c counts uses per network, for networks that no test
// client can come from. Run by AccountTests, linked with the rest of srv.

#include "../src/server/accounts.c"

static int s_failed;

/** Report a failed check. */
static void check(int ok, const char *what) {
    if (!ok) {
        printf("failed: %s\n", what);
        s_failed = 1;
    }
}

/** Return an address made from a format with one %x. */
static struct sockaddr_storage address(const char *format, int n) {
    struct sockaddr_storage addr = { 0 };
    char text[INET6_ADDRSTRLEN];

    snprintf(text, sizeof(text), format, n);
    check(parse_addr(text, &addr) == 0, text);
    return addr;
}

/** Count n uses of one address. */
static void use(const char *text, int kind, int n) {
    struct sockaddr_storage addr = address(text, 0);

    while (n-- > 0) {
        count_use(&addr, kind, 1);
    }
}

/** Return whether an address is over a limit of 3. */
static int over(const char *text, int kind) {
    struct sockaddr_storage addr = address(text, 0);

    return over_limit(&addr, kind, 3);
}

int main(void) {
    struct sockaddr_storage addr;
    int i;

    use("10.0.0.1", USE_SIGNUP, 2);
    check(!over("10.0.0.1", USE_SIGNUP), "2 of 3");
    use("10.0.0.1", USE_SIGNUP, 1);
    check(over("10.0.0.1", USE_SIGNUP), "3 of 3");
    check(!over("10.0.0.2", USE_SIGNUP), "another IPv4 address");
    check(!over("10.0.0.1", USE_ATTEMPT), "another kind");

    addr = address("10.0.0.1", 0);
    count_use(&addr, USE_SIGNUP, -1);
    check(!over("10.0.0.1", USE_SIGNUP), "a use taken back");
    count_use(&addr, USE_ATTEMPT, -1);
    use("10.0.0.1", USE_ATTEMPT, 3);
    check(over("10.0.0.1", USE_ATTEMPT), "nothing is saved up below zero");

    // The window starts with the first use and ends all of them together.
    use("10.0.0.3", USE_ATTEMPT, 3);
    for (i = 0; i < NETWORKS_MAX; i++) {
        s_networks[i].uses[USE_ATTEMPT].since -= ATTEMPT_WINDOW_MS;
    }
    check(!over("10.0.0.3", USE_ATTEMPT), "the window is over");
    use("10.0.0.3", USE_ATTEMPT, 1);
    check(!over("10.0.0.3", USE_ATTEMPT), "a new window starts at 1");

    // An IPv6 /64 is one network, and a /48 gets four times the limit.
    use("2001:db8:1:1::1", USE_SIGNUP, 3);
    check(over("2001:db8:1:1:ffff::1", USE_SIGNUP), "the same /64");
    check(!over("2001:db8:1:2::1", USE_SIGNUP), "another /64");
    for (i = 2; i < 11; i++) {
        addr = address("2001:db8:1:%x::1", i);
        count_use(&addr, USE_SIGNUP, 1);
    }
    check(over("2001:db8:1:ffff::1", USE_SIGNUP), "12 in the same /48");
    check(!over("2001:db8:2:1::1", USE_SIGNUP), "another /48");

    // A full table forgets the network seen longest ago, not the latest.
    memset(s_networks, 0, sizeof(s_networks));
    for (i = 0; i < NETWORKS_MAX; i++) {
        addr = address("2001:db8:%x::1", i);
        count_use(&addr, USE_SIGNUP, 3);
        s_networks[i].last = i + 1;
    }
    use("10.0.0.9", USE_SIGNUP, 3);
    check(over("10.0.0.9", USE_SIGNUP), "a new network in a full table");
    check(!over("2001:db8::1", USE_SIGNUP), "the oldest is forgotten");
    check(over("2001:db8:1::1", USE_SIGNUP), "the second oldest stays");

    // What a session inherits is empty.
    memcpy(s_online[3].name, "someone", 8);
    enter_channel(-1);
    for (i = 0; i < (int)sizeof(s_networks); i++) {
        check(((char *)s_networks)[i] == 0, "networks are wiped");
    }
    check(s_online[3].name[0] == '\0', "names are wiped");
    return s_failed;
}
