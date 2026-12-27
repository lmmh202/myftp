// Checks the address helpers in addr.c with addresses that no test client can
// come from. Run by AddressTests.

#include "addr.h"

#include <stdio.h>
#include <string.h>

static int sFailed;

/** Report a check that did not hold. */
static void check(int ok, const char *what) {
    if (!ok) {
        printf("failed: %s\n", what);
        sFailed = 1;
    }
}

/** Parse an address that must be valid. */
static struct sockaddr_storage addr(const char *text) {
    struct sockaddr_storage a;

    check(parseAddr(text, &a) == 0, text);
    return a;
}

/** Check whether two addresses share a prefix, in both directions. */
static void prefix(const char *a, const char *b, unsigned int bits, int want) {
    struct sockaddr_storage x = addr(a);
    struct sockaddr_storage y = addr(b);
    char what[160];

    snprintf(what, sizeof(what), "%s and %s in /%u: want %d", a, b, bits, want);
    check(samePrefix(&x, &y, bits) == want && samePrefix(&y, &x, bits) == want, what);
}

/** Check prefixes that end inside, at and beyond byte boundaries. */
static void checkPrefixes(void) {
    prefix("10.1.2.3", "10.1.2.3", 32, 1);
    prefix("10.1.2.3", "10.1.2.2", 32, 0);
    prefix("10.1.2.3", "10.1.2.2", 31, 1);
    prefix("10.1.2.3", "10.1.3.3", 24, 0);
    prefix("10.1.2.3", "10.1.3.3", 23, 1);
    prefix("0.0.0.0", "255.255.255.255", 0, 1);
    prefix("0.0.0.0", "128.0.0.0", 1, 0);
    prefix("10.1.2.3", "10.1.2.3", 33, 0);
    prefix("2001:db8:1:2::1", "2001:db8:1:2:ffff::9", 64, 1);
    prefix("2001:db8:1:2::1", "2001:db8:1:3::1", 64, 0);
    prefix("2001:db8:1:2::1", "2001:db8:1:3::1", 63, 1);
    prefix("2001:db8:1:2::1", "2001:db8:1:ffff::1", 48, 1);
    prefix("2001:db8:1:2::1", "2001:db8:2:2::1", 48, 0);
    prefix("::1", "::1", 128, 1);
    prefix("::1", "::2", 128, 0);
    prefix("::1", "::1", 129, 0);
    // Families never match each other, not even with an empty prefix.
    prefix("0.0.0.0", "::", 0, 0);
    prefix("127.0.0.1", "::ffff:127.0.0.1", 0, 0);
}

/** Check comparison of hosts, where a link-local address depends on its link. */
static void checkHosts(void) {
    struct sockaddr_storage a = addr("fe80::1");
    struct sockaddr_storage b = addr("fe80::1");
    struct sockaddr_storage c = addr("2001:db8::1");
    struct sockaddr_storage d = addr("2001:db8::1");

    setAddrPort(&a, 1024);
    setAddrPort(&b, 65535);
    ((struct sockaddr_in6 *)&a)->sin6_scope_id = 1;
    check(sameHost(&a, &b), "unknown scope matches");
    ((struct sockaddr_in6 *)&b)->sin6_scope_id = 1;
    check(sameHost(&a, &b), "same scope matches, whatever the port");
    ((struct sockaddr_in6 *)&b)->sin6_scope_id = 2;
    check(!sameHost(&a, &b), "other link is another host");
    ((struct sockaddr_in6 *)&c)->sin6_scope_id = 1;
    ((struct sockaddr_in6 *)&d)->sin6_scope_id = 2;
    check(sameHost(&c, &d), "scope of a global address does not count");
    check(!sameHost(&a, &c), "other address");
}

/** Check parsing, printing and ports. */
static void checkText(void) {
    static const char *const bad[] = { "", "1.2.3", "1.2.3.4.5", "256.1.1.1", ":::", "1:2", "*.*.*.*", "host" };
    struct sockaddr_storage a = addr("2001:DB8:0:0::1");
    struct sockaddr_storage b = addr("192.0.2.7");
    char text[INET6_ADDRSTRLEN];
    size_t i;

    addrToStr(&a, text, sizeof(text));
    check(strcmp(text, "2001:db8::1") == 0, "IPv6 text");
    addrToStr(&b, text, sizeof(text));
    check(strcmp(text, "192.0.2.7") == 0, "IPv4 text");
    check(addrPort(&a) == 0 && addrPort(&b) == 0, "parsed port is 0");
    setAddrPort(&a, 65535);
    setAddrPort(&b, 258);
    check(addrPort(&a) == 65535 && addrPort(&b) == 258, "port");
    for (i = 0; i < sizeof(bad) / sizeof(bad[0]); i++) {
        check(parseAddr(bad[i], &a) < 0, bad[i]);
    }
}

int main(void) {
    checkPrefixes();
    checkHosts();
    checkText();
    return sFailed;
}
