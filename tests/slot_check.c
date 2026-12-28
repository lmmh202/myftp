// Checks how reserve_slot in main.c shares the slots between networks that no
// test client can come from. Run by LimitTests, linked with the rest of srv.

#define main srv_main
#include "main.c"
#undef main

static int s_failed;

/** Fill the first n slots with sessions from addresses made from a format with one %x. */
static void fill(const char *format, int first, int n) {
    char text[INET6_ADDRSTRLEN];
    int i;

    for (i = first; i < first + n; i++) {
        snprintf(text, sizeof(text), format, i);
        if (parse_addr(text, &s_children[i].peer) < 0) {
            printf("bad address %s\n", text);
            s_failed = 1;
        }
        s_children[i].pid = 1;
    }
}

/** End every session. */
static void clear(void) {
    memset(s_children, 0, sizeof(s_children));
}

/** Check whether a client gets in: want is part of the refusal, or NULL for a slot. */
static void expect(const char *client, const char *want) {
    struct sockaddr_storage peer;
    const char *why = "a slot";
    int slot;

    if (parse_addr(client, &peer) < 0) {
        printf("bad address %s\n", client);
        s_failed = 1;
        return;
    }
    slot = reserve_slot(&peer, &why);
    if (want == NULL ? slot < 0 || s_children[slot].pid != 0 : slot >= 0 || strstr(why, want) == NULL) {
        printf("%s: got %s, want %s\n", client, why, want != NULL ? want : "a slot");
        s_failed = 1;
    }
}

int main(void) {
    int i;

    // Defaults: 20 slots, 6 per network, 3 once 10 are taken.
    fill("10.0.0.1", 0, 5);
    expect("10.0.0.1", NULL);
    fill("10.0.0.1", 5, 1);
    expect("10.0.0.1", "your network");
    expect("10.0.0.2", NULL);
    fill("10.0.0.2", 6, 3);
    expect("10.0.0.2", NULL);
    fill("10.0.1.%d", 9, 1);
    expect("10.0.0.2", "your network");
    expect("10.0.0.3", NULL);
    expect("2001:db8::1", NULL);
    fill("10.0.1.%d", 10, 10);
    expect("10.0.0.3", "full");
    expect("2001:db8::1", "full");

    // An IPv6 network is a /64, whatever the rest of the address.
    clear();
    fill("2001:db8:0:1::%x", 0, 6);
    expect("2001:db8:0:1:ffff:ffff:ffff:ffff", "your network");
    expect("2001:db8:0:2::1", NULL);

    // One /48 holds at most half of the slots, even with a new /64 each time.
    clear();
    fill("2001:db8:1:%x::1", 0, 9);
    expect("2001:db8:1:ffff::1", NULL);
    fill("2001:db8:1:%x::1", 9, 1);
    expect("2001:db8:1:ffff::1", "your network");
    expect("2001:db8:2:1::1", NULL);
    expect("10.0.0.1", NULL);

    // A freed slot is found and given out again.
    s_children[4].pid = 0;
    expect("2001:db8:1:ffff::1", NULL);

    // The busy limit never raises a lower MYFTP_MAX_PER_IP.
    setenv("MYFTP_MAX_PER_IP", "2", 1);
    clear();
    fill("10.0.0.1", 0, 2);
    fill("10.0.1.%d", 2, 10);
    expect("10.0.0.1", "your network");
    unsetenv("MYFTP_MAX_PER_IP");

    // A tiny server still serves IPv6, and a limit beyond the table means the whole table.
    setenv("MYFTP_MAX_CLIENTS", "1", 1);
    clear();
    expect("2001:db8::1", NULL);
    setenv("MYFTP_MAX_CLIENTS", "100000", 1);
    for (i = 0; i < MAX_CLIENTS_CAP; i++) {
        fill("10.0.%d.1", i, 1);
    }
    expect("10.1.0.1", "full");
    return s_failed;
}
