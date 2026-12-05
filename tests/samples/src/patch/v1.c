/* Version 1 of a small message parser (the vulnerable one). */
#include "common.h"

static char store[64];
volatile int log_level = 1;

NOINLINE size_t str_len(const char *s) { size_t n = 0; while (s[n]) n++; return n; }

NOINLINE void copy_bytes(char *d, const char *s, size_t n) { while (n--) *d++ = *s++; }

NOINLINE int checksum(const unsigned char *p, size_t n)
{
    int sum = 0;
    for (size_t i = 0; i < n; i++)
        sum = sum * 31 + p[i];
    return sum;
}

/* the bug: no bound on the length */
NOINLINE int parse_message(const char *msg)
{
    size_t len = str_len(msg);
    copy_bytes(store, msg, len);
    return checksum((const unsigned char *)store, len);
}

NOINLINE int legacy_mode(int x) { return x * 3 + log_level; }

NOINLINE int classify(int code)
{
    switch (code) {
    case 1: return 10; case 2: return 20; case 3: return 35; case 4: return 47; default: return -1;
    }
}

NOINLINE int timeout_for(int kind) { return kind ? 1000 : 250; }

int entry(void)
{
    int r = parse_message("hello patch diffing");
    r += legacy_mode(r) + classify(r & 3) + timeout_for(r & 1);
    return r;
}
