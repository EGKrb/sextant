/* Version 2: the length is bounded, the timeout changed, legacy_mode is gone, validate_length is new. */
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

NOINLINE int validate_length(size_t len) { return len < sizeof store && log_level >= 0; }

/* the fix: the length is checked */
NOINLINE int parse_message(const char *msg)
{
    size_t len = str_len(msg);
    if (!validate_length(len))
        return -1;
    copy_bytes(store, msg, len);
    return checksum((const unsigned char *)store, len);
}

NOINLINE int classify(int code)
{
    switch (code) {
    case 1: return 10; case 2: return 20; case 3: return 35; case 4: return 47; default: return -1;
    }
}

NOINLINE int timeout_for(int kind) { return kind ? 5000 : 250; }

int entry(void)
{
    int r = parse_message("hello patch diffing");
    r += classify(r & 3) + timeout_for(r & 1);
    return r;
}
