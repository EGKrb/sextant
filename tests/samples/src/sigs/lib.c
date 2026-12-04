/* A small library: the signatures of its functions are made from one program and found in another. */
typedef unsigned long size_t;

__attribute__((noinline)) size_t lib_strlen(const char *s)
{
    size_t n = 0;
    while (s[n])
        n++;
    return n;
}

__attribute__((noinline)) int lib_strcmp(const char *a, const char *b)
{
    while (*a && *a == *b) {
        a++;
        b++;
    }
    return (unsigned char)*a - (unsigned char)*b;
}

__attribute__((noinline)) void *lib_memcpy(void *dst, const void *src, size_t n)
{
    char *d = dst;
    const char *s = src;
    while (n--)
        *d++ = *s++;
    return dst;
}

__attribute__((noinline)) unsigned lib_hash(const char *s)
{
    unsigned h = 2166136261u;
    size_t n = lib_strlen(s);
    for (size_t i = 0; i < n; i++)
        h = (h ^ (unsigned char)s[i]) * 16777619u;
    return h;
}

__attribute__((noinline)) int lib_atoi(const char *s)
{
    int sign = 1, v = 0;
    while (*s == ' ')
        s++;
    if (*s == '-') {
        sign = -1;
        s++;
    }
    while (*s >= '0' && *s <= '9')
        v = v * 10 + (*s++ - '0');
    return sign * v;
}

__attribute__((noinline)) int lib_lookup(const char *key)
{
    static const char *const table[] = { "alpha", "beta", "gamma", "delta" };
    for (int i = 0; i < 4; i++)
        if (lib_strcmp(table[i], key) == 0)
            return i;
    return -1;
}
