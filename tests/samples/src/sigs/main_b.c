/* Another program using the same library, linked at other addresses and stripped. */
typedef unsigned long size_t;
size_t lib_strlen(const char *); int lib_strcmp(const char *, const char *); void *lib_memcpy(void *, const void *, size_t);
unsigned lib_hash(const char *); int lib_atoi(const char *); int lib_lookup(const char *);
static char line[128];
__attribute__((noinline)) static int own_work(int x)
{
    int r = 0;
    for (int i = 0; i < x; i++)
        r += (i * 7) ^ (r >> 3);
    return r;
}
int _start(void)
{
    lib_memcpy(line, "delta 17", 9);
    int v = own_work(lib_atoi(line + 6));
    v += lib_lookup("delta") * 3 + (int)lib_hash(line) + (int)lib_strlen(line);
    return v;
}
