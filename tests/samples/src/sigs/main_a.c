typedef unsigned long size_t;
size_t lib_strlen(const char *); int lib_strcmp(const char *, const char *); void *lib_memcpy(void *, const void *, size_t);
unsigned lib_hash(const char *); int lib_atoi(const char *); int lib_lookup(const char *);
char buffer[64];
int _start(void)
{
    lib_memcpy(buffer, "  -42", 6);
    return lib_atoi(buffer) + (int)lib_hash("sextant") + lib_lookup("gamma") + lib_strcmp("a", "b");
}
