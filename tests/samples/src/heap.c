/* Freestanding sample for structures reached through pointers that functions return (an allocator, then a
   function returning what it allocated), whose last field is an array, and whose fields have uses that can name
   them: a list link, a function pointer, flags, a value given to a library function. */
typedef unsigned long size_t;

static char arena[4096];
static size_t used;

__attribute__((noinline)) void *malloc(size_t n)
{
    void *p = arena + used;
    used += (n + 15) & ~(size_t)15;
    return p;
}

__attribute__((noinline)) unsigned int sleep(unsigned int seconds)
{
    volatile unsigned int s = seconds;
    return s;
}

__attribute__((noinline)) char *strncpy(char *dest, const char *src, size_t n)
{
    size_t i = 0;
    for (; i < n && src[i]; i++)
        dest[i] = src[i];
    for (; i < n; i++)
        dest[i] = 0;
    return dest;
}

struct item {
    int key;
    unsigned int flags;
    struct item *next;
    void (*visit)(struct item *);
    unsigned int delay;
    char label[12];
    int hits[8];
};

__attribute__((noinline)) static void show(struct item *it)
{
    it->hits[it->key & 7] += 1;
}

__attribute__((noinline)) struct item *new_item(int key, const char *label, struct item *next)
{
    struct item *it = malloc(sizeof *it);
    it->key = key;
    it->flags = 0;
    it->next = next;
    it->visit = show;
    it->delay = key * 2;
    strncpy(it->label, label, sizeof it->label);
    return it;
}

__attribute__((noinline)) int run(struct item *list, int rounds)
{
    int total = 0;
    for (struct item *it = list; it; it = it->next) {
        if (it->flags & 1)
            continue;
        it->visit(it);
        sleep(it->delay);
        total += it->hits[rounds & 7];
        it->flags |= 2;
    }
    return total;
}

int _start(void)
{
    struct item *a = new_item(1, "first", 0);
    struct item *b = new_item(2, "second", a);
    b->flags |= 4;
    int total = run(b, 3);
    return total + a->key;
}
