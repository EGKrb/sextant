/* Freestanding sample for the pseudocode refinement: a structure reached only through pointers (its fields,
   an array inside it, a list through it, arrays of it) and calls whose results are used once. */
struct record {
    int id;
    short flags;
    char name[10];
    double score;
    struct record *next;
    int counts[4];
};

struct record table[3] = {
    { 1, 0, "one", 1.5, &table[1], { 1, 2, 3, 4 } },
    { 2, 0, "two", 2.5, &table[2], { 5, 6, 7, 8 } },
    { 3, 0, "three", 3.5, 0, { 9, 10, 11, 12 } },
};

__attribute__((noinline)) int checksum(const char *s, int n)
{
    int h = 0;
    for (int i = 0; i < n && s[i]; i++)
        h = h * 31 + s[i];
    return h;
}

__attribute__((noinline)) int total(const int *values, int n)
{
    int t = 0;
    for (int i = 0; i < n; i++)
        t += values[i];
    return t;
}

__attribute__((noinline)) double score_of(struct record *r)
{
    return r->score * total(r->counts, 4) + r->flags;
}

__attribute__((noinline)) void update(struct record *r, int k)
{
    r->counts[k & 3] += 1;
    r->flags |= 1;
    r->score = score_of(r);
}

__attribute__((noinline)) int walk(struct record *r)
{
    int sum = 0;
    while (r) {
        sum += checksum(r->name, sizeof r->name) + r->id;
        r = r->next;
    }
    return sum;
}

__attribute__((noinline)) int count_flagged(struct record *rs, int n)
{
    int c = 0;
    for (int i = 0; i < n; i++)
        if (rs[i].flags & 1)
            c += rs[i].id;
    return c;
}

__attribute__((noinline)) int mix(int a, int b)
{
    return a * 7 ^ b;
}

int _start(void)
{
    update(&table[0], 2);
    update(&table[2], 1);
    return mix(walk(table), count_flagged(table, 3)) + mix(checksum(table[1].name, 10), 3);
}
