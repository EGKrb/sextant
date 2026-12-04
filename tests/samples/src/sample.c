/* Freestanding sample program used to check Sextant on every architecture. */
typedef unsigned long size_t;

static const char greeting[] = "hello from sextant";
int counter = 3;

__attribute__((noinline)) size_t my_strlen(const char *s)
{
    size_t n = 0;
    while (s[n])
        n++;
    return n;
}

__attribute__((noinline)) int checksum(const unsigned char *p, size_t n)
{
    int sum = 0;
    for (size_t i = 0; i < n; i++)
        sum = sum * 31 + p[i];
    return sum;
}

__attribute__((noinline)) int classify(int x)
{
    switch (x) {
    case 0: return 11;
    case 1: return 23;
    case 2: return 37;
    case 3: return 41;
    case 4: return 59;
    case 5: return 67;
    default: return -1;
    }
}

int _start(void)
{
    int total = checksum((const unsigned char *)greeting, my_strlen(greeting));
    for (int i = 0; i < counter; i++)
        total += classify(i);
    return total;
}
