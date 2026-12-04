#include <stdio.h>
#include <stdlib.h>
#include <string.h>
#include <zlib.h>
int main(int argc, char **argv)
{
    const char *text = argc > 1 ? argv[1] : "hello hello hello hello sextant";
    unsigned char out[256], back[256];
    uLongf n = sizeof out, m = sizeof back;
    compress(out, &n, (const Bytef *)text, strlen(text) + 1);
    uncompress(back, &m, out, n);
    printf("%s %lu %lx %g\n", back, (unsigned long)n, crc32(0, out, n), strtod("3.25", NULL));
    return 0;
}
