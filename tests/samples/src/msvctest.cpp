#include <cstdio>
#include <cstdlib>
#include <cstring>
#include <string>
#include <vector>
#include <algorithm>
static int cmp(const void *a, const void *b) { return *(const int *)a - *(const int *)b; }
int main(int argc, char **argv)
{
    std::vector<std::string> words;
    for (int i = 0; i < argc; i++)
        words.push_back(std::string(argv[i]) + "!");
    std::sort(words.begin(), words.end());
    int v[5] = {5, 3, 9, 1, 7};
    qsort(v, 5, sizeof(int), cmp);
    char *buf = (char *)malloc(64);
    snprintf(buf, 64, "%s %d %zu", words[0].c_str(), v[0], strlen(argv[0]));
    printf("%s %.2f\n", buf, atof("2.5"));
    free(buf);
    return 0;
}
