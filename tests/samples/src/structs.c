/* Freestanding sample with a structure, used to check types in Sextant. */
struct node {
    struct node *next;
    int value;
    short weight;
    char tag[6];
};

static struct node c = { 0, 30, 3, "c" };
static struct node b = { &c, 20, 2, "b" };
struct node head = { &b, 10, 1, "a" };

__attribute__((noinline)) int sum_list(struct node *n)
{
    int total = 0;
    while (n) {
        total += n->value * n->weight + n->tag[0];
        n = n->next;
    }
    return total;
}

int _start(void)
{
    return sum_list(&head);
}
