/* A Windows program without C library or imports, for the debugger's tests: the entry point's return value
   becomes the exit code (48). */
volatile int counter;

__declspec(dllexport) __declspec(noinline) int compute(int a, int b)
{
    int r = 0;
    for (int i = 0; i < a; i++)
        r += b;
    counter += r;
    return r;
}

__declspec(dllexport) int start(void)
{
    int x = compute(6, 7);
    x += compute(2, 3);
    return x;
}
