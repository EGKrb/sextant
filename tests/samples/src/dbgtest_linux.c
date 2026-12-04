/* A Linux program without C library, for the remote debugger's tests: it exits with code 48 through the
   exit system call. */
volatile int counter;

__attribute__((noinline)) int compute(int a, int b)
{
    int r = 0;
    for (int i = 0; i < a; i++)
        r += b;
    counter += r;
    return r;
}

static void sys_exit(long code)
{
#if defined(__x86_64__)
    __asm__ volatile("syscall" : : "a"(60L), "D"(code) : "rcx", "r11", "memory");
#elif defined(__aarch64__)
    register long x0 __asm__("x0") = code;
    register long x8 __asm__("x8") = 93;
    __asm__ volatile("svc 0" : : "r"(x0), "r"(x8) : "memory");
#elif defined(__riscv)
    register long a0 __asm__("a0") = code;
    register long a7 __asm__("a7") = 93;
    __asm__ volatile("ecall" : : "r"(a0), "r"(a7) : "memory");
#endif
    for (;;)
        ;
}

void _start(void)
{
    int x = compute(6, 7);
    x += compute(2, 3);
    sys_exit(x);
}
