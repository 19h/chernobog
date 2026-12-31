/*
 * The program of unpack.rxt. It makes code in several ways and runs it, and it changes
 * some of its own. Built and recorded with
 *
 *   clang --target=x86_64-linux-gnu -O1 -ffreestanding -fno-stack-protector -nostdlib
 *         -static -fuse-ld=lld -Wl,--build-id=none -o unpack unpack.c
 *   env -i rax-user --record unpack.rxt unpack
 *
 * A recording has the environment of its program, which must not get into this
 * repository.
 */
typedef unsigned char byte;
typedef int (*function)(int);

#define SEPARATE __attribute__((noinline))

static long call_system(long number, long first, long second, long third, long fourth, long fifth)
{
    long result;
    register long r10 __asm__("r10") = fourth;
    register long r8 __asm__("r8") = fifth;
    register long r9 __asm__("r9") = 0;
    __asm__ volatile("syscall"
                     : "=a"(result)
                     : "a"(number), "D"(first), "S"(second), "d"(third), "r"(r10), "r"(r8), "r"(r9)
                     : "rcx", "r11", "memory");
    return result;
}

/* "lea eax, [rdi + 1]" and "ret". The bytes of the first one are hidden. */
static const byte packed[4] = {0x8d ^ 0x5a, 0x47 ^ 0x5a, 0x01 ^ 0x5a, 0xc3 ^ 0x5a};
static const byte plain[4] = {0x8d, 0x47, 0x02, 0xc3};

SEPARATE static void unpack(volatile byte *to, const byte *from, byte key)
{
    for (int at = 0; at < 4; ++at)
        to[at] = from[at] ^ key;
}

SEPARATE static void patch(volatile byte *place, byte value) { *place = value; }

/* The program changes the number in its first instruction. */
__attribute__((naked, aligned(16))) static int own(int unused) { __asm__("movl $5, %eax\n\tret"); }

__attribute__((used)) static void run(void)
{
    /* Memory that is readable, writable and executable. */
    byte *memory = (byte *)call_system(9, 0, 8192, 7, 0x22, -1);
    byte *writable, *runnable;
    int ends[2], file, sum = 0;

    unpack(memory, packed, 0x5a);
    sum += ((function)memory)(0);
    sum += ((function)memory)(1);
    patch(memory + 2, 10);
    sum += ((function)memory)(0);

    /* The operating system writes this. */
    call_system(22, (long)ends, 0, 0, 0, 0);
    call_system(1, ends[1], (long)plain, 4, 0, 0);
    call_system(0, ends[0], (long)(memory + 0x100), 4, 0, 0);
    sum += ((function)(memory + 0x100))(0);

    /* One memory at two addresses. Code runs where nothing writes. */
    file = (int)call_system(319, (long)"", 0, 0, 0, 0);
    call_system(77, file, 4096, 0, 0, 0);
    writable = (byte *)call_system(9, 0, 4096, 3, 1, file);
    runnable = (byte *)call_system(9, 0, 4096, 5, 1, file);
    unpack(writable, plain, 0);
    sum += ((function)runnable)(0);

    sum += own(0);
    call_system(10, (long)own & -4096, 4096, 7, 0, 0);
    patch((byte *)own + 1, 6);
    sum += own(0);
    call_system(231, sum, 0, 0, 0, 0);
}

__attribute__((naked)) void _start(void) { __asm__("xor %ebp, %ebp\n\tcall run\n\thlt"); }
