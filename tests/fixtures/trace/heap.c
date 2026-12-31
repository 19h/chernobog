/*
 * The program of heap.rxt. It gets memory in every way that the tests want to see, and
 * a process that it forks gives back memory of both. Built and recorded with
 *
 *   clang --target=x86_64-linux-gnu -O1 -ffreestanding -fno-stack-protector -nostdlib
 *         -static -fuse-ld=lld -Wl,--build-id=none -o heap heap.c
 *   env -i rax-user --record heap.rxt heap
 *
 * A recording has the environment of its program, which must not get into this
 * repository.
 */
typedef unsigned long size_t;

#define SEPARATE __attribute__((noinline))

static char heap[8192];
static size_t used;
/* Blocks that came back, by their size in units of 64 bytes. */
static void *waiting[65];

struct header
{
    size_t units;
    void *next;
};

static long call_system(long number, long first, long second, long third, long fourth)
{
    long result;
    register long r10 __asm__("r10") = fourth;
    __asm__ volatile("syscall"
                     : "=a"(result)
                     : "a"(number), "D"(first), "S"(second), "d"(third), "r"(r10)
                     : "rcx", "r11", "memory");
    return result;
}

SEPARATE void *malloc(size_t size)
{
    size_t units = (size + sizeof(struct header) + 63) / 64;
    struct header *block;
    if (units > 64)
        return 0;
    block = waiting[units];
    if (block)
        waiting[units] = block->next;
    else
    {
        block = (struct header *)(heap + used);
        used += units * 64;
    }
    block->units = units;
    return block + 1;
}

SEPARATE void free(void *memory)
{
    struct header *block = (struct header *)memory - 1;
    if (!memory)
        return;
    block->next = waiting[block->units];
    waiting[block->units] = block;
}

SEPARATE void *calloc(size_t count, size_t size)
{
    char *memory = malloc(count * size);
    for (size_t at = 0; memory && at < count * size; ++at)
        ((volatile char *)memory)[at] = 0;
    return memory;
}

SEPARATE void *realloc(void *memory, size_t size)
{
    size_t old = memory ? ((struct header *)memory - 1)->units * 64 - sizeof(struct header) : 0;
    void *result;
    if (size <= old)
        return memory;
    result = malloc(size);
    for (size_t at = 0; result && at < old; ++at)
        ((volatile char *)result)[at] = ((char *)memory)[at];
    if (result)
        free(memory);
    return result;
}

/* Its last call is a jump. */
SEPARATE void drop(int unused, void *memory)
{
    (void)unused;
    free(memory);
}

__attribute__((used)) static void run(void)
{
    void *first = malloc(24), *second = malloc(100), *third;
    long child;
    drop(1, first);
    first = malloc(16);
    second = realloc(second, 110);
    second = realloc(second, 300);
    third = calloc(8, 4);
    if (malloc(100000) || realloc(third, 100000))
        call_system(231, 1, 0, 0, 0);
    free(0);
    child = call_system(57, 0, 0, 0, 0);
    if (!child)
    {
        free(second);
        second = malloc(290);
        drop(2, first);
        call_system(231, 0, 0, 0, 0);
    }
    call_system(61, child, 0, 0, 0);
    free(third);
    free(second);
    third = malloc(1);
    /* This is a mistake. */
    free(second);
    call_system(231, 0, 0, 0, 0);
}

__attribute__((naked)) void _start(void) { __asm__("xor %ebp, %ebp\n\tcall run\n\thlt"); }
