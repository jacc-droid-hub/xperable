/* Static harness for the q44a (SO-51A 58.0.B.8.107) target.
 *
 * Build from the repository root, for example:
 *   gcc -O2 -I. -o test_q44a tests/test_q44a.c
 *
 * Run:
 *   ./test_q44a q44a_t3.bin q44a_t4.bin q44a_t5.bin q44a_t2.bin LinuxLoader-q44a.pe q44a_patched.pe
 *
 * It writes the test3/test4/test5/test2 transfer buffers and the patched PE
 * so the generated handler/shellcode bytes can be checked with a disassembler.
 */
#include <stdio.h>
#include <stdint.h>
#include <string.h>

#define OPCODE(ptr, a, b, c, d) \
    do { unsigned char *p = (void *)(ptr); p[0]=(a); p[1]=(b); p[2]=(c); p[3]=(d); } while (0)

#include "../target-q44a.c"

static unsigned char buf[8 * 1024 * 1024];

int main(int argc, char **argv)
{
    int size = q44a_size, offset = q44a_offset;
    FILE *f;
    int n;

    if (argc < 7) {
        fprintf(stderr,
                "usage: %s t3.bin t4.bin t5.bin t2.bin LinuxLoader-q44a.pe patched.pe\n",
                argv[0]);
        return 1;
    }

    memset(buf, 0, size);
    q44a_setup_test3(buf, size, offset);
    f = fopen(argv[1], "wb"); fwrite(buf, 1, size, f); fclose(f);

    /* load_pe() normally places the original PE image at the start of the
     * transfer buffer before setup_test4()/setup_test5() are called. */
    memset(buf, 0, size);
    f = fopen(argv[5], "rb"); n = (int)fread(buf, 1, sizeof(buf), f); fclose(f);
    (void)n;
    q44a_setup_test4(buf, size, offset, 0x99000);
    f = fopen(argv[2], "wb"); fwrite(buf, 1, size, f); fclose(f);

    memset(buf, 0, size);
    f = fopen(argv[5], "rb"); n = (int)fread(buf, 1, sizeof(buf), f); fclose(f);
    (void)n;
    q44a_setup_test5(buf, size, offset, 0x99000);
    f = fopen(argv[3], "wb"); fwrite(buf, 1, size, f); fclose(f);

    memset(buf, 0, size);
    q44a_setup_test2(buf, size, offset);
    f = fopen(argv[4], "wb"); fwrite(buf, 1, size, f); fclose(f);

    memset(buf, 0, size);
    f = fopen(argv[5], "rb"); n = (int)fread(buf, 1, sizeof(buf), f); fclose(f);
    q44a_patch_abl(buf, 0);
    f = fopen(argv[6], "wb"); fwrite(buf, 1, n, f); fclose(f);

    return 0;
}
