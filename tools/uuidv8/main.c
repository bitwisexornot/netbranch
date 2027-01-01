/* main.c|tools/uuidv8/main.c|rev 1.0.0 */
#include "uuid8.h"

#include <stdio.h>
#include <stdlib.h>
#include <string.h>

enum { MAX_COUNT = 4096 };

static int usage(FILE *out)
{
    fputs("Usage: uuidv8 [--count 1..4096 | --toml KEY [KEY ...] | --version | --help]\n"
          "Write fresh UUIDv8 IDs or TOML assignments to stdout. Keys must match\n"
          "[A-Za-z_][A-Za-z0-9_-]*. Reuse assigned identities across hosts.\n", out);
    return out == stdout ? 0 : 2;
}

static int valid_key(const char *key)
{
    const char *letters = "ABCDEFGHIJKLMNOPQRSTUVWXYZabcdefghijklmnopqrstuvwxyz_";
    return *key && strchr(letters, *key)
        && key[strspn(key, "ABCDEFGHIJKLMNOPQRSTUVWXYZabcdefghijklmnopqrstuvwxyz_0123456789-")] == '\0';
}

int main(int argc, char **argv)
{
    unsigned count = 1;
    int toml = 0;
    if (argc == 2 && !strcmp(argv[1], "--help"))
        return usage(stdout);
    if (argc == 2 && !strcmp(argv[1], "--version"))
        return puts("uuidv8 1.0.0 (uuid8 " UUID8_VERSION ")") < 0;
    if (argc == 3 && !strcmp(argv[1], "--count")) {
        const char *p = argv[2];
        count = 0;
        for (; *p; ++p) {
            if (*p < '0' || *p > '9')
                return usage(stderr);
            count = count * 10 + (unsigned)(*p - '0');
            if (count > MAX_COUNT)
                return usage(stderr);
        }
        if (!count)
            return usage(stderr);
    } else if (argc >= 3 && !strcmp(argv[1], "--toml") && argc - 2 <= MAX_COUNT) {
        count = (unsigned)(argc - 2);
        toml = 1;
        for (int i = 2; i < argc; ++i) {
            if (!valid_key(argv[i]))
                return usage(stderr);
            for (int j = 2; j < i; ++j)
                if (!strcmp(argv[i], argv[j]))
                    return usage(stderr);
        }
    } else if (argc != 1) {
        return usage(stderr);
    }

    /* Complete validation and random generation before emitting a batch. */
    char (*ids)[UUID8_LEN] = calloc(count, sizeof *ids);
    if (!ids) {
        fputs("uuidv8: cannot allocate IDs\n", stderr);
        return 1;
    }
    for (unsigned i = 0; i < count; ++i) {
        if (uuid8_generate(ids[i], sizeof ids[i]) != UUID8_ESUCCESS) {
            fputs("uuidv8: operating system random source unavailable\n", stderr);
            free(ids);
            return 1;
        }
    }
    for (unsigned i = 0; i < count; ++i) {
        int result = toml ? printf("%s = \"%s\"\n", argv[i + 2], ids[i]) : puts(ids[i]);
        if (result < 0)
            break;
    }
    free(ids);
    if (fflush(stdout) || ferror(stdout)) {
        fputs("uuidv8: output failed\n", stderr);
        return 1;
    }
    return 0;
}
