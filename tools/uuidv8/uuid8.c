/* uuid8.c|libs/wave_instance/uuid8.c|rev 2.0.1 | Brian Verre, Public Domain */

#include "uuid8.h"

#if defined(_WIN32)

#ifndef WIN32_LEAN_AND_MEAN
#define WIN32_LEAN_AND_MEAN
#endif

#include <windows.h>
#include <bcrypt.h>

#elif defined(__linux__)

#include <errno.h>
#include <sys/random.h>

#else

#error "UUID8: unsupported operating system"

#endif

enum {
    UUID8_BYTES = 16
};


/*
 * Obtain cryptographically secure random bytes directly
 * from the operating system.
 */
static inline int uuid8_random(unsigned char bytes[UUID8_BYTES])
{
#if defined(_WIN32)

    const NTSTATUS status = BCryptGenRandom(
        NULL,
        bytes,
        (ULONG)UUID8_BYTES,
        BCRYPT_USE_SYSTEM_PREFERRED_RNG
    );

    return status == 0 ? UUID8_ESUCCESS : UUID8_EFAILURE;

#elif defined(__linux__)

    size_t offset = 0;

    while (offset < UUID8_BYTES) {
        const ssize_t n = getrandom(
            bytes + offset,
            UUID8_BYTES - offset,
            0
        );

        if (n > 0) {
            offset += (size_t)n;
        } else if (n < 0 && errno == EINTR) {
            continue;
        } else {
            return UUID8_EFAILURE;
        }
    }

    return UUID8_ESUCCESS;

#endif
}


/*
 * Optional random number generator availability check.
 * No persistent state is created.
 */
WAVE_UUID8_API int uuid8_init(void)
{
    unsigned char bytes[UUID8_BYTES];

    return uuid8_random(bytes);
}


/*
 * Generate a standards-compliant UUIDv8 string.
 */
WAVE_UUID8_API int uuid8_generate(char *dst, size_t dst_size)
{
    static const char hex[] = "0123456789abcdef";

    unsigned char bytes[UUID8_BYTES];
    size_t pos = 0;

    /* Validate the destination buffer. */
    if (dst == NULL || dst_size == 0) {
        return UUID8_EINVAL;
    }

    dst[0] = '\0';

    if (dst_size < UUID8_LEN) {
        return UUID8_EINVAL;
    }

    /* Obtain 128 bits of random data. */
    if (uuid8_random(bytes) != UUID8_ESUCCESS) {
        return UUID8_EFAILURE;
    }

    /* Set UUID version 8. */
    bytes[6] = (unsigned char)(
        (bytes[6] & 0x0FU) | 0x80U
    );

    /* Set RFC 9562 variant: binary 10xxxxxx. */
    bytes[8] = (unsigned char)(
        (bytes[8] & 0x3FU) | 0x80U
    );

    /* Encode in canonical UUID string format. */
    for (size_t i = 0; i < UUID8_BYTES; ++i) {
        if (i == 4 || i == 6 || i == 8 || i == 10) {
            dst[pos++] = '-';
        }

        dst[pos++] = hex[bytes[i] >> 4];
        dst[pos++] = hex[bytes[i] & 0x0FU];
    }

    dst[pos] = '\0';

    return UUID8_ESUCCESS;
}
