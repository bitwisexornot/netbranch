/* uuid8.h|libs/wave_instance/uuid8.h|rev 2.0.1 | Brian Verre, Public Domain */

#ifndef UUID8_H
#define UUID8_H

#include <stddef.h>

#ifdef __cplusplus
extern "C" {
#endif

#define UUID8_VERSION "2.0.1"
#ifndef WAVE_UUID8_API
#define WAVE_UUID8_API
#endif
#define UUID8_LEN     37

enum {
    UUID8_ESUCCESS =  0,
    UUID8_EFAILURE = -1,
    UUID8_EINVAL   = -2
};

/*
 * Optionally verify availability of the operating system
 * random number generator.
 *
 * Initialization is not required before generating UUIDs.
 */
WAVE_UUID8_API int uuid8_init(void);

/*
 * Generate a lowercase RFC 9562 UUIDv8 string.
 *
 * dst must reference a writable buffer of at least
 * UUID8_LEN bytes, including the null terminator.
 *
 * Returns UUID8_ESUCCESS, UUID8_EFAILURE or UUID8_EINVAL.
 */
WAVE_UUID8_API int uuid8_generate(char *dst, size_t dst_size);

#ifdef __cplusplus
}
#endif

#endif /* UUID8_H */
