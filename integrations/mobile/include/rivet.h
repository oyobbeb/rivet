#ifndef RIVET_H
#define RIVET_H

#include <stddef.h>
#include <stdint.h>

#ifdef __cplusplus
extern "C" {
#endif

/* Returns 1 on success and 0 otherwise. Provide immutable, readable buffers
 * for the entire call. Each range must fit in a single allocation. Only an
 * empty payload may be NULL. Pin the 32-byte public key independently. */
int32_t rivet_verify_bytes_v1(const uint8_t *payload, size_t len,
                              const uint8_t *key, size_t key_len,
                              const uint8_t *signature, size_t signature_len);

#ifdef __cplusplus
}
#endif
#endif
