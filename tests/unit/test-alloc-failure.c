/*
 * Copyright (C) 2026 ESPHome
 *
 * Permission is hereby granted, free of charge, to any person obtaining a
 * copy of this software and associated documentation files (the "Software"),
 * to deal in the Software without restriction, including without limitation
 * the rights to use, copy, modify, merge, publish, distribute, sublicense,
 * and/or sell copies of the Software, and to permit persons to whom the
 * Software is furnished to do so, subject to the following conditions:
 *
 * The above copyright notice and this permission notice shall be included
 * in all copies or substantial portions of the Software.
 *
 * THE SOFTWARE IS PROVIDED "AS IS", WITHOUT WARRANTY OF ANY KIND, EXPRESS
 * OR IMPLIED, INCLUDING BUT NOT LIMITED TO THE WARRANTIES OF MERCHANTABILITY,
 * FITNESS FOR A PARTICULAR PURPOSE AND NONINFRINGEMENT. IN NO EVENT SHALL
 * THE AUTHORS OR COPYRIGHT HOLDERS BE LIABLE FOR ANY CLAIM, DAMAGES OR OTHER
 * LIABILITY, WHETHER IN AN ACTION OF CONTRACT, TORT OR OTHERWISE, ARISING
 * FROM, OUT OF OR IN CONNECTION WITH THE SOFTWARE OR THE USE OR OTHER
 * DEALINGS IN THE SOFTWARE.
 */

/* Runs the constructors with one allocation failing at a time. Every
 * allocation the library makes goes through noise_new_object(), which calls
 * calloc(); the test binary supplies its own calloc() below, and the static
 * library binds to it. Disarmed, it behaves like the C library's. */

#include "test-helpers.h"
#include <stdint.h>

/* More allocations than any constructor makes; a call still failing at
   this point is stuck, not short of memory */
#define ALLOC_FAIL_MAX 64

/* The allocation to fail, counting from 1; 0 fails none */
static size_t alloc_fail_at = 0;
static size_t alloc_count = 0;

/* Built on malloc() so free() still matches. The zeroing is volatile so the
   compiler cannot fold malloc() and the clear back into a calloc() call. */
void *calloc(size_t nmemb, size_t size)
{
    volatile uint8_t *d;
    size_t total;
    void *ptr;

    if (alloc_fail_at && ++alloc_count == alloc_fail_at)
        return 0;
    if (size && nmemb > SIZE_MAX / size)
        return 0;
    total = nmemb * size;
    ptr = malloc(total ? total : 1);
    if (!ptr)
        return 0;
    d = (volatile uint8_t *)ptr;
    while (total > 0) {
        *d++ = 0;
        --total;
    }
    return ptr;
}

static void alloc_fail_arm(size_t n)
{
    alloc_count = 0;
    alloc_fail_at = n;
}

/* Disarms, returning true if the armed allocation was reached and failed */
static int alloc_fail_disarm_hit(void)
{
    int hit = alloc_fail_at && alloc_count >= alloc_fail_at;
    alloc_fail_at = 0;
    return hit;
}

/* The protocol ESPHome speaks, built from its id as ESPHome builds it */
static void esphome_protocol_id(NoiseProtocolId *id)
{
    memset(id, 0, sizeof(*id));
    id->prefix_id = NOISE_PREFIX_STANDARD;
    id->pattern_id = NOISE_PATTERN_NN;
    id->modifier_ids[0] = NOISE_MODIFIER_PSK0;
    id->dh_id = NOISE_DH_CURVE25519;
    id->cipher_id = NOISE_CIPHER_CHACHAPOLY;
    id->hash_id = NOISE_HASH_SHA256;
    id->hybrid_id = NOISE_DH_NONE;
}

/* Whichever allocation fails, the call reports it and leaves the out
   parameter cleared, so a caller that frees it on cleanup frees nothing */
static void check_handshakestate_new_by_id(int role)
{
    NoiseHandshakeState *state;
    NoiseProtocolId id;
    size_t n;
    int err;

    esphome_protocol_id(&id);
    for (n = 1; n < ALLOC_FAIL_MAX; ++n) {
        state = (NoiseHandshakeState *)8;
        alloc_fail_arm(n);
        err = noise_handshakestate_new_by_id(&state, &id, role);
        if (!alloc_fail_disarm_hit()) {
            /* Fewer than n allocations: the call ran to completion */
            compare(err, NOISE_ERROR_NONE);
            verify(state != NULL);
            compare(noise_handshakestate_free(state), NOISE_ERROR_NONE);
            /* The constructor allocates, so at least one failure was
               injected; otherwise the calloc() above never ran */
            verify(n > 1);
            return;
        }
        if (verbose)
            printf("%s    allocation %d failed: err 0x%x, state %p\n",
                   n == 1 ? "\n" : "", (int)n, err, (void *)state);
        verify(err != NOISE_ERROR_NONE);
        verify(state == NULL);
    }
    fail("noise_handshakestate_new_by_id never succeeded");
}

void test_alloc_failure(void)
{
    data_name = "responder";
    check_handshakestate_new_by_id(NOISE_ROLE_RESPONDER);
    data_name = "initiator";
    check_handshakestate_new_by_id(NOISE_ROLE_INITIATOR);
    data_name = 0;
}
