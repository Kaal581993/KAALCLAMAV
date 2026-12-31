/* SPDX-License-Identifier: GPL-2.0-or-later */
#ifndef KAAL_C2_H
#define KAAL_C2_H

#include <stdbool.h>
#include <stddef.h>
#include <stdint.h>

#ifdef __cplusplus
extern "C" {
#endif

struct kc_context;

typedef enum {
    KAAL_C2_NONE = 0,
    KAAL_C2_BEACON = 1,
    KAAL_C2_RAW_IP_SCRIPT = 2,
    KAAL_C2_DOH_TUNNEL = 3
} kaal_c2_finding_t;

typedef struct kaal_c2_detector kaal_c2_detector_t;

kaal_c2_detector_t *kaal_c2_create(struct kc_context *ctx);
void kaal_c2_destroy(kaal_c2_detector_t *det);
kaal_c2_finding_t kaal_c2_record_connect(kaal_c2_detector_t *det, uint64_t pid, const char *comm,
                                         const char *target, uint64_t now_ms,
                                         bool unsigned_binary);

#ifdef __cplusplus
}
#endif
#endif
