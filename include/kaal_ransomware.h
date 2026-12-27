/* SPDX-License-Identifier: GPL-2.0-or-later */
#ifndef KAAL_RANSOMWARE_H
#define KAAL_RANSOMWARE_H

#include "kaal_tbw.h"
#include <stdbool.h>
#include <stddef.h>
#include <stdint.h>

#ifdef __cplusplus
extern "C" {
#endif

struct kc_context;

typedef enum {
    KAAL_RW_OK = 0,
    KAAL_RW_CANARY_HIT = 1,
    KAAL_RW_ENTROPY_SPIKE = 2,
    KAAL_RW_BURST_FREEZE = 3
} kaal_rw_verdict_t;

typedef struct kaal_ransomware_guard kaal_ransomware_guard_t;

double kaal_shannon_entropy(const uint8_t *buf, size_t len);

kaal_ransomware_guard_t *kaal_ransomware_create(struct kc_context *ctx, bool auto_freeze);
void kaal_ransomware_destroy(kaal_ransomware_guard_t *rg);

bool kaal_ransomware_deploy_canaries(kaal_ransomware_guard_t *rg, const char *dir_path,
                                     kaal_tbw_tracker_t *tbw, char *err, size_t err_sz);
bool kaal_ransomware_is_canary(const kaal_ransomware_guard_t *rg, const char *path);
bool kaal_ransomware_restore_canary(kaal_ransomware_guard_t *rg, const char *path,
                                    kaal_tbw_tracker_t *tbw, char *err, size_t err_sz);
bool kaal_ransomware_check_canaries(kaal_ransomware_guard_t *rg, kaal_tbw_tracker_t *tbw);
void kaal_ransomware_remove_canaries(kaal_ransomware_guard_t *rg);

kaal_rw_verdict_t kaal_ransomware_on_write(kaal_ransomware_guard_t *rg, uint64_t pid,
                                           uint64_t pgid, const char *comm, const char *path,
                                           uint64_t now_ms, kaal_tbw_tracker_t *tbw);
kaal_rw_verdict_t kaal_ransomware_on_entropy_sample(kaal_ransomware_guard_t *rg, uint64_t pid,
                                                    uint64_t pgid, const char *comm,
                                                    const char *path, double entropy_bits,
                                                    uint64_t now_ms);

#ifdef __cplusplus
}
#endif
#endif
