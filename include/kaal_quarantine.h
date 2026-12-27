/* SPDX-License-Identifier: GPL-2.0-or-later */
#ifndef KAAL_QUARANTINE_H
#define KAAL_QUARANTINE_H

#include "kaal_tbw.h"
#include <stdbool.h>
#include <stddef.h>
#include <stdint.h>

#ifdef __cplusplus
extern "C" {
#endif

typedef struct {
    char id[64];
    char original_path[4096];
    char sha256[65];
    char rule_name[256];
    uint64_t size_bytes;
    uint64_t quarantined_at_unix;
    uint32_t original_mode;
} kaal_quarantine_entry_t;

bool kaal_quarantine_init(const char *state_dir, char *err, size_t err_sz);
bool kaal_quarantine_seal(const char *state_dir, const char *path, const char *rule_name,
                          kaal_tbw_tracker_t *tbw, kaal_quarantine_entry_t *out_entry,
                          char *err, size_t err_sz);
int kaal_quarantine_list(const char *state_dir, kaal_quarantine_entry_t **out_entries,
                         size_t *out_count, char *err, size_t err_sz);
void kaal_quarantine_free_list(kaal_quarantine_entry_t *entries);
bool kaal_quarantine_restore(const char *state_dir, const char *id, const char *restore_to,
                             kaal_tbw_tracker_t *tbw, char *err, size_t err_sz);
bool kaal_quarantine_delete(const char *state_dir, const char *id, char *err, size_t err_sz);

/* Defensive local process-tree containment (never acts on PID/PGID <= 1 or self). */
bool kaal_contain_freeze_pgid(uint64_t pgid, char *err, size_t err_sz);
bool kaal_contain_resume_pgid(uint64_t pgid, char *err, size_t err_sz);
bool kaal_contain_terminate_pgid(uint64_t pgid, char *err, size_t err_sz);

#ifdef __cplusplus
}
#endif
#endif
