/* SPDX-License-Identifier: GPL-2.0-or-later */
#ifndef KAAL_APPS_H
#define KAAL_APPS_H

#include "kaal_rules.h"
#include "kaal_tbw.h"
#include <stdbool.h>
#include <stddef.h>
#include <stdint.h>

#ifdef __cplusplus
extern "C" {
#endif

struct kc_context;
struct cl_engine;

typedef struct {
    unsigned packages_found;
    unsigned binaries_scanned;
    unsigned integrity_mismatches;
    unsigned suspicious_permissions;
    unsigned alerts;
    unsigned gaps;
} kaal_apps_stats_t;

int kaal_apps_scan(struct kc_context *ctx, struct cl_engine *clam_engine,
                   const kaal_yara_engine_t *yara, const kaal_ioc_store_t *iocs,
                   kaal_tbw_tracker_t *tbw, kaal_apps_stats_t *stats);

#ifdef __cplusplus
}
#endif
#endif
