/* SPDX-License-Identifier: GPL-2.0-or-later */
#ifndef KAAL_TBW_H
#define KAAL_TBW_H

#include "kaal_platform.h"
#include <stdbool.h>
#include <stdint.h>

#ifdef __cplusplus
extern "C" {
#endif

/*
 * SSD TBW (Terabytes Written) Operation Consumption Tracker.
 * File scanning is read-only and causes zero direct NAND write wear unless
 * logs, reports, quarantine vaults, or signature updates write to an SSD.
 * This tracker measures both KaalClam-induced writes and OS /proc/self/io
 * write bytes, computing TBW consumed and budget utilization for SSD drives.
 */
typedef struct {
    kaal_drive_info_t target_drive;
    kaal_drive_info_t state_drive;
    uint64_t baseline_proc_read_bytes;
    uint64_t baseline_proc_write_bytes;
    uint64_t current_proc_read_bytes;
    uint64_t current_proc_write_bytes;
    uint64_t scan_read_bytes;
    uint64_t report_write_bytes;
    uint64_t updater_write_bytes;
    uint64_t quarantine_write_bytes;
    uint64_t temp_write_bytes;
    double waf_factor;          /* Write Amplification Factor estimate (default 1.2 for SSD) */
    uint64_t rated_tbw_bytes;   /* Default 600 TB = 600 * 10^12 bytes */
    uint64_t session_budget_bytes; /* 0 = unlimited */
    bool budget_exceeded;
} kaal_tbw_tracker_t;

typedef struct {
    kaal_drive_kind_t drive_kind;
    char drive_label[64];
    char device_name[128];
    uint64_t read_bytes;
    uint64_t write_bytes;
    uint64_t estimated_nand_bytes;
    double tbw_consumed;        /* in TB (10^12 bytes) */
    double rated_tbw_pct;       /* % of rated drive TBW */
    bool zero_wear_read_only;
} kaal_tbw_snapshot_t;

void kaal_tbw_init(kaal_tbw_tracker_t *t, const char *scan_target, const char *state_path,
                   uint64_t rated_tbw_tb, uint64_t session_budget_mb);
void kaal_tbw_record_read(kaal_tbw_tracker_t *t, uint64_t bytes);
void kaal_tbw_record_report_write(kaal_tbw_tracker_t *t, uint64_t bytes);
void kaal_tbw_record_updater_write(kaal_tbw_tracker_t *t, uint64_t bytes);
void kaal_tbw_record_quarantine_write(kaal_tbw_tracker_t *t, uint64_t bytes);
void kaal_tbw_record_temp_write(kaal_tbw_tracker_t *t, uint64_t bytes);
void kaal_tbw_snapshot(kaal_tbw_tracker_t *t, kaal_tbw_snapshot_t *out);
const char *kaal_drive_kind_name(kaal_drive_kind_t kind);

#ifdef __cplusplus
}
#endif
#endif
