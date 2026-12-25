/* SPDX-License-Identifier: GPL-2.0-or-later */
#include "kaal_tbw.h"
#include <stdio.h>
#include <string.h>

#define ONE_TB_BYTES 1000000000000.0 /* Industry SSD TBW standard: decimal terabytes (10^12 B) */

const char *kaal_drive_kind_name(kaal_drive_kind_t kind) {
    switch (kind) {
    case KAAL_DRIVE_NVME_SSD:
        return "NVMe SSD";
    case KAAL_DRIVE_SATA_SSD:
        return "SATA/AHCI SSD";
    case KAAL_DRIVE_HDD:
        return "Rotational HDD";
    case KAAL_DRIVE_RAMFS:
        return "RAM/tmpfs";
    default:
        return "Unknown Storage";
    }
}

void kaal_tbw_init(kaal_tbw_tracker_t *t, const char *scan_target, const char *state_path,
                   uint64_t rated_tbw_tb, uint64_t session_budget_mb) {
    memset(t, 0, sizeof(*t));
    t->waf_factor = 1.2; /* Typical modern NVMe/SATA SSD filesystem WAF */
    t->rated_tbw_bytes = (rated_tbw_tb ? rated_tbw_tb : 600ULL) * 1000000000000ULL;
    t->session_budget_bytes = session_budget_mb * 1024ULL * 1024ULL;

    if (scan_target)
        (void)kaal_plat_probe_drive(scan_target, &t->target_drive);
    if (state_path)
        (void)kaal_plat_probe_drive(state_path, &t->state_drive);
    (void)kaal_plat_proc_io_bytes(&t->baseline_proc_read_bytes, &t->baseline_proc_write_bytes);
    t->current_proc_read_bytes = t->baseline_proc_read_bytes;
    t->current_proc_write_bytes = t->baseline_proc_write_bytes;
}

static void check_budget(kaal_tbw_tracker_t *t) {
    if (!t || !t->session_budget_bytes)
        return;
    uint64_t total_written = t->report_write_bytes + t->updater_write_bytes +
                             t->quarantine_write_bytes + t->temp_write_bytes;
    if (total_written >= t->session_budget_bytes)
        t->budget_exceeded = true;
}

void kaal_tbw_record_read(kaal_tbw_tracker_t *t, uint64_t bytes) {
    if (t)
        t->scan_read_bytes += bytes;
}

void kaal_tbw_record_report_write(kaal_tbw_tracker_t *t, uint64_t bytes) {
    if (!t)
        return;
    t->report_write_bytes += bytes;
    check_budget(t);
}

void kaal_tbw_record_updater_write(kaal_tbw_tracker_t *t, uint64_t bytes) {
    if (!t)
        return;
    t->updater_write_bytes += bytes;
    check_budget(t);
}

void kaal_tbw_record_quarantine_write(kaal_tbw_tracker_t *t, uint64_t bytes) {
    if (!t)
        return;
    t->quarantine_write_bytes += bytes;
    check_budget(t);
}

void kaal_tbw_record_temp_write(kaal_tbw_tracker_t *t, uint64_t bytes) {
    if (!t)
        return;
    t->temp_write_bytes += bytes;
    check_budget(t);
}

void kaal_tbw_snapshot(kaal_tbw_tracker_t *t, kaal_tbw_snapshot_t *out) {
    memset(out, 0, sizeof(*out));
    if (!t)
        return;
    uint64_t r = 0, w = 0;
    if (kaal_plat_proc_io_bytes(&r, &w)) {
        t->current_proc_read_bytes = r;
        t->current_proc_write_bytes = w;
    }
    uint64_t os_read_delta = t->current_proc_read_bytes >= t->baseline_proc_read_bytes
                                 ? t->current_proc_read_bytes - t->baseline_proc_read_bytes
                                 : 0;
    uint64_t os_write_delta = t->current_proc_write_bytes >= t->baseline_proc_write_bytes
                                  ? t->current_proc_write_bytes - t->baseline_proc_write_bytes
                                  : 0;
    uint64_t explicit_writes = t->report_write_bytes + t->updater_write_bytes +
                               t->quarantine_write_bytes + t->temp_write_bytes;

    out->read_bytes = os_read_delta > t->scan_read_bytes ? os_read_delta : t->scan_read_bytes;
    out->write_bytes = os_write_delta > explicit_writes ? os_write_delta : explicit_writes;

    const kaal_drive_info_t *drv =
        t->state_drive.kind != KAAL_DRIVE_UNKNOWN ? &t->state_drive : &t->target_drive;
    out->drive_kind = drv->kind;
    snprintf(out->drive_label, sizeof(out->drive_label), "%s", kaal_drive_kind_name(drv->kind));
    snprintf(out->device_name, sizeof(out->device_name), "%s",
             drv->device_name[0] ? drv->device_name : "host-fs");

    bool is_ssd = (drv->kind == KAAL_DRIVE_NVME_SSD || drv->kind == KAAL_DRIVE_SATA_SSD);
    double waf = is_ssd ? t->waf_factor : 1.0;
    out->estimated_nand_bytes =
        drv->kind == KAAL_DRIVE_RAMFS ? 0 : (uint64_t)((double)out->write_bytes * waf);
    out->tbw_consumed = (double)out->estimated_nand_bytes / ONE_TB_BYTES;
    out->rated_tbw_pct =
        t->rated_tbw_bytes ? ((double)out->estimated_nand_bytes / (double)t->rated_tbw_bytes) * 100.0
                           : 0.0;
    out->zero_wear_read_only = (out->estimated_nand_bytes == 0);
}
