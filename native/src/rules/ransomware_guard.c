/* SPDX-License-Identifier: GPL-2.0-or-later */
#include "kaal_quarantine.h"
#include "kaal_ransomware.h"
#include "kaalclam.h"
#include <errno.h>
#include <fcntl.h>
#include <math.h>
#include <stdio.h>
#include <stdlib.h>
#include <string.h>
#include <sys/stat.h>
#include <unistd.h>

#define RW_MAX_CANARIES 64
#define RW_MAX_BURST_PIDS 128
#define RW_BURST_WINDOW_MS 2000ULL
#define RW_BURST_THRESHOLD 3U
#define RW_HIGH_ENTROPY_BITS 7.2

typedef struct {
    char path[PATH_MAX];
    char sha256[65];
    uint8_t *snapshot;
    size_t snapshot_len;
    double baseline_entropy;
} rw_canary_t;

typedef struct {
    uint64_t pid;
    uint64_t window_start_ms;
    unsigned spike_count;
} rw_burst_t;

struct kaal_ransomware_guard {
    struct kc_context *ctx;
    bool auto_freeze;
    rw_canary_t canaries[RW_MAX_CANARIES];
    size_t canary_count;
    rw_burst_t bursts[RW_MAX_BURST_PIDS];
};

#ifndef KAAL_HAVE_RUST_BRIDGE
double kaal_shannon_entropy(const uint8_t *buf, size_t len) {
    if (!buf || len == 0)
        return 0.0;
    size_t counts[256] = {0};
    for (size_t i = 0; i < len; ++i)
        ++counts[buf[i]];
    double entropy = 0.0;
    double total = (double)len;
    for (size_t i = 0; i < 256; ++i) {
        if (!counts[i])
            continue;
        double p = (double)counts[i] / total;
        entropy -= p * log2(p);
    }
    return entropy;
}
#endif

kaal_ransomware_guard_t *kaal_ransomware_create(struct kc_context *ctx, bool auto_freeze) {
    kaal_ransomware_guard_t *rg = calloc(1, sizeof(*rg));
    if (!rg)
        return NULL;
    rg->ctx = ctx;
    rg->auto_freeze = auto_freeze;
    return rg;
}

void kaal_ransomware_destroy(kaal_ransomware_guard_t *rg) {
    if (!rg)
        return;
    for (size_t i = 0; i < rg->canary_count; ++i)
        free(rg->canaries[i].snapshot);
    free(rg);
}

static const struct {
    const char *name;
    const char *content;
} k_decoys[] = {
    {".kaal_canary_doc.docx",
     "PK\x03\x04KAALCLAMAV_RANSOMWARE_CANARY_DOCX_DO_NOT_ENCRYPT\n"
     "Quarterly financial planning summary template (synthetic decoy file).\n"},
    {".kaal_canary_sheet.xlsx",
     "PK\x03\x04KAALCLAMAV_RANSOMWARE_CANARY_XLSX_DO_NOT_ENCRYPT\n"
     "Ledger export placeholder rows (synthetic decoy file).\n"},
    {".kaal_canary_report.pdf",
     "%PDF-1.7\n%KAALCLAMAV_RANSOMWARE_CANARY_PDF_DO_NOT_ENCRYPT\n"
     "1 0 obj << /Type /Catalog >> endobj\n%%EOF\n"},
    {".kaal_canary_key.pem",
     "-----BEGIN KAALCLAMAV CANARY DECOY KEY-----\n"
     "SYNTHETIC-DECOY-MATERIAL-NOT-A-REAL-PRIVATE-KEY-000000000000\n"
     "-----END KAALCLAMAV CANARY DECOY KEY-----\n"}};

bool kaal_ransomware_deploy_canaries(kaal_ransomware_guard_t *rg, const char *dir_path,
                                     kaal_tbw_tracker_t *tbw, char *err, size_t err_sz) {
    if (!rg || !dir_path || !*dir_path) {
        if (err && err_sz)
            snprintf(err, err_sz, "Invalid canary deployment directory");
        return false;
    }
    struct stat st;
    if (stat(dir_path, &st) < 0 || !S_ISDIR(st.st_mode)) {
        if (err && err_sz)
            snprintf(err, err_sz, "Canary directory unavailable: %s", dir_path);
        return false;
    }
    size_t deployed = 0;
    for (size_t i = 0; i < sizeof(k_decoys) / sizeof(k_decoys[0]); ++i) {
        if (rg->canary_count >= RW_MAX_CANARIES)
            break;
        char full[PATH_MAX];
        if (!kc_path(full, dir_path, k_decoys[i].name))
            continue;
        if (kaal_ransomware_is_canary(rg, full))
            continue;
        size_t len = strlen(k_decoys[i].content);
        int fd = open(full, O_WRONLY | O_CREAT | O_TRUNC | O_NOFOLLOW | O_CLOEXEC, 0600);
        if (fd < 0)
            continue;
        bool wrote = kc_write_all(fd, k_decoys[i].content, len);
        close(fd);
        if (!wrote) {
            unlink(full);
            continue;
        }
        if (tbw)
            kaal_tbw_record_temp_write(tbw, (uint64_t)len);

        rw_canary_t *slot = &rg->canaries[rg->canary_count];
        memset(slot, 0, sizeof(*slot));
        snprintf(slot->path, sizeof(slot->path), "%s", full);
        slot->snapshot = malloc(len);
        if (!slot->snapshot) {
            unlink(full);
            continue;
        }
        memcpy(slot->snapshot, k_decoys[i].content, len);
        slot->snapshot_len = len;
        slot->baseline_entropy = kaal_shannon_entropy(slot->snapshot, slot->snapshot_len);
        char why[256] = {0};
        if (!kc_sha256(full, slot->sha256, why, sizeof(why))) {
            free(slot->snapshot);
            slot->snapshot = NULL;
            unlink(full);
            continue;
        }
        ++rg->canary_count;
        ++deployed;
    }
    if (deployed == 0 && rg->canary_count == 0) {
        if (err && err_sz)
            snprintf(err, err_sz, "Could not deploy any canary files in %s", dir_path);
        return false;
    }
    return true;
}

static rw_canary_t *find_canary(kaal_ransomware_guard_t *rg, const char *path) {
    if (!rg || !path)
        return NULL;
    for (size_t i = 0; i < rg->canary_count; ++i) {
        if (!strcmp(rg->canaries[i].path, path))
            return &rg->canaries[i];
    }
    return NULL;
}

bool kaal_ransomware_is_canary(const kaal_ransomware_guard_t *rg, const char *path) {
    return find_canary((kaal_ransomware_guard_t *)rg, path) != NULL;
}

bool kaal_ransomware_restore_canary(kaal_ransomware_guard_t *rg, const char *path,
                                    kaal_tbw_tracker_t *tbw, char *err, size_t err_sz) {
    rw_canary_t *c = find_canary(rg, path);
    if (!c || !c->snapshot) {
        if (err && err_sz)
            snprintf(err, err_sz, "Canary snapshot not found");
        return false;
    }
    int fd = open(c->path, O_WRONLY | O_CREAT | O_TRUNC | O_NOFOLLOW | O_CLOEXEC, 0600);
    if (fd < 0) {
        if (err && err_sz)
            snprintf(err, err_sz, "Cannot restore canary: %s", strerror(errno));
        return false;
    }
    bool ok = kc_write_all(fd, c->snapshot, c->snapshot_len);
    close(fd);
    if (ok && tbw)
        kaal_tbw_record_temp_write(tbw, (uint64_t)c->snapshot_len);
    return ok;
}

bool kaal_ransomware_check_canaries(kaal_ransomware_guard_t *rg, kaal_tbw_tracker_t *tbw) {
    if (!rg)
        return true;
    bool all_intact = true;
    for (size_t i = 0; i < rg->canary_count; ++i) {
        rw_canary_t *c = &rg->canaries[i];
        char actual[65] = {0}, why[256] = {0};
        bool ok = kc_sha256(c->path, actual, why, sizeof(why)) && strcmp(actual, c->sha256) == 0;
        if (tbw && c->snapshot_len)
            kaal_tbw_record_read(tbw, (uint64_t)c->snapshot_len);
        if (!ok) {
            all_intact = false;
            if (rg->ctx) {
                kc_emit(rg->ctx, KC_ALERT, "ransomware.canary_tampered", c->path,
                        "CRITICAL_RANSOMWARE_DETECTED: decoy canary altered or deleted; "
                        "restoring snapshot.");
            }
            (void)kaal_ransomware_restore_canary(rg, c->path, tbw, NULL, 0);
        }
    }
    return all_intact;
}

void kaal_ransomware_remove_canaries(kaal_ransomware_guard_t *rg) {
    if (!rg)
        return;
    for (size_t i = 0; i < rg->canary_count; ++i) {
        (void)unlink(rg->canaries[i].path);
        free(rg->canaries[i].snapshot);
        rg->canaries[i].snapshot = NULL;
    }
    rg->canary_count = 0;
}

static bool is_scanner_temp_path(const char *path) {
    if (!path || !*path)
        return false;
    return strncmp(path, "/tmp/clamav-", 12) == 0 ||
           strncmp(path, "/var/tmp/clamav-", 16) == 0 ||
           strncmp(path, "/tmp/kaalclam-", 14) == 0 ||
           strncmp(path, "/tmp/kaal-security-", 19) == 0 ||
           strstr(path, "/clamav-") != NULL;
}

kaal_rw_verdict_t kaal_ransomware_on_entropy_sample(kaal_ransomware_guard_t *rg, uint64_t pid,
                                                    uint64_t pgid, const char *comm,
                                                    const char *path, double entropy_bits,
                                                    uint64_t now_ms) {
    if (!rg)
        return KAAL_RW_OK;
    if (is_scanner_temp_path(path))
        return KAAL_RW_OK;
    if (entropy_bits < RW_HIGH_ENTROPY_BITS)
        return KAAL_RW_OK;

    rw_burst_t *slot = &rg->bursts[pid % RW_MAX_BURST_PIDS];
    if (slot->pid != pid || now_ms < slot->window_start_ms ||
        (now_ms - slot->window_start_ms) > RW_BURST_WINDOW_MS) {
        slot->pid = pid;
        slot->window_start_ms = now_ms;
        slot->spike_count = 1;
        return KAAL_RW_ENTROPY_SPIKE;
    }
    ++slot->spike_count;
    if (slot->spike_count >= RW_BURST_THRESHOLD) {
        bool frozen = false;
        if (rg->auto_freeze && pgid > 1)
            frozen = kaal_contain_freeze_pgid(pgid, NULL, 0);
        if (rg->ctx) {
            char subj[128];
            snprintf(subj, sizeof(subj), "pid=%llu %s", (unsigned long long)pid,
                     comm ? comm : "?");
            kc_emit(rg->ctx, KC_ALERT, "ransomware.entropy_burst", subj,
                    "CRITICAL_RANSOMWARE_DETECTED: %u high-entropy writes (%.2f bits/B) in "
                    "<=%llums target=%s frozen=%d",
                    slot->spike_count, entropy_bits, (unsigned long long)RW_BURST_WINDOW_MS,
                    path ? path : "?", frozen);
        }
        return KAAL_RW_BURST_FREEZE;
    }
    return KAAL_RW_ENTROPY_SPIKE;
}

kaal_rw_verdict_t kaal_ransomware_on_write(kaal_ransomware_guard_t *rg, uint64_t pid,
                                           uint64_t pgid, const char *comm, const char *path,
                                           uint64_t now_ms, kaal_tbw_tracker_t *tbw) {
    if (!rg || !path)
        return KAAL_RW_OK;
    if (!kaal_ransomware_is_canary(rg, path) && is_scanner_temp_path(path))
        return KAAL_RW_OK;
    if (kaal_ransomware_is_canary(rg, path)) {
        rw_canary_t *c = find_canary(rg, path);
        char actual[65] = {0}, why[256] = {0};
        if (c && (!kc_sha256(c->path, actual, why, sizeof(why)) ||
                  strcmp(actual, c->sha256) != 0)) {
            bool frozen = false;
            if (rg->auto_freeze && pgid > 1)
                frozen = kaal_contain_freeze_pgid(pgid, NULL, 0);
            if (rg->ctx) {
                char subj[128];
                snprintf(subj, sizeof(subj), "pid=%llu %s", (unsigned long long)pid,
                         comm ? comm : "?");
                kc_emit(rg->ctx, KC_ALERT, "ransomware.canary_hit", subj,
                        "CRITICAL_RANSOMWARE_DETECTED: canary=%s tampered frozen=%d; restoring.",
                        path, frozen);
            }
            (void)kaal_ransomware_restore_canary(rg, path, tbw, NULL, 0);
            return KAAL_RW_CANARY_HIT;
        }
        return KAAL_RW_OK;
    }

    int fd = open(path, O_RDONLY | O_NOFOLLOW | O_CLOEXEC | O_NONBLOCK);
    if (fd < 0)
        return KAAL_RW_OK;
    uint8_t buf[65536];
    ssize_t n = read(fd, buf, sizeof(buf));
    close(fd);
    if (n <= 0)
        return KAAL_RW_OK;
    if (tbw)
        kaal_tbw_record_read(tbw, (uint64_t)n);
    double ent = kaal_shannon_entropy(buf, (size_t)n);
    return kaal_ransomware_on_entropy_sample(rg, pid, pgid, comm, path, ent, now_ms);
}
