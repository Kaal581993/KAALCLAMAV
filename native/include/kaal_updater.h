/* SPDX-License-Identifier: GPL-2.0-or-later */
#ifndef KAAL_UPDATER_H
#define KAAL_UPDATER_H

#include "kaal_tbw.h"
#include <stdbool.h>
#include <stddef.h>
#include <stdint.h>

#ifdef __cplusplus
extern "C" {
#endif

struct kc_context;

typedef struct {
    char state_dir[4096];
    char feed_manifest_url[1024];
    char clamav_mirror_url[1024];
    char trusted_pubkey_hex[65]; /* 32-byte Ed25519 public key hex */
    unsigned interval_sec;
    unsigned timeout_sec;
    bool verify_signatures;
    bool use_freshclam;
    bool allow_insecure_dev; /* Never enabled by default; for local unit tests only */
} kaal_updater_cfg_t;

typedef struct {
    bool clamav_updated;
    bool yara_updated;
    bool iocs_updated;
    bool rolled_back;
    char version_tag[64];
    char last_error[512];
    uint64_t timestamp_unix;
    uint64_t bytes_written;
} kaal_updater_result_t;

void kaal_updater_default_cfg(kaal_updater_cfg_t *cfg, const char *state_dir);
bool kaal_updater_verify_ed25519_file(const char *file_path, const char *sig_hex_or_b64,
                                      const uint8_t pubkey[32]);
bool kaal_updater_run_once(struct kc_context *ctx, const kaal_updater_cfg_t *cfg,
                           kaal_tbw_tracker_t *tbw, kaal_updater_result_t *res);
int kaal_updater_daemon(struct kc_context *ctx, const kaal_updater_cfg_t *cfg,
                        kaal_tbw_tracker_t *tbw);

#ifdef __cplusplus
}
#endif
#endif
