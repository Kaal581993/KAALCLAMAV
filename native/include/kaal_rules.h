/* SPDX-License-Identifier: GPL-2.0-or-later */
#ifndef KAAL_RULES_H
#define KAAL_RULES_H

#include "kaal_platform.h"
#include <stdbool.h>
#include <stddef.h>
#include <stdint.h>

#ifdef __cplusplus
extern "C" {
#endif

struct kc_context;

typedef enum {
    KAAL_IOC_CMDLINE = 1,
    KAAL_IOC_PATH = 2,
    KAAL_IOC_DOMAIN = 3,
    KAAL_IOC_IP = 4,
    KAAL_IOC_SHA256 = 5,
    KAAL_IOC_AGENTIC_TOOL = 6,
    KAAL_IOC_SPYWARE = 7
} kaal_ioc_type_t;

typedef struct {
    char id[64];
    char name[128];
    char category[64]; /* agentic_abuse, spyware, c2, credential_theft, apt */
    char severity[16]; /* alert, review */
    kaal_ioc_type_t type;
    char pattern[512];
} kaal_ioc_record_t;

typedef struct {
    kaal_ioc_record_t *records;
    size_t count;
    size_t capacity;
} kaal_ioc_store_t;

/* YARA / KaalYara-Compat rule engine */
typedef struct kaal_yara_engine kaal_yara_engine_t;

kaal_yara_engine_t *kaal_yara_create(void);
void kaal_yara_destroy(kaal_yara_engine_t *eng);
bool kaal_yara_load_dir(kaal_yara_engine_t *eng, const char *dir_path, unsigned *loaded_rules,
                        char *err, size_t err_sz);
bool kaal_yara_load_file(kaal_yara_engine_t *eng, const char *file_path, unsigned *loaded_rules,
                         char *err, size_t err_sz);
int kaal_yara_scan_buffer(const kaal_yara_engine_t *eng, const void *buf, size_t len,
                          const char *subject, struct kc_context *ctx);
int kaal_yara_scan_buffer_ex(const kaal_yara_engine_t *eng, const void *buf, size_t len,
                             const char *subject, struct kc_context *ctx,
                             int *out_alert_matches, int *out_review_matches);
int kaal_yara_scan_file(const kaal_yara_engine_t *eng, const char *path, struct kc_context *ctx);
int kaal_yara_scan_file_ex(const kaal_yara_engine_t *eng, const char *path, struct kc_context *ctx,
                           int *out_alert_matches, int *out_review_matches);
const char *kaal_yara_backend_name(void);

/* Dynamic NDJSON IOC store */
void kaal_ioc_init(kaal_ioc_store_t *store);
void kaal_ioc_destroy(kaal_ioc_store_t *store);
bool kaal_ioc_load_ndjson(kaal_ioc_store_t *store, const char *path, char *err, size_t err_sz);
const kaal_ioc_record_t *kaal_ioc_match_text(const kaal_ioc_store_t *store, kaal_ioc_type_t type,
                                             const char *text);
const kaal_ioc_record_t *kaal_ioc_match_sha256(const kaal_ioc_store_t *store, const char *hex64);

/* Real-time behavioral, agentic & spyware correlation engine */
typedef struct kaal_behavior_ctx kaal_behavior_ctx_t;

kaal_behavior_ctx_t *kaal_behavior_create(struct kc_context *ctx, const kaal_ioc_store_t *iocs);
void kaal_behavior_destroy(kaal_behavior_ctx_t *b);
void kaal_behavior_ingest_event(kaal_behavior_ctx_t *b, const kaal_event_t *evt);
void kaal_behavior_inspect_cmdline(kaal_behavior_ctx_t *b, uint64_t pid, const char *comm,
                                   const char *exe, const char *cmdline);
void kaal_behavior_inspect_mcp_file(kaal_behavior_ctx_t *b, const char *path);
void kaal_behavior_scan_agentic_harnesses(kaal_behavior_ctx_t *b, const char *home_dir);
bool kaal_behavior_check_mcp_escape(kaal_behavior_ctx_t *b, uint64_t pid, const char *comm,
                                    const char *workspace_root, const char *target_path);
bool kaal_behavior_is_supply_chain_lolbin(const char *parent_comm, const char *cmdline);

#ifdef __cplusplus
}
#endif
#endif
