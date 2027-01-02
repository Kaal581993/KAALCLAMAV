/* SPDX-License-Identifier: GPL-2.0-or-later */
#ifndef KAAL_MCP_GUARD_H
#define KAAL_MCP_GUARD_H

#include "kaal_platform.h"
#include "kaal_tbw.h"
#include <stdbool.h>
#include <stddef.h>
#include <stdint.h>

#ifdef __cplusplus
extern "C" {
#endif

typedef enum {
    MCP_RISK_LOW = 0,
    MCP_RISK_MEDIUM = 1,
    MCP_RISK_HIGH = 2,
    MCP_RISK_CRITICAL = 3
} mcp_risk_t;

typedef struct {
    mcp_risk_t risk;
    char code[64];
    char file_path[PATH_MAX];
    size_t line;
    char indicator[128];
    char detail[512];
} mcp_finding_t;

typedef struct {
    char server_name[128];
    char config_path[PATH_MAX];
    char command[PATH_MAX];
    char args[1024];
    char env_summary[1024];
    char cwd[PATH_MAX];
    char resolved_target[PATH_MAX];
} mcp_server_entry_t;

typedef struct {
    mcp_finding_t *findings;
    size_t finding_count;
    size_t finding_cap;
    mcp_server_entry_t *servers;
    size_t server_count;
    size_t server_cap;
    size_t files_scanned;
    mcp_risk_t max_risk;
} mcp_audit_report_t;

typedef struct {
    char id[64];
    char server_name[128];
    char original_path[PATH_MAX];
    char vault_path[PATH_MAX];
    char manifest_path[PATH_MAX];
    char sha256[65];
    char reason[256];
    uint64_t quarantined_at_unix;
} mcp_quarantine_record_t;

const char *kaal_mcp_risk_name(mcp_risk_t risk);

void kaal_mcp_report_init(mcp_audit_report_t *rep);
void kaal_mcp_report_free(mcp_audit_report_t *rep);
void kaal_mcp_report_print(const mcp_audit_report_t *rep, bool as_json);

/* Discover platform MCP client config JSON files (returns count stored, up to max_paths). */
size_t kaal_mcp_discover_configs(const char *home_dir, char (*out_paths)[PATH_MAX],
                                 size_t max_paths);

/* Audit an MCP client JSON config file, extracting configured servers and scanning targets. */
bool kaal_mcp_audit_config(const char *config_path, const char *home_dir,
                           kaal_tbw_tracker_t *tbw, mcp_audit_report_t *rep);

/* Recursively audit a local file, script, manifest, tool schema, or repository directory. */
bool kaal_mcp_audit_path(const char *path, kaal_tbw_tracker_t *tbw, mcp_audit_report_t *rep);

/* Discover and audit all known MCP client configs for the given home directory. */
bool kaal_mcp_audit_all(const char *home_dir, kaal_tbw_tracker_t *tbw, mcp_audit_report_t *rep);

/* Runtime containment helpers integrated with OS telemetry callbacks. */
bool kaal_mcp_is_runner_comm(const char *comm);
bool kaal_mcp_is_sensitive_path(const char *target);
bool kaal_mcp_event_check_and_contain(struct kc_context *ctx, const kaal_event_t *evt,
                                      bool canary_hit);

/* Freeze/verify then hard-kill a process group (SIGSTOP -> SIGKILL / NtSuspend -> Terminate). */
bool kaal_mcp_kill_pgid(uint64_t pgid, char *err, size_t err_sz);

/* Move a file or directory into a non-executable quarantine vault with a JSON manifest. */
bool kaal_mcp_quarantine_path(const char *state_dir, const char *server_name,
                              const char *target_path, const char *reason,
                              kaal_tbw_tracker_t *tbw, mcp_quarantine_record_t *out_rec,
                              char *err, size_t err_sz);

/* Restore a quarantined MCP directory (or delegated regular file) back to its original path
 * (or `restore_to` if non-empty), restoring directory permissions safely. */
bool kaal_mcp_restore_quarantined(const char *state_dir, const char *id, const char *restore_to,
                                  kaal_tbw_tracker_t *tbw, char *err, size_t err_sz);

/* Back up config to `<config_path>.bak` and cleanly prune `server_name` while preserving JSON. */
bool kaal_mcp_prune_config_server(const char *config_path, const char *server_name,
                                  kaal_tbw_tracker_t *tbw, char *backup_out, size_t backup_sz,
                                  char *err, size_t err_sz);

/* Full removal workflow: optional PGID kill, safe optional quarantine, and config sanitization.
 * Only quarantines `explicit_target` (if provided) or an unambiguous non-runner regular-file
 * `command` — never auto-quarantines argument directories (e.g. `server-filesystem /proj`). */
bool kaal_mcp_remove_server_ex(const char *state_dir, const char *config_path,
                               const char *home_dir, const char *server_name, bool quarantine,
                               const char *explicit_target, uint64_t pgid,
                               kaal_tbw_tracker_t *tbw, char *err, size_t err_sz);

bool kaal_mcp_remove_server(const char *state_dir, const char *config_path,
                            const char *home_dir, const char *server_name,
                            bool quarantine, uint64_t pgid, kaal_tbw_tracker_t *tbw,
                            char *err, size_t err_sz);

void kaal_mcp_print_remediation_checklist(void);

#ifdef __cplusplus
}
#endif
#endif
