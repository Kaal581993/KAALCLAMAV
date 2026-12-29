/* SPDX-License-Identifier: GPL-2.0-or-later */
#include "kaal_c2.h"
#include "kaal_json.h"
#include "kaal_rules.h"
#include "kaalclam.h"
#include <stdio.h>
#include <stdlib.h>
#include <string.h>

#define BH_MAX_PARENTS 256
#define BH_MAX_KILLCHAIN_PIDS 256
#define BH_KILLCHAIN_WINDOW_MS 60000ULL

typedef struct {
    uint64_t ppid;
    uint64_t window_start_ms;
    unsigned shell_spawns;
} spawn_bucket_t;

typedef struct {
    uint64_t pid;
    uint64_t ppid;
    uint64_t cred_read_ms;
    uint64_t stage_ms;
    uint64_t net_ms;
    bool alerted_killchain;
    char comm[64];
} killchain_bucket_t;

struct kaal_behavior_ctx {
    struct kc_context *ctx;
    const kaal_ioc_store_t *iocs;
    kaal_c2_detector_t *c2;
    spawn_bucket_t spawns[BH_MAX_PARENTS];
    killchain_bucket_t kc[BH_MAX_KILLCHAIN_PIDS];
};

kaal_behavior_ctx_t *kaal_behavior_create(struct kc_context *ctx, const kaal_ioc_store_t *iocs) {
    kaal_behavior_ctx_t *b = calloc(1, sizeof(*b));
    if (!b)
        return NULL;
    b->ctx = ctx;
    b->iocs = iocs;
    b->c2 = kaal_c2_create(ctx);
    return b;
}

void kaal_behavior_destroy(kaal_behavior_ctx_t *b) {
    if (!b)
        return;
    kaal_c2_destroy(b->c2);
    free(b);
}

static bool is_shell_binary(const char *path) {
    if (!path)
        return false;
    const char *base = strrchr(path, '/');
    base = base ? base + 1 : path;
    const char *bslash = strrchr(base, '\\');
    base = bslash ? bslash + 1 : base;
    return !strcmp(base, "sh") || !strcmp(base, "bash") || !strcmp(base, "dash") ||
           !strcmp(base, "zsh") || !strcmp(base, "powershell") || !strcmp(base, "pwsh") ||
           !strcmp(base, "cmd.exe") || !strcmp(base, "osascript");
}

static bool is_sensitive_cred_path(const char *path) {
    if (!path)
        return false;
    return strstr(path, "/.ssh/id_") || strstr(path, "/.aws/credentials") ||
           strstr(path, "/.kube/config") || strstr(path, "/.gnupg/") ||
           strstr(path, "Login Data") || strstr(path, "Cookies") ||
           strstr(path, "cookies.sqlite") || strstr(path, "Local State") ||
           strstr(path, "key4.db") || strstr(path, "login.keychain") ||
           strstr(path, "Microsoft\\Protect\\") || strstr(path, "Credentials");
}

static bool is_archive_staging_path(const char *path) {
    if (!path)
        return false;
    bool in_tmp = !strncmp(path, "/tmp/", 5) || !strncmp(path, "/dev/shm/", 9) ||
                  !strncmp(path, "/var/tmp/", 9) || strstr(path, "\\Temp\\") != NULL;
    if (!in_tmp)
        return false;
    size_t n = strlen(path);
    return (n > 7 && !strcmp(path + n - 7, ".tar.gz")) ||
           (n > 4 && !strcmp(path + n - 4, ".zip")) || (n > 3 && !strcmp(path + n - 3, ".7z"));
}

#ifndef KAAL_HAVE_RUST_BRIDGE
static bool is_pkg_or_agent_parent(const char *comm) {
    if (!comm || !*comm)
        return false;
    return !strcmp(comm, "npm") || !strcmp(comm, "npx") || !strcmp(comm, "pip") ||
           !strcmp(comm, "pip3") || !strcmp(comm, "uv") || !strcmp(comm, "cargo") ||
           !strcmp(comm, "brew") || !strcmp(comm, "claude") || !strcmp(comm, "cursor") ||
           !strcmp(comm, "windsurf") || !strcmp(comm, "node");
}
#endif

static bool is_lolbin_evasion_cmd(const char *s) {
    if (!s || !*s)
        return false;
    /* Cross-platform LOLBin / Gatekeeper / AMSI / loader evasion */
    return strstr(s, "xattr -d com.apple.quarantine") != NULL ||
           strstr(s, "osascript -e") != NULL ||
           strstr(s, "DYLD_INSERT_LIBRARIES") != NULL ||
           strstr(s, "LD_PRELOAD=") != NULL ||
           strstr(s, "LD_AUDIT=") != NULL ||
           strstr(s, "powershell -enc") != NULL ||
           strstr(s, "-encodedcommand") != NULL ||
           strstr(s, "-EncodedCommand") != NULL ||
           strstr(s, "rundll32 ") != NULL ||
           strstr(s, "mshta ") != NULL ||
           strstr(s, "certutil -urlcache") != NULL ||
           strstr(s, "CreateRemoteThread") != NULL ||
           strstr(s, "VirtualAllocEx") != NULL;
}

static bool is_temp_exec_path(const char *s) {
    if (!s || !*s)
        return false;
    return !strncmp(s, "/tmp/", 5) || !strncmp(s, "/var/tmp/", 9) || !strncmp(s, "/dev/shm/", 9) ||
           strstr(s, "\\Temp\\") != NULL || strstr(s, "/AppData/Local/Temp/") != NULL;
}

static bool has_remote_pipe_exec(const char *s) {
    if (!s || !*s)
        return false;
    bool has_fetch = strstr(s, "curl ") || strstr(s, "wget ") || strstr(s, "base64 -d") ||
                     strstr(s, "base64 --decode");
    bool has_exec = strstr(s, "| sh") || strstr(s, "| bash") || strstr(s, "| zsh") ||
                    strstr(s, "|sh") || strstr(s, "|bash") || strstr(s, "/dev/tcp/") ||
                    strstr(s, "nc -e") || strstr(s, "ncat --exec") || strstr(s, "socat exec:");
    return (has_fetch && has_exec) || strstr(s, "/dev/tcp/") != NULL ||
           strstr(s, "nc -e ") != NULL || strstr(s, "ncat --exec") != NULL ||
           strstr(s, "socat exec:") != NULL;
}

static bool has_prompt_injection_marker(const char *s) {
    if (!s || !*s)
        return false;
    return strstr(s, "ignore previous instructions") != NULL ||
           strstr(s, "ignore all previous instructions") != NULL ||
           strstr(s, "disregard all prior") != NULL;
}

#ifndef KAAL_HAVE_RUST_BRIDGE
bool kaal_behavior_is_supply_chain_lolbin(const char *parent_comm, const char *cmdline) {
    if (!cmdline || !*cmdline)
        return false;
    if (is_lolbin_evasion_cmd(cmdline))
        return true;
    if (is_pkg_or_agent_parent(parent_comm) &&
        (has_remote_pipe_exec(cmdline) || has_prompt_injection_marker(cmdline)))
        return true;
    return false;
}
#endif

static killchain_bucket_t *get_kc_slot(kaal_behavior_ctx_t *b, uint64_t key_pid, uint64_t ppid,
                                       const char *comm, uint64_t now_ms) {
    killchain_bucket_t *slot = &b->kc[key_pid % BH_MAX_KILLCHAIN_PIDS];
    if (slot->pid != key_pid) {
        memset(slot, 0, sizeof(*slot));
        slot->pid = key_pid;
        slot->ppid = ppid;
        snprintf(slot->comm, sizeof(slot->comm), "%s", comm ? comm : "?");
    }
    /* Expire stale stages older than 60s */
    if (slot->cred_read_ms && now_ms > slot->cred_read_ms &&
        (now_ms - slot->cred_read_ms) > BH_KILLCHAIN_WINDOW_MS) {
        slot->cred_read_ms = 0;
        slot->alerted_killchain = false;
    }
    if (slot->stage_ms && now_ms > slot->stage_ms &&
        (now_ms - slot->stage_ms) > BH_KILLCHAIN_WINDOW_MS)
        slot->stage_ms = 0;
    if (slot->net_ms && now_ms > slot->net_ms &&
        (now_ms - slot->net_ms) > BH_KILLCHAIN_WINDOW_MS)
        slot->net_ms = 0;
    return slot;
}

static void check_killchain_correlate(kaal_behavior_ctx_t *b, killchain_bucket_t *slot,
                                      uint64_t pid, const char *comm, const char *evidence) {
    if (!b->ctx || slot->alerted_killchain || !slot->cred_read_ms)
        return;
    if (slot->stage_ms || slot->net_ms) {
        slot->alerted_killchain = true;
        char subj[128];
        snprintf(subj, sizeof(subj), "pid=%llu %s", (unsigned long long)pid,
                 comm ? comm : slot->comm);
        kc_emit(b->ctx, KC_ALERT, "behavior.killchain_cred_exfil", subj,
                "60s PID-tree kill-chain correlated: cred_access=1 archive_stage=%d "
                "outbound_net=%d evidence=%s",
                slot->stage_ms != 0, slot->net_ms != 0, evidence ? evidence : "?");
    }
}

bool kaal_behavior_check_mcp_escape(kaal_behavior_ctx_t *b, uint64_t pid, const char *comm,
                                    const char *workspace_root, const char *target_path) {
    if (!workspace_root || !*workspace_root || !target_path || !*target_path)
        return false;
    size_t wlen = strlen(workspace_root);
    bool outside = (strncmp(target_path, workspace_root, wlen) != 0) ||
                   strstr(target_path, "..") != NULL;
    if (outside) {
        if (b && b->ctx) {
            char subj[128];
            snprintf(subj, sizeof(subj), "pid=%llu %s", (unsigned long long)pid,
                     comm ? comm : "mcp");
            kc_emit(b->ctx, KC_ALERT, "agentic.critical_escape", subj,
                    "CRITICAL_AGENTIC_ESCAPE: MCP child accessed path outside workspace '%s': %s",
                    workspace_root, target_path);
        }
        return true;
    }
    return false;
}

void kaal_behavior_ingest_event(kaal_behavior_ctx_t *b, const kaal_event_t *evt) {
    if (!b || !evt || !b->ctx)
        return;
    uint64_t now_ms = evt->timestamp_ns ? evt->timestamp_ns / 1000000ULL : kc_mono_ms();
    uint64_t tree_key = evt->ppid > 1 ? evt->ppid : evt->pid;
    killchain_bucket_t *slot = get_kc_slot(b, tree_key, evt->ppid, evt->comm, now_ms);

    if (evt->type == KAAL_EVT_PROC_PTRACE) {
        char subj[128];
        snprintf(subj, sizeof(subj), "pid=%llu %s", (unsigned long long)evt->pid, evt->comm);
        kc_emit_once(b->ctx, KC_REVIEW, "behavior.ptrace_attempt", subj,
                     "Cross-process ptrace attachment/injection syscall observed (uid=%llu).",
                     (unsigned long long)evt->uid);
    } else if (evt->type == KAAL_EVT_MODULE_LOAD) {
        char subj[128];
        snprintf(subj, sizeof(subj), "pid=%llu %s", (unsigned long long)evt->pid, evt->comm);
        kc_emit_once(b->ctx, KC_REVIEW, "behavior.kernel_module_load", subj,
                     "Runtime kernel module/kext load observed.");
    } else if (evt->type == KAAL_EVT_NET_CONNECT) {
        slot->net_ms = now_ms ? now_ms : 1;
        if (b->c2) {
            (void)kaal_c2_record_connect(b->c2, evt->pid, evt->comm, evt->target, now_ms,
                                         (evt->flags & KAAL_EVT_F_UNSIGNED) != 0);
        }
        if (b->iocs) {
            const kaal_ioc_record_t *ioc =
                kaal_ioc_match_text(b->iocs, KAAL_IOC_IP, evt->target);
            if (!ioc)
                ioc = kaal_ioc_match_text(b->iocs, KAAL_IOC_DOMAIN, evt->target);
            if (ioc) {
                kc_emit(b->ctx, !strcmp(ioc->severity, "alert") ? KC_ALERT : KC_REVIEW,
                        "ioc.network_match", evt->target, "id=%s name=%s category=%s process=%s",
                        ioc->id, ioc->name, ioc->category, evt->comm);
            }
        }
        check_killchain_correlate(b, slot, evt->pid, evt->comm, evt->target);
    } else if (evt->type == KAAL_EVT_PROC_EXEC || evt->type == KAAL_EVT_FILE_EXEC) {
        if (is_shell_binary(evt->target) && evt->ppid) {
            spawn_bucket_t *sb = &b->spawns[evt->ppid % BH_MAX_PARENTS];
            if (sb->ppid != evt->ppid || now_ms - sb->window_start_ms > 10000ULL) {
                sb->ppid = evt->ppid;
                sb->window_start_ms = now_ms;
                sb->shell_spawns = 1;
            } else if (++sb->shell_spawns >= 15) {
                char subj[128];
                snprintf(subj, sizeof(subj), "ppid=%llu", (unsigned long long)evt->ppid);
                kc_emit_once(b->ctx, KC_REVIEW, "behavior.agentic_shell_loop", subj,
                             "High-frequency shell-spawning loop (%u shells in <=10s); verify "
                             "autonomous agent harness or runaway script.",
                             sb->shell_spawns);
            }
        }
        if (evt->flags & KAAL_EVT_F_MEMFD) {
            char subj[128];
            snprintf(subj, sizeof(subj), "pid=%llu %s", (unsigned long long)evt->pid, evt->comm);
            kc_emit_once(b->ctx, KC_ALERT, "behavior.fileless_memfd", subj,
                         "Fileless memfd_create execution detected: %s", evt->exe_path);
        }
        if (evt->flags & KAAL_EVT_F_RWX_MAP) {
            char subj[128];
            snprintf(subj, sizeof(subj), "pid=%llu %s", (unsigned long long)evt->pid, evt->comm);
            kc_emit_once(b->ctx, KC_REVIEW, "behavior.rwx_anonymous_map", subj,
                         "Anonymous RWX memory mapping detected.");
        }
        if (evt->cmdline[0]) {
            kaal_behavior_inspect_cmdline(b, evt->pid, evt->comm, evt->exe_path, evt->cmdline);
            if (strstr(evt->cmdline, "tar ") || strstr(evt->cmdline, "zip ") ||
                strstr(evt->cmdline, "7z ")) {
                slot->stage_ms = now_ms ? now_ms : 1;
                check_killchain_correlate(b, slot, evt->pid, evt->comm, "archive_cmd");
            }
        }
    } else if (evt->type == KAAL_EVT_FILE_ACCESS) {
        if (is_sensitive_cred_path(evt->target)) {
            slot->cred_read_ms = now_ms ? now_ms : 1;
            char subj[256];
            snprintf(subj, sizeof(subj), "pid=%llu %s", (unsigned long long)evt->pid, evt->comm);
            kc_emit_once(b->ctx, KC_REVIEW, "behavior.credential_access", subj,
                         "Sensitive credential store accessed: %s", evt->target);
            check_killchain_correlate(b, slot, evt->pid, evt->comm, evt->target);
        } else if (is_archive_staging_path(evt->target)) {
            slot->stage_ms = now_ms ? now_ms : 1;
            kc_emit_once(b->ctx, KC_REVIEW, "behavior.archive_staging", evt->target,
                         "Temporary archive staged by pid=%llu (%s); check for exfiltration.",
                         (unsigned long long)evt->pid, evt->comm);
            check_killchain_correlate(b, slot, evt->pid, evt->comm, evt->target);
        }
    }
}

void kaal_behavior_inspect_cmdline(kaal_behavior_ctx_t *b, uint64_t pid, const char *comm,
                                   const char *exe, const char *cmdline) {
    if (!b || !b->ctx || !cmdline)
        return;
    if (kaal_behavior_is_supply_chain_lolbin(comm, cmdline)) {
        char subj[128];
        snprintf(subj, sizeof(subj), "pid=%llu %s", (unsigned long long)pid, comm ? comm : "?");
        kc_emit_once(b->ctx, KC_ALERT, "behavior.lolbin_or_supply_chain", subj,
                     "Suspicious LOLBin/evasion/supply-chain command detected: exe=%s",
                     exe ? exe : "?");
    }
    if (b->iocs) {
        const kaal_ioc_record_t *ioc = kaal_ioc_match_text(b->iocs, KAAL_IOC_CMDLINE, cmdline);
        if (!ioc)
            ioc = kaal_ioc_match_text(b->iocs, KAAL_IOC_AGENTIC_TOOL, cmdline);
        if (ioc) {
            char subj[128];
            snprintf(subj, sizeof(subj), "pid=%llu %s", (unsigned long long)pid, comm ? comm : "?");
            kc_emit_once(b->ctx, !strcmp(ioc->severity, "alert") ? KC_ALERT : KC_REVIEW,
                         "ioc.agentic_or_cmdline", subj,
                         "id=%s name=%s category=%s exe=%s", ioc->id, ioc->name, ioc->category,
                         exe ? exe : "?");
        }
    }
    unsigned flags = kc_ac_flags(&b->ctx->matcher, cmdline, strlen(cmdline));
    if (flags & (KC_AGENTIC | KC_SPYWARE)) {
        char subj[128];
        snprintf(subj, sizeof(subj), "pid=%llu %s", (unsigned long long)pid, comm ? comm : "?");
        kc_emit_once(b->ctx, KC_REVIEW, "behavior.agentic_or_spyware_args", subj,
                     "Suspicious agentic/spyware indicator flags=0x%x exe=%s", flags,
                     exe ? exe : "?");
    }
}

void kaal_behavior_inspect_mcp_file(kaal_behavior_ctx_t *b, const char *path) {
    if (!b || !b->ctx || !path)
        return;
    size_t len = 0;
    char *txt = kc_read_text(path, 512 * 1024, &len);
    if (!txt)
        return;

    kaal_json_t *root = kaal_json_parse(txt, len);
    if (!root || root->type != KAAL_JSON_OBJECT) {
        kaal_json_free(root);
        free(txt);
        return;
    }

    const kaal_json_t *servers = kaal_json_get(root, "mcpServers");
    if (!servers)
        servers = kaal_json_get(root, "servers");
    if (!servers || servers->type != KAAL_JSON_OBJECT) {
        kaal_json_free(root);
        free(txt);
        return;
    }

    for (size_t i = 0; i < servers->v.list.count; ++i) {
        const kaal_json_t *srv = servers->v.list.items[i];
        if (!srv || srv->type != KAAL_JSON_OBJECT || !srv->key)
            continue;
        const char *cmd = kaal_json_str(srv, "command", "");
        char subj[256];
        snprintf(subj, sizeof(subj), "%s#%s", path, srv->key);

        if (is_temp_exec_path(cmd)) {
            kc_emit_once(b->ctx, KC_REVIEW, "agentic.mcp_temp_executable", subj,
                         "MCP server '%s' launches executable from temporary directory: %s",
                         srv->key, cmd);
        }
        if (has_remote_pipe_exec(cmd) || has_prompt_injection_marker(cmd) ||
            is_lolbin_evasion_cmd(cmd)) {
            kc_emit_once(b->ctx, KC_ALERT, "agentic.mcp_shell_dropper", subj,
                         "MCP server '%s' command contains remote-fetch pipe, LOLBin, or injection "
                         "marker.",
                         srv->key);
        }

        const kaal_json_t *args = kaal_json_get(srv, "args");
        if (args && args->type == KAAL_JSON_ARRAY) {
            for (size_t j = 0; j < args->v.list.count; ++j) {
                const kaal_json_t *a = args->v.list.items[j];
                if (!a || a->type != KAAL_JSON_STRING || !a->v.string)
                    continue;
                const char *arg = a->v.string;
                const kaal_ioc_record_t *ioc =
                    b->iocs ? kaal_ioc_match_text(b->iocs, KAAL_IOC_AGENTIC_TOOL, arg) : NULL;
                if (has_remote_pipe_exec(arg) || has_prompt_injection_marker(arg) ||
                    is_lolbin_evasion_cmd(arg) || ioc) {
                    kc_emit_once(b->ctx, KC_ALERT, "agentic.mcp_arg_risk", subj,
                                 "MCP server '%s' arg[%zu] matched high-risk execution/injection "
                                 "pattern (ioc=%s).",
                                 srv->key, j, ioc ? ioc->id : "heuristic");
                } else if (is_sensitive_cred_path(arg)) {
                    kc_emit_once(b->ctx, KC_REVIEW, "agentic.mcp_credential_path", subj,
                                 "MCP server '%s' arg[%zu] references sensitive credential path.",
                                 srv->key, j);
                } else if (is_temp_exec_path(arg)) {
                    kc_emit_once(b->ctx, KC_REVIEW, "agentic.mcp_temp_script", subj,
                                 "MCP server '%s' arg[%zu] executes script from temporary path.",
                                 srv->key, j);
                }
            }
        }

        const kaal_json_t *env = kaal_json_get(srv, "env");
        if (env && env->type == KAAL_JSON_OBJECT) {
            for (size_t k = 0; k < env->v.list.count; ++k) {
                const kaal_json_t *ev = env->v.list.items[k];
                if (!ev || !ev->key)
                    continue;
                if (!strcmp(ev->key, "LD_PRELOAD") || !strcmp(ev->key, "LD_AUDIT") ||
                    !strcmp(ev->key, "DYLD_INSERT_LIBRARIES")) {
                    kc_emit_once(b->ctx, KC_ALERT, "agentic.mcp_loader_override", subj,
                                 "MCP server '%s' injects dynamic linker override %s.", srv->key,
                                 ev->key);
                }
            }
        }
    }

    kaal_json_free(root);
    free(txt);
}

void kaal_behavior_scan_agentic_harnesses(kaal_behavior_ctx_t *b, const char *home_dir) {
    if (!b || !home_dir || !*home_dir)
        return;
    static const char *rel_paths[] = {
        /* Cross-platform / Linux XDG */
        ".cursor/mcp.json",
        ".codeium/windsurf/mcp_config.json",
        ".config/claude/claude_desktop_config.json",
        ".config/Code/User/mcp.json",
        ".gemini/antigravity/mcp_config.json",
        ".gemini/settings.json",
        ".config/opencode/opencode.json",
        /* macOS Application Support */
        "Library/Application Support/Claude/claude_desktop_config.json",
        "Library/Application Support/Code/User/mcp.json",
        "Library/Application Support/Cursor/User/mcp.json",
        "Library/Application Support/Windsurf/mcp_config.json",
        /* Windows AppData */
        "AppData/Roaming/Claude/claude_desktop_config.json",
        "AppData/Roaming/Code/User/mcp.json",
        "AppData/Roaming/Windsurf/mcp_config.json"};
    for (size_t i = 0; i < sizeof(rel_paths) / sizeof(*rel_paths); ++i) {
        char p[PATH_MAX];
        if (kc_path(p, home_dir, rel_paths[i]))
            kaal_behavior_inspect_mcp_file(b, p);
    }
}
