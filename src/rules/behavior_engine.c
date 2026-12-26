/* SPDX-License-Identifier: GPL-2.0-or-later */
#include "kaal_json.h"
#include "kaal_rules.h"
#include "kaalclam.h"
#include <math.h>
#include <stdio.h>
#include <stdlib.h>
#include <string.h>

#define BH_MAX_PARENTS 256
#define BH_MAX_BEACONS 128

typedef struct {
    uint64_t ppid;
    uint64_t window_start_ms;
    unsigned shell_spawns;
} spawn_bucket_t;

typedef struct {
    char target[128];
    uint64_t last_ms;
    uint64_t n;
    double mean_ms;
    double m2;
} beacon_bucket_t;

struct kaal_behavior_ctx {
    struct kc_context *ctx;
    const kaal_ioc_store_t *iocs;
    spawn_bucket_t spawns[BH_MAX_PARENTS];
    beacon_bucket_t beacons[BH_MAX_BEACONS];
};

kaal_behavior_ctx_t *kaal_behavior_create(struct kc_context *ctx, const kaal_ioc_store_t *iocs) {
    kaal_behavior_ctx_t *b = calloc(1, sizeof(*b));
    if (!b)
        return NULL;
    b->ctx = ctx;
    b->iocs = iocs;
    return b;
}

void kaal_behavior_destroy(kaal_behavior_ctx_t *b) {
    free(b);
}

static bool is_shell_binary(const char *path) {
    if (!path)
        return false;
    const char *base = strrchr(path, '/');
    base = base ? base + 1 : path;
    return !strcmp(base, "sh") || !strcmp(base, "bash") || !strcmp(base, "dash") ||
           !strcmp(base, "zsh") || !strcmp(base, "powershell") || !strcmp(base, "pwsh") ||
           !strcmp(base, "cmd.exe");
}

static bool is_sensitive_cred_path(const char *path) {
    if (!path)
        return false;
    return strstr(path, "/.ssh/id_") || strstr(path, "/.aws/credentials") ||
           strstr(path, "/.kube/config") || strstr(path, "Login Data") ||
           strstr(path, "cookies.sqlite") || strstr(path, "key4.db") ||
           strstr(path, "login.keychain");
}

static bool is_archive_staging_path(const char *path) {
    if (!path)
        return false;
    bool in_tmp = !strncmp(path, "/tmp/", 5) || !strncmp(path, "/dev/shm/", 9) ||
                  strstr(path, "\\Temp\\") != NULL;
    if (!in_tmp)
        return false;
    size_t n = strlen(path);
    return (n > 7 && !strcmp(path + n - 7, ".tar.gz")) ||
           (n > 4 && !strcmp(path + n - 4, ".zip")) || (n > 3 && !strcmp(path + n - 3, ".7z"));
}

static void record_beacon(kaal_behavior_ctx_t *b, const kaal_event_t *evt) {
    if (!evt->target[0])
        return;
    uint64_t now_ms = evt->timestamp_ns ? evt->timestamp_ns / 1000000ULL : kc_mono_ms();
    beacon_bucket_t *slot = NULL;
    for (size_t i = 0; i < BH_MAX_BEACONS; ++i) {
        if (!strcmp(b->beacons[i].target, evt->target)) {
            slot = &b->beacons[i];
            break;
        }
        if (!slot && !b->beacons[i].target[0])
            slot = &b->beacons[i];
    }
    if (!slot)
        slot = &b->beacons[evt->pid % BH_MAX_BEACONS];
    if (strcmp(slot->target, evt->target) != 0) {
        memset(slot, 0, sizeof(*slot));
        snprintf(slot->target, sizeof(slot->target), "%.127s", evt->target);
        slot->last_ms = now_ms;
        return;
    }
    if (now_ms > slot->last_ms) {
        double dt = (double)(now_ms - slot->last_ms);
        ++slot->n;
        double diff = dt - slot->mean_ms;
        slot->mean_ms += diff / (double)slot->n;
        slot->m2 += diff * (dt - slot->mean_ms);
        slot->last_ms = now_ms;
        if (slot->n >= 6 && slot->mean_ms >= 500.0) {
            double sd = sqrt(slot->m2 / (double)(slot->n - 1));
            double cv = sd / slot->mean_ms;
            if (cv < 0.08 && b->ctx) {
                kc_emit_once(b->ctx, KC_REVIEW, "behavior.c2_beaconing", evt->target,
                             "Periodic outbound connection interval detected: mean_ms=%.1f "
                             "cv=%.4f samples=%llu process=%s pid=%llu",
                             slot->mean_ms, cv, (unsigned long long)slot->n, evt->comm,
                             (unsigned long long)evt->pid);
            }
        }
    }
}

void kaal_behavior_ingest_event(kaal_behavior_ctx_t *b, const kaal_event_t *evt) {
    if (!b || !evt || !b->ctx)
        return;
    uint64_t now_ms = evt->timestamp_ns ? evt->timestamp_ns / 1000000ULL : kc_mono_ms();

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
                     "Runtime kernel module load syscall observed via eBPF.");
    } else if (evt->type == KAAL_EVT_NET_CONNECT) {
        record_beacon(b, evt);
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
        if (evt->cmdline[0])
            kaal_behavior_inspect_cmdline(b, evt->pid, evt->comm, evt->exe_path, evt->cmdline);
    } else if (evt->type == KAAL_EVT_FILE_ACCESS) {
        if (is_sensitive_cred_path(evt->target)) {
            char subj[256];
            snprintf(subj, sizeof(subj), "pid=%llu %s", (unsigned long long)evt->pid, evt->comm);
            kc_emit_once(b->ctx, KC_REVIEW, "behavior.credential_access", subj,
                         "Sensitive credential store accessed: %s", evt->target);
        } else if (is_archive_staging_path(evt->target)) {
            kc_emit_once(b->ctx, KC_REVIEW, "behavior.archive_staging", evt->target,
                         "Temporary archive staged by pid=%llu (%s); check for exfiltration.",
                         (unsigned long long)evt->pid, evt->comm);
        }
    }
}

void kaal_behavior_inspect_cmdline(kaal_behavior_ctx_t *b, uint64_t pid, const char *comm,
                                   const char *exe, const char *cmdline) {
    if (!b || !b->ctx || !cmdline)
        return;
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
        if (has_remote_pipe_exec(cmd) || has_prompt_injection_marker(cmd)) {
            kc_emit_once(b->ctx, KC_ALERT, "agentic.mcp_shell_dropper", subj,
                         "MCP server '%s' command contains remote-fetch pipe or injection marker.",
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
                if (has_remote_pipe_exec(arg) || has_prompt_injection_marker(arg) || ioc) {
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
        ".config/claude/claude_desktop_config.json",
        ".config/Code/User/mcp.json",
        ".gemini/antigravity/mcp_config.json",
        ".gemini/settings.json",
        ".config/opencode/opencode.json",
        /* macOS Application Support */
        "Library/Application Support/Claude/claude_desktop_config.json",
        "Library/Application Support/Code/User/mcp.json",
        "Library/Application Support/Cursor/User/mcp.json",
        /* Windows AppData */
        "AppData/Roaming/Claude/claude_desktop_config.json",
        "AppData/Roaming/Code/User/mcp.json"};
    for (size_t i = 0; i < sizeof(rel_paths) / sizeof(*rel_paths); ++i) {
        char p[PATH_MAX];
        if (kc_path(p, home_dir, rel_paths[i]))
            kaal_behavior_inspect_mcp_file(b, p);
    }
}
