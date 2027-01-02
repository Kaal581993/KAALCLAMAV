/* SPDX-License-Identifier: GPL-2.0-or-later */
#include "kaal_firewall.h"
#include "kaal_ids.h"
#include "kaal_ipc.h"
#include "kaal_json.h"
#include "kaal_quarantine.h"
#include "kaal_ransomware.h"
#include "kaal_rules.h"
#include "kaal_updater.h"
#include "kaalclam.h"
#include "mcp_guard.h"
#include <errno.h>
#include <fcntl.h>
#include <getopt.h>
#include <pwd.h>
#include <stdarg.h>
#include <stdlib.h>
#include <string.h>
#include <sys/stat.h>
#include <sys/wait.h>
#include <time.h>
#include <unistd.h>
#ifdef _WIN32
#define lstat stat
#endif

#define MAX_RING_ALERTS 128
#define MAX_RING_GAPS 64

struct ipc_alert_item {
    uint64_t time_unix_ms;
    char level[16];
    char code[64];
    char subject[256];
    char detail[512];
};

struct daemon_ipc_state {
    struct kc_context *ctx;
    kaal_ipc_server_t *srv;
    kaal_plat_caps_t plat_caps;
    kaal_behavior_ctx_t *behavior;
    kaal_ransomware_guard_t *ransomware;
    kaal_ioc_store_t iocs;
    pid_t worker;
    int worker_fd;
    off_t worker_report_offset;
    bool scan_running;
    char active_scan_mode[32];
    uint64_t last_update_unix;
    char last_update_status[512];
    char feed_manifest_url[1024];
    char feed_pubkey_hex[65];
    /* Security findings (`alert` + `review`) kept separate from visibility limits (`unavailable`). */
    struct ipc_alert_item alerts[MAX_RING_ALERTS];
    size_t alert_head;
    size_t alert_count;
    struct ipc_alert_item gaps[MAX_RING_GAPS];
    size_t gap_head;
    size_t gap_count;
};

static void stop_handler(int signal_number) {
    (void)signal_number;
    kc_stop = 1;
}

static void usage(FILE *out) {
    fputs(
        "KAAL Security Agent (kaal-security-agent) " KC_VERSION
        " — Cross-platform kernel, spyware & agentic threat suite (C)\n"
        "Usage: kaal-security-agent [options]\n\n"
        "Scan & Monitor Modes:\n"
        "  --duration SEC          Observe input/system for SEC seconds (default 300; 0=snapshot)\n"
        "  --watch                 Real-time daemon mode (fanotify/eBPF/ETW + periodic sweeps)\n"
        "  --live                  Print new connection owners and review/coverage findings\n"
        "  --hands-off             Assume no user input during observation\n"
        "  --scan PATH             Signature scan scope (repeatable; replaces default paths)\n"
        "  --scan-full             Multi-threaded full system scan with exclusions\n"
        "  --scan-apps             Enumerate & scan installed OS packages/apps + integrity\n"
        "  --exclude PATH          Exclude path prefix during --scan-full (repeatable)\n"
        "  --threads N             Worker threads for --scan-full (1..16, default CPU count)\n"
        "  --scan-processes        Include accessible live executable file objects\n\n"
        "Signatures, Quarantine & Updates:\n"
        "  --no-signatures         Hardware/kernel/process checks only; no updater\n"
        "  --no-update             Use existing signatures without refreshing\n"
        "  --update-only           Refresh official signatures, then exit\n"
        "  --update-interval SEC   Refresh interval, 3600..86400 (default 14400)\n"
        "  --updater-timeout SEC   Updater timeout (default 120)\n"
        "  --quarantine-on-match   Opt-in: move confirmed malware/YARA alerts to quarantine\n"
        "  --quarantine-list       List quarantined items and exit\n"
        "  --quarantine-restore ID Restore quarantined item ID and exit\n"
        "  --quarantine-restore-to PATH  Optional destination path for --quarantine-restore\n"
        "  --quarantine-delete ID  Permanently delete quarantined item ID and exit\n\n"
        "Limits, SSD TBW & IPC:\n"
        "  --scan-timeout SEC      Engine time budget per file (default 20)\n"
        "  --max-file-mb MB        File scan size limit (default 512)\n"
        "  --max-total-mb MB       Total input-file byte budget (default 4096)\n"
        "  --max-files COUNT       File-count budget (default 5000)\n"
        "  --max-report-mb MB      Stop before report exceeds this limit (default 64)\n"
        "  --ssd-rated-tbw TB      Rated SSD endurance in TBW for wear % (default 600)\n"
        "  --ssd-budget-mb MB      Optional per-session write wear budget in MiB (0=unlimited)\n"
        "  --interval SEC          Process snapshot interval (default 30)\n"
        "  --journal-hours HOURS   Journal lookback (default 24)\n"
        "  --report FILE           New private JSONL report; existing files never overwritten\n"
        "  --state-dir DIR         Private signature/quarantine state (absolute path)\n"
        "  --ipc                   Enable local JSON-RPC IPC server for Qt6 UI\n"
        "  --ipc-socket PATH       Custom IPC Unix socket / Named Pipe endpoint\n"
        "  --export-logs FILE      Write a new private diagnostic JSON log bundle and exit\n"
        "  --canary-dir DIR        Deploy ransomware canary decoys in DIR during --watch\n"
        "  --firewall-print        Print safe default-deny firewall ruleset and exit\n"
        "  --firewall-backend NAME nftables | iptables | pf | netsh (default: host OS)\n\n"
        "MCP & Untrusted Tool Safety-Net:\n"
        "  mcp-audit [PATH|CONFIG] [--fix] [--json] [--state-dir DIR]\n"
        "  mcp-remove <SERVER> [--config PATH] [--quarantine] [--quarantine-target PATH] [--pgid PID] [--state-dir DIR]\n"
        "  mcp-restore <ID> [--to PATH] [--state-dir DIR]\n"
        "  ids-audit [--pcap FILE] [--sniff-sec SEC] [--iface IFACE] [--artifacts DIR] [--quarantine] [--ioc-file FILE] [--state-dir DIR]\n",
        out);
    fputs(
        "  --firewall-block-ip IP  Add IP/CIDR egress/ingress block rule (repeatable)\n"
        "  --firewall-isolate-uid UID  Drop outbound traffic from UID (repeatable)\n"
        "  --firewall-apply        Apply atomic nftables ruleset (requires root/CAP_NET_ADMIN)\n"
        "  --firewall-rollback     Delete inet kaalclamav nftables table and exit\n"
        "  --baseline-create FILE  Create SHA256 baseline of --scan paths\n"
        "  --baseline-check FILE   Compare files with an existing baseline\n"
        "  --self-test             Test native signature engine with an inert marker\n"
        "  --help                  Show help\n"
        "  --version               Show version\n\n"
        "Quarantine is opt-in (--quarantine-on-match); default mode is non-destructive.\n"
        "Exit: 0=completed, 1=signature alert, 2=incomplete coverage/error, 3=review findings\n",
        out);
}

static bool set_path(char out[PATH_MAX], const char *s) {
    if (!s || strlen(s) >= PATH_MAX)
        return false;
    memcpy(out, s, strlen(s) + 1);
    return true;
}

static int config(struct kc_config *c, int argc, char **argv) {
    memset(c, 0, sizeof(*c));
    c->duration = 300;
    c->interval = 30;
    c->update_interval = 14400;
    c->updater_timeout = 120;
    c->scan_timeout = 20;
    c->scan_threads = kaal_plat_cpu_count();
    if (c->scan_threads > 8)
        c->scan_threads = 8;
    c->max_files = 5000;
    c->journal_hours = 24;
    c->max_file_bytes = 512 * KC_MIB;
    c->max_total_bytes = 4096 * KC_MIB;
    c->max_report_bytes = 64 * KC_MIB;
    c->ssd_rated_tbw_tb = 600;
    c->update = true;
    c->signatures = true;
    c->desktop_uid = getuid();
    uint64_t sudo_uid;
    if (geteuid() == 0 && kc_number(getenv("SUDO_UID"), 1, UINT_MAX, &sudo_uid))
        c->desktop_uid = (uid_t)sudo_uid;
    struct passwd *pw = getpwuid(c->desktop_uid);
    if (!pw || !set_path(c->home, pw->pw_dir)) {
        fprintf(stderr, "kaalclamav: cannot determine user's home directory.\n");
        return -1;
    }
    if (geteuid() == 0)
        set_path(c->state, "/var/lib/kaalclam");
    else if (!kc_path(c->state, c->home, ".local/share/kaalclam"))
        return -1;
    kaal_ipc_default_endpoint(c->ipc_endpoint, sizeof(c->ipc_endpoint));

    enum {
        OPT_DURATION = 256,
        OPT_WATCH,
        OPT_LIVE,
        OPT_HANDS,
        OPT_SCAN,
        OPT_SCAN_FULL,
        OPT_SCAN_APPS,
        OPT_EXCLUDE,
        OPT_THREADS,
        OPT_SCAN_PROC,
        OPT_NO_SIG,
        OPT_NO_UPDATE,
        OPT_UPDATE_ONLY,
        OPT_UPDATE_INTERVAL,
        OPT_UPDATE_TIMEOUT,
        OPT_QUARANTINE_MATCH,
        OPT_QUARANTINE_LIST,
        OPT_QUARANTINE_RESTORE,
        OPT_QUARANTINE_RESTORE_TO,
        OPT_QUARANTINE_DELETE,
        OPT_SCAN_TIMEOUT,
        OPT_FILE_MB,
        OPT_TOTAL_MB,
        OPT_FILES,
        OPT_REPORT_MB,
        OPT_SSD_TBW,
        OPT_SSD_BUDGET,
        OPT_INTERVAL,
        OPT_HOURS,
        OPT_REPORT,
        OPT_STATE,
        OPT_IPC,
        OPT_IPC_SOCKET,
        OPT_EXPORT_LOGS,
        OPT_CANARY_DIR,
        OPT_FW_PRINT,
        OPT_FW_BACKEND,
        OPT_FW_BLOCK_IP,
        OPT_FW_ISOLATE_UID,
        OPT_FW_APPLY,
        OPT_FW_ROLLBACK,
        OPT_BASE_CREATE,
        OPT_BASE_CHECK,
        OPT_SELF_TEST,
        OPT_VERSION
    };
    static const struct option opts[] = {
        {"duration", required_argument, NULL, OPT_DURATION},
        {"watch", no_argument, NULL, OPT_WATCH},
        {"live", no_argument, NULL, OPT_LIVE},
        {"hands-off", no_argument, NULL, OPT_HANDS},
        {"scan", required_argument, NULL, OPT_SCAN},
        {"scan-full", no_argument, NULL, OPT_SCAN_FULL},
        {"scan-apps", no_argument, NULL, OPT_SCAN_APPS},
        {"exclude", required_argument, NULL, OPT_EXCLUDE},
        {"threads", required_argument, NULL, OPT_THREADS},
        {"scan-processes", no_argument, NULL, OPT_SCAN_PROC},
        {"no-signatures", no_argument, NULL, OPT_NO_SIG},
        {"no-update", no_argument, NULL, OPT_NO_UPDATE},
        {"update-only", no_argument, NULL, OPT_UPDATE_ONLY},
        {"update-interval", required_argument, NULL, OPT_UPDATE_INTERVAL},
        {"updater-timeout", required_argument, NULL, OPT_UPDATE_TIMEOUT},
        {"quarantine-on-match", no_argument, NULL, OPT_QUARANTINE_MATCH},
        {"quarantine-list", no_argument, NULL, OPT_QUARANTINE_LIST},
        {"quarantine-restore", required_argument, NULL, OPT_QUARANTINE_RESTORE},
        {"quarantine-restore-to", required_argument, NULL, OPT_QUARANTINE_RESTORE_TO},
        {"quarantine-delete", required_argument, NULL, OPT_QUARANTINE_DELETE},
        {"scan-timeout", required_argument, NULL, OPT_SCAN_TIMEOUT},
        {"max-file-mb", required_argument, NULL, OPT_FILE_MB},
        {"max-total-mb", required_argument, NULL, OPT_TOTAL_MB},
        {"max-files", required_argument, NULL, OPT_FILES},
        {"max-report-mb", required_argument, NULL, OPT_REPORT_MB},
        {"ssd-rated-tbw", required_argument, NULL, OPT_SSD_TBW},
        {"ssd-budget-mb", required_argument, NULL, OPT_SSD_BUDGET},
        {"interval", required_argument, NULL, OPT_INTERVAL},
        {"journal-hours", required_argument, NULL, OPT_HOURS},
        {"report", required_argument, NULL, OPT_REPORT},
        {"state-dir", required_argument, NULL, OPT_STATE},
        {"ipc", no_argument, NULL, OPT_IPC},
        {"ipc-socket", required_argument, NULL, OPT_IPC_SOCKET},
        {"export-logs", required_argument, NULL, OPT_EXPORT_LOGS},
        {"canary-dir", required_argument, NULL, OPT_CANARY_DIR},
        {"firewall-print", no_argument, NULL, OPT_FW_PRINT},
        {"firewall-backend", required_argument, NULL, OPT_FW_BACKEND},
        {"firewall-block-ip", required_argument, NULL, OPT_FW_BLOCK_IP},
        {"firewall-isolate-uid", required_argument, NULL, OPT_FW_ISOLATE_UID},
        {"firewall-apply", no_argument, NULL, OPT_FW_APPLY},
        {"firewall-rollback", no_argument, NULL, OPT_FW_ROLLBACK},
        {"baseline-create", required_argument, NULL, OPT_BASE_CREATE},
        {"baseline-check", required_argument, NULL, OPT_BASE_CHECK},
        {"self-test", no_argument, NULL, OPT_SELF_TEST},
        {"help", no_argument, NULL, 'h'},
        {"version", no_argument, NULL, OPT_VERSION},
        {NULL, 0, NULL, 0}};
    bool processes_requested = false;
    bool fw_print = false, fw_apply = false, fw_rollback = false;
    kaal_fw_policy_t fw_pol;
    kaal_fw_policy_default(&fw_pol);
    int option;
    while ((option = getopt_long(argc, argv, "h", opts, NULL)) != -1) {
        uint64_t n = 0, min = 1, max = 86400;
        bool number = false;
        switch (option) {
        case 'h':
            usage(stdout);
            return 1;
        case OPT_VERSION:
            puts("KAAL Security Agent " KC_VERSION);
            return 1;
        case OPT_SELF_TEST: {
            int r = kc_selftest_av();
            printf("Native ClamAV inert-marker self-test: %s\n", r ? "FAILED" : "passed");
            return r ? -1 : 1;
        }
        case OPT_WATCH:
            c->watch = true;
            break;
        case OPT_LIVE:
            c->live = true;
            break;
        case OPT_HANDS:
            c->hands_off = true;
            break;
        case OPT_SCAN_FULL:
            c->scan_full = true;
            c->duration = 0;
            if (c->max_files == 5000)
                c->max_files = 500000;
            if (c->max_total_bytes == 4096 * KC_MIB)
                c->max_total_bytes = 65536 * KC_MIB;
            break;
        case OPT_SCAN_APPS:
            c->scan_apps = true;
            c->duration = 0;
            break;
        case OPT_EXCLUDE:
            if (c->exclude_count >= KC_MAX_EXCLUDES) {
                fprintf(stderr, "kaalclamav: too many --exclude paths.\n");
                return -1;
            }
            c->exclude_paths[c->exclude_count++] = optarg;
            break;
        case OPT_THREADS:
            number = true;
            min = 1;
            max = 16;
            break;
        case OPT_QUARANTINE_MATCH:
            c->quarantine_on_match = true;
            break;
        case OPT_QUARANTINE_LIST:
            c->quarantine_list = true;
            break;
        case OPT_QUARANTINE_RESTORE:
            c->quarantine_restore_id = optarg;
            break;
        case OPT_QUARANTINE_RESTORE_TO:
            c->quarantine_restore_to = optarg;
            break;
        case OPT_QUARANTINE_DELETE:
            c->quarantine_delete_id = optarg;
            break;
        case OPT_IPC:
            c->daemon_ipc = true;
            break;
        case OPT_IPC_SOCKET:
            c->daemon_ipc = true;
            snprintf(c->ipc_endpoint, sizeof(c->ipc_endpoint), "%s", optarg);
            break;
        case OPT_EXPORT_LOGS:
            c->export_logs_path = optarg;
            break;
        case OPT_CANARY_DIR:
            c->canary_dir = optarg;
            break;
        case OPT_FW_PRINT:
            fw_print = true;
            break;
        case OPT_FW_BACKEND:
            if (!strcmp(optarg, "nftables"))
                fw_pol.backend = KAAL_FW_NFTABLES;
            else if (!strcmp(optarg, "iptables"))
                fw_pol.backend = KAAL_FW_IPTABLES;
            else if (!strcmp(optarg, "pf"))
                fw_pol.backend = KAAL_FW_PF;
            else if (!strcmp(optarg, "netsh"))
                fw_pol.backend = KAAL_FW_NETSH;
            else {
                fprintf(stderr, "kaalclamav: unknown firewall backend '%s'\n", optarg);
                return -1;
            }
            break;
        case OPT_FW_BLOCK_IP:
            if (!kaal_fw_policy_add_blocked_ip(&fw_pol, optarg)) {
                fprintf(stderr, "kaalclamav: invalid IP/CIDR '%s'\n", optarg);
                return -1;
            }
            break;
        case OPT_FW_ISOLATE_UID: {
            uint64_t u = 0;
            if (!kc_number(optarg, 1, UINT32_MAX, &u) ||
                !kaal_fw_policy_add_isolated_uid(&fw_pol, (uint32_t)u)) {
                fprintf(stderr, "kaalclamav: invalid UID '%s'\n", optarg);
                return -1;
            }
            break;
        }
        case OPT_FW_APPLY:
            fw_apply = true;
            break;
        case OPT_FW_ROLLBACK:
            fw_rollback = true;
            break;
        case OPT_NO_SIG:
            c->signatures = false;
            break;
        case OPT_NO_UPDATE:
            c->update = false;
            break;
        case OPT_UPDATE_ONLY:
            c->update_only = true;
            break;
        case OPT_SCAN:
            if (c->scan_path_count >= KC_MAX_PATHS) {
                fprintf(stderr, "kaalclamav: too many scan paths.\n");
                return -1;
            }
            c->scan_paths[c->scan_path_count++] = optarg;
            break;
        case OPT_SCAN_PROC:
            processes_requested = true;
            break;
        case OPT_REPORT:
            if (!set_path(c->report, optarg))
                return -1;
            break;
        case OPT_STATE:
            if (!set_path(c->state, optarg) || optarg[0] != '/') {
                fprintf(stderr, "kaalclamav: --state-dir must be an absolute path.\n");
                return -1;
            }
            break;
        case OPT_BASE_CREATE:
            c->baseline_create = optarg;
            break;
        case OPT_BASE_CHECK:
            c->baseline_check = optarg;
            break;
        case OPT_DURATION:
            number = true;
            min = 0;
            max = 86400;
            break;
        case OPT_UPDATE_INTERVAL:
            number = true;
            min = 3600;
            max = 86400;
            break;
        case OPT_UPDATE_TIMEOUT:
            number = true;
            max = 1800;
            break;
        case OPT_SCAN_TIMEOUT:
            number = true;
            max = 3600;
            break;
        case OPT_FILE_MB:
            number = true;
            max = 2048;
            break;
        case OPT_TOTAL_MB:
            number = true;
            max = 1048576;
            break;
        case OPT_REPORT_MB:
            number = true;
            max = 4096;
            break;
        case OPT_FILES:
            number = true;
            max = 1000000;
            break;
        case OPT_SSD_TBW:
            number = true;
            min = 10;
            max = 100000;
            break;
        case OPT_SSD_BUDGET:
            number = true;
            min = 0;
            max = 1048576;
            break;
        case OPT_INTERVAL:
            number = true;
            min = 5;
            max = 3600;
            break;
        case OPT_HOURS:
            number = true;
            max = 720;
            break;
        default:
            usage(stderr);
            return -1;
        }
        if (number) {
            if (!kc_number(optarg, min, max, &n)) {
                fprintf(stderr, "kaalclamav: invalid numeric option: %s\n", optarg);
                return -1;
            }
            switch (option) {
            case OPT_DURATION:
                c->duration = (unsigned)n;
                break;
            case OPT_THREADS:
                c->scan_threads = (unsigned)n;
                break;
            case OPT_UPDATE_INTERVAL:
                c->update_interval = (unsigned)n;
                break;
            case OPT_UPDATE_TIMEOUT:
                c->updater_timeout = (unsigned)n;
                break;
            case OPT_SCAN_TIMEOUT:
                c->scan_timeout = (unsigned)n;
                break;
            case OPT_FILE_MB:
                c->max_file_bytes = n * KC_MIB;
                break;
            case OPT_TOTAL_MB:
                c->max_total_bytes = n * KC_MIB;
                break;
            case OPT_REPORT_MB:
                c->max_report_bytes = n * KC_MIB;
                break;
            case OPT_FILES:
                c->max_files = (unsigned)n;
                break;
            case OPT_SSD_TBW:
                c->ssd_rated_tbw_tb = n;
                break;
            case OPT_SSD_BUDGET:
                c->ssd_session_budget_mb = n;
                break;
            case OPT_INTERVAL:
                c->interval = (unsigned)n;
                break;
            case OPT_HOURS:
                c->journal_hours = (unsigned)n;
                break;
            default:
                break;
            }
        }
    }

    if (fw_rollback) {
        char ferr[256] = {0};
        if (!kaal_fw_rollback(fw_pol.backend, ferr, sizeof(ferr))) {
            fprintf(stderr, "kaalclamav: firewall rollback failed: %s\n", ferr);
            return -1;
        }
        printf("Rolled back %s ruleset (table inet kaalclamav deleted).\n",
               kaal_fw_backend_name(fw_pol.backend));
        return 1;
    }
    if (fw_print) {
        char rules[8192];
        if (!kaal_fw_render(&fw_pol, rules, sizeof(rules))) {
            fprintf(stderr, "kaalclamav: failed to render firewall ruleset.\n");
            return -1;
        }
        fputs(rules, stdout);
        return 1;
    }
    if (fw_apply) {
        char ferr[256] = {0};
        if (!kaal_fw_apply(&fw_pol, ferr, sizeof(ferr))) {
            fprintf(stderr, "kaalclamav: firewall apply failed: %s\n", ferr);
            return -1;
        }
        printf("Applied atomic %s ruleset (table inet kaalclamav).\n",
               kaal_fw_backend_name(fw_pol.backend));
        return 1;
    }

    if (optind != argc || (c->baseline_create && c->baseline_check) ||
        (c->update_only && (!c->update || !c->signatures)) ||
        (c->update_only && (c->baseline_check || c->baseline_create)) ||
        ((c->baseline_check || c->baseline_create) && c->watch)) {
        fprintf(stderr, "kaalclamav: incompatible options or unexpected positional arguments.\n");
        return -1;
    }
    if (c->baseline_create && !c->scan_path_count) {
        fprintf(stderr, "kaalclamav: --baseline-create requires explicit --scan paths.\n");
        return -1;
    }
    if (!c->report[0] && !c->quarantine_list && !c->quarantine_restore_id &&
        !c->quarantine_delete_id) {
        char cwd[PATH_MAX];
        if (!getcwd(cwd, sizeof(cwd)))
            return -1;
        char leaf[128];
        struct timespec now;
        clock_gettime(CLOCK_REALTIME, &now);
        snprintf(leaf, sizeof(leaf), "KaalClam-report-%lld-%09ld-%ld.jsonl", (long long)now.tv_sec,
                 now.tv_nsec, (long)getpid());
        if (!kc_path(c->report, cwd, leaf))
            return -1;
    }
    c->scan_processes = processes_requested || (!c->scan_path_count && !c->scan_full && !c->scan_apps);
    return 0;
}

static void default_scope(struct kc_config *c, char paths[24][PATH_MAX]) {
    c->default_scope = true;
#ifdef __APPLE__
    const char *relative[] = {"Library/LaunchAgents", ".zshrc", ".zprofile", ".bash_profile",
                              ".bashrc", ".local/bin"};
    unsigned used = 0;
    for (size_t i = 0; i < sizeof(relative) / sizeof(*relative); ++i)
        if (kc_path(paths[used], c->home, relative[i]))
            c->scan_paths[c->scan_path_count++] = paths[used++];
    const char *system[] = {"/Library/LaunchAgents", "/Library/LaunchDaemons",
                            "/opt/homebrew/bin", "/usr/local/bin", "/tmp"};
    for (size_t i = 0; i < sizeof(system) / sizeof(*system); ++i)
        c->scan_paths[c->scan_path_count++] = system[i];
#else
    const char *relative[] = {".config/autostart",
                              ".config/autostart-scripts",
                              ".config/systemd/user",
                              ".config/environment.d",
                              ".config/plasma-workspace/env",
                              ".local/bin",
                              ".bashrc",
                              ".bash_profile",
                              ".profile",
                              ".zshrc",
                              ".zshenv",
                              ".config/fish/config.fish"};
    unsigned used = 0;
    for (size_t i = 0; i < sizeof(relative) / sizeof(*relative); ++i)
        if (kc_path(paths[used], c->home, relative[i]))
            c->scan_paths[c->scan_path_count++] = paths[used++];
    const char *system[] = {"/usr/local/bin",    "/usr/local/sbin",   "/etc/systemd/system",
                            "/etc/systemd/user", "/etc/udev/rules.d", "/etc/cron.d",
                            "/etc/cron.hourly",  "/dev/shm",          "/tmp"};
    for (size_t i = 0; i < sizeof(system) / sizeof(*system); ++i)
        c->scan_paths[c->scan_path_count++] = system[i];
#endif
}

static pid_t start_worker(struct kc_context *c, int *readfd) {
    int pipefd[2];
#ifdef __linux__
    if (pipe2(pipefd, O_CLOEXEC) < 0) {
#else
    if (pipe(pipefd) < 0 || fcntl(pipefd[0], F_SETFD, FD_CLOEXEC) < 0 ||
        fcntl(pipefd[1], F_SETFD, FD_CLOEXEC) < 0) {
#endif
        kc_emit(c, KC_GAP, "av.worker_pipe", "scan", "%s", strerror(errno));
        return 0;
    }
    pid_t pid = fork();
    if (pid < 0) {
        kc_emit(c, KC_GAP, "av.worker_fork", "scan", "%s", strerror(errno));
        close(pipefd[0]);
        close(pipefd[1]);
        return 0;
    }
    if (pid == 0) {
        signal(SIGPIPE, SIG_IGN);
        close(pipefd[0]);
        (void)setpgid(0, 0);
        int status = kc_av_worker(c, pipefd[1]);
        close(c->report_fd);
        _exit(status);
    }
    close(pipefd[1]);
    *readfd = pipefd[0];
    (void)setpgid(pid, pid);
    return pid;
}

static bool reap_worker(struct kc_context *c, pid_t *pid, int *readfd) {
    if (!*pid)
        return true;
    int status;
    pid_t r = waitpid(*pid, &status, WNOHANG);
    if (r == 0 || (r < 0 && errno == EINTR))
        return false;
    if (r < 0) {
        kc_emit(c, KC_GAP, "av.worker_wait", "scan", "%s", strerror(errno));
        *pid = 0;
        if (*readfd >= 0)
            close(*readfd);
        *readfd = -1;
        return true;
    }
    struct kc_stats s;
    size_t n = 0;
    while (n < sizeof(s)) {
        ssize_t got = read(*readfd, (char *)&s + n, sizeof(s) - n);
        if (got < 0 && errno == EINTR)
            continue;
        if (got <= 0)
            break;
        n += (size_t)got;
    }
    close(*readfd);
    *readfd = -1;
    *pid = 0;
    if (n == sizeof(s)) {
        c->stats.info += s.info;
        c->stats.review += s.review;
        c->stats.alerts += s.alerts;
        c->stats.gaps += s.gaps;
        c->stats.files += s.files;
        c->stats.bytes += s.bytes;
        c->stats.malware += s.malware;
        c->stats.limits += s.limits;
        c->stats.skipped += s.skipped;
        c->stats.quarantined += s.quarantined;
        kaal_tbw_record_read(&c->tbw, s.bytes);
    } else
        kc_emit(c, KC_GAP, "av.worker_incomplete", "scan",
                "Worker ended without complete statistics; signature coverage is incomplete.");
    if (WIFSIGNALED(status))
        kc_emit(c, KC_GAP, "av.worker_status", "scan",
                "worker terminated by signal=%d (%s); review preceding scan errors.",
                WTERMSIG(status), strsignal(WTERMSIG(status)));
    else if (!WIFEXITED(status) || WEXITSTATUS(status) != 0)
        kc_emit(c, KC_GAP, "av.worker_status", "scan",
                "worker_wait_status=%d exit_code=%d; review preceding scan errors.", status,
                WIFEXITED(status) ? WEXITSTATUS(status) : -1);
    return true;
}

static void explain_alert_human(const char *code, const char *level, const char *subject,
                                const char *detail, const char **out_summary,
                                const char **out_why, const char **out_action) {
    (void)subject;
    if (!code)
        code = "";
    if (!level)
        level = "";
    if (!detail)
        detail = "";

    if (!strcmp(code, "process.execution_metadata")) {
        *out_summary = "Desktop app maps runnable memory at runtime";
        *out_why = "Apps with built-in browsers, script engines, or graphics runtimes (like "
                   "Telegram, Zed, Chrome, or Slack) routinely do this for speed. Malware can "
                   "use a similar trick, so we flag it as a provenance check.";
        *out_action = "Safe to dismiss if you recognize the app";
    } else if (!strcmp(code, "input.write_handle")) {
        *out_summary = "Program has open access to a mouse, keyboard, or touchpad device";
        *out_why = (strstr(detail, "libinput-debug-events") || strstr(detail, "libinput-gestures"))
                       ? "This is a standard touchpad gesture helper reading your laptop trackpad."
                       : "Desktop compositors, gesture tools, and accessibility helpers need input "
                         "access; unexpected background tools should be verified.";
        *out_action = strstr(detail, "libinput") ? "Safe to dismiss" : "Verify provenance";
    } else if (!strcmp(code, "process.ld_preload_env")) {
        *out_summary = "Program started with a library preload override";
        *out_why = strstr(detail, "libstdbuf.so")
                       ? "GNU coreutils uses libstdbuf.so to stream output line-by-line (commonly "
                         "used by libinput-gestures). Not a threat."
                       : "Custom LD_PRELOAD/LD_AUDIT libraries can intercept calls inside a process. "
                         "Check where the library file lives and which app launched it.";
        *out_action = strstr(detail, "libstdbuf.so") ? "Safe to dismiss" : "Verify provenance";
    } else if (!strcmp(code, "network.other_namespace")) {
        *out_summary = "Isolated app/container network couldn't be inspected";
        *out_why = "Browsers (Chrome sandboxes) and containers place processes in separate network "
                   "namespaces. This is a visibility note, not a threat.";
        *out_action = "No action needed (coverage note)";
    } else if (!strcmp(code, "process.partial_permissions")) {
        *out_summary = "Some system process details were blocked by user permissions";
        *out_why = "Running without administrator/root access prevents inspecting other users' or "
                   "system processes. This is normal for a standard user scan.";
        *out_action = "No action needed (coverage note)";
    } else if (!strcmp(code, "kernel.bpf_inventory_unavailable")) {
        *out_summary = "Could not list loaded kernel eBPF programs";
        *out_why = "Reading loaded eBPF programs requires administrator/CAP_BPF privileges. It does "
                   "not mean anything malicious is loaded.";
        *out_action = "No action needed (coverage note)";
    } else if (!strcmp(code, "watch.fanotify_unavailable") || !strcmp(code, "watch.ebpf_privilege")) {
        *out_summary = "Advanced kernel monitoring unavailable without root";
        *out_why = "Linux requires root/CAP_SYS_ADMIN/CAP_BPF for fanotify and eBPF tracepoints. "
                   "The agent automatically fell back to standard unprivileged file watching.";
        *out_action = "No action needed (coverage note)";
    } else if (!strcmp(code, "av.scan_limit") || !strcmp(code, "av.total_scope_limit")) {
        *out_summary = "File or scan budget limit reached before finishing";
        *out_why = "Large binaries or total scan-size limits stop the scanner early to protect disk "
                   "wear and speed. This is incomplete coverage, not a malware detection.";
        *out_action = "No action needed (coverage note)";
    } else if (!strcmp(code, "yara.rule_match")) {
        if (!strcmp(level, "review")) {
            *out_summary = "Suspicious keyword matched an advisory rule";
            *out_why = "Rule-based text/pattern matching can trigger on legitimate developer, "
                       "AI, or automation libraries. Check whether you recognize the file.";
            *out_action = "Verify provenance";
        } else {
            *out_summary = "High-confidence pattern match — inspect this file";
            *out_why = "Multiple threat-indicator strings matched this file. Note: AI or security "
                       "tools that embed prompt-safety phrases can occasionally false-positive.";
            *out_action = "Investigate now";
        }
    } else if (!strcmp(code, "av.signature_match") || !strcmp(code, "quarantine.sealed")) {
        *out_summary = "Known malware signature matched";
        *out_why = "The signature engine matched a known malicious pattern. Review the file path "
                   "and restore from quarantine only if you are certain it is a false positive.";
        *out_action = "Investigate now";
    } else if (!strncmp(code, "mcp.", 4)) {
        *out_summary = "MCP / AI tool safety warning";
        *out_why = "An AI assistant tool configuration or runner triggered a safety rule "
                   "(workspace escape, sensitive file access, or suspicious hook).";
        *out_action = !strcmp(level, "alert") ? "Investigate now" : "Verify provenance";
    } else if (!strncmp(code, "ids.", 4)) {
        *out_summary = "Network intrusion or packet anomaly detected";
        *out_why = "Packet/sniffer inspection flagged a port scan, ARP flip, high-entropy DNS "
                   "query, cleartext secret leak, shell payload, or known IOC.";
        *out_action = !strcmp(level, "alert") ? "Investigate now" : "Verify provenance";
    } else if (!strncmp(code, "rootkit.", 8)) {
        *out_summary = "Rootkit / implant persistence indicator";
        *out_why = "An unexpected preload file, known rootkit module name, or anonymous memory "
                   "executable was observed (heuristic check, not zero-day proof).";
        *out_action = !strcmp(level, "alert") ? "Investigate now" : "Verify provenance";
    } else if (!strcmp(level, "unavailable")) {
        *out_summary = "Visibility limit (not a threat)";
        *out_why = "The agent could not inspect this item due to OS permissions or scan limits.";
        *out_action = "No action needed (coverage note)";
    } else if (!strcmp(level, "alert")) {
        *out_summary = "Security alert — review recommended";
        *out_why = "An indicator crossed the alert threshold during inspection.";
        *out_action = "Investigate now";
    } else {
        *out_summary = "Informational review item";
        *out_why = "Something unusual was noted for human review; not proof of malware.";
        *out_action = "Verify provenance";
    }
}

static void push_ring_item(struct ipc_alert_item *ring, size_t cap, size_t *head, size_t *count,
                           enum kc_level level, uint64_t ts_ms, const char *code,
                           const char *subject, const char *detail, kaal_ipc_server_t *srv,
                           bool broadcast) {
    static const char *lnames[] = {"info", "review", "alert", "unavailable"};
    /* Never let a `review` item overwrite an existing `alert` slot if the ring is full. */
    size_t write_idx = *head;
    if (*count == cap && level == KC_REVIEW) {
        bool found = false;
        for (size_t i = 0; i < cap; ++i) {
            size_t idx = (*head + i) % cap;
            if (strcmp(ring[idx].level, "alert") != 0) {
                write_idx = idx;
                found = true;
                break;
            }
        }
        if (!found)
            return;
    } else {
        *head = (*head + 1) % cap;
        if (*count < cap)
            ++(*count);
    }
    struct ipc_alert_item *slot = &ring[write_idx];
    slot->time_unix_ms = ts_ms ? ts_ms : (uint64_t)time(NULL) * 1000ULL;
    snprintf(slot->level, sizeof(slot->level), "%s", lnames[level]);
    snprintf(slot->code, sizeof(slot->code), "%s", code ? code : "");
    snprintf(slot->subject, sizeof(slot->subject), "%s", subject ? subject : "");
    snprintf(slot->detail, sizeof(slot->detail), "%s", detail ? detail : "");

    if (broadcast && srv) {
        const char *sum = "", *why = "", *act = "";
        explain_alert_human(slot->code, slot->level, slot->subject, slot->detail, &sum, &why, &act);
        char *ec = kc_json_escape(slot->code);
        char *es = kc_json_escape(slot->subject);
        char *ed = kc_json_escape(slot->detail);
        char *esum = kc_json_escape(sum);
        char *eact = kc_json_escape(act);
        char *notif = NULL;
        if (asprintf(&notif,
                     "{\"event\":\"alert.new\",\"level\":\"%s\",\"code\":\"%s\","
                     "\"subject\":\"%s\",\"detail\":\"%s\",\"summary\":\"%s\",\"action\":\"%s\"}",
                     slot->level, ec ? ec : "", es ? es : "", ed ? ed : "", esum ? esum : "",
                     eact ? eact : "") > 0) {
            kaal_ipc_server_broadcast(srv, notif);
            free(notif);
        }
        free(ec);
        free(es);
        free(ed);
        free(esum);
        free(eact);
    }
}

static void on_emit_ring(enum kc_level level, const char *code, const char *subject,
                         const char *detail, void *user_data) {
    struct daemon_ipc_state *st = (struct daemon_ipc_state *)user_data;
    if (!st || level == KC_INFO)
        return;
    if (level == KC_GAP) {
        push_ring_item(st->gaps, MAX_RING_GAPS, &st->gap_head, &st->gap_count, level, 0, code,
                       subject, detail, st->srv, false);
        return;
    }
    push_ring_item(st->alerts, MAX_RING_ALERTS, &st->alert_head, &st->alert_count, level, 0, code,
                   subject, detail, st->srv, true);
}

/* Replay alert/review/gap lines appended by the forked scan worker into the parent's IPC rings
 * so the UI never shows `malware: N` while leaving the Alerts table empty. */
static void replay_worker_report_findings(struct daemon_ipc_state *st) {
    if (!st || !st->ctx || !st->ctx->cfg.report[0])
        return;
    int fd = open(st->ctx->cfg.report, O_RDONLY | O_NOFOLLOW | O_CLOEXEC);
    if (fd < 0)
        return;
    if (st->worker_report_offset > 0)
        (void)lseek(fd, st->worker_report_offset, SEEK_SET);
    FILE *fp = fdopen(fd, "r");
    if (!fp) {
        close(fd);
        return;
    }
    char *line = NULL;
    size_t lcap = 0;
    ssize_t llen;
    while ((llen = getline(&line, &lcap, fp)) > 0) {
        kaal_json_t *obj = kaal_json_parse(line, (size_t)llen);
        if (!obj)
            continue;
        const char *lvl = kaal_json_str(obj, "level", "");
        const char *code = kaal_json_str(obj, "code", "");
        const char *subj = kaal_json_str(obj, "subject", "");
        const char *det = kaal_json_str(obj, "detail", "");
        uint64_t ts = (uint64_t)kaal_json_int(obj, "time_unix_ms", 0);
        if (!strcmp(lvl, "alert")) {
            push_ring_item(st->alerts, MAX_RING_ALERTS, &st->alert_head, &st->alert_count,
                           KC_ALERT, ts, code, subj, det, st->srv, true);
        } else if (!strcmp(lvl, "review")) {
            push_ring_item(st->alerts, MAX_RING_ALERTS, &st->alert_head, &st->alert_count,
                           KC_REVIEW, ts, code, subj, det, st->srv, false);
        } else if (!strcmp(lvl, "unavailable")) {
            push_ring_item(st->gaps, MAX_RING_GAPS, &st->gap_head, &st->gap_count, KC_GAP, ts,
                           code, subj, det, st->srv, false);
        }
        kaal_json_free(obj);
    }
    free(line);
    off_t end_off = ftello(fp);
    if (end_off >= 0)
        st->worker_report_offset = end_off;
    fclose(fp);
}

static char *read_report_tail_escaped(const char *path, size_t max_bytes) {
    if (!path || !*path)
        return strdup("");
    int fd = open(path, O_RDONLY | O_NOFOLLOW);
    if (fd < 0)
        return strdup("");
    struct stat sb;
    if (fstat(fd, &sb) < 0 || !S_ISREG(sb.st_mode)) {
        close(fd);
        return strdup("");
    }
    off_t sz = sb.st_size;
    off_t start = sz > (off_t)max_bytes ? sz - (off_t)max_bytes : 0;
    size_t want = (size_t)(sz - start);
    char *raw = calloc(1, want + 1);
    if (!raw) {
        close(fd);
        return strdup("");
    }
    if (start > 0)
        (void)lseek(fd, start, SEEK_SET);
    size_t got = 0;
    while (got < want) {
        ssize_t n = read(fd, raw + got, want - got);
        if (n <= 0)
            break;
        got += (size_t)n;
    }
    close(fd);
    raw[got] = '\0';
    char *slice = raw;
    if (start > 0) {
        char *nl = strchr(raw, '\n');
        if (nl)
            slice = nl + 1;
    }
    char *esc = kc_json_escape(slice);
    free(raw);
    return esc ? esc : strdup("");
}

/* Bounded checked append helper preventing snprintf return-value underflow / OOB writes. */
static bool sb_appendf(char **buf, size_t *cap, size_t *pos, const char *fmt, ...) {
    if (!buf || !cap || !pos || !fmt)
        return false;
    va_list ap;
    va_start(ap, fmt);
    int need = vsnprintf(NULL, 0, fmt, ap);
    va_end(ap);
    if (need < 0)
        return false;
    size_t add = (size_t)need;
    if (add > (size_t)-1 - *pos - 1)
        return false;
    size_t req = *pos + add + 1;
    if (req > *cap) {
        size_t ncap = *cap ? *cap : 4096;
        while (ncap < req) {
            if (ncap > ((size_t)-1) / 2) {
                ncap = req;
                break;
            }
            ncap *= 2;
        }
        char *nbuf = realloc(*buf, ncap);
        if (!nbuf)
            return false;
        *buf = nbuf;
        *cap = ncap;
    }
    va_start(ap, fmt);
    int wrote = vsnprintf(*buf + *pos, *cap - *pos, fmt, ap);
    va_end(ap);
    if (wrote < 0 || (size_t)wrote >= *cap - *pos)
        return false;
    *pos += (size_t)wrote;
    return true;
}

static char *build_diagnostic_bundle_json(struct daemon_ipc_state *st, int64_t id,
                                          bool include_id) {
    kaal_tbw_snapshot_t tbw;
    kaal_tbw_snapshot(&st->ctx->tbw, &tbw);
    char fc_path[PATH_MAX] = {0};
    bool has_fc = kc_find_freshclam(fc_path);
    char *esc_hook = kc_json_escape(st->plat_caps.backend_summary);
    char *esc_upd = kc_json_escape(st->last_update_status);
    char *esc_drv = kc_json_escape(tbw.drive_label);
    char *esc_dev = kc_json_escape(tbw.device_name);
    char *esc_rep = kc_json_escape(st->ctx->cfg.report);
    char *esc_fc = kc_json_escape(has_fc ? fc_path : "");
    char *esc_tail = read_report_tail_escaped(st->ctx->cfg.report, 32 * 1024);

    size_t cap = 4096;
    size_t pos = 0;
    char *buf = malloc(cap);
    if (!buf) {
        free(esc_hook);
        free(esc_upd);
        free(esc_drv);
        free(esc_dev);
        free(esc_rep);
        free(esc_fc);
        free(esc_tail);
        return NULL;
    }
    buf[0] = '\0';

    bool ok = true;
    if (include_id)
        ok = sb_appendf(&buf, &cap, &pos, "{\"id\":%lld,\"ok\":true,\"bundle\":{", (long long)id);
    else
        ok = sb_appendf(&buf, &cap, &pos, "{");

    if (ok) {
        ok = sb_appendf(
            &buf, &cap, &pos,
            "\"generated_unix\":%llu,\"version\":\"%s\",\"yara_backend\":\"%s\","
            "\"hooks\":\"%s\",\"privileged\":%s,\"fanotify\":%s,\"ebpf\":%s,"
            "\"freshclam_found\":%s,\"freshclam_path\":\"%s\","
            "\"custom_feed_configured\":%s,\"quarantine_on_match\":%s,"
            "\"last_update_unix\":%llu,\"last_update_status\":\"%s\","
            "\"report_path\":\"%s\","
            "\"counters\":{\"files\":%llu,\"malware\":%llu,\"review\":%llu,"
            "\"gaps\":%llu,\"limits\":%llu,\"quarantined\":%llu},"
            "\"tbw\":{\"drive_label\":\"%s\",\"device_name\":\"%s\","
            "\"read_bytes\":%llu,\"write_bytes\":%llu,\"estimated_nand_bytes\":%llu,"
            "\"tbw_consumed\":%.12f,\"rated_tbw_pct\":%.9f},\"alerts\":[",
            (unsigned long long)time(NULL), KC_VERSION, kaal_yara_backend_name(),
            esc_hook ? esc_hook : "", st->plat_caps.privileged ? "true" : "false",
            st->plat_caps.fanotify_active ? "true" : "false",
            st->plat_caps.ebpf_active ? "true" : "false", has_fc ? "true" : "false",
            esc_fc ? esc_fc : "", st->feed_manifest_url[0] ? "true" : "false",
            st->ctx->cfg.quarantine_on_match ? "true" : "false",
            (unsigned long long)st->last_update_unix, esc_upd ? esc_upd : "",
            esc_rep ? esc_rep : "", (unsigned long long)st->ctx->stats.files,
            (unsigned long long)st->ctx->stats.malware, (unsigned long long)st->ctx->stats.review,
            (unsigned long long)st->ctx->stats.gaps, (unsigned long long)st->ctx->stats.limits,
            (unsigned long long)st->ctx->stats.quarantined, esc_drv ? esc_drv : "",
            esc_dev ? esc_dev : "", (unsigned long long)tbw.read_bytes,
            (unsigned long long)tbw.write_bytes, (unsigned long long)tbw.estimated_nand_bytes,
            tbw.tbw_consumed, tbw.rated_tbw_pct);
    }

    size_t start = st->alert_count < MAX_RING_ALERTS ? 0 : st->alert_head;
    for (size_t i = 0; ok && i < st->alert_count; ++i) {
        size_t idx = (start + i) % MAX_RING_ALERTS;
        const struct ipc_alert_item *it = &st->alerts[idx];
        const char *sum = "", *why = "", *act = "";
        explain_alert_human(it->code, it->level, it->subject, it->detail, &sum, &why, &act);
        char *ec = kc_json_escape(it->code);
        char *es = kc_json_escape(it->subject);
        char *ed = kc_json_escape(it->detail);
        char *esum = kc_json_escape(sum);
        char *ewhy = kc_json_escape(why);
        char *eact = kc_json_escape(act);
        ok = sb_appendf(&buf, &cap, &pos,
                        "%s{\"time_unix_ms\":%llu,\"level\":\"%s\",\"code\":\"%s\","
                        "\"subject\":\"%s\",\"detail\":\"%s\",\"summary\":\"%s\","
                        "\"why\":\"%s\",\"action\":\"%s\"}",
                        i ? "," : "", (unsigned long long)it->time_unix_ms, it->level,
                        ec ? ec : "", es ? es : "", ed ? ed : "", esum ? esum : "",
                        ewhy ? ewhy : "", eact ? eact : "");
        free(ec);
        free(es);
        free(ed);
        free(esum);
        free(ewhy);
        free(eact);
    }
    if (ok)
        ok = sb_appendf(&buf, &cap, &pos, "],\"coverage_gaps\":[");
    size_t gstart = st->gap_count < MAX_RING_GAPS ? 0 : st->gap_head;
    for (size_t i = 0; ok && i < st->gap_count; ++i) {
        size_t idx = (gstart + i) % MAX_RING_GAPS;
        const struct ipc_alert_item *it = &st->gaps[idx];
        const char *sum = "", *why = "", *act = "";
        explain_alert_human(it->code, it->level, it->subject, it->detail, &sum, &why, &act);
        char *ec = kc_json_escape(it->code);
        char *es = kc_json_escape(it->subject);
        char *ed = kc_json_escape(it->detail);
        char *esum = kc_json_escape(sum);
        char *ewhy = kc_json_escape(why);
        char *eact = kc_json_escape(act);
        ok = sb_appendf(&buf, &cap, &pos,
                        "%s{\"time_unix_ms\":%llu,\"level\":\"%s\",\"code\":\"%s\","
                        "\"subject\":\"%s\",\"detail\":\"%s\",\"summary\":\"%s\","
                        "\"why\":\"%s\",\"action\":\"%s\"}",
                        i ? "," : "", (unsigned long long)it->time_unix_ms, it->level,
                        ec ? ec : "", es ? es : "", ed ? ed : "", esum ? esum : "",
                        ewhy ? ewhy : "", eact ? eact : "");
        free(ec);
        free(es);
        free(ed);
        free(esum);
        free(ewhy);
        free(eact);
    }
    if (ok) {
        ok = sb_appendf(&buf, &cap, &pos, "],\"report_tail_jsonl\":\"%s\"}%s",
                        esc_tail ? esc_tail : "", include_id ? "}" : "\n");
    }

    free(esc_hook);
    free(esc_upd);
    free(esc_drv);
    free(esc_dev);
    free(esc_rep);
    free(esc_fc);
    free(esc_tail);
    if (!ok) {
        free(buf);
        return NULL;
    }
    return buf;
}

static void on_platform_event(const kaal_event_t *evt, void *user_data) {
    struct daemon_ipc_state *st = (struct daemon_ipc_state *)user_data;
    if (!st)
        return;
    if (st->behavior)
        kaal_behavior_ingest_event(st->behavior, evt);
    if (st->ransomware && evt && evt->type == KAAL_EVT_FILE_ACCESS && evt->target[0]) {
        kaal_rw_verdict_t act = kaal_ransomware_on_write(
            st->ransomware, evt->pid, evt->ppid ? evt->ppid : evt->pid, evt->comm, evt->target,
            evt->timestamp_ns ? evt->timestamp_ns / 1000000ULL : kc_mono_ms(), &st->ctx->tbw);
        if (act == KAAL_RW_CANARY_HIT)
            (void)kaal_mcp_event_check_and_contain(st->ctx, evt, true);
    }
    if (evt && (evt->type == KAAL_EVT_FILE_ACCESS || evt->type == KAAL_EVT_FILE_EXEC))
        (void)kaal_mcp_event_check_and_contain(st->ctx, evt, false);
}

static char *ipc_rpc_handler(const char *request_json, void *user_data) {
    struct daemon_ipc_state *st = (struct daemon_ipc_state *)user_data;
    kaal_json_t *req = kaal_json_parse(request_json, strlen(request_json));
    if (!req)
        return strdup("{\"ok\":false,\"error\":\"invalid_json\"}");

    const char *method = kaal_json_str(req, "method", "");
    int64_t id = kaal_json_int(req, "id", 1);
    char *reply = NULL;

    if (!strcmp(method, "status.get")) {
        kaal_tbw_snapshot_t tbw;
        kaal_tbw_snapshot(&st->ctx->tbw, &tbw);
        char *esc_mode = kc_json_escape(st->active_scan_mode);
        char *esc_hook = kc_json_escape(st->plat_caps.backend_summary);
        char *esc_upd = kc_json_escape(st->last_update_status);
        char *esc_drv = kc_json_escape(tbw.drive_label);
        char *esc_dev = kc_json_escape(tbw.device_name);
        char *esc_rep = kc_json_escape(st->ctx->cfg.report);
        if (asprintf(
                &reply,
                "{\"id\":%lld,\"ok\":true,\"result\":{\"version\":\"%s\",\"scan_running\":%s,"
                "\"scan_mode\":\"%s\",\"hooks\":\"%s\",\"privileged\":%s,\"fanotify\":%s,"
                "\"ebpf\":%s,\"yara_backend\":\"%s\",\"files_scanned\":%llu,\"malware_matches\":%llu,"
                "\"review_findings\":%llu,\"gaps\":%llu,\"quarantined\":%llu,"
                "\"quarantine_on_match\":%s,\"custom_feed_configured\":%s,"
                "\"last_update_unix\":%llu,\"last_update_status\":\"%s\",\"report_path\":\"%s\","
                "\"tbw\":{\"drive_label\":\"%s\",\"device_name\":\"%s\",\"read_bytes\":%llu,"
                "\"write_bytes\":%llu,\"estimated_nand_bytes\":%llu,\"tbw_consumed\":%.12f,"
                "\"rated_tbw_pct\":%.9f}}}",
                (long long)id, KC_VERSION, st->worker ? "true" : "false",
                esc_mode ? esc_mode : "quick",
                esc_hook ? esc_hook : "", st->plat_caps.privileged ? "true" : "false",
                st->plat_caps.fanotify_active ? "true" : "false",
                st->plat_caps.ebpf_active ? "true" : "false", kaal_yara_backend_name(),
                (unsigned long long)st->ctx->stats.files,
                (unsigned long long)st->ctx->stats.malware,
                (unsigned long long)st->ctx->stats.review, (unsigned long long)st->ctx->stats.gaps,
                (unsigned long long)st->ctx->stats.quarantined,
                st->ctx->cfg.quarantine_on_match ? "true" : "false",
                st->feed_manifest_url[0] ? "true" : "false",
                (unsigned long long)st->last_update_unix, esc_upd ? esc_upd : "",
                esc_rep ? esc_rep : "", esc_drv ? esc_drv : "", esc_dev ? esc_dev : "",
                (unsigned long long)tbw.read_bytes, (unsigned long long)tbw.write_bytes,
                (unsigned long long)tbw.estimated_nand_bytes, tbw.tbw_consumed,
                tbw.rated_tbw_pct) < 0)
            reply = NULL;
        free(esc_mode);
        free(esc_hook);
        free(esc_upd);
        free(esc_drv);
        free(esc_dev);
        free(esc_rep);
    } else if (!strcmp(method, "scan.start")) {
        const char *mode = kaal_json_str(req, "mode", "quick");
        if (strcmp(mode, "quick") != 0 && strcmp(mode, "full") != 0 && strcmp(mode, "apps") != 0) {
            if (asprintf(&reply, "{\"id\":%lld,\"ok\":false,\"error\":\"invalid_mode\"}",
                         (long long)id) < 0)
                reply = NULL;
        } else if (st->worker) {
            if (asprintf(&reply, "{\"id\":%lld,\"ok\":false,\"error\":\"scan_already_running\"}",
                         (long long)id) < 0)
                reply = NULL;
        } else {
            st->ctx->cfg.scan_full = !strcmp(mode, "full");
            st->ctx->cfg.scan_apps = !strcmp(mode, "apps");
            snprintf(st->active_scan_mode, sizeof(st->active_scan_mode), "%s", mode);
            st->worker_report_offset = lseek(st->ctx->report_fd, 0, SEEK_END);
            if (st->worker_report_offset < 0)
                st->worker_report_offset = 0;
            st->worker = start_worker(st->ctx, &st->worker_fd);
            if (asprintf(&reply, "{\"id\":%lld,\"ok\":%s,\"mode\":\"%s\"}", (long long)id,
                         st->worker ? "true" : "false", mode) < 0)
                reply = NULL;
        }
    } else if (!strcmp(method, "scan.cancel")) {
        if (st->worker)
            kill(-st->worker, SIGTERM);
        if (asprintf(&reply, "{\"id\":%lld,\"ok\":true}", (long long)id) < 0)
            reply = NULL;
    } else if (!strcmp(method, "alerts.list")) {
        size_t cap = 4096, pos = 0;
        char *buf = malloc(cap);
        bool ok = buf != NULL;
        if (ok) {
            buf[0] = '\0';
            ok = sb_appendf(&buf, &cap, &pos, "{\"id\":%lld,\"ok\":true,\"alerts\":[",
                            (long long)id);
            size_t start = st->alert_count < MAX_RING_ALERTS ? 0 : st->alert_head;
            for (size_t i = 0; ok && i < st->alert_count; ++i) {
                size_t idx = (start + i) % MAX_RING_ALERTS;
                const struct ipc_alert_item *it = &st->alerts[idx];
                const char *sum = "", *why = "", *act = "";
                explain_alert_human(it->code, it->level, it->subject, it->detail, &sum, &why, &act);
                char *ec = kc_json_escape(it->code);
                char *es = kc_json_escape(it->subject);
                char *ed = kc_json_escape(it->detail);
                char *esum = kc_json_escape(sum);
                char *ewhy = kc_json_escape(why);
                char *eact = kc_json_escape(act);
                ok = sb_appendf(&buf, &cap, &pos,
                                "%s{\"time_unix_ms\":%llu,\"level\":\"%s\",\"code\":\"%s\","
                                "\"subject\":\"%s\",\"detail\":\"%s\",\"summary\":\"%s\","
                                "\"why\":\"%s\",\"action\":\"%s\"}",
                                i ? "," : "", (unsigned long long)it->time_unix_ms, it->level,
                                ec ? ec : "", es ? es : "", ed ? ed : "", esum ? esum : "",
                                ewhy ? ewhy : "", eact ? eact : "");
                free(ec);
                free(es);
                free(ed);
                free(esum);
                free(ewhy);
                free(eact);
            }
            if (ok)
                ok = sb_appendf(&buf, &cap, &pos, "],\"coverage_gaps\":[");
            size_t gstart = st->gap_count < MAX_RING_GAPS ? 0 : st->gap_head;
            for (size_t i = 0; ok && i < st->gap_count; ++i) {
                size_t idx = (gstart + i) % MAX_RING_GAPS;
                const struct ipc_alert_item *it = &st->gaps[idx];
                const char *sum = "", *why = "", *act = "";
                explain_alert_human(it->code, it->level, it->subject, it->detail, &sum, &why, &act);
                char *ec = kc_json_escape(it->code);
                char *es = kc_json_escape(it->subject);
                char *ed = kc_json_escape(it->detail);
                char *esum = kc_json_escape(sum);
                char *ewhy = kc_json_escape(why);
                char *eact = kc_json_escape(act);
                ok = sb_appendf(&buf, &cap, &pos,
                                "%s{\"time_unix_ms\":%llu,\"level\":\"%s\",\"code\":\"%s\","
                                "\"subject\":\"%s\",\"detail\":\"%s\",\"summary\":\"%s\","
                                "\"why\":\"%s\",\"action\":\"%s\"}",
                                i ? "," : "", (unsigned long long)it->time_unix_ms, it->level,
                                ec ? ec : "", es ? es : "", ed ? ed : "", esum ? esum : "",
                                ewhy ? ewhy : "", eact ? eact : "");
                free(ec);
                free(es);
                free(ed);
                free(esum);
                free(ewhy);
                free(eact);
            }
            if (ok)
                ok = sb_appendf(&buf, &cap, &pos, "]}");
        }
        if (ok)
            reply = buf;
        else
            free(buf);
    } else if (!strcmp(method, "alerts.clear")) {
        st->alert_head = 0;
        st->alert_count = 0;
        if (asprintf(&reply, "{\"id\":%lld,\"ok\":true}", (long long)id) < 0)
            reply = NULL;
    } else if (!strcmp(method, "coverage.clear")) {
        st->gap_head = 0;
        st->gap_count = 0;
        if (asprintf(&reply, "{\"id\":%lld,\"ok\":true}", (long long)id) < 0)
            reply = NULL;
    } else if (!strcmp(method, "alerts.dismiss")) {
        int64_t idx = kaal_json_int(req, "index", -1);
        if (idx < 0 || (size_t)idx >= st->alert_count) {
            if (asprintf(&reply, "{\"id\":%lld,\"ok\":false,\"error\":\"invalid_index\"}",
                         (long long)id) < 0)
                reply = NULL;
        } else {
            size_t start = st->alert_count < MAX_RING_ALERTS ? 0 : st->alert_head;
            for (size_t i = (size_t)idx; i + 1 < st->alert_count; ++i) {
                size_t dst = (start + i) % MAX_RING_ALERTS;
                size_t src = (start + i + 1) % MAX_RING_ALERTS;
                st->alerts[dst] = st->alerts[src];
            }
            --st->alert_count;
            st->alert_head = (start + st->alert_count) % MAX_RING_ALERTS;
            if (asprintf(&reply, "{\"id\":%lld,\"ok\":true}", (long long)id) < 0)
                reply = NULL;
        }
    } else if (!strcmp(method, "quarantine.list")) {
        kaal_quarantine_entry_t *entries = NULL;
        size_t cnt = 0;
        char qerr[256] = {0};
        (void)kaal_quarantine_list(st->ctx->cfg.state, &entries, &cnt, qerr, sizeof(qerr));
        size_t cap = 1024, pos = 0;
        char *buf = malloc(cap);
        bool ok = buf != NULL;
        if (ok) {
            buf[0] = '\0';
            ok = sb_appendf(&buf, &cap, &pos, "{\"id\":%lld,\"ok\":true,\"entries\":[",
                            (long long)id);
            for (size_t i = 0; ok && i < cnt; ++i) {
                char *eid = kc_json_escape(entries[i].id);
                char *ep = kc_json_escape(entries[i].original_path);
                char *es = kc_json_escape(entries[i].sha256);
                char *er = kc_json_escape(entries[i].rule_name);
                ok = sb_appendf(&buf, &cap, &pos,
                                "%s{\"id\":\"%s\",\"original_path\":\"%s\",\"sha256\":\"%s\","
                                "\"rule\":\"%s\",\"size_bytes\":%llu}",
                                i ? "," : "", eid ? eid : "", ep ? ep : "", es ? es : "",
                                er ? er : "", (unsigned long long)entries[i].size_bytes);
                free(eid);
                free(ep);
                free(es);
                free(er);
            }
            if (ok)
                ok = sb_appendf(&buf, &cap, &pos, "]}");
        }
        if (ok)
            reply = buf;
        else
            free(buf);
        kaal_quarantine_free_list(entries);
    } else if (!strcmp(method, "quarantine.restore")) {
        const char *qid = kaal_json_str(req, "quarantine_id", "");
        char qerr[256] = {0};
        bool ok = kaal_mcp_restore_quarantined(st->ctx->cfg.state, qid, NULL, &st->ctx->tbw, qerr,
                                               sizeof(qerr));
        char *eq = kc_json_escape(ok ? "" : qerr);
        if (asprintf(&reply, "{\"id\":%lld,\"ok\":%s,\"error\":\"%s\"}", (long long)id,
                     ok ? "true" : "false", eq ? eq : "") < 0)
            reply = NULL;
        free(eq);
    } else if (!strcmp(method, "quarantine.delete")) {
        const char *qid = kaal_json_str(req, "quarantine_id", "");
        char qerr[256] = {0};
        bool ok = kaal_quarantine_delete(st->ctx->cfg.state, qid, qerr, sizeof(qerr));
        char *eq = kc_json_escape(ok ? "" : qerr);
        if (asprintf(&reply, "{\"id\":%lld,\"ok\":%s,\"error\":\"%s\"}", (long long)id,
                     ok ? "true" : "false", eq ? eq : "") < 0)
            reply = NULL;
        free(eq);
    } else if (!strcmp(method, "updater.run")) {
        /* Refuse caller-supplied feed URL or Ed25519 trust anchor overrides over IPC. */
        if (kaal_json_get(req, "manifest_url") || kaal_json_get(req, "pubkey")) {
            if (asprintf(&reply,
                         "{\"id\":%lld,\"ok\":false,\"error\":\"feed_override_forbidden\"}",
                         (long long)id) < 0)
                reply = NULL;
            kaal_json_free(req);
            return reply ? reply : strdup("{\"ok\":false,\"error\":\"oom\"}");
        }

        st->last_update_unix = (uint64_t)time(NULL);
        bool ok = false;
        if (st->feed_manifest_url[0]) {
            kaal_updater_cfg_t ucfg;
            kaal_updater_default_cfg(&ucfg, st->ctx->cfg.state);
            snprintf(ucfg.feed_manifest_url, sizeof(ucfg.feed_manifest_url), "%s",
                     st->feed_manifest_url);
            snprintf(ucfg.trusted_pubkey_hex, sizeof(ucfg.trusted_pubkey_hex), "%s",
                     st->feed_pubkey_hex);
            kaal_updater_result_t ures;
            ok = kaal_updater_run_once(st->ctx, &ucfg, &st->ctx->tbw, &ures);
            snprintf(st->last_update_status, sizeof(st->last_update_status), "%s",
                     ok ? "Custom HTTPS feed verified (Ed25519 + SHA-256)" : ures.last_error);
        } else {
            char fc_path[PATH_MAX] = {0};
            if (kc_find_freshclam(fc_path)) {
                snprintf(st->last_update_status, sizeof(st->last_update_status),
                         "ClamAV uses %.400s; custom HTTPS feed not configured", fc_path);
                ok = true;
            } else {
                snprintf(st->last_update_status, sizeof(st->last_update_status),
                         "freshclam not found; install clamav or set custom feed URL");
                ok = false;
            }
        }
        char *esc_upd = kc_json_escape(st->last_update_status);
        if (asprintf(&reply, "{\"id\":%lld,\"ok\":%s,\"status\":\"%s\"}", (long long)id,
                     ok ? "true" : "false", esc_upd ? esc_upd : "") < 0)
            reply = NULL;
        free(esc_upd);
    } else if (!strcmp(method, "logs.export")) {
        reply = build_diagnostic_bundle_json(st, id, true);
    } else if (!strcmp(method, "config.set")) {
        /* Reject runtime trust-anchor or updater URL overrides via IPC. */
        if (kaal_json_get(req, "manifest_url") || kaal_json_get(req, "pubkey")) {
            if (asprintf(&reply,
                         "{\"id\":%lld,\"ok\":false,\"error\":\"feed_override_forbidden\"}",
                         (long long)id) < 0)
                reply = NULL;
            kaal_json_free(req);
            return reply ? reply : strdup("{\"ok\":false,\"error\":\"oom\"}");
        }
        if (kaal_json_get(req, "quarantine_on_match"))
            st->ctx->cfg.quarantine_on_match = kaal_json_bool(req, "quarantine_on_match", false);
        if (kaal_json_get(req, "update_interval"))
            st->ctx->cfg.update_interval =
                (unsigned)kaal_json_int(req, "update_interval", st->ctx->cfg.update_interval);
        if (asprintf(&reply, "{\"id\":%lld,\"ok\":true}", (long long)id) < 0)
            reply = NULL;
    } else {
        if (asprintf(&reply, "{\"id\":%lld,\"ok\":false,\"error\":\"unknown_method\"}",
                     (long long)id) < 0)
            reply = NULL;
    }

    kaal_json_free(req);
    return reply ? reply : strdup("{\"ok\":false,\"error\":\"oom\"}");
}

static int handle_quarantine_cli(struct kc_config *cfg) {
    kaal_tbw_tracker_t tbw;
    kaal_tbw_init(&tbw, cfg->state, cfg->state, cfg->ssd_rated_tbw_tb, cfg->ssd_session_budget_mb);
    char err[256] = {0};
    if (cfg->quarantine_list) {
        kaal_quarantine_entry_t *entries = NULL;
        size_t cnt = 0;
        if (kaal_quarantine_list(cfg->state, &entries, &cnt, err, sizeof(err)) < 0) {
            fprintf(stderr, "kaalclamav: quarantine list failed: %s\n", err);
            return 2;
        }
        printf("Quarantined items (%zu):\n", cnt);
        for (size_t i = 0; i < cnt; ++i) {
            printf("  %s | %s | sha256=%s | rule=%s | bytes=%llu\n", entries[i].id,
                   entries[i].original_path, entries[i].sha256, entries[i].rule_name,
                   (unsigned long long)entries[i].size_bytes);
        }
        kaal_quarantine_free_list(entries);
        return 0;
    }
    if (cfg->quarantine_restore_id) {
        if (!kaal_quarantine_restore(cfg->state, cfg->quarantine_restore_id,
                                     cfg->quarantine_restore_to, &tbw, err, sizeof(err))) {
            fprintf(stderr, "kaalclamav: restore failed: %s\n", err);
            return 2;
        }
        printf("Restored quarantine entry %s\n", cfg->quarantine_restore_id);
        return 0;
    }
    if (cfg->quarantine_delete_id) {
        if (!kaal_quarantine_delete(cfg->state, cfg->quarantine_delete_id, err, sizeof(err))) {
            fprintf(stderr, "kaalclamav: delete failed: %s\n", err);
            return 2;
        }
        printf("Deleted quarantine entry %s\n", cfg->quarantine_delete_id);
        return 0;
    }
    return 0;
}

static void ids_cli_emit_hook(enum kc_level level, const char *code, const char *subject,
                              const char *detail, void *user_data) {
    (void)user_data;
    static const char *lnames[] = {"info", "review", "alert", "KC_GAP"};
    if (level >= KC_REVIEW)
        printf("  [%-6s] %s (%s) — %s\n", lnames[level], code ? code : "", subject ? subject : "",
               detail ? detail : "");
}

static int handle_mcp_subcommand(int argc, char **argv) {
    const char *sub = argv[1];
    char home[PATH_MAX] = {0};
    char state[PATH_MAX] = {0};
    struct passwd *pw = getpwuid(getuid());
    if (pw && pw->pw_dir)
        snprintf(home, sizeof(home), "%s", pw->pw_dir);
    else if (getenv("HOME"))
        snprintf(home, sizeof(home), "%s", getenv("HOME"));
    if (geteuid() == 0)
        snprintf(state, sizeof(state), "/var/lib/kaalclam");
    else if (home[0])
        (void)kc_path(state, home, ".local/share/kaalclam");

    kaal_tbw_tracker_t tbw;
    kaal_tbw_init(&tbw, state[0] ? state : ".", state[0] ? state : ".", 600, 0);

    if (!strcmp(sub, "mcp-audit")) {
        const char *target = NULL;
        bool as_json = false;
        bool do_fix = false;
        for (int i = 2; i < argc; ++i) {
            if (!strcmp(argv[i], "--json"))
                as_json = true;
            else if (!strcmp(argv[i], "--fix"))
                do_fix = true;
            else if (!strcmp(argv[i], "--state-dir") && i + 1 < argc)
                snprintf(state, sizeof(state), "%s", argv[++i]);
            else if (argv[i][0] != '-' && !target)
                target = argv[i];
            else if (!strcmp(argv[i], "--help") || !strcmp(argv[i], "-h")) {
                puts("Usage: kaal-security-agent mcp-audit [path|config] [--fix] [--json] "
                     "[--state-dir DIR]");
                return 0;
            } else {
                fprintf(stderr, "mcp-audit: unknown argument '%s'\n", argv[i]);
                return 2;
            }
        }
        mcp_audit_report_t rep;
        kaal_mcp_report_init(&rep);
        if (target) {
            struct stat st;
            bool is_json_file = false;
            size_t tlen = strlen(target);
            if (lstat(target, &st) == 0 && S_ISREG(st.st_mode) && tlen > 5 &&
                !strcmp(target + tlen - 5, ".json")) {
                size_t flen = 0;
                char *ftxt = kc_read_text(target, 2U * 1024U * 1024U, &flen);
                if (ftxt && (strstr(ftxt, "\"mcpServers\"") || strstr(ftxt, "\"servers\"")))
                    is_json_file = true;
                free(ftxt);
            }
            if (is_json_file)
                (void)kaal_mcp_audit_config(target, home, &tbw, &rep);
            else
                (void)kaal_mcp_audit_path(target, &tbw, &rep);
        } else {
            (void)kaal_mcp_audit_all(home, &tbw, &rep);
        }
        kaal_mcp_report_print(&rep, as_json);

        if (do_fix && rep.max_risk >= MCP_RISK_HIGH && rep.server_count > 0) {
            for (size_t i = 0; i < rep.server_count; ++i) {
                const mcp_server_entry_t *srv = &rep.servers[i];
                bool flagged = false;
                for (size_t j = 0; j < rep.finding_count; ++j) {
                    if (rep.findings[j].risk >= MCP_RISK_HIGH &&
                        (!strcmp(rep.findings[j].file_path, srv->config_path) ||
                         (srv->resolved_target[0] &&
                          strstr(rep.findings[j].file_path, srv->resolved_target)))) {
                        flagged = true;
                        break;
                    }
                }
                if (!flagged)
                    continue;
                printf("Remove & quarantine flagged MCP server '%s' from %s? [y/N]: ",
                       srv->server_name, srv->config_path);
                fflush(stdout);
                char ans[16] = {0};
                if (fgets(ans, sizeof(ans), stdin) && (ans[0] == 'y' || ans[0] == 'Y')) {
                    char rerr[256] = {0};
                    if (!kaal_mcp_remove_server(state, srv->config_path, home, srv->server_name,
                                                true, 0, &tbw, rerr, sizeof(rerr))) {
                        fprintf(stderr, "mcp-audit --fix: failed removing '%s': %s\n",
                                srv->server_name, rerr);
                    }
                }
            }
        }
        int exit_code = rep.max_risk >= MCP_RISK_HIGH ? 1 : 0;
        kaal_mcp_report_free(&rep);
        return exit_code;
    }

    if (!strcmp(sub, "mcp-remove")) {
        const char *server_name = NULL;
        const char *cfg_path = NULL;
        const char *q_target = NULL;
        bool quarantine = false;
        uint64_t pgid = 0;
        for (int i = 2; i < argc; ++i) {
            if (!strcmp(argv[i], "--quarantine"))
                quarantine = true;
            else if (!strcmp(argv[i], "--quarantine-target") && i + 1 < argc)
                q_target = argv[++i];
            else if (!strcmp(argv[i], "--config") && i + 1 < argc)
                cfg_path = argv[++i];
            else if (!strcmp(argv[i], "--state-dir") && i + 1 < argc)
                snprintf(state, sizeof(state), "%s", argv[++i]);
            else if (!strcmp(argv[i], "--pgid") && i + 1 < argc)
                (void)kc_number(argv[++i], 2, UINT64_MAX, &pgid);
            else if (!strcmp(argv[i], "--help") || !strcmp(argv[i], "-h")) {
                puts("Usage: kaal-security-agent mcp-remove <server-name> [--config PATH] "
                     "[--quarantine] [--quarantine-target PATH] [--pgid PID] [--state-dir DIR]");
                return 0;
            } else if (argv[i][0] != '-' && !server_name) {
                server_name = argv[i];
            } else {
                fprintf(stderr, "mcp-remove: unknown argument '%s'\n", argv[i]);
                return 2;
            }
        }
        if (!server_name) {
            fprintf(stderr, "mcp-remove: missing <server-name>\n");
            return 2;
        }
        char rerr[256] = {0};
        if (!kaal_mcp_remove_server_ex(state, cfg_path, home, server_name, quarantine, q_target,
                                       pgid, &tbw, rerr, sizeof(rerr))) {
            fprintf(stderr, "mcp-remove: %s\n", rerr);
            return 2;
        }
        return 0;
    }

    if (!strcmp(sub, "mcp-restore")) {
        const char *qid = NULL;
        const char *restore_to = NULL;
        for (int i = 2; i < argc; ++i) {
            if (!strcmp(argv[i], "--to") && i + 1 < argc)
                restore_to = argv[++i];
            else if (!strcmp(argv[i], "--state-dir") && i + 1 < argc)
                snprintf(state, sizeof(state), "%s", argv[++i]);
            else if (!strcmp(argv[i], "--help") || !strcmp(argv[i], "-h")) {
                puts("Usage: kaal-security-agent mcp-restore <id> [--to PATH] [--state-dir DIR]");
                return 0;
            } else if (argv[i][0] != '-' && !qid) {
                qid = argv[i];
            } else {
                fprintf(stderr, "mcp-restore: unknown argument '%s'\n", argv[i]);
                return 2;
            }
        }
        if (!qid) {
            fprintf(stderr, "mcp-restore: missing <id>\n");
            return 2;
        }
        char rerr[256] = {0};
        if (!kaal_mcp_restore_quarantined(state, qid, restore_to, &tbw, rerr, sizeof(rerr))) {
            fprintf(stderr, "mcp-restore: %s\n", rerr);
            return 2;
        }
        return 0;
    }
    if (!strcmp(sub, "ids-audit")) {
        const char *pcap_path = NULL;
        const char *iface = NULL;
        const char *art_dir = NULL;
        const char *ioc_file = NULL;
        unsigned sniff_sec = 0;
        bool quarantine = false;
        for (int i = 2; i < argc; ++i) {
            if (!strcmp(argv[i], "--pcap") && i + 1 < argc)
                pcap_path = argv[++i];
            else if (!strcmp(argv[i], "--iface") && i + 1 < argc)
                iface = argv[++i];
            else if (!strcmp(argv[i], "--sniff-sec") && i + 1 < argc) {
                uint64_t v = 0;
                if (kc_number(argv[++i], 1, 300, &v))
                    sniff_sec = (unsigned)v;
            } else if (!strcmp(argv[i], "--artifacts") && i + 1 < argc)
                art_dir = argv[++i];
            else if (!strcmp(argv[i], "--ioc-file") && i + 1 < argc)
                ioc_file = argv[++i];
            else if (!strcmp(argv[i], "--quarantine"))
                quarantine = true;
            else if (!strcmp(argv[i], "--state-dir") && i + 1 < argc)
                snprintf(state, sizeof(state), "%s", argv[++i]);
            else if (!strcmp(argv[i], "--help") || !strcmp(argv[i], "-h")) {
                puts("Usage: kaal-security-agent ids-audit [--pcap FILE] [--sniff-sec SEC] "
                     "[--iface IFACE] [--artifacts DIR] [--ioc-file FILE] [--quarantine] "
                     "[--state-dir DIR]");
                return 0;
            } else {
                fprintf(stderr, "ids-audit: unknown argument '%s'\n", argv[i]);
                return 2;
            }
        }
        struct kc_context *ictx = calloc(1, sizeof(*ictx));
        if (!ictx)
            return 2;
        ictx->report_fd = -1;
        ictx->report_full = true; /* CLI summary mode: emit via hook without opening a report file */
        ictx->emit_hook = ids_cli_emit_hook;
        ictx->started_ms = kc_mono_ms();
        snprintf(ictx->cfg.state, sizeof(ictx->cfg.state), "%s", state);
        kaal_ioc_store_t iocs;
        kaal_ioc_init(&iocs);
        char ierr[256] = {0};
        if (ioc_file && *ioc_file) {
            if (!kaal_ioc_load_ndjson(&iocs, ioc_file, ierr, sizeof(ierr)))
                fprintf(stderr, "ids-audit: failed loading IOC file %s: %s\n", ioc_file, ierr);
        } else {
            const char *cand[] = {"rules/default_iocs.ndjson", "native/rules/default_iocs.ndjson",
                                  "/usr/share/kaalclamav/rules/default_iocs.ndjson"};
            for (size_t k = 0; k < 3; ++k) {
                if (access(cand[k], R_OK) == 0) {
                    (void)kaal_ioc_load_ndjson(&iocs, cand[k], ierr, sizeof(ierr));
                    break;
                }
            }
        }
        kaal_ids_ctx_t *ids = kaal_ids_create(ictx, &iocs);
        if (!ids) {
            kaal_ioc_destroy(&iocs);
            free(ictx);
            return 2;
        }
        unsigned sniff_findings = kaal_ids_audit_sniffers(ids);
        unsigned rk_findings = kaal_ids_audit_rootkit_and_spyware(ids, NULL);
        uint64_t pcap_pkts = 0, pcap_alerts = 0;
        if (pcap_path) {
            char perr[256] = {0};
            if (!kaal_ids_replay_pcap(ids, pcap_path, &tbw, &pcap_pkts, &pcap_alerts, perr,
                                      sizeof(perr)))
                fprintf(stderr, "ids-audit: pcap replay error: %s\n", perr);
        }
        uint64_t live_pkts = 0, live_alerts = 0;
        if (sniff_sec > 0) {
            char lerr[256] = {0};
            if (!kaal_ids_sniff_live(ids, iface, sniff_sec, 50000, &live_pkts, &live_alerts, lerr,
                                     sizeof(lerr)))
                fprintf(stderr, "ids-audit: live capture KC_GAP: %s\n", lerr);
        }
        unsigned art_hits = 0, art_quarantined = 0;
        if (art_dir)
            art_hits = kaal_ids_audit_artifact_dir(ids, art_dir, quarantine, state, &tbw,
                                                   &art_quarantined);

        printf("IDS / Rootkit / Spyware IOC Audit (v" KC_VERSION ")\n"
               "  Promiscuous/sniffer findings: %u\n"
               "  Rootkit/implant heuristics:   %u\n"
               "  PCAP replayed:                %llu packets (%llu alerts)\n"
               "  Live capture:                 %llu packets (%llu alerts)\n"
               "  Artifact IOC alerts:          %u (quarantined: %u)\n"
               "  Summary counters:             alerts=%llu review=%llu gaps=%llu\n",
               sniff_findings, rk_findings, (unsigned long long)pcap_pkts,
               (unsigned long long)pcap_alerts, (unsigned long long)live_pkts,
               (unsigned long long)live_alerts, art_hits, art_quarantined,
               (unsigned long long)ictx->stats.alerts, (unsigned long long)ictx->stats.review,
               (unsigned long long)ictx->stats.gaps);
        int rc = ictx->stats.alerts > 0 ? 1 : 0;
        kaal_ids_destroy(ids);
        kaal_ioc_destroy(&iocs);
        free(ictx);
        return rc;
    }
    return -1;
}

int main(int argc, char **argv) {
    umask(0077);
    if (argc >= 2 && (!strcmp(argv[1], "mcp-audit") || !strcmp(argv[1], "mcp-remove") ||
                      !strcmp(argv[1], "mcp-restore") || !strcmp(argv[1], "ids-audit")))
        return handle_mcp_subcommand(argc, argv);
    struct kc_context *c = calloc(1, sizeof(*c));
    if (!c)
        return 2;
    c->report_fd = -1;
    c->started_ms = kc_mono_ms();
    int parsed = config(&c->cfg, argc, argv);
    if (parsed) {
        free(c);
        return parsed > 0 ? 0 : 2;
    }
    if (c->cfg.export_logs_path) {
        kaal_tbw_init(&c->tbw, c->cfg.scan_path_count ? c->cfg.scan_paths[0] : "/", c->cfg.state,
                      c->cfg.ssd_rated_tbw_tb, c->cfg.ssd_session_budget_mb);
        struct daemon_ipc_state tmp;
        memset(&tmp, 0, sizeof(tmp));
        tmp.ctx = c;
        snprintf(tmp.last_update_status, sizeof(tmp.last_update_status), "cli-snapshot");
        (void)kaal_plat_init(c, &tmp.plat_caps);
        char *bundle = build_diagnostic_bundle_json(&tmp, 0, false);
        kaal_plat_shutdown();
        int out_fd = open(c->cfg.export_logs_path,
                          O_WRONLY | O_CREAT | O_EXCL | O_CLOEXEC | O_NOFOLLOW, 0600);
        if (out_fd < 0 || !bundle || !kc_write_all(out_fd, bundle, strlen(bundle)) ||
            fsync(out_fd) < 0) {
            fprintf(stderr, "kaalclamav: cannot export logs to %s: %s\n", c->cfg.export_logs_path,
                    out_fd < 0 ? strerror(errno) : "write failed");
            if (out_fd >= 0)
                close(out_fd);
            free(bundle);
            free(c);
            return 2;
        }
        close(out_fd);
        free(bundle);
        printf("Diagnostic log bundle written to %s\n", c->cfg.export_logs_path);
        free(c);
        return 0;
    }
    if (c->cfg.quarantine_list || c->cfg.quarantine_restore_id || c->cfg.quarantine_delete_id) {
        int qr = handle_quarantine_cli(&c->cfg);
        free(c);
        return qr;
    }
    if (kc_report_open(c) < 0) {
        fprintf(stderr, "kaalclamav: cannot create new report %s: %s\n", c->cfg.report,
                strerror(errno));
        free(c);
        return 2;
    }
    if (!kc_patterns_init(&c->matcher) || !kc_map_init(&c->reported, 512)) {
        fprintf(stderr, "kaalclamav: allocation failure.\n");
        close(c->report_fd);
        kc_ac_destroy(&c->matcher);
        free(c);
        return 2;
    }

    kaal_tbw_init(&c->tbw, c->cfg.scan_path_count ? c->cfg.scan_paths[0] : "/", c->cfg.state,
                  c->cfg.ssd_rated_tbw_tb, c->cfg.ssd_session_budget_mb);

    struct daemon_ipc_state *ipc_state = calloc(1, sizeof(*ipc_state));
    if (ipc_state) {
        ipc_state->ctx = c;
        ipc_state->worker_fd = -1;
        snprintf(ipc_state->active_scan_mode, sizeof(ipc_state->active_scan_mode), "%s",
                 c->cfg.scan_full ? "full" : c->cfg.scan_apps ? "apps" : "quick");
        snprintf(ipc_state->last_update_status, sizeof(ipc_state->last_update_status), "ready");
        c->emit_hook = on_emit_ring;
        c->emit_hook_ctx = ipc_state;
        kaal_ioc_init(&ipc_state->iocs);
        char ierr[256];
        if (access("rules/default_iocs.ndjson", R_OK) == 0)
            (void)kaal_ioc_load_ndjson(&ipc_state->iocs, "rules/default_iocs.ndjson", ierr,
                                       sizeof(ierr));
        ipc_state->behavior = kaal_behavior_create(c, &ipc_state->iocs);
        ipc_state->ransomware = kaal_ransomware_create(c, c->cfg.quarantine_on_match);
        if (ipc_state->ransomware && c->cfg.canary_dir) {
            char cerr[256] = {0};
            if (kaal_ransomware_deploy_canaries(ipc_state->ransomware, c->cfg.canary_dir,
                                                &c->tbw, cerr, sizeof(cerr))) {
                kc_emit(c, KC_INFO, "ransomware.canaries_deployed", c->cfg.canary_dir,
                        "Decoy canary files armed (auto_freeze=%d).", c->cfg.quarantine_on_match);
            } else {
                kc_emit(c, KC_GAP, "ransomware.canary_deploy_failed", c->cfg.canary_dir, "%s",
                        cerr);
            }
        }
        (void)kaal_plat_init(c, &ipc_state->plat_caps);
    }

    signal(SIGPIPE, SIG_IGN);
    struct sigaction sa;
    memset(&sa, 0, sizeof(sa));
    sa.sa_handler = stop_handler;
    sigemptyset(&sa.sa_mask);
    sigaction(SIGINT, &sa, NULL);
    sigaction(SIGTERM, &sa, NULL);
    printf("KAAL Security Agent %s\nReport: %s\n", KC_VERSION, c->cfg.report);
    fflush(stdout);
    kc_emit(c, KC_INFO, "run.started", "KAAL Security Agent",
            "version=%s hands_off_assumed=%d duration_seconds=%u watch=%d scan_full=%d "
            "scan_apps=%d yara=%s",
            KC_VERSION, c->cfg.hands_off, c->cfg.duration, c->cfg.watch, c->cfg.scan_full,
            c->cfg.scan_apps, kaal_yara_backend_name());

    int result = 0;
    char default_paths[24][PATH_MAX];
    pid_t worker = 0;
    int workerfd = -1;
    if (c->cfg.baseline_create || c->cfg.baseline_check) {
        result = kc_baseline(c, c->cfg.baseline_create != NULL);
        goto finish;
    }
    if (!c->cfg.scan_path_count)
        default_scope(&c->cfg, default_paths);
    kaal_plat_audit_environment(c);
    if (!c->cfg.update_only) {
        kaal_plat_audit_processes(c);
        kaal_plat_audit_kernel(c);
        kaal_plat_audit_persistence(c);
        kaal_plat_audit_logs(c);
        if (ipc_state && ipc_state->behavior)
            kaal_behavior_scan_agentic_harnesses(ipc_state->behavior, c->cfg.home);
    }
    if (c->cfg.signatures && !kc_stop) {
        if (ipc_state) {
            ipc_state->worker_report_offset = lseek(c->report_fd, 0, SEEK_END);
            if (ipc_state->worker_report_offset < 0)
                ipc_state->worker_report_offset = 0;
        }
        worker = start_worker(c, &workerfd);
        if (ipc_state) {
            ipc_state->worker = worker;
            ipc_state->worker_fd = workerfd;
        }
    } else if (!c->cfg.signatures) {
        kc_emit(c, KC_GAP, "av.not_requested", "signature scan",
                "Signature scanning and refresh explicitly disabled; only input/kernel/process "
                "heuristics were requested.");
    }

    if (c->cfg.watch && ipc_state) {
        const char *watch_paths[] = {"/tmp", "/dev/shm", "/usr/local/bin", c->cfg.home};
        (void)kaal_plat_watch_start(c, watch_paths, 4, on_platform_event, ipc_state,
                                    &ipc_state->plat_caps);
        kc_emit(c, KC_INFO, "watch.platform_hooks", "platform", "%s",
                ipc_state->plat_caps.backend_summary);
    }
    if (c->cfg.daemon_ipc && ipc_state) {
        ipc_state->srv =
            kaal_ipc_server_start(c->cfg.ipc_endpoint, ipc_rpc_handler, ipc_state);
        if (ipc_state->srv)
            kc_emit(c, KC_INFO, "ipc.listening", c->cfg.ipc_endpoint,
                    "Local JSON-RPC IPC server ready for UI connections.");
    }

#ifdef KAAL_HAVE_LIBINPUT
    struct kc_input *input = (c->cfg.update_only || c->cfg.scan_full || c->cfg.scan_apps)
                                 ? NULL
                                 : kc_input_open(c);
#endif
    uint64_t start = kc_mono_ms(), deadline = start + (uint64_t)c->cfg.duration * 1000,
             next_audit = start + (uint64_t)c->cfg.interval * 1000,
             next_refresh = start + (uint64_t)c->cfg.update_interval * 1000;
    bool observing = !c->cfg.update_only && (c->cfg.watch || c->cfg.duration > 0);
    unsigned rounds = 0;
#ifdef KAAL_HAVE_LIBINPUT
    if (!observing && input) {
        kc_input_close(input);
        input = NULL;
    }
#endif
    while (!kc_stop) {
        if (ipc_state && ipc_state->worker && !worker) {
            worker = ipc_state->worker;
            workerfd = ipc_state->worker_fd;
        }
        if (reap_worker(c, &worker, &workerfd) && ipc_state) {
            replay_worker_report_findings(ipc_state);
            ipc_state->worker = 0;
            ipc_state->worker_fd = -1;
        }
        if (c->cfg.watch)
            (void)kaal_plat_watch_poll(20);
        if (ipc_state && ipc_state->srv)
            kaal_ipc_server_poll(ipc_state->srv, 20);

        uint64_t now = kc_mono_ms();
        if (observing && !c->cfg.watch && now >= deadline) {
            observing = false;
#ifdef KAAL_HAVE_LIBINPUT
            kc_input_close(input);
            input = NULL;
#endif
            kc_emit(
                c, KC_INFO, "input.observation_finished", "input",
                "Requested observation window finished; waiting for any remaining signature scan.");
        }
        if (!observing && !worker)
            break;
        if (observing && now >= next_audit) {
#ifdef KAAL_HAVE_LIBINPUT
            if (input)
                kc_input_tick(input, 0);
#endif
            kaal_plat_audit_processes(c);
#ifdef KAAL_HAVE_LIBINPUT
            if (input)
                kc_input_tick(input, 0);
#endif
            if (++rounds % 5 == 0) {
                kaal_plat_audit_kernel(c);
                kaal_plat_audit_persistence(c);
                kaal_plat_audit_logs(c);
            }
            next_audit = kc_mono_ms() + (uint64_t)c->cfg.interval * 1000;
        }
        if (c->cfg.watch && c->cfg.signatures && !worker && now >= next_refresh) {
            if (ipc_state) {
                ipc_state->worker_report_offset = lseek(c->report_fd, 0, SEEK_END);
                if (ipc_state->worker_report_offset < 0)
                    ipc_state->worker_report_offset = 0;
            }
            worker = start_worker(c, &workerfd);
            if (ipc_state) {
                ipc_state->worker = worker;
                ipc_state->worker_fd = workerfd;
            }
            next_refresh = now + (uint64_t)c->cfg.update_interval * 1000;
        }
#ifdef KAAL_HAVE_LIBINPUT
        if (input)
            kc_input_tick(input, 80);
        else {
            struct timespec pause = {0, 80000000};
            nanosleep(&pause, NULL);
        }
#else
        struct timespec pause = {0, 80000000};
        nanosleep(&pause, NULL);
#endif
    }
#ifdef KAAL_HAVE_LIBINPUT
    if (input)
        kc_input_close(input);
#endif
    if (c->cfg.watch)
        kaal_plat_watch_stop();
    if (kc_stop)
        kc_emit(c, KC_GAP, "run.interrupted", "kaalclamav",
                "Run interrupted or stopped after an error/limit; coverage is incomplete.");
    if (worker) {
        kill(-worker, SIGTERM);
        uint64_t until = kc_mono_ms() + 2000;
        while (worker && kc_mono_ms() < until) {
            if (!reap_worker(c, &worker, &workerfd)) {
                struct timespec t = {0, 50000000};
                nanosleep(&t, NULL);
            }
        }
        if (worker) {
            kill(-worker, SIGKILL);
            while (worker && !reap_worker(c, &worker, &workerfd)) {
                struct timespec t = {0, 10000000};
                nanosleep(&t, NULL);
            }
        }
        kc_emit(c, KC_GAP, "av.cancelled", "signature scan",
                "Observation stopped before signature worker completed.");
    }
    if (!c->cfg.update_only)
        kaal_plat_audit_logs(c);
finish: {
    kaal_tbw_snapshot_t tbw;
    kaal_tbw_snapshot(&c->tbw, &tbw);
    kc_emit(c, KC_INFO, "tbw.summary", tbw.device_name,
            "drive_type=%s read_bytes=%llu write_bytes=%llu estimated_nand_bytes=%llu "
            "tbw_consumed=%.12f rated_tbw_pct=%.9f zero_wear_read_only=%d",
            tbw.drive_label, (unsigned long long)tbw.read_bytes,
            (unsigned long long)tbw.write_bytes, (unsigned long long)tbw.estimated_nand_bytes,
            tbw.tbw_consumed, tbw.rated_tbw_pct, tbw.zero_wear_read_only);
    kc_emit(
        c, KC_INFO, "run.summary", "KAAL Security Agent",
        "signature_matches=%llu review_findings=%llu unavailable_findings=%llu scanned_files=%llu "
        "scan_limit_alerts=%llu quarantined=%llu.",
        (unsigned long long)c->stats.malware, (unsigned long long)c->stats.review,
        (unsigned long long)c->stats.gaps, (unsigned long long)c->stats.files,
        (unsigned long long)c->stats.limits, (unsigned long long)c->stats.quarantined);
    printf("Signature matches: %llu | review findings: %llu | unavailable/limited checks: "
           "%llu\nScanned files: %llu | scan-limit alerts: %llu | quarantined: %llu\n"
           "SSD TBW impact (%s %s): read=%.2f MiB (0 TBW wear) | write=%.3f MiB "
           "(estimated NAND=%.3f MiB, %.9f TBW, %.7f%% of rated TBW)\n",
           (unsigned long long)c->stats.malware, (unsigned long long)c->stats.review,
           (unsigned long long)c->stats.gaps, (unsigned long long)c->stats.files,
           (unsigned long long)c->stats.limits, (unsigned long long)c->stats.quarantined,
           tbw.drive_label, tbw.device_name, (double)tbw.read_bytes / (1024.0 * 1024.0),
           (double)tbw.write_bytes / (1024.0 * 1024.0),
           (double)tbw.estimated_nand_bytes / (1024.0 * 1024.0), tbw.tbw_consumed,
           tbw.rated_tbw_pct);
}
    result = c->stats.alerts                                                                 ? 1
             : result == 2 || c->stats.gaps || c->report_full || c->report_failed || kc_stop ? 2
             : result == 3 || c->stats.review                                                ? 3
                                                                                             : 0;
    if (fsync(c->report_fd) < 0) {
        fprintf(stderr, "kaalclamav: report sync failed: %s\n", strerror(errno));
        result = 2;
    }
    if (ipc_state) {
        if (ipc_state->srv)
            kaal_ipc_server_stop(ipc_state->srv);
        if (ipc_state->ransomware) {
            kaal_ransomware_remove_canaries(ipc_state->ransomware);
            kaal_ransomware_destroy(ipc_state->ransomware);
        }
        kaal_behavior_destroy(ipc_state->behavior);
        kaal_ioc_destroy(&ipc_state->iocs);
        kaal_plat_shutdown();
        free(ipc_state);
    }
    close(c->report_fd);
    kc_map_destroy(&c->reported);
    kc_ac_destroy(&c->matcher);
    free(c);
    return result;
}
