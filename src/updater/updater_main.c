/* SPDX-License-Identifier: GPL-2.0-or-later */
#include "kaal_updater.h"
#include "kaalclam.h"
#include <getopt.h>
#include <stdio.h>
#include <stdlib.h>
#include <string.h>
#include <unistd.h>

static void usage(void) {
    puts("kaal-updater " KC_VERSION " — Signed signature & agentic/spyware feed updater\n"
         "Usage: kaal-updater [options]\n"
         "  --state-dir DIR       State directory (default: /var/lib/kaalclam)\n"
         "  --manifest-url URL    HTTPS URL to signed manifest.json (optional custom feed)\n"
         "  --pubkey HEX          64-char Ed25519 public key hex (required with --manifest-url)\n"
         "  --interval SEC        Daemon polling interval (default: 14400)\n"
         "  --daemon              Run continuously\n"
         "  --no-freshclam        Skip ClamAV freshclam delegation\n"
         "  --help                Show help");
}

static bool run_freshclam_once(const kaal_updater_cfg_t *cfg) {
    char bin[PATH_MAX];
    if (!kc_find_freshclam(bin)) {
        fprintf(stderr, "kaal-updater: freshclam not found in /opt/homebrew/bin, /usr/local/bin, "
                        "/usr/bin, or PATH\n");
        return false;
    }
    char *argv[] = {bin, "--stdout", NULL};
    int rc = kc_run_child(bin, argv, -1, cfg->timeout_sec ? cfg->timeout_sec : 120, geteuid(),
                          getegid());
    printf("kaal-updater: freshclam (%s) exit_status=%d\n", bin, rc);
    return rc == 0;
}

int main(int argc, char **argv) {
    kaal_updater_cfg_t cfg;
    kaal_updater_default_cfg(&cfg, "/var/lib/kaalclam");
    bool daemon_mode = false;

    static const struct option opts[] = {{"state-dir", required_argument, NULL, 's'},
                                       {"manifest-url", required_argument, NULL, 'm'},
                                       {"pubkey", required_argument, NULL, 'k'},
                                       {"interval", required_argument, NULL, 'i'},
                                       {"daemon", no_argument, NULL, 'd'},
                                       {"no-freshclam", no_argument, NULL, 'n'},
                                       {"help", no_argument, NULL, 'h'},
                                       {NULL, 0, NULL, 0}};
    int opt;
    while ((opt = getopt_long(argc, argv, "s:m:k:i:dnh", opts, NULL)) != -1) {
        switch (opt) {
        case 's':
            snprintf(cfg.state_dir, sizeof(cfg.state_dir), "%s", optarg);
            break;
        case 'm':
            snprintf(cfg.feed_manifest_url, sizeof(cfg.feed_manifest_url), "%s", optarg);
            break;
        case 'k':
            snprintf(cfg.trusted_pubkey_hex, sizeof(cfg.trusted_pubkey_hex), "%s", optarg);
            break;
        case 'i':
            cfg.interval_sec = (unsigned)strtoul(optarg, NULL, 10);
            break;
        case 'd':
            daemon_mode = true;
            break;
        case 'n':
            cfg.use_freshclam = false;
            break;
        case 'h':
            usage();
            return 0;
        default:
            usage();
            return 2;
        }
    }

    kaal_tbw_tracker_t tbw;
    kaal_tbw_init(&tbw, cfg.state_dir, cfg.state_dir, 600, 0);

    if (daemon_mode)
        return kaal_updater_daemon(NULL, &cfg, &tbw);

    bool fc_ok = !cfg.use_freshclam || run_freshclam_once(&cfg);
    bool feed_ok = true;
    kaal_updater_result_t res;
    memset(&res, 0, sizeof(res));
    if (cfg.feed_manifest_url[0])
        feed_ok = kaal_updater_run_once(NULL, &cfg, &tbw, &res);

    kaal_tbw_snapshot_t snap;
    kaal_tbw_snapshot(&tbw, &snap);
    bool ok = fc_ok && feed_ok;
    printf("kaal-updater: status=%s freshclam=%s custom_feed=%s bytes_written=%llu "
           "ssd_tbw=%.9f TB\n",
           ok ? "ok" : "error", cfg.use_freshclam ? (fc_ok ? "ok" : "failed") : "skipped",
           cfg.feed_manifest_url[0] ? (feed_ok ? "verified" : res.last_error) : "none_configured",
           (unsigned long long)snap.write_bytes, snap.tbw_consumed);
    return ok ? 0 : 1;
}
