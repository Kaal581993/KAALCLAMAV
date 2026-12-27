/* SPDX-License-Identifier: GPL-2.0-or-later */
#include "kaal_c2.h"
#include "kaalclam.h"
#include <ctype.h>
#include <math.h>
#include <stdio.h>
#include <stdlib.h>
#include <string.h>

#define C2_MAX_SLOTS 128

typedef struct {
    uint64_t pid;
    char target[128];
    uint64_t last_ms;
    uint64_t n;
    double mean_ms;
    double m2;
} c2_slot_t;

struct kaal_c2_detector {
    struct kc_context *ctx;
    c2_slot_t slots[C2_MAX_SLOTS];
};

kaal_c2_detector_t *kaal_c2_create(struct kc_context *ctx) {
    kaal_c2_detector_t *d = calloc(1, sizeof(*d));
    if (d)
        d->ctx = ctx;
    return d;
}

void kaal_c2_destroy(kaal_c2_detector_t *det) {
    free(det);
}

static bool is_script_interpreter(const char *comm) {
    if (!comm || !*comm)
        return false;
    return !strcmp(comm, "sh") || !strcmp(comm, "bash") || !strcmp(comm, "dash") ||
           !strcmp(comm, "zsh") || !strcmp(comm, "python") || !strcmp(comm, "python3") ||
           !strcmp(comm, "node") || !strcmp(comm, "perl") || !strcmp(comm, "ruby") ||
           !strcmp(comm, "php") || !strcmp(comm, "powershell") || !strcmp(comm, "pwsh") ||
           !strcmp(comm, "curl") || !strcmp(comm, "wget");
}

static bool is_raw_ipv4_target(const char *target) {
    if (!target || !isdigit((unsigned char)target[0]))
        return false;
    int dots = 0;
    for (const char *p = target; *p && *p != ':'; ++p) {
        if (*p == '.')
            ++dots;
        else if (!isdigit((unsigned char)*p))
            return false;
    }
    if (dots != 3)
        return false;
    /* Ignore loopback */
    if (!strncmp(target, "127.", 4))
        return false;
    return true;
}

static bool is_doh_endpoint(const char *target) {
    if (!target)
        return false;
    return strstr(target, "1.1.1.1:443") != NULL || strstr(target, "1.0.0.1:443") != NULL ||
           strstr(target, "8.8.8.8:443") != NULL || strstr(target, "8.8.4.4:443") != NULL ||
           strstr(target, "9.9.9.9:443") != NULL || strstr(target, "dns.google") != NULL ||
           strstr(target, "cloudflare-dns.com") != NULL ||
           strstr(target, "dns.quad9.net") != NULL;
}

kaal_c2_finding_t kaal_c2_record_connect(kaal_c2_detector_t *det, uint64_t pid, const char *comm,
                                         const char *target, uint64_t now_ms,
                                         bool unsigned_binary) {
    if (!det || !target || !*target)
        return KAAL_C2_NONE;
    kaal_c2_finding_t finding = KAAL_C2_NONE;

    if (unsigned_binary && is_doh_endpoint(target)) {
        finding = KAAL_C2_DOH_TUNNEL;
        if (det->ctx) {
            kc_emit_once(det->ctx, KC_REVIEW, "c2.doh_tunnel_suspect", target,
                         "Unsigned binary (%s pid=%llu) contacting DNS-over-HTTPS endpoint %s.",
                         comm ? comm : "?", (unsigned long long)pid, target);
        }
    } else if (is_script_interpreter(comm) && is_raw_ipv4_target(target)) {
        finding = KAAL_C2_RAW_IP_SCRIPT;
        if (det->ctx) {
            kc_emit_once(det->ctx, KC_REVIEW, "c2.raw_ip_script", target,
                         "Script/CLI interpreter (%s pid=%llu) connecting to raw IP %s.",
                         comm ? comm : "?", (unsigned long long)pid, target);
        }
    }

    c2_slot_t *slot = NULL;
    for (size_t i = 0; i < C2_MAX_SLOTS; ++i) {
        if (det->slots[i].pid == pid && !strcmp(det->slots[i].target, target)) {
            slot = &det->slots[i];
            break;
        }
        if (!slot && !det->slots[i].target[0])
            slot = &det->slots[i];
    }
    if (!slot)
        slot = &det->slots[pid % C2_MAX_SLOTS];

    if (slot->pid != pid || strcmp(slot->target, target) != 0) {
        memset(slot, 0, sizeof(*slot));
        slot->pid = pid;
        snprintf(slot->target, sizeof(slot->target), "%.127s", target);
        slot->last_ms = now_ms;
        return finding;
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
            if (cv < 0.08) {
                finding = KAAL_C2_BEACON;
                if (det->ctx) {
                    kc_emit_once(det->ctx, KC_REVIEW, "c2.periodic_beacon", target,
                                 "Low-jitter periodic C2 beacon detected: mean_ms=%.1f cv=%.4f "
                                 "samples=%llu process=%s pid=%llu",
                                 slot->mean_ms, cv, (unsigned long long)slot->n,
                                 comm ? comm : "?", (unsigned long long)pid);
                }
            }
        }
    }
    return finding;
}
