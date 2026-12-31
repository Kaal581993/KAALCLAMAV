/* SPDX-License-Identifier: GPL-2.0-or-later */
#ifdef __APPLE__
#include "kaalclam.h"
#include <CoreServices/CoreServices.h>
#include <dirent.h>
#include <dispatch/dispatch.h>
#include <errno.h>
#include <libproc.h>
#include <pthread.h>
#include <stdio.h>
#include <stdlib.h>
#include <string.h>
#include <sys/mount.h>
#include <sys/sysctl.h>
#include <unistd.h>

#define MAC_EVT_RING_CAP 256

static FSEventStreamRef g_fs_stream = NULL;
static dispatch_queue_t g_fs_queue = NULL;
static kaal_event_cb g_mac_cb = NULL;
static void *g_mac_cb_ctx = NULL;
static pthread_mutex_t g_mac_mu = PTHREAD_MUTEX_INITIALIZER;
static kaal_event_t g_mac_ring[MAC_EVT_RING_CAP];
static size_t g_mac_head = 0;
static size_t g_mac_tail = 0;
static size_t g_mac_count = 0;

static void fsevents_callback(ConstFSEventStreamRef streamRef, void *clientCallBackInfo,
                              size_t numEvents, void *eventPaths,
                              const FSEventStreamEventFlags eventFlags[],
                              const FSEventStreamEventId eventIds[]) {
    (void)streamRef;
    (void)clientCallBackInfo;
    (void)eventIds;
    char **paths = (char **)eventPaths;
    pthread_mutex_lock(&g_mac_mu);
    for (size_t i = 0; i < numEvents; ++i) {
        if (!paths[i] || g_mac_count >= MAC_EVT_RING_CAP)
            continue;
        kaal_event_t *evt = &g_mac_ring[g_mac_tail];
        memset(evt, 0, sizeof(*evt));
        evt->timestamp_ns = kc_mono_ms() * 1000000ULL;
        evt->type = (eventFlags[i] & (kFSEventStreamEventFlagItemModified |
                                      kFSEventStreamEventFlagItemCreated |
                                      kFSEventStreamEventFlagItemRenamed))
                        ? KAAL_EVT_FILE_ACCESS
                        : KAAL_EVT_FILE_ACCESS;
        snprintf(evt->target, sizeof(evt->target), "%.4095s", paths[i]);
        g_mac_tail = (g_mac_tail + 1) % MAC_EVT_RING_CAP;
        ++g_mac_count;
    }
    pthread_mutex_unlock(&g_mac_mu);
}

bool kaal_plat_init(struct kc_context *ctx, kaal_plat_caps_t *caps) {
    (void)ctx;
    if (caps) {
        memset(caps, 0, sizeof(*caps));
        caps->privileged = (geteuid() == 0);
        snprintf(caps->backend_summary, sizeof(caps->backend_summary),
                 "macos(libproc+launchd%s)", caps->privileged ? "+root" : "+user");
    }
    return true;
}

void kaal_plat_shutdown(void) {
    kaal_plat_watch_stop();
}

void kaal_plat_audit_environment(struct kc_context *ctx) {
    char osrel[128] = {0};
    size_t sz = sizeof(osrel);
    sysctlbyname("kern.osrelease", osrel, &sz, NULL, 0);
    kc_emit(ctx, KC_INFO, "environment.os", "macOS", "kern.osrelease=%s cpu_count=%u", osrel,
            kaal_plat_cpu_count());
}

void kaal_plat_audit_processes(struct kc_context *ctx) {
    int needed = proc_listallpids(NULL, 0);
    if (needed <= 0)
        return;
    pid_t *pids = calloc((size_t)needed + 64, sizeof(pid_t));
    if (!pids)
        return;
    int count = proc_listallpids(pids, (int)((needed + 64) * (int)sizeof(pid_t)));
    int n = count / (int)sizeof(pid_t);
    for (int i = 0; i < n && !kc_stop; ++i) {
        if (pids[i] <= 0)
            continue;
        char path[PROC_PIDPATHINFO_MAXSIZE] = {0};
        if (proc_pidpath(pids[i], path, sizeof(path)) > 0) {
            unsigned flags = kc_ac_flags(&ctx->matcher, path, strlen(path));
            if (flags & (KC_REMOTE | KC_SHELL | KC_AGENTIC | KC_SPYWARE)) {
                char subj[128];
                snprintf(subj, sizeof(subj), "pid=%d", pids[i]);
                kc_emit_once(ctx, KC_REVIEW, "process.indicator", subj,
                             "executable=%s indicator_flags=0x%x", path, flags);
            }
        }
    }
    free(pids);
    kc_emit(ctx, KC_INFO, "process.snapshot_summary", "libproc", "processes=%d", n);
}

static void scan_plist_dir(struct kc_context *ctx, const char *dir_path) {
    DIR *d = opendir(dir_path);
    if (!d)
        return;
    struct dirent *e;
    while ((e = readdir(d))) {
        if (e->d_name[0] == '.')
            continue;
        char full[PATH_MAX];
        if (!kc_path(full, dir_path, e->d_name))
            continue;
        char *txt = kc_read_text(full, 131072, NULL);
        if (!txt)
            continue;
        unsigned flags = kc_ac_flags(&ctx->matcher, txt, strlen(txt));
        bool dyld = strstr(txt, "DYLD_INSERT_LIBRARIES") != NULL;
        if (flags || dyld) {
            kc_emit_once(ctx, dyld || (flags & (KC_SHELL | KC_AGENTIC)) ? KC_REVIEW : KC_INFO,
                         "persistence.launchd_plist", full, "dyld_insert=%d flags=0x%x", dyld,
                         flags);
        }
        free(txt);
    }
    closedir(d);
}

void kaal_plat_audit_persistence(struct kc_context *ctx) {
    scan_plist_dir(ctx, "/Library/LaunchAgents");
    scan_plist_dir(ctx, "/Library/LaunchDaemons");
    char user_agents[PATH_MAX];
    if (kc_path(user_agents, ctx->cfg.home, "Library/LaunchAgents"))
        scan_plist_dir(ctx, user_agents);
}

void kaal_plat_audit_kernel(struct kc_context *ctx) {
    kc_emit_once(ctx, KC_GAP, "kernel.macos_endpoint_security_unavailable", "XNU",
                 "EndpointSecurity requires Apple's restricted "
                 "com.apple.developer.endpoint-security.client entitlement; not active.");
}

void kaal_plat_audit_logs(struct kc_context *ctx) {
    kc_emit_once(ctx, KC_GAP, "journal.macos_unavailable", "os_log",
                 "Unified log reading is not implemented on macOS yet.");
}

void kaal_plat_check_hidden_pids(struct kc_context *ctx) {
    if (!ctx)
        return;
    /* Cross-check PIDs returned by proc_listallpids() vs sysctl(KERN_PROC_ALL). */
    int mib[4] = {CTL_KERN, KERN_PROC, KERN_PROC_ALL, 0};
    size_t sz = 0;
    if (sysctl(mib, 4, NULL, &sz, NULL, 0) < 0 || sz == 0) {
        kc_emit_once(ctx, KC_GAP, "process.hidden_pid_unavailable", "macOS",
                     "sysctl(KERN_PROC_ALL) sizing failed.");
        return;
    }
    size_t alloc = sz + sz / 4 + 4096;
    struct kinfo_proc *kprocs = malloc(alloc);
    if (!kprocs)
        return;
    if (sysctl(mib, 4, kprocs, &alloc, NULL, 0) < 0) {
        free(kprocs);
        return;
    }
    size_t kn = alloc / sizeof(struct kinfo_proc);

    int needed = proc_listallpids(NULL, 0);
    if (needed <= 0) {
        free(kprocs);
        return;
    }
    pid_t *pids = calloc((size_t)needed + 64, sizeof(pid_t));
    if (!pids) {
        free(kprocs);
        return;
    }
    int bytes = proc_listallpids(pids, (int)((needed + 64) * (int)sizeof(pid_t)));
    int pn = bytes / (int)sizeof(pid_t);

    struct kc_map libproc_map = {0};
    if (kc_map_init(&libproc_map, (size_t)pn * 2 + 64)) {
        for (int i = 0; i < pn; ++i) {
            if (pids[i] > 0)
                (void)kc_map_put(&libproc_map, (uint64_t)pids[i], 1);
        }
        unsigned diffs = 0;
        for (size_t i = 0; i < kn; ++i) {
            pid_t kp = kprocs[i].kp_proc.p_pid;
            if (kp <= 0)
                continue;
            if (!kc_map_get(&libproc_map, (uint64_t)kp, NULL) && kill(kp, 0) == 0) {
                char subj[64];
                snprintf(subj, sizeof(subj), "pid=%d", kp);
                kc_emit_once(ctx, KC_REVIEW, "process.hidden_pid_crossview", subj,
                             "PID visible via sysctl(KERN_PROC_ALL) but absent from "
                             "proc_listallpids().");
                ++diffs;
            }
        }
        kc_emit(ctx, KC_INFO, "process.hidden_pid_summary", "macOS",
                "libproc=%d sysctl=%zu mismatches=%u", pn, kn, diffs);
        kc_map_destroy(&libproc_map);
    }
    free(pids);
    free(kprocs);
}

bool kaal_plat_watch_start(struct kc_context *ctx, const char **paths, size_t n,
                           kaal_event_cb cb, void *user_data, kaal_plat_caps_t *caps) {
    kaal_plat_watch_stop();
    g_mac_cb = cb;
    g_mac_cb_ctx = user_data;
    if (caps) {
        memset(caps, 0, sizeof(*caps));
        caps->privileged = (geteuid() == 0);
    }
    if (!paths || n == 0) {
        if (caps) {
            snprintf(caps->backend_summary, sizeof(caps->backend_summary),
                     "macos(libproc-poll-only)");
            snprintf(caps->gap_reason, sizeof(caps->gap_reason), "No watch paths supplied.");
        }
        return false;
    }

    CFMutableArrayRef watch_paths = CFArrayCreateMutable(NULL, (CFIndex)n, &kCFTypeArrayCallBacks);
    if (!watch_paths)
        return false;
    for (size_t i = 0; i < n; ++i) {
        if (!paths[i] || access(paths[i], F_OK) != 0)
            continue;
        CFStringRef s = CFStringCreateWithCString(NULL, paths[i], kCFStringEncodingUTF8);
        if (s) {
            CFArrayAppendValue(watch_paths, s);
            CFRelease(s);
        }
    }
    if (CFArrayGetCount(watch_paths) == 0) {
        CFRelease(watch_paths);
        if (caps) {
            snprintf(caps->backend_summary, sizeof(caps->backend_summary),
                     "macos(libproc-poll-only)");
            snprintf(caps->gap_reason, sizeof(caps->gap_reason),
                     "No accessible paths available for FSEvents watch.");
        }
        return false;
    }

    FSEventStreamContext fs_ctx = {0};
    g_fs_stream = FSEventStreamCreate(
        NULL, &fsevents_callback, &fs_ctx, watch_paths, kFSEventStreamEventIdSinceNow, 0.25,
        kFSEventStreamCreateFlagFileEvents | kFSEventStreamCreateFlagNoDefer);
    CFRelease(watch_paths);
    if (!g_fs_stream) {
        if (ctx)
            kc_emit_once(ctx, KC_GAP, "watch.fsevents_unavailable", "FSEvents",
                         "FSEventStreamCreate failed.");
        return false;
    }
    g_fs_queue = dispatch_queue_create("org.kaalclamav.fsevents", DISPATCH_QUEUE_SERIAL);
    FSEventStreamSetDispatchQueue(g_fs_stream, g_fs_queue);
    if (!FSEventStreamStart(g_fs_stream)) {
        kaal_plat_watch_stop();
        if (ctx)
            kc_emit_once(ctx, KC_GAP, "watch.fsevents_start_failed", "FSEvents",
                         "FSEventStreamStart failed.");
        return false;
    }
    if (caps) {
        caps->fsevents_active = true;
        snprintf(caps->backend_summary, sizeof(caps->backend_summary), "macos(libproc+FSEvents)");
    }
    return true;
}

int kaal_plat_watch_poll(int timeout_ms) {
    if (!g_fs_stream)
        return 0;
    int drained = 0;
    pthread_mutex_lock(&g_mac_mu);
    while (g_mac_count > 0) {
        kaal_event_t evt = g_mac_ring[g_mac_head];
        g_mac_head = (g_mac_head + 1) % MAC_EVT_RING_CAP;
        --g_mac_count;
        pthread_mutex_unlock(&g_mac_mu);
        if (g_mac_cb)
            g_mac_cb(&evt, g_mac_cb_ctx);
        ++drained;
        pthread_mutex_lock(&g_mac_mu);
    }
    pthread_mutex_unlock(&g_mac_mu);
    if (drained == 0 && timeout_ms > 0)
        usleep((useconds_t)timeout_ms * 1000U);
    return drained;
}

void kaal_plat_watch_stop(void) {
    if (g_fs_stream) {
        FSEventStreamStop(g_fs_stream);
        FSEventStreamInvalidate(g_fs_stream);
        FSEventStreamRelease(g_fs_stream);
        g_fs_stream = NULL;
    }
    if (g_fs_queue) {
        dispatch_release(g_fs_queue);
        g_fs_queue = NULL;
    }
    pthread_mutex_lock(&g_mac_mu);
    g_mac_head = g_mac_tail = g_mac_count = 0;
    pthread_mutex_unlock(&g_mac_mu);
}

bool kaal_plat_probe_drive(const char *path, kaal_drive_info_t *info) {
    if (!path || !info)
        return false;
    memset(info, 0, sizeof(*info));
    struct statfs sfs;
    if (statfs(path, &sfs) == 0)
        snprintf(info->device_name, sizeof(info->device_name), "%s", sfs.f_mntfromname);
    info->kind = KAAL_DRIVE_NVME_SSD;
    return true;
}

bool kaal_plat_proc_io_bytes(uint64_t *read_bytes, uint64_t *write_bytes) {
    struct rusage_info_v2 ri;
    if (proc_pid_rusage(getpid(), RUSAGE_INFO_V2, (rusage_info_t *)&ri) != 0)
        return false;
    if (read_bytes)
        *read_bytes = ri.ri_diskio_bytesread;
    if (write_bytes)
        *write_bytes = ri.ri_diskio_byteswritten;
    return true;
}

unsigned kaal_plat_cpu_count(void) {
    long n = sysconf(_SC_NPROCESSORS_ONLN);
    return n > 0 ? (unsigned)n : 2U;
}
#endif
