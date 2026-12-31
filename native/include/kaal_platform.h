/* SPDX-License-Identifier: GPL-2.0-or-later */
#ifndef KAAL_PLATFORM_H
#define KAAL_PLATFORM_H

#include <stdbool.h>
#include <stddef.h>
#include <stdint.h>

#ifdef __cplusplus
extern "C" {
#endif

#if defined(_WIN32)
#define KAAL_OS_WINDOWS 1
#define KAAL_OS_NAME "windows"
#ifndef PATH_MAX
#define PATH_MAX 4096
#endif
#elif defined(__APPLE__)
#define KAAL_OS_MACOS 1
#define KAAL_OS_NAME "macos"
#else
#define KAAL_OS_LINUX 1
#define KAAL_OS_NAME "linux"
#endif

typedef enum {
    KAAL_EVT_NONE = 0,
    KAAL_EVT_FILE_ACCESS = 1,
    KAAL_EVT_FILE_EXEC = 2,
    KAAL_EVT_PROC_EXEC = 3,
    KAAL_EVT_PROC_PTRACE = 4,
    KAAL_EVT_MODULE_LOAD = 5,
    KAAL_EVT_NET_CONNECT = 6,
    KAAL_EVT_PERSISTENCE_MOD = 7
} kaal_event_type_t;

enum kaal_event_flags {
    KAAL_EVT_F_DELETED = 1U << 0,
    KAAL_EVT_F_MEMFD = 1U << 1,
    KAAL_EVT_F_TEMP_PATH = 1U << 2,
    KAAL_EVT_F_RWX_MAP = 1U << 3,
    KAAL_EVT_F_HIDDEN_PID = 1U << 4,
    KAAL_EVT_F_LD_PRELOAD = 1U << 5,
    KAAL_EVT_F_INPUT_HOOK = 1U << 6,
    KAAL_EVT_F_UNSIGNED = 1U << 7,
    KAAL_EVT_F_EBPF = 1U << 8,
    KAAL_EVT_F_FANOTIFY = 1U << 9,
    KAAL_EVT_F_ETW = 1U << 10
};

typedef struct {
    uint64_t timestamp_ns;
    kaal_event_type_t type;
    uint64_t pid;
    uint64_t ppid;
    uint64_t uid;
    char comm[64];
    char exe_path[4096];
    char target[4096];
    char cmdline[1024];
    uint32_t flags;
} kaal_event_t;

typedef struct {
    bool fanotify_active;
    bool inotify_active;
    bool ebpf_active;
    bool etw_active;
    bool fsevents_active;
    bool endpoint_security_active;
    bool privileged;
    char backend_summary[256];
    char gap_reason[512];
} kaal_plat_caps_t;

typedef enum {
    KAAL_DRIVE_UNKNOWN = 0,
    KAAL_DRIVE_NVME_SSD = 1,
    KAAL_DRIVE_SATA_SSD = 2,
    KAAL_DRIVE_HDD = 3,
    KAAL_DRIVE_RAMFS = 4
} kaal_drive_kind_t;

typedef struct {
    kaal_drive_kind_t kind;
    char device_name[128];
    char model[128];
    uint64_t smart_bytes_written; /* 0 if unavailable */
    bool smart_available;
} kaal_drive_info_t;

typedef void (*kaal_event_cb)(const kaal_event_t *evt, void *user_data);

struct kc_context;

bool kaal_plat_init(struct kc_context *ctx, kaal_plat_caps_t *caps);
void kaal_plat_shutdown(void);

/* Real-time kernel/system event watcher */
bool kaal_plat_watch_start(struct kc_context *ctx, const char **paths, size_t n,
                           kaal_event_cb cb, void *user_data, kaal_plat_caps_t *caps);
int kaal_plat_watch_poll(int timeout_ms);
void kaal_plat_watch_stop(void);

/* Cross-platform snapshots & anomaly audits */
void kaal_plat_audit_environment(struct kc_context *ctx);
void kaal_plat_audit_processes(struct kc_context *ctx);
void kaal_plat_audit_kernel(struct kc_context *ctx);
void kaal_plat_audit_persistence(struct kc_context *ctx);
void kaal_plat_audit_logs(struct kc_context *ctx);
void kaal_plat_check_hidden_pids(struct kc_context *ctx);

/* Storage / SSD hardware detection and OS process I/O stats */
bool kaal_plat_probe_drive(const char *path, kaal_drive_info_t *info);
bool kaal_plat_proc_io_bytes(uint64_t *read_bytes, uint64_t *write_bytes);
unsigned kaal_plat_cpu_count(void);

#ifdef __cplusplus
}
#endif
#endif
