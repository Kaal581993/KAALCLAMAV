/* SPDX-License-Identifier: GPL-2.0-or-later */
#ifdef __linux__
#include "kaalclam.h"
#include <dirent.h>
#include <errno.h>
#include <fcntl.h>
#include <stdio.h>
#include <stdlib.h>
#include <string.h>
#include <sys/stat.h>
#include <sys/statfs.h>
#include <sys/sysmacros.h>
#include <unistd.h>

extern bool kaal_linux_fs_start(struct kc_context *ctx, const char **paths, size_t n,
                                kaal_event_cb cb, void *user_data, bool *fanotify_ok,
                                bool *inotify_ok);
extern int kaal_linux_fs_poll(int timeout_ms);
extern void kaal_linux_fs_stop(void);

extern bool kaal_linux_ebpf_start(struct kc_context *ctx, kaal_event_cb cb, void *user_data);
extern int kaal_linux_ebpf_poll(int timeout_ms);
extern void kaal_linux_ebpf_stop(void);

static bool g_ebpf_running = false;
static bool g_fs_running = false;

bool kaal_plat_init(struct kc_context *ctx, kaal_plat_caps_t *caps) {
    if (caps) {
        memset(caps, 0, sizeof(*caps));
        caps->privileged = (geteuid() == 0);
        snprintf(caps->backend_summary, sizeof(caps->backend_summary),
                 "linux(procfs+sysfs%s)", caps->privileged ? "+root" : "+unprivileged");
    }
    (void)ctx;
    return true;
}

void kaal_plat_shutdown(void) {
    kaal_plat_watch_stop();
}

bool kaal_plat_watch_start(struct kc_context *ctx, const char **paths, size_t n,
                           kaal_event_cb cb, void *user_data, kaal_plat_caps_t *caps) {
    kaal_plat_caps_t local = {0};
    local.privileged = (geteuid() == 0);
    g_fs_running = kaal_linux_fs_start(ctx, paths, n, cb, user_data, &local.fanotify_active,
                                       &local.inotify_active);
    g_ebpf_running = kaal_linux_ebpf_start(ctx, cb, user_data);
    local.ebpf_active = g_ebpf_running;

    snprintf(local.backend_summary, sizeof(local.backend_summary),
             "fanotify=%d inotify=%d ebpf=%d", local.fanotify_active, local.inotify_active,
             local.ebpf_active);
    if (!local.fanotify_active && !local.ebpf_active) {
        snprintf(local.gap_reason, sizeof(local.gap_reason),
                 "fanotify requires CAP_SYS_ADMIN and eBPF requires CAP_BPF/CAP_PERFMON; "
                 "using inotify/procfs fallback.");
    }
    if (caps)
        *caps = local;
    return g_fs_running || g_ebpf_running;
}

int kaal_plat_watch_poll(int timeout_ms) {
    int count = 0;
    int slice = (g_fs_running && g_ebpf_running && timeout_ms > 10) ? timeout_ms / 2 : timeout_ms;
    if (g_fs_running) {
        int r = kaal_linux_fs_poll(slice);
        if (r > 0)
            count += r;
    }
    if (g_ebpf_running) {
        int r = kaal_linux_ebpf_poll(g_fs_running ? 0 : slice);
        if (r > 0)
            count += r;
    }
    return count;
}

void kaal_plat_watch_stop(void) {
    if (g_fs_running) {
        kaal_linux_fs_stop();
        g_fs_running = false;
    }
    if (g_ebpf_running) {
        kaal_linux_ebpf_stop();
        g_ebpf_running = false;
    }
}

void kaal_plat_audit_environment(struct kc_context *ctx) {
    kc_audit_environment(ctx);
}

void kaal_plat_audit_processes(struct kc_context *ctx) {
    kc_audit_processes(ctx);
    kaal_plat_check_hidden_pids(ctx);
}

void kaal_plat_audit_kernel(struct kc_context *ctx) {
    kc_audit_kernel(ctx);
}

void kaal_plat_audit_persistence(struct kc_context *ctx) {
    kc_audit_persistence(ctx);
}

void kaal_plat_audit_logs(struct kc_context *ctx) {
#ifdef KAAL_HAVE_SYSTEMD
    kc_journal_scan(ctx);
#else
    if (ctx)
        kc_emit_once(ctx, KC_GAP, "journal.unavailable", "systemd",
                     "Built without libsystemd; journald log scanning is unavailable.");
#endif
}

void kaal_plat_check_hidden_pids(struct kc_context *ctx) {
    if (!ctx)
        return;
    /* Cross-check PIDs visible via /proc readdir against getpgid(pid) and stat(/proc/<pid>) */
    char *pidmax_str = kc_read_text("/proc/sys/kernel/pid_max", 64, NULL);
    unsigned long pid_max = 32768;
    if (pidmax_str) {
        unsigned long v = strtoul(pidmax_str, NULL, 10);
        if (v > 0 && v <= 4194304UL)
            pid_max = v;
        free(pidmax_str);
    }
    /* Cap sweep to 65536 PIDs per audit tick to keep overhead low */
    if (pid_max > 65536)
        pid_max = 65536;

    struct kc_map visible = {0};
    if (!kc_map_init(&visible, 512))
        return;

    DIR *d = opendir("/proc");
    if (!d) {
        kc_map_destroy(&visible);
        return;
    }
    struct dirent *e;
    while ((e = readdir(d))) {
        uint64_t pid;
        if (!kc_number(e->d_name, 1, INT_MAX, &pid))
            continue;
        (void)kc_map_put(&visible, pid, 1);

        /* Inspect /proc/<pid>/environ for LD_PRELOAD / LD_AUDIT if readable */
        char envpath[PATH_MAX];
        snprintf(envpath, sizeof(envpath), "/proc/%s/environ", e->d_name);
        size_t envlen = 0;
        char *env = kc_read_text(envpath, 65536, &envlen);
        if (env) {
            for (size_t off = 0; off < envlen;) {
                const char *entry = env + off;
                size_t slen = strnlen(entry, envlen - off);
                if (!strncmp(entry, "LD_PRELOAD=", 11) || !strncmp(entry, "LD_AUDIT=", 9)) {
                    char subj[128];
                    snprintf(subj, sizeof(subj), "pid=%.32s", e->d_name);
                    bool is_benign_stdbuf =
                        !strcmp(entry, "LD_PRELOAD=/usr/lib/coreutils/libstdbuf.so") ||
                        !strcmp(entry, "LD_PRELOAD=/usr/libexec/coreutils/libstdbuf.so") ||
                        (!strncmp(entry, "LD_PRELOAD=/usr/lib/", 20) &&
                         strstr(entry, "/libstdbuf.so") != NULL);
                    if (is_benign_stdbuf) {
                        kc_emit_once(
                            ctx, KC_INFO, "process.ld_preload_benign", subj,
                            "Standard GNU coreutils %s helper detected (used to stream output "
                            "immediately, e.g. by libinput-gestures).",
                            entry);
                    } else {
                        kc_emit_once(ctx, KC_REVIEW, "process.ld_preload_env", subj,
                                     "Dynamic linker override %s detected in process environment.",
                                     entry);
                    }
                }
                off += slen + 1;
            }
            free(env);
        }
    }
    closedir(d);

    unsigned hidden_suspects = 0;
    for (unsigned long pid = 2; pid <= pid_max && !kc_stop; ++pid) {
        if (kc_map_get(&visible, (uint64_t)pid, NULL))
            continue;
        errno = 0;
        if (getpgid((pid_t)pid) >= 0) {
            /* Double-check if the process just spawned or is truly hidden from readdir */
            char proc_dir[64];
            snprintf(proc_dir, sizeof(proc_dir), "/proc/%lu", pid);
            struct stat st;
            bool stat_ok = (stat(proc_dir, &st) == 0);
            if (!stat_ok) {
                /* Could be a kernel thread or short-lived exit; verify again */
                if (getpgid((pid_t)pid) >= 0 && stat(proc_dir, &st) < 0 && errno == ENOENT) {
                    char subj[64];
                    snprintf(subj, sizeof(subj), "pid=%lu", pid);
                    kc_emit_once(ctx, KC_REVIEW, "process.hidden_pid_crossview", subj,
                                 "PID responds to getpgid() but is absent from /proc readdir and "
                                 "stat(); investigate potential LD_PRELOAD or kernel rootkit.");
                    ++hidden_suspects;
                }
            }
        }
    }
    (void)hidden_suspects;
    kc_map_destroy(&visible);
}

bool kaal_plat_probe_drive(const char *path, kaal_drive_info_t *info) {
    if (!path || !info)
        return false;
    memset(info, 0, sizeof(*info));
    struct stat st;
    if (stat(path, &st) < 0)
        return false;

    unsigned maj = major(st.st_dev);
    unsigned min = minor(st.st_dev);
    struct statfs sfs;
    bool is_ramfs = (statfs(path, &sfs) == 0 &&
                     ((unsigned long)sfs.f_type == 0x01021994UL /* TMPFS_MAGIC */ ||
                      (unsigned long)sfs.f_type == 0x858458f6UL /* RAMFS_MAGIC */));
    if (is_ramfs) {
        info->kind = KAAL_DRIVE_RAMFS;
        snprintf(info->device_name, sizeof(info->device_name), "tmpfs(%u:%u)", maj, min);
        return true;
    }

    char dev_node[128] = {0};
    if (maj == 0) {
        /* Btrfs/ZFS subvolumes report st_dev major=0; resolve backing block device via mountinfo */
        FILE *mi = fopen("/proc/self/mountinfo", "re");
        if (mi) {
            char line[2048];
            char needle[32], root_dev[128] = {0};
            snprintf(needle, sizeof(needle), " %u:%u ", maj, min);
            while (fgets(line, sizeof(line), mi)) {
                char *sep = strstr(line, " - ");
                if (!sep)
                    continue;
                char fstype[64] = {0}, src[256] = {0};
                if (sscanf(sep + 3, "%63s %255s", fstype, src) != 2 || strncmp(src, "/dev/", 5) != 0)
                    continue;
                const char *bname = strrchr(src, '/');
                if (!bname)
                    continue;
                if (strstr(line, needle)) {
                    snprintf(dev_node, sizeof(dev_node), "%.127s", bname + 1);
                    break;
                }
                if (strstr(line, " / ") && !root_dev[0])
                    snprintf(root_dev, sizeof(root_dev), "%.127s", bname + 1);
            }
            if (!dev_node[0] && root_dev[0])
                snprintf(dev_node, sizeof(dev_node), "%.127s", root_dev);
            fclose(mi);
        }
    }

    char sys_dev[PATH_MAX], resolved[PATH_MAX];
    if (dev_node[0])
        snprintf(sys_dev, sizeof(sys_dev), "/sys/class/block/%s", dev_node);
    else
        snprintf(sys_dev, sizeof(sys_dev), "/sys/dev/block/%u:%u", maj, min);

    if (!realpath(sys_dev, resolved)) {
        info->kind = KAAL_DRIVE_UNKNOWN;
        snprintf(info->device_name, sizeof(info->device_name), "dev(%u:%u)", maj, min);
        return true;
    }

    /* Walk up from partition (e.g., .../nvme0n1/nvme0n1p2) to parent block device */
    char base[PATH_MAX];
    snprintf(base, sizeof(base), "%s", resolved);
    char rot_path[PATH_MAX];
    if (!kc_path(rot_path, base, "queue/rotational"))
        return true;
    if (access(rot_path, R_OK) != 0) {
        char *slash = strrchr(base, '/');
        if (slash)
            *slash = '\0';
        (void)kc_path(rot_path, base, "queue/rotational");
    }

    const char *leaf = strrchr(base, '/');
    snprintf(info->device_name, sizeof(info->device_name), "%.127s", leaf ? leaf + 1 : base);

    char *rot = kc_read_text(rot_path, 32, NULL);
    if (rot) {
        int r = atoi(rot);
        free(rot);
        if (r == 1)
            info->kind = KAAL_DRIVE_HDD;
        else if (!strncmp(info->device_name, "nvme", 4))
            info->kind = KAAL_DRIVE_NVME_SSD;
        else
            info->kind = KAAL_DRIVE_SATA_SSD;
    } else if (!strncmp(info->device_name, "nvme", 4)) {
        info->kind = KAAL_DRIVE_NVME_SSD;
    }

    char model_path[PATH_MAX];
    if (kc_path(model_path, base, "device/model")) {
        char *model = kc_read_text(model_path, sizeof(info->model) - 1, NULL);
        if (model) {
            size_t n = strlen(model);
            while (n && (model[n - 1] == '\n' || model[n - 1] == ' '))
                model[--n] = '\0';
            snprintf(info->model, sizeof(info->model), "%.127s", model);
            free(model);
        }
    }
    return true;
}

bool kaal_plat_proc_io_bytes(uint64_t *read_bytes, uint64_t *write_bytes) {
    if (read_bytes)
        *read_bytes = 0;
    if (write_bytes)
        *write_bytes = 0;
    char *txt = kc_read_text("/proc/self/io", 4096, NULL);
    if (!txt)
        return false;
    char *save = NULL;
    for (char *line = strtok_r(txt, "\n", &save); line; line = strtok_r(NULL, "\n", &save)) {
        unsigned long long val = 0;
        if (read_bytes && sscanf(line, "read_bytes: %llu", &val) == 1)
            *read_bytes = (uint64_t)val;
        else if (write_bytes && sscanf(line, "write_bytes: %llu", &val) == 1)
            *write_bytes = (uint64_t)val;
    }
    free(txt);
    return true;
}

unsigned kaal_plat_cpu_count(void) {
    long n = sysconf(_SC_NPROCESSORS_ONLN);
    return n > 0 ? (unsigned)n : 2U;
}
#endif
