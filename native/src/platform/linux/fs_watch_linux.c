/* SPDX-License-Identifier: GPL-2.0-or-later */
#ifdef __linux__
#include "kaalclam.h"
#include <errno.h>
#include <fcntl.h>
#include <limits.h>
#include <poll.h>
#include <stdio.h>
#include <stdlib.h>
#include <string.h>
#include <sys/fanotify.h>
#include <sys/inotify.h>
#include <unistd.h>

static int g_fan_fd = -1;
static int g_ino_fd = -1;
static kaal_event_cb g_cb = NULL;
static void *g_cb_ctx = NULL;

struct ino_watch {
    int wd;
    char path[PATH_MAX];
};
static struct ino_watch g_watches[256];
static size_t g_watch_count = 0;

bool kaal_linux_fs_start(struct kc_context *ctx, const char **paths, size_t n,
                         kaal_event_cb cb, void *user_data, bool *fanotify_ok,
                         bool *inotify_ok) {
    g_cb = cb;
    g_cb_ctx = user_data;
    *fanotify_ok = false;
    *inotify_ok = false;
    g_watch_count = 0;

    /* Try fanotify mount-wide watch first (requires CAP_SYS_ADMIN) */
    g_fan_fd = fanotify_init(FAN_CLASS_NOTIF | FAN_CLOEXEC | FAN_NONBLOCK,
                             O_RDONLY | O_LARGEFILE | O_CLOEXEC);
    if (g_fan_fd >= 0) {
        bool marked = false;
        if (paths && n > 0) {
            for (size_t i = 0; i < n; ++i) {
                if (fanotify_mark(g_fan_fd, FAN_MARK_ADD,
                                  FAN_OPEN_EXEC | FAN_CLOSE_WRITE, AT_FDCWD, paths[i]) == 0)
                    marked = true;
            }
        }
        if (!marked &&
            fanotify_mark(g_fan_fd, FAN_MARK_ADD | FAN_MARK_MOUNT,
                          FAN_OPEN_EXEC | FAN_CLOSE_WRITE, AT_FDCWD, "/") == 0) {
            marked = true;
        }
        if (marked) {
            *fanotify_ok = true;
            return true;
        }
        close(g_fan_fd);
        g_fan_fd = -1;
    } else if (ctx) {
        kc_emit_once(ctx, KC_GAP, "watch.fanotify_unavailable", "fanotify",
                     "%s; falling back to unprivileged inotify watches.", strerror(errno));
    }

    /* Unprivileged fallback: inotify on critical user/system paths */
    g_ino_fd = inotify_init1(IN_NONBLOCK | IN_CLOEXEC);
    if (g_ino_fd < 0)
        return false;

    for (size_t i = 0; i < n && g_watch_count < 256; ++i) {
        int wd = inotify_add_watch(g_ino_fd, paths[i],
                                   IN_CREATE | IN_MODIFY | IN_CLOSE_WRITE | IN_MOVED_TO);
        if (wd >= 0) {
            g_watches[g_watch_count].wd = wd;
            snprintf(g_watches[g_watch_count].path, PATH_MAX, "%s", paths[i]);
            ++g_watch_count;
        }
    }
    *inotify_ok = (g_watch_count > 0);
    if (!*inotify_ok) {
        close(g_ino_fd);
        g_ino_fd = -1;
    }
    return *inotify_ok;
}

static void handle_fanotify_events(void) {
    char buf[8192];
    ssize_t len = read(g_fan_fd, buf, sizeof(buf));
    if (len <= 0)
        return;
    const struct fanotify_event_metadata *meta = (const struct fanotify_event_metadata *)buf;
    while (FAN_EVENT_OK(meta, len)) {
        if (meta->vers != FANOTIFY_METADATA_VERSION)
            break;
        if (meta->fd >= 0) {
            char fdpath[64], target[PATH_MAX] = {0};
            snprintf(fdpath, sizeof(fdpath), "/proc/self/fd/%d", meta->fd);
            ssize_t r = readlink(fdpath, target, sizeof(target) - 1);
            if (r > 0)
                target[r] = '\0';
            if (g_cb && target[0]) {
                kaal_event_t evt = {0};
                evt.timestamp_ns = kc_mono_ms() * 1000000ULL;
                evt.type = (meta->mask & FAN_OPEN_EXEC) ? KAAL_EVT_FILE_EXEC : KAAL_EVT_FILE_ACCESS;
                evt.pid = (uint64_t)meta->pid;
                evt.flags = KAAL_EVT_F_FANOTIFY;
                snprintf(evt.target, sizeof(evt.target), "%s", target);
                g_cb(&evt, g_cb_ctx);
            }
            close(meta->fd);
        }
        meta = FAN_EVENT_NEXT(meta, len);
    }
}

static void handle_inotify_events(void) {
    char buf[8192];
    ssize_t len = read(g_ino_fd, buf, sizeof(buf));
    if (len <= 0)
        return;
    for (ssize_t off = 0; off < len;) {
        const struct inotify_event *ie = (const struct inotify_event *)(buf + off);
        if (ie->len > 0 && g_cb) {
            const char *dir = "";
            for (size_t i = 0; i < g_watch_count; ++i) {
                if (g_watches[i].wd == ie->wd) {
                    dir = g_watches[i].path;
                    break;
                }
            }
            kaal_event_t evt = {0};
            evt.timestamp_ns = kc_mono_ms() * 1000000ULL;
            evt.type = KAAL_EVT_FILE_ACCESS;
            kc_path(evt.target, dir, ie->name);
            g_cb(&evt, g_cb_ctx);
        }
        off += (ssize_t)(sizeof(*ie) + ie->len);
    }
}

int kaal_linux_fs_poll(int timeout_ms) {
    struct pollfd pfd[2];
    nfds_t nfds = 0;
    if (g_fan_fd >= 0) {
        pfd[nfds].fd = g_fan_fd;
        pfd[nfds].events = POLLIN;
        ++nfds;
    }
    if (g_ino_fd >= 0) {
        pfd[nfds].fd = g_ino_fd;
        pfd[nfds].events = POLLIN;
        ++nfds;
    }
    if (!nfds)
        return 0;
    int r = poll(pfd, nfds, timeout_ms);
    if (r <= 0)
        return r;
    int handled = 0;
    for (nfds_t i = 0; i < nfds; ++i) {
        if (pfd[i].revents & POLLIN) {
            if (pfd[i].fd == g_fan_fd)
                handle_fanotify_events();
            else if (pfd[i].fd == g_ino_fd)
                handle_inotify_events();
            ++handled;
        }
    }
    return handled;
}

void kaal_linux_fs_stop(void) {
    if (g_fan_fd >= 0) {
        close(g_fan_fd);
        g_fan_fd = -1;
    }
    if (g_ino_fd >= 0) {
        close(g_ino_fd);
        g_ino_fd = -1;
    }
    g_watch_count = 0;
}
#endif
