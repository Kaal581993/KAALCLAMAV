/* SPDX-License-Identifier: GPL-2.0-or-later */
#ifdef __linux__
#include "kaalclam.h"
#include <errno.h>
#include <stdio.h>
#include <stdlib.h>
#include <string.h>
#include <unistd.h>

#ifdef KAAL_HAVE_LIBBPF
#include <bpf/libbpf.h>

struct kaal_bpf_evt {
    uint64_t timestamp_ns;
    uint32_t type;
    uint32_t pid;
    uint32_t ppid;
    uint32_t uid;
    uint32_t flags;
    char comm[64];
    char target[256];
};

static struct bpf_object *g_obj = NULL;
static struct bpf_link *g_links[8];
static size_t g_link_count = 0;
static struct ring_buffer *g_rb = NULL;
static kaal_event_cb g_ebpf_cb = NULL;
static void *g_ebpf_ctx = NULL;

static int on_ring_event(void *ctx, void *data, size_t size) {
    (void)ctx;
    if (size < sizeof(struct kaal_bpf_evt) || !g_ebpf_cb)
        return 0;
    const struct kaal_bpf_evt *src = (const struct kaal_bpf_evt *)data;
    kaal_event_t evt = {0};
    evt.timestamp_ns = src->timestamp_ns;
    evt.type = (kaal_event_type_t)src->type;
    evt.pid = src->pid;
    evt.ppid = src->ppid;
    evt.uid = src->uid;
    evt.flags = src->flags | KAAL_EVT_F_EBPF;
    snprintf(evt.comm, sizeof(evt.comm), "%s", src->comm);
    snprintf(evt.target, sizeof(evt.target), "%s", src->target);
    g_ebpf_cb(&evt, g_ebpf_ctx);
    return 0;
}

bool kaal_linux_ebpf_start(struct kc_context *ctx, kaal_event_cb cb, void *user_data) {
    g_ebpf_cb = cb;
    g_ebpf_ctx = user_data;
    if (geteuid() != 0) {
        if (ctx)
            kc_emit_once(ctx, KC_GAP, "watch.ebpf_privilege", "ebpf",
                         "eBPF kernel tracepoints require CAP_BPF/CAP_PERFMON or root.");
        return false;
    }
    const char *candidates[] = {"./build/kaal_trace.bpf.o", "./kaal_trace.bpf.o",
                                "/usr/lib/kaalclamav/kaal_trace.bpf.o",
                                "/usr/local/lib/kaalclamav/kaal_trace.bpf.o"};
    const char *obj_path = NULL;
    for (size_t i = 0; i < sizeof(candidates) / sizeof(*candidates); ++i) {
        if (access(candidates[i], R_OK) == 0) {
            obj_path = candidates[i];
            break;
        }
    }
    if (!obj_path) {
        if (ctx)
            kc_emit_once(ctx, KC_GAP, "watch.ebpf_object_missing", "ebpf",
                         "kaal_trace.bpf.o not found; eBPF tracepoints inactive.");
        return false;
    }
    g_obj = bpf_object__open_file(obj_path, NULL);
    if (!g_obj || bpf_object__load(g_obj) != 0) {
        if (ctx)
            kc_emit_once(ctx, KC_GAP, "watch.ebpf_load_failed", obj_path,
                         "Cannot load CO-RE eBPF object: %s", strerror(errno));
        if (g_obj) {
            bpf_object__close(g_obj);
            g_obj = NULL;
        }
        return false;
    }
    struct bpf_program *prog;
    g_link_count = 0;
    bpf_object__for_each_program(prog, g_obj) {
        if (g_link_count >= 8)
            break;
        struct bpf_link *lnk = bpf_program__attach(prog);
        if (lnk)
            g_links[g_link_count++] = lnk;
    }
    int map_fd = bpf_object__find_map_fd_by_name(g_obj, "kaal_events");
    if (map_fd < 0 || !(g_rb = ring_buffer__new(map_fd, on_ring_event, NULL, NULL))) {
        if (ctx)
            kc_emit_once(ctx, KC_GAP, "watch.ebpf_ringbuf_failed", obj_path,
                         "Cannot attach eBPF ring buffer.");
        for (size_t i = 0; i < g_link_count; ++i)
            bpf_link__destroy(g_links[i]);
        g_link_count = 0;
        bpf_object__close(g_obj);
        g_obj = NULL;
        return false;
    }
    return true;
}

int kaal_linux_ebpf_poll(int timeout_ms) {
    if (!g_rb)
        return 0;
    return ring_buffer__poll(g_rb, timeout_ms);
}

void kaal_linux_ebpf_stop(void) {
    if (g_rb) {
        ring_buffer__free(g_rb);
        g_rb = NULL;
    }
    for (size_t i = 0; i < g_link_count; ++i)
        bpf_link__destroy(g_links[i]);
    g_link_count = 0;
    if (g_obj) {
        bpf_object__close(g_obj);
        g_obj = NULL;
    }
}
#else
bool kaal_linux_ebpf_start(struct kc_context *ctx, kaal_event_cb cb, void *user_data) {
    (void)cb;
    (void)user_data;
    if (ctx)
        kc_emit_once(ctx, KC_GAP, "watch.ebpf_disabled", "ebpf",
                     "Built without libbpf support; using procfs/fanotify monitoring.");
    return false;
}
int kaal_linux_ebpf_poll(int timeout_ms) {
    (void)timeout_ms;
    return 0;
}
void kaal_linux_ebpf_stop(void) {}
#endif
#endif
