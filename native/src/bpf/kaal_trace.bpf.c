/* SPDX-License-Identifier: GPL-2.0-or-later */
#include <linux/bpf.h>
#include <bpf/bpf_helpers.h>

char LICENSE[] SEC("license") = "GPL";

struct kaal_bpf_evt {
    __u64 timestamp_ns;
    __u32 type; /* matches kaal_event_type_t */
    __u32 pid;
    __u32 ppid;
    __u32 uid;
    __u32 flags;
    char comm[64];
    char target[256];
};

struct {
    __uint(type, BPF_MAP_TYPE_RINGBUF);
    __uint(max_entries, 1 << 18); /* 256 KiB ringbuf */
} kaal_events SEC(".maps");

struct trace_sys_enter {
    __u64 unused;
    long id;
    unsigned long args[6];
};

static __always_inline void emit_basic(__u32 type, const char *user_ptr, __u32 flags) {
    struct kaal_bpf_evt *e = bpf_ringbuf_reserve(&kaal_events, sizeof(*e), 0);
    if (!e)
        return;
    __u64 id = bpf_get_current_pid_tgid();
    e->timestamp_ns = bpf_ktime_get_ns();
    e->type = type;
    e->pid = (__u32)(id >> 32);
    e->ppid = 0;
    e->uid = (__u32)bpf_get_current_uid_gid();
    e->flags = flags;
    bpf_get_current_comm(e->comm, sizeof(e->comm));
    e->target[0] = '\0';
    if (user_ptr)
        bpf_probe_read_user_str(e->target, sizeof(e->target), user_ptr);
    bpf_ringbuf_submit(e, 0);
}

SEC("tp/syscalls/sys_enter_execve")
int handle_execve(struct trace_sys_enter *ctx) {
    emit_basic(3 /* KAAL_EVT_PROC_EXEC */, (const char *)ctx->args[0], 1U << 8);
    return 0;
}

SEC("tp/syscalls/sys_enter_execveat")
int handle_execveat(struct trace_sys_enter *ctx) {
    emit_basic(3 /* KAAL_EVT_PROC_EXEC */, (const char *)ctx->args[1], 1U << 8);
    return 0;
}

SEC("tp/syscalls/sys_enter_ptrace")
int handle_ptrace(struct trace_sys_enter *ctx) {
    long req = (long)ctx->args[0];
    /* PTRACE_TRACEME (0) is benign self-trace; flag attach/seize/poke */
    if (req != 0)
        emit_basic(4 /* KAAL_EVT_PROC_PTRACE */, NULL, 1U << 8);
    return 0;
}

SEC("tp/syscalls/sys_enter_init_module")
int handle_init_module(struct trace_sys_enter *ctx) {
    (void)ctx;
    emit_basic(5 /* KAAL_EVT_MODULE_LOAD */, NULL, 1U << 8);
    return 0;
}

SEC("tp/syscalls/sys_enter_finit_module")
int handle_finit_module(struct trace_sys_enter *ctx) {
    (void)ctx;
    emit_basic(5 /* KAAL_EVT_MODULE_LOAD */, NULL, 1U << 8);
    return 0;
}

SEC("tp/syscalls/sys_enter_connect")
int handle_connect(struct trace_sys_enter *ctx) {
    (void)ctx;
    emit_basic(6 /* KAAL_EVT_NET_CONNECT */, NULL, 1U << 8);
    return 0;
}
