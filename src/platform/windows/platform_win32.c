/* SPDX-License-Identifier: GPL-2.0-or-later */
#ifdef _WIN32
#define WIN32_LEAN_AND_MEAN
#include "kaalclam.h"
#include <windows.h>
#include <tlhelp32.h>
#include <psapi.h>
#include <iphlpapi.h>
#include <winioctl.h>
#include <evntrace.h>
#include <evntcons.h>
#include <stdio.h>
#include <string.h>

static kaal_event_cb g_win_cb = NULL;
static void *g_win_ctx = NULL;
static HANDLE g_dir_watch = INVALID_HANDLE_VALUE;

static void utf16_to_utf8(const wchar_t *w, char *out, size_t out_sz) {
    if (!w || !out || !out_sz)
        return;
    int n = WideCharToMultiByte(CP_UTF8, 0, w, -1, out, (int)out_sz, NULL, NULL);
    if (n <= 0)
        out[0] = '\0';
}

bool kaal_plat_init(struct kc_context *ctx, kaal_plat_caps_t *caps) {
    (void)ctx;
    if (caps) {
        memset(caps, 0, sizeof(*caps));
        BOOL elevated = FALSE;
        HANDLE tok = NULL;
        if (OpenProcessToken(GetCurrentProcess(), TOKEN_QUERY, &tok)) {
            TOKEN_ELEVATION el = {0};
            DWORD len = sizeof(el);
            if (GetTokenInformation(tok, TokenElevation, &el, sizeof(el), &len))
                elevated = el.TokenIsElevated;
            CloseHandle(tok);
        }
        caps->privileged = elevated != FALSE;
        snprintf(caps->backend_summary, sizeof(caps->backend_summary),
                 "windows(toolhelp32+registry+dirwatch%s)",
                 caps->privileged ? "+elevated" : "+standard");
    }
    return true;
}

void kaal_plat_shutdown(void) {
    kaal_plat_watch_stop();
}

void kaal_plat_audit_environment(struct kc_context *ctx) {
    OSVERSIONINFOEXW osv = {0};
    osv.dwOSVersionInfoSize = sizeof(osv);
    kc_emit(ctx, KC_INFO, "environment.os", "Windows",
            "Platform=Windows cpu_count=%u", kaal_plat_cpu_count());
}

void kaal_plat_audit_processes(struct kc_context *ctx) {
    HANDLE snap = CreateToolhelp32Snapshot(TH32CS_SNAPPROCESS, 0);
    if (snap == INVALID_HANDLE_VALUE) {
        kc_emit(ctx, KC_GAP, "process.snapshot_unavailable", "Toolhelp32",
                "CreateToolhelp32Snapshot failed (err=%lu)", (unsigned long)GetLastError());
        return;
    }
    PROCESSENTRY32W pe = {0};
    pe.dwSize = sizeof(pe);
    unsigned count = 0;
    if (Process32FirstW(snap, &pe)) {
        do {
            ++count;
            char comm[260] = {0}, exe[4096] = "[protected]";
            utf16_to_utf8(pe.szExeFile, comm, sizeof(comm));
            HANDLE proc = OpenProcess(PROCESS_QUERY_LIMITED_INFORMATION, FALSE, pe.th32ProcessID);
            if (proc) {
                wchar_t wpath[MAX_PATH * 2];
                DWORD sz = (DWORD)(sizeof(wpath) / sizeof(wpath[0]));
                if (QueryFullProcessImageNameW(proc, 0, wpath, &sz))
                    utf16_to_utf8(wpath, exe, sizeof(exe));
                CloseHandle(proc);
            }
            unsigned flags = kc_ac_flags(&ctx->matcher, comm, strlen(comm)) |
                             kc_ac_flags(&ctx->matcher, exe, strlen(exe));
            if (flags & (KC_REMOTE | KC_SHELL | KC_AGENTIC | KC_SPYWARE)) {
                char subj[128];
                snprintf(subj, sizeof(subj), "pid=%lu %s", (unsigned long)pe.th32ProcessID, comm);
                kc_emit_once(ctx, KC_REVIEW, "process.indicator", subj,
                             "executable=%s indicator_flags=0x%x", exe, flags);
            }
        } while (Process32NextW(snap, &pe));
    }
    CloseHandle(snap);
    kc_emit(ctx, KC_INFO, "process.snapshot_summary", "Win32", "processes=%u", count);
}

static void check_run_key(struct kc_context *ctx, HKEY root, const wchar_t *subkey,
                          const char *label) {
    HKEY hk = NULL;
    if (RegOpenKeyExW(root, subkey, 0, KEY_READ, &hk) != ERROR_SUCCESS)
        return;
    for (DWORD idx = 0;; ++idx) {
        wchar_t name[256], data[1024];
        DWORD nlen = 256, dlen = sizeof(data), type = 0;
        LONG r = RegEnumValueW(hk, idx, name, &nlen, NULL, &type, (LPBYTE)data, &dlen);
        if (r != ERROR_SUCCESS)
            break;
        if (type == REG_SZ || type == REG_EXPAND_SZ) {
            char vname[256] = {0}, vdata[1024] = {0};
            utf16_to_utf8(name, vname, sizeof(vname));
            utf16_to_utf8(data, vdata, sizeof(vdata));
            unsigned flags = kc_ac_flags(&ctx->matcher, vdata, strlen(vdata));
            kc_emit_once(ctx, flags ? KC_REVIEW : KC_INFO, "persistence.registry_run", label,
                         "value=%s flags=0x%x", vname, flags);
        }
    }
    RegCloseKey(hk);
}

void kaal_plat_audit_persistence(struct kc_context *ctx) {
    check_run_key(ctx, HKEY_LOCAL_MACHINE, L"SOFTWARE\\Microsoft\\Windows\\CurrentVersion\\Run",
                  "HKLM\\Run");
    check_run_key(ctx, HKEY_CURRENT_USER, L"SOFTWARE\\Microsoft\\Windows\\CurrentVersion\\Run",
                  "HKCU\\Run");
    check_run_key(ctx, HKEY_LOCAL_MACHINE,
                  L"SOFTWARE\\Microsoft\\Windows\\CurrentVersion\\RunOnce", "HKLM\\RunOnce");
    check_run_key(ctx, HKEY_LOCAL_MACHINE,
                  L"SOFTWARE\\Microsoft\\Windows NT\\CurrentVersion\\Image File Execution Options",
                  "HKLM\\IFEO");
}

void kaal_plat_audit_kernel(struct kc_context *ctx) {
    LPVOID drivers[1024];
    DWORD needed = 0;
    if (EnumDeviceDrivers(drivers, sizeof(drivers), &needed)) {
        unsigned count = (unsigned)(needed / sizeof(drivers[0]));
        kc_emit(ctx, KC_INFO, "kernel.drivers_summary", "EnumDeviceDrivers", "loaded_drivers=%u",
                count);
    } else {
        kc_emit(ctx, KC_GAP, "kernel.drivers_unavailable", "EnumDeviceDrivers",
                "err=%lu", (unsigned long)GetLastError());
    }
}

void kaal_plat_audit_logs(struct kc_context *ctx) {
    kc_emit_once(ctx, KC_GAP, "journal.windows_unavailable", "EventLog",
                 "Windows Event Log reading is not implemented yet.");
}

void kaal_plat_check_hidden_pids(struct kc_context *ctx) {
    if (!ctx)
        return;
    /* Cross-check EnumProcesses() against CreateToolhelp32Snapshot(). */
    DWORD epids[4096];
    DWORD needed = 0;
    if (!EnumProcesses(epids, sizeof(epids), &needed)) {
        kc_emit_once(ctx, KC_GAP, "process.hidden_pid_unavailable", "Windows",
                     "EnumProcesses failed (err=%lu).", (unsigned long)GetLastError());
        return;
    }
    size_t ecount = needed / sizeof(DWORD);

    HANDLE snap = CreateToolhelp32Snapshot(TH32CS_SNAPPROCESS, 0);
    if (snap == INVALID_HANDLE_VALUE)
        return;
    struct kc_map th_map = {0};
    if (!kc_map_init(&th_map, ecount * 2 + 64)) {
        CloseHandle(snap);
        return;
    }
    PROCESSENTRY32W pe = {0};
    pe.dwSize = sizeof(pe);
    unsigned tcount = 0;
    if (Process32FirstW(snap, &pe)) {
        do {
            ++tcount;
            (void)kc_map_put(&th_map, (uint64_t)pe.th32ProcessID, 1);
        } while (Process32NextW(snap, &pe));
    }
    CloseHandle(snap);

    unsigned diffs = 0;
    for (size_t i = 0; i < ecount; ++i) {
        DWORD pid = epids[i];
        if (pid <= 4)
            continue;
        if (!kc_map_get(&th_map, (uint64_t)pid, NULL)) {
            char subj[64];
            snprintf(subj, sizeof(subj), "pid=%lu", (unsigned long)pid);
            kc_emit_once(ctx, KC_REVIEW, "process.hidden_pid_crossview", subj,
                         "PID present in EnumProcesses() but absent from "
                         "CreateToolhelp32Snapshot().");
            ++diffs;
        }
    }
    kc_emit(ctx, KC_INFO, "process.hidden_pid_summary", "Windows",
            "toolhelp32=%u enumprocesses=%zu mismatches=%u", tcount, ecount, diffs);
    kc_map_destroy(&th_map);
}

bool kaal_plat_watch_start(struct kc_context *ctx, const char **paths, size_t n,
                           kaal_event_cb cb, void *user_data, kaal_plat_caps_t *caps) {
    g_win_cb = cb;
    g_win_ctx = user_data;
    if (caps) {
        memset(caps, 0, sizeof(*caps));
        caps->etw_active = false;
        snprintf(caps->backend_summary, sizeof(caps->backend_summary),
                 "windows(FindFirstChangeNotificationW)");
        snprintf(caps->gap_reason, sizeof(caps->gap_reason),
                 "ETW kernel tracing is not yet enabled; watching first directory only.");
    }
    if (n > 0 && paths && paths[0]) {
        wchar_t wdir[MAX_PATH];
        if (MultiByteToWideChar(CP_UTF8, 0, paths[0], -1, wdir, MAX_PATH) > 0) {
            g_dir_watch = FindFirstChangeNotificationW(
                wdir, TRUE, FILE_NOTIFY_CHANGE_FILE_NAME | FILE_NOTIFY_CHANGE_LAST_WRITE);
        }
    }
    (void)ctx;
    return g_dir_watch != INVALID_HANDLE_VALUE;
}

int kaal_plat_watch_poll(int timeout_ms) {
    if (g_dir_watch == INVALID_HANDLE_VALUE) {
        Sleep((DWORD)(timeout_ms > 0 ? timeout_ms : 50));
        return 0;
    }
    DWORD r = WaitForSingleObject(g_dir_watch, (DWORD)(timeout_ms > 0 ? timeout_ms : 0));
    if (r == WAIT_OBJECT_0) {
        if (g_win_cb) {
            kaal_event_t evt = {0};
            evt.timestamp_ns = kc_mono_ms() * 1000000ULL;
            evt.type = KAAL_EVT_FILE_ACCESS;
            evt.flags = 0;
            snprintf(evt.target, sizeof(evt.target), "win32-dir-change");
            g_win_cb(&evt, g_win_ctx);
        }
        FindNextChangeNotification(g_dir_watch);
        return 1;
    }
    return 0;
}

void kaal_plat_watch_stop(void) {
    if (g_dir_watch != INVALID_HANDLE_VALUE) {
        FindCloseChangeNotification(g_dir_watch);
        g_dir_watch = INVALID_HANDLE_VALUE;
    }
}

bool kaal_plat_probe_drive(const char *path, kaal_drive_info_t *info) {
    if (!path || !info)
        return false;
    memset(info, 0, sizeof(*info));
    char root[16] = "C:\\";
    if (path[0] && path[1] == ':') {
        root[0] = path[0];
        root[1] = ':';
        root[2] = '\\';
        root[3] = '\0';
    }
    snprintf(info->device_name, sizeof(info->device_name), "%s", root);
    info->kind = KAAL_DRIVE_SATA_SSD;

    char vol[32];
    snprintf(vol, sizeof(vol), "\\\\.\\%c:", root[0]);
    HANDLE h = CreateFileA(vol, 0, FILE_SHARE_READ | FILE_SHARE_WRITE, NULL, OPEN_EXISTING, 0, NULL);
    if (h != INVALID_HANDLE_VALUE) {
        STORAGE_PROPERTY_QUERY q = {StorageDeviceSeekPenaltyProperty, PropertyStandardQuery};
        DEVICE_SEEK_PENALTY_DESCRIPTOR d = {0};
        DWORD ret = 0;
        if (DeviceIoControl(h, IOCTL_STORAGE_QUERY_PROPERTY, &q, sizeof(q), &d, sizeof(d), &ret,
                            NULL)) {
            info->kind = d.IncursSeekPenalty ? KAAL_DRIVE_HDD : KAAL_DRIVE_NVME_SSD;
        }
        CloseHandle(h);
    }
    return true;
}

bool kaal_plat_proc_io_bytes(uint64_t *read_bytes, uint64_t *write_bytes) {
    IO_COUNTERS io = {0};
    if (!GetProcessIoCounters(GetCurrentProcess(), &io))
        return false;
    if (read_bytes)
        *read_bytes = (uint64_t)io.ReadTransferCount;
    if (write_bytes)
        *write_bytes = (uint64_t)io.WriteTransferCount;
    return true;
}

unsigned kaal_plat_cpu_count(void) {
    SYSTEM_INFO si;
    GetSystemInfo(&si);
    return si.dwNumberOfProcessors ? (unsigned)si.dwNumberOfProcessors : 2U;
}
#endif
