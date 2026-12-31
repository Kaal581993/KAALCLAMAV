/* SPDX-License-Identifier: GPL-2.0-or-later */
#include "kaal_json.h"
#include "kaal_quarantine.h"
#include "kaalclam.h"
#include <dirent.h>
#include <errno.h>
#include <fcntl.h>
#include <openssl/rand.h>
#include <stdio.h>
#include <stdlib.h>
#include <string.h>
#include <sys/stat.h>
#include <time.h>
#include <unistd.h>

static bool validate_id(const char *id) {
    if (!id || !*id || strlen(id) >= 64)
        return false;
    for (const char *p = id; *p; ++p) {
        char c = *p;
        if (!((c >= 'a' && c <= 'z') || (c >= 'A' && c <= 'Z') || (c >= '0' && c <= '9') ||
              c == '-' || c == '_'))
            return false;
    }
    return true;
}

bool kaal_quarantine_init(const char *state_dir, char *err, size_t err_sz) {
    if (!state_dir || !*state_dir) {
        snprintf(err, err_sz, "Missing state directory");
        return false;
    }
    if (kc_secure_dir(state_dir, 0700) < 0 && errno != EEXIST) {
        /* Fallback mkdir if non-root parent check fails in sandboxed paths */
        if (mkdir(state_dir, 0700) < 0 && errno != EEXIST) {
            snprintf(err, err_sz, "Cannot create state dir %s: %s", state_dir, strerror(errno));
            return false;
        }
    }
    char qdir[PATH_MAX];
    if (!kc_path(qdir, state_dir, "quarantine")) {
        snprintf(err, err_sz, "Quarantine path too long");
        return false;
    }
    if (mkdir(qdir, 0700) < 0 && errno != EEXIST) {
        snprintf(err, err_sz, "Cannot create %s: %s", qdir, strerror(errno));
        return false;
    }
    (void)chmod(qdir, 0700);
    return true;
}

bool kaal_quarantine_seal(const char *state_dir, const char *path, const char *rule_name,
                          kaal_tbw_tracker_t *tbw, kaal_quarantine_entry_t *out_entry,
                          char *err, size_t err_sz) {
    if (!kaal_quarantine_init(state_dir, err, err_sz))
        return false;
    if (!path || !*path) {
        snprintf(err, err_sz, "Empty target path");
        return false;
    }

    int src = open(path, O_RDONLY | O_NOFOLLOW | O_CLOEXEC);
    if (src < 0) {
        snprintf(err, err_sz, "Cannot open %s: %s", path, strerror(errno));
        return false;
    }
    struct stat st;
    if (fstat(src, &st) < 0 || !S_ISREG(st.st_mode)) {
        close(src);
        snprintf(err, err_sz, "Target is not a regular file");
        return false;
    }

    char sha[65], why[256];
    if (!kc_sha256(path, sha, why, sizeof(why))) {
        close(src);
        snprintf(err, err_sz, "SHA-256 failed: %s", why);
        return false;
    }

    uint8_t key[32];
    if (RAND_bytes(key, sizeof(key)) != 1) {
        close(src);
        snprintf(err, err_sz, "RAND_bytes failed");
        return false;
    }

    kaal_quarantine_entry_t entry = {0};
    uint64_t now = (uint64_t)time(NULL);
    snprintf(entry.id, sizeof(entry.id), "q-%llu-%02x%02x%02x%02x", (unsigned long long)now,
             key[0], key[1], key[2], key[3]);
    snprintf(entry.original_path, sizeof(entry.original_path), "%s", path);
    snprintf(entry.sha256, sizeof(entry.sha256), "%s", sha);
    snprintf(entry.rule_name, sizeof(entry.rule_name), "%s",
             rule_name && *rule_name ? rule_name : "Manual.Quarantine");
    entry.size_bytes = (uint64_t)st.st_size;
    entry.quarantined_at_unix = now;
    entry.original_mode = (uint32_t)(st.st_mode & 07777);

    char qdir[PATH_MAX], qbin[PATH_MAX], qmeta[PATH_MAX];
    char bin_leaf[96], meta_leaf[96];
    snprintf(bin_leaf, sizeof(bin_leaf), "%s.qbin", entry.id);
    snprintf(meta_leaf, sizeof(meta_leaf), "%s.meta.json", entry.id);
    if (!kc_path(qdir, state_dir, "quarantine") || !kc_path(qbin, qdir, bin_leaf) ||
        !kc_path(qmeta, qdir, meta_leaf)) {
        close(src);
        snprintf(err, err_sz, "Quarantine file path too long");
        return false;
    }

    int dst = open(qbin, O_WRONLY | O_CREAT | O_EXCL | O_NOFOLLOW | O_CLOEXEC, 0600);
    if (dst < 0) {
        close(src);
        snprintf(err, err_sz, "Cannot create %s: %s", qbin, strerror(errno));
        return false;
    }

    /* Stream-XOR seal so the quarantined file is non-executable & inert on disk */
    uint8_t buf[65536];
    size_t key_pos = 0;
    bool ok = true;
    for (;;) {
        ssize_t n = read(src, buf, sizeof(buf));
        if (n < 0 && errno == EINTR)
            continue;
        if (n < 0) {
            ok = false;
            break;
        }
        if (n == 0)
            break;
        if (tbw)
            kaal_tbw_record_read(tbw, (uint64_t)n);
        for (ssize_t i = 0; i < n; ++i) {
            buf[i] ^= key[key_pos % sizeof(key)];
            ++key_pos;
        }
        if (!kc_write_all(dst, buf, (size_t)n)) {
            ok = false;
            break;
        }
        if (tbw)
            kaal_tbw_record_quarantine_write(tbw, (uint64_t)n);
    }
    if (ok && fsync(dst) < 0)
        ok = false;
    close(src);
    if (close(dst) < 0)
        ok = false;
    if (!ok) {
        unlink(qbin);
        snprintf(err, err_sz, "Failed writing quarantined payload");
        return false;
    }

    char key_hex[65];
    static const char hex[] = "0123456789abcdef";
    for (size_t i = 0; i < 32; ++i) {
        key_hex[2 * i] = hex[key[i] >> 4];
        key_hex[2 * i + 1] = hex[key[i] & 15];
    }
    key_hex[64] = '\0';

    char *esc_path = kc_json_escape(entry.original_path);
    char *esc_rule = kc_json_escape(entry.rule_name);
    if (!esc_path || !esc_rule) {
        free(esc_path);
        free(esc_rule);
        unlink(qbin);
        snprintf(err, err_sz, "Out of memory");
        return false;
    }

    char *meta_json = NULL;
    int mlen = asprintf(
        &meta_json,
        "{\"id\":\"%s\",\"original_path\":\"%s\",\"sha256\":\"%s\",\"rule_name\":\"%s\","
        "\"size_bytes\":%llu,\"quarantined_at_unix\":%llu,\"original_mode\":%u,\"key_hex\":\"%s\"}\n",
        entry.id, esc_path, entry.sha256, esc_rule, (unsigned long long)entry.size_bytes,
        (unsigned long long)entry.quarantined_at_unix, entry.original_mode, key_hex);
    free(esc_path);
    free(esc_rule);

    int mfd = open(qmeta, O_WRONLY | O_CREAT | O_EXCL | O_NOFOLLOW | O_CLOEXEC, 0600);
    if (mfd < 0 || mlen <= 0 || !kc_write_all(mfd, meta_json, (size_t)mlen) || fsync(mfd) < 0) {
        if (mfd >= 0)
            close(mfd);
        free(meta_json);
        unlink(qbin);
        unlink(qmeta);
        snprintf(err, err_sz, "Failed writing quarantine metadata");
        return false;
    }
    if (tbw)
        kaal_tbw_record_quarantine_write(tbw, (uint64_t)mlen);
    close(mfd);
    free(meta_json);

    if (unlink(path) < 0) {
        unlink(qbin);
        unlink(qmeta);
        snprintf(err, err_sz, "Quarantine sealed but failed to remove original %s: %s", path,
                 strerror(errno));
        return false;
    }

    if (out_entry)
        *out_entry = entry;
    return true;
}

int kaal_quarantine_list(const char *state_dir, kaal_quarantine_entry_t **out_entries,
                         size_t *out_count, char *err, size_t err_sz) {
    *out_entries = NULL;
    *out_count = 0;
    char qdir[PATH_MAX];
    if (!kc_path(qdir, state_dir, "quarantine"))
        return -1;
    DIR *d = opendir(qdir);
    if (!d) {
        if (errno == ENOENT)
            return 0;
        snprintf(err, err_sz, "%s", strerror(errno));
        return -1;
    }

    size_t cap = 0;
    kaal_quarantine_entry_t *arr = NULL;
    struct dirent *e;
    while ((e = readdir(d))) {
        size_t n = strlen(e->d_name);
        if (n <= 10 || strcmp(e->d_name + n - 10, ".meta.json") != 0)
            continue;
        char full[PATH_MAX];
        if (!kc_path(full, qdir, e->d_name))
            continue;
        size_t jlen = 0;
        char *txt = kc_read_text(full, 65536, &jlen);
        if (!txt)
            continue;
        kaal_json_t *obj = kaal_json_parse(txt, jlen);
        free(txt);
        if (!obj)
            continue;
        if (*out_count == cap) {
            cap = cap ? cap * 2 : 16;
            kaal_quarantine_entry_t *tmp = realloc(arr, cap * sizeof(*tmp));
            if (!tmp) {
                kaal_json_free(obj);
                free(arr);
                closedir(d);
                return -1;
            }
            arr = tmp;
        }
        kaal_quarantine_entry_t *dst = &arr[(*out_count)++];
        memset(dst, 0, sizeof(*dst));
        snprintf(dst->id, sizeof(dst->id), "%s", kaal_json_str(obj, "id", ""));
        snprintf(dst->original_path, sizeof(dst->original_path), "%s",
                 kaal_json_str(obj, "original_path", ""));
        snprintf(dst->sha256, sizeof(dst->sha256), "%s", kaal_json_str(obj, "sha256", ""));
        snprintf(dst->rule_name, sizeof(dst->rule_name), "%s",
                 kaal_json_str(obj, "rule_name", ""));
        dst->size_bytes = (uint64_t)kaal_json_int(obj, "size_bytes", 0);
        dst->quarantined_at_unix = (uint64_t)kaal_json_int(obj, "quarantined_at_unix", 0);
        dst->original_mode = (uint32_t)kaal_json_int(obj, "original_mode", 0644);
        kaal_json_free(obj);
    }
    closedir(d);
    *out_entries = arr;
    return 0;
}

void kaal_quarantine_free_list(kaal_quarantine_entry_t *entries) {
    free(entries);
}

bool kaal_quarantine_restore(const char *state_dir, const char *id, const char *restore_to,
                             kaal_tbw_tracker_t *tbw, char *err, size_t err_sz) {
    if (!validate_id(id)) {
        snprintf(err, err_sz, "Invalid quarantine ID");
        return false;
    }
    char qdir[PATH_MAX], qbin[PATH_MAX], qmeta[PATH_MAX];
    char bin_leaf[96], meta_leaf[96];
    snprintf(bin_leaf, sizeof(bin_leaf), "%s.qbin", id);
    snprintf(meta_leaf, sizeof(meta_leaf), "%s.meta.json", id);
    if (!kc_path(qdir, state_dir, "quarantine") || !kc_path(qbin, qdir, bin_leaf) ||
        !kc_path(qmeta, qdir, meta_leaf))
        return false;

    size_t jlen = 0;
    char *txt = kc_read_text(qmeta, 65536, &jlen);
    if (!txt) {
        snprintf(err, err_sz, "Quarantine entry %s not found", id);
        return false;
    }
    kaal_json_t *obj = kaal_json_parse(txt, jlen);
    free(txt);
    if (!obj) {
        snprintf(err, err_sz, "Corrupt quarantine metadata");
        return false;
    }
    const char *orig_path = kaal_json_str(obj, "original_path", "");
    const char *expected_sha = kaal_json_str(obj, "sha256", "");
    const char *key_hex = kaal_json_str(obj, "key_hex", "");
    mode_t orig_mode = (mode_t)kaal_json_int(obj, "original_mode", 0600);
    const char *target = (restore_to && *restore_to) ? restore_to : orig_path;

    uint8_t key[32];
    if (!*target || strlen(key_hex) != 64) {
        kaal_json_free(obj);
        snprintf(err, err_sz, "Incomplete quarantine metadata");
        return false;
    }
    for (size_t i = 0; i < 32; ++i) {
        unsigned v = 0;
        if (sscanf(key_hex + i * 2, "%2x", &v) != 1) {
            kaal_json_free(obj);
            snprintf(err, err_sz, "Invalid quarantine key");
            return false;
        }
        key[i] = (uint8_t)v;
    }

    int src = open(qbin, O_RDONLY | O_NOFOLLOW | O_CLOEXEC);
    int dst = open(target, O_WRONLY | O_CREAT | O_EXCL | O_NOFOLLOW | O_CLOEXEC, orig_mode);
    if (src < 0 || dst < 0) {
        if (src >= 0)
            close(src);
        if (dst >= 0)
            close(dst);
        kaal_json_free(obj);
        snprintf(err, err_sz, "Restore open failed for %s: %s", target, strerror(errno));
        return false;
    }

    uint8_t buf[65536];
    size_t key_pos = 0;
    bool ok = true;
    for (;;) {
        ssize_t n = read(src, buf, sizeof(buf));
        if (n < 0 && errno == EINTR)
            continue;
        if (n < 0) {
            ok = false;
            break;
        }
        if (n == 0)
            break;
        for (ssize_t i = 0; i < n; ++i) {
            buf[i] ^= key[key_pos % sizeof(key)];
            ++key_pos;
        }
        if (!kc_write_all(dst, buf, (size_t)n)) {
            ok = false;
            break;
        }
        if (tbw)
            kaal_tbw_record_quarantine_write(tbw, (uint64_t)n);
    }
    if (ok && fsync(dst) < 0)
        ok = false;
    close(src);
    if (close(dst) < 0)
        ok = false;

    char actual[65], why[256];
    if (!ok || !kc_sha256(target, actual, why, sizeof(why)) || strcmp(actual, expected_sha) != 0) {
        unlink(target);
        kaal_json_free(obj);
        snprintf(err, err_sz, "Restored SHA-256 verification failed");
        return false;
    }

    kaal_json_free(obj);
    unlink(qbin);
    unlink(qmeta);
    return true;
}

bool kaal_quarantine_delete(const char *state_dir, const char *id, char *err, size_t err_sz) {
    if (!validate_id(id)) {
        snprintf(err, err_sz, "Invalid quarantine ID");
        return false;
    }
    char qdir[PATH_MAX], qbin[PATH_MAX], qmeta[PATH_MAX];
    char bin_leaf[96], meta_leaf[96];
    snprintf(bin_leaf, sizeof(bin_leaf), "%s.qbin", id);
    snprintf(meta_leaf, sizeof(meta_leaf), "%s.meta.json", id);
    if (!kc_path(qdir, state_dir, "quarantine") || !kc_path(qbin, qdir, bin_leaf) ||
        !kc_path(qmeta, qdir, meta_leaf))
        return false;
    bool ok = (unlink(qbin) == 0 || errno == ENOENT) && (unlink(qmeta) == 0 || errno == ENOENT);
    if (!ok)
        snprintf(err, err_sz, "%s", strerror(errno));
    return ok;
}

#ifdef _WIN32
#include <windows.h>
typedef LONG(NTAPI *nt_proc_fn)(HANDLE);

static bool win_proc_op(uint64_t pid, const char *fn_name, char *err, size_t err_sz) {
    if (pid <= 4 || pid == (uint64_t)GetCurrentProcessId()) {
        if (err && err_sz)
            snprintf(err, err_sz, "Refusing to contain protected or self PID %llu",
                     (unsigned long long)pid);
        return false;
    }
    HMODULE ntdll = GetModuleHandleW(L"ntdll.dll");
    nt_proc_fn fn = ntdll ? (nt_proc_fn)(void *)GetProcAddress(ntdll, fn_name) : NULL;
    if (!fn) {
        if (err && err_sz)
            snprintf(err, err_sz, "%s unavailable", fn_name);
        return false;
    }
    HANDLE h = OpenProcess(PROCESS_SUSPEND_RESUME | PROCESS_TERMINATE, FALSE, (DWORD)pid);
    if (!h) {
        if (err && err_sz)
            snprintf(err, err_sz, "OpenProcess(%llu) failed err=%lu", (unsigned long long)pid,
                     (unsigned long)GetLastError());
        return false;
    }
    LONG st = fn(h);
    CloseHandle(h);
    return st == 0;
}
#endif

bool kaal_contain_freeze_pgid(uint64_t pgid, char *err, size_t err_sz) {
#ifdef _WIN32
    return win_proc_op(pgid, "NtSuspendProcess", err, err_sz);
#else
    if (pgid <= 1 || pgid == (uint64_t)getpid() || pgid == (uint64_t)getpgrp()) {
        if (err && err_sz)
            snprintf(err, err_sz, "Refusing to freeze protected or self PGID %llu",
                     (unsigned long long)pgid);
        return false;
    }
    if (kill(-(pid_t)pgid, SIGSTOP) == 0)
        return true;
    if (kill((pid_t)pgid, SIGSTOP) == 0)
        return true;
    if (err && err_sz)
        snprintf(err, err_sz, "SIGSTOP failed for %llu: %s", (unsigned long long)pgid,
                 strerror(errno));
    return false;
#endif
}

bool kaal_contain_resume_pgid(uint64_t pgid, char *err, size_t err_sz) {
#ifdef _WIN32
    return win_proc_op(pgid, "NtResumeProcess", err, err_sz);
#else
    if (pgid <= 1 || pgid == (uint64_t)getpid() || pgid == (uint64_t)getpgrp()) {
        if (err && err_sz)
            snprintf(err, err_sz, "Refusing to signal protected or self PGID %llu",
                     (unsigned long long)pgid);
        return false;
    }
    if (kill(-(pid_t)pgid, SIGCONT) == 0)
        return true;
    if (kill((pid_t)pgid, SIGCONT) == 0)
        return true;
    if (err && err_sz)
        snprintf(err, err_sz, "SIGCONT failed for %llu: %s", (unsigned long long)pgid,
                 strerror(errno));
    return false;
#endif
}

bool kaal_contain_terminate_pgid(uint64_t pgid, char *err, size_t err_sz) {
#ifdef _WIN32
    if (pgid <= 4 || pgid == (uint64_t)GetCurrentProcessId()) {
        if (err && err_sz)
            snprintf(err, err_sz, "Refusing to terminate protected or self PID");
        return false;
    }
    HANDLE h = OpenProcess(PROCESS_TERMINATE, FALSE, (DWORD)pgid);
    if (!h)
        return false;
    BOOL ok = TerminateProcess(h, 1);
    CloseHandle(h);
    return ok != FALSE;
#else
    if (pgid <= 1 || pgid == (uint64_t)getpid() || pgid == (uint64_t)getpgrp()) {
        if (err && err_sz)
            snprintf(err, err_sz, "Refusing to terminate protected or self PGID %llu",
                     (unsigned long long)pgid);
        return false;
    }
    if (kill(-(pid_t)pgid, SIGTERM) == 0 || kill((pid_t)pgid, SIGTERM) == 0)
        return true;
    if (err && err_sz)
        snprintf(err, err_sz, "SIGTERM failed for %llu: %s", (unsigned long long)pgid,
                 strerror(errno));
    return false;
#endif
}
