/* SPDX-License-Identifier: GPL-2.0-or-later */
#include "kaal_apps.h"
#include "kaalclam.h"
#ifdef KAAL_HAVE_CLAMAV
#include <clamav.h>
#endif
#include <dirent.h>
#include <errno.h>
#include <fcntl.h>
#include <stdio.h>
#include <stdlib.h>
#include <string.h>
#include <sys/stat.h>
#include <unistd.h>

#ifdef KAAL_HAVE_LIBALPM
#include <alpm.h>
#endif

struct app_ctx {
    struct kc_context *ctx;
    struct cl_engine *clam;
    const kaal_yara_engine_t *yara;
    const kaal_ioc_store_t *iocs;
    kaal_tbw_tracker_t *tbw;
    kaal_apps_stats_t *stats;
    struct kc_map seen;
};

static bool is_elf_or_pe_or_script(const char *path, const struct stat *st) {
    if (!S_ISREG(st->st_mode))
        return false;
    if (st->st_mode & (S_IXUSR | S_IXGRP | S_IXOTH))
        return true;
    size_t n = strlen(path);
    return (n > 3 && !strcasecmp(path + n - 3, ".so")) ||
           (n > 4 && (!strcasecmp(path + n - 4, ".exe") || !strcasecmp(path + n - 4, ".dll")));
}

static void inspect_app_binary(struct app_ctx *ac, const char *pkg, const char *path) {
    if (kc_stop || ac->stats->binaries_scanned >= ac->ctx->cfg.max_files)
        return;
    char real[PATH_MAX];
    if (!realpath(path, real))
        return;
    struct stat st;
    if (stat(real, &st) < 0 || !is_elf_or_pe_or_script(real, &st))
        return;
    uint64_t key = kc_hash_bytes(real, strlen(real));
    if (kc_map_get(&ac->seen, key, NULL))
        return;
    if (!kc_map_put(&ac->seen, key, 1))
        return;

    ++ac->stats->binaries_scanned;

    /* Check suspicious permissions: world-writable executables or unexpected SUID/SGID */
    if (st.st_mode & S_IWOTH) {
        ++ac->stats->suspicious_permissions;
        kc_emit_once(ac->ctx, KC_REVIEW, "apps.world_writable_binary", real,
                     "package=%s mode=0%o; world-writable executable is vulnerable to tampering.",
                     pkg, (unsigned)(st.st_mode & 07777));
    }
    if ((st.st_mode & (S_ISUID | S_ISGID)) &&
        (strncmp(real, "/usr/bin/", 9) != 0 && strncmp(real, "/usr/lib/", 9) != 0)) {
        ++ac->stats->suspicious_permissions;
        kc_emit_once(ac->ctx, KC_REVIEW, "apps.unusual_suid_binary", real,
                     "package=%s mode=0%o; SUID/SGID binary outside standard /usr/bin or /usr/lib.",
                     pkg, (unsigned)(st.st_mode & 07777));
    }

    if ((uint64_t)st.st_size > ac->ctx->cfg.max_file_bytes)
        return;

    /* ClamAV descriptor scan */
#ifdef KAAL_HAVE_CLAMAV
    if (ac->clam) {
        int fd = open(real, O_RDONLY | O_CLOEXEC | O_NOFOLLOW);
        if (fd >= 0) {
            struct cl_scan_options options = {0};
            options.general = CL_SCAN_GENERAL_HEURISTICS;
            options.parse = CL_SCAN_PARSE_ARCHIVE | CL_SCAN_PARSE_ELF | CL_SCAN_PARSE_PE;
            const char *sig = NULL;
            uint64_t scanned_bytes = 0;
#if CLAMAV_VERSION_NUM >= 0x010500
            cl_verdict_t verdict = CL_VERDICT_NOTHING_FOUND;
            int r = cl_scandesc_ex(fd, real, &verdict, &sig, &scanned_bytes, ac->clam, &options,
                                   NULL, NULL, NULL, NULL, NULL, NULL);
            bool matched = verdict == CL_VERDICT_STRONG_INDICATOR ||
                           verdict == CL_VERDICT_POTENTIALLY_UNWANTED;
#else
            unsigned long blocks = 0;
            int r = cl_scandesc(fd, real, &sig, &blocks, ac->clam, &options);
            scanned_bytes = (uint64_t)blocks * CL_COUNT_PRECISION;
            bool matched = (r == CL_VIRUS);
#endif
            (void)r;
            if (ac->tbw)
                kaal_tbw_record_read(ac->tbw, (uint64_t)st.st_size);
            if (matched && sig) {
                ++ac->stats->alerts;
                kc_emit(ac->ctx, KC_ALERT, "apps.malware_match", real,
                        "package=%s signature=%s", pkg, sig);
            }
            close(fd);
        }
    }
#endif

    if (ac->yara) {
        if (kaal_yara_scan_file(ac->yara, real, ac->ctx) > 0)
            ++ac->stats->alerts;
    }

    if (ac->iocs && ac->iocs->count > 0) {
        char hex[65], why[256];
        if (kc_sha256(real, hex, why, sizeof(why))) {
            const kaal_ioc_record_t *ioc = kaal_ioc_match_sha256(ac->iocs, hex);
            if (ioc) {
                ++ac->stats->alerts;
                kc_emit(ac->ctx, KC_ALERT, "apps.ioc_hash_match", real,
                        "package=%s ioc_id=%s name=%s sha256=%s", pkg, ioc->id, ioc->name, hex);
            }
        }
    }
}

static void walk_app_dir(struct app_ctx *ac, const char *pkg, const char *dir_path, unsigned depth) {
    if (depth > 8 || kc_stop || ac->stats->binaries_scanned >= ac->ctx->cfg.max_files)
        return;
    DIR *d = opendir(dir_path);
    if (!d)
        return;
    struct dirent *e;
    while ((e = readdir(d)) && !kc_stop) {
        if (!strcmp(e->d_name, ".") || !strcmp(e->d_name, ".."))
            continue;
        char next[PATH_MAX];
        if (!kc_path(next, dir_path, e->d_name))
            continue;
        struct stat st;
        if (lstat(next, &st) < 0)
            continue;
        if (S_ISDIR(st.st_mode))
            walk_app_dir(ac, pkg, next, depth + 1);
        else if (S_ISREG(st.st_mode))
            inspect_app_binary(ac, pkg, next);
    }
    closedir(d);
}

#ifdef __linux__
static void scan_linux_packages(struct app_ctx *ac) {
#ifdef KAAL_HAVE_LIBALPM
    alpm_errno_t err;
    alpm_handle_t *h = alpm_initialize("/", "/var/lib/pacman/", &err);
    if (h) {
        alpm_db_t *db = alpm_get_localdb(h);
        alpm_list_t *pkgs = db ? alpm_db_get_pkgcache(db) : NULL;
        for (alpm_list_t *p = pkgs; p && !kc_stop; p = p->next) {
            alpm_pkg_t *pkg = p->data;
            ++ac->stats->packages_found;
            const char *pname = alpm_pkg_get_name(pkg);
            alpm_filelist_t *fl = alpm_pkg_get_files(pkg);
            if (!fl)
                continue;
            for (size_t i = 0; i < fl->count && !kc_stop; ++i) {
                const char *rel = fl->files[i].name;
                if (!rel)
                    continue;
                if (!strncmp(rel, "usr/bin/", 8) || !strncmp(rel, "usr/sbin/", 9) ||
                    !strncmp(rel, "usr/local/", 10)) {
                    char abs[PATH_MAX];
                    snprintf(abs, sizeof(abs), "/%s", rel);
                    inspect_app_binary(ac, pname, abs);
                }
            }
        }
        alpm_release(h);
    }
#endif

    /* dpkg (.list files on Debian/Ubuntu) */
    DIR *dpkg = opendir("/var/lib/dpkg/info");
    if (dpkg) {
        struct dirent *e;
        while ((e = readdir(dpkg)) && !kc_stop) {
            size_t n = strlen(e->d_name);
            if (n <= 5 || strcmp(e->d_name + n - 5, ".list") != 0)
                continue;
            ++ac->stats->packages_found;
            char list_path[PATH_MAX];
            if (!kc_path(list_path, "/var/lib/dpkg/info", e->d_name))
                continue;
            FILE *f = fopen(list_path, "r");
            if (!f)
                continue;
            char line[PATH_MAX];
            while (fgets(line, sizeof(line), f) && !kc_stop) {
                size_t l = strlen(line);
                if (l && line[l - 1] == '\n')
                    line[--l] = '\0';
                if (!strncmp(line, "/usr/bin/", 9) || !strncmp(line, "/bin/", 5) ||
                    !strncmp(line, "/usr/sbin/", 10))
                    inspect_app_binary(ac, e->d_name, line);
            }
            fclose(f);
        }
        closedir(dpkg);
    }

    /* Flatpak & Snap app bundles */
    walk_app_dir(ac, "flatpak", "/var/lib/flatpak/app", 0);
    walk_app_dir(ac, "snap", "/snap", 0);
    char user_flatpak[PATH_MAX];
    if (kc_path(user_flatpak, ac->ctx->cfg.home, ".local/share/flatpak/app"))
        walk_app_dir(ac, "flatpak-user", user_flatpak, 0);

    /* Always inspect local system binaries and user-local bins */
    walk_app_dir(ac, "local-bin", "/usr/local/bin", 0);
    char user_bin[PATH_MAX];
    if (kc_path(user_bin, ac->ctx->cfg.home, ".local/bin"))
        walk_app_dir(ac, "user-bin", user_bin, 0);
}
#endif

#ifdef __APPLE__
static void scan_macos_apps(struct app_ctx *ac) {
    walk_app_dir(ac, "macOS-Applications", "/Applications", 0);
    char user_apps[PATH_MAX];
    if (kc_path(user_apps, ac->ctx->cfg.home, "Applications"))
        walk_app_dir(ac, "macOS-UserApplications", user_apps, 0);
    walk_app_dir(ac, "homebrew", "/opt/homebrew/bin", 0);
}
#endif

#ifdef _WIN32
static void scan_windows_apps(struct app_ctx *ac) {
    walk_app_dir(ac, "ProgramFiles", "C:\\Program Files", 0);
    walk_app_dir(ac, "ProgramFilesX86", "C:\\Program Files (x86)", 0);
}
#endif

int kaal_apps_scan(struct kc_context *ctx, struct cl_engine *clam_engine,
                   const kaal_yara_engine_t *yara, const kaal_ioc_store_t *iocs,
                   kaal_tbw_tracker_t *tbw, kaal_apps_stats_t *stats) {
    kaal_apps_stats_t local = {0};
    struct app_ctx ac = {.ctx = ctx,
                         .clam = clam_engine,
                         .yara = yara,
                         .iocs = iocs,
                         .tbw = tbw,
                         .stats = &local};
    if (!kc_map_init(&ac.seen, 1024))
        return 2;

    kc_emit(ctx, KC_INFO, "apps.scan_started", "installed-apps",
            "Enumerating installed OS packages and application binaries.");

#ifdef __linux__
    scan_linux_packages(&ac);
#elif defined(__APPLE__)
    scan_macos_apps(&ac);
#elif defined(_WIN32)
    scan_windows_apps(&ac);
#endif

    kc_map_destroy(&ac.seen);
    if (stats)
        *stats = local;
    kc_emit(ctx, KC_INFO, "apps.scan_summary", "installed-apps",
            "packages_found=%u binaries_scanned=%u suspicious_permissions=%u alerts=%u",
            local.packages_found, local.binaries_scanned, local.suspicious_permissions,
            local.alerts);
    return local.alerts ? 1 : 0;
}
