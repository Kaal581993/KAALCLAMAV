/* SPDX-License-Identifier: GPL-2.0-or-later */
#include "kaal_json.h"
#include "kaal_rules.h"
#include "kaal_updater.h"
#include "kaalclam.h"
#include <curl/curl.h>
#include <errno.h>
#include <fcntl.h>
#include <openssl/evp.h>
#include <stdio.h>
#include <stdlib.h>
#include <string.h>
#include <sys/stat.h>
#include <time.h>
#include <unistd.h>

void kaal_updater_default_cfg(kaal_updater_cfg_t *cfg, const char *state_dir) {
    memset(cfg, 0, sizeof(*cfg));
    snprintf(cfg->state_dir, sizeof(cfg->state_dir), "%s",
             state_dir && *state_dir ? state_dir : "/var/lib/kaalclam");
    /* No dummy default feed URL or placeholder signing key is bundled.
     * Official ClamAV signatures update via freshclam; custom HTTPS feeds
     * require explicit --manifest-url and --pubkey (64-char Ed25519 hex). */
    cfg->feed_manifest_url[0] = '\0';
    cfg->trusted_pubkey_hex[0] = '\0';
    snprintf(cfg->clamav_mirror_url, sizeof(cfg->clamav_mirror_url),
             "https://database.clamav.net");
    cfg->interval_sec = 14400;
    cfg->timeout_sec = 120;
    cfg->verify_signatures = true;
    cfg->use_freshclam = true;
}

static bool decode_hex(const char *hex, uint8_t *out, size_t expected_bytes) {
    if (!hex || strlen(hex) != expected_bytes * 2)
        return false;
    for (size_t i = 0; i < expected_bytes; ++i) {
        unsigned v = 0;
        if (sscanf(hex + i * 2, "%2x", &v) != 1)
            return false;
        out[i] = (uint8_t)v;
    }
    return true;
}

bool kaal_updater_verify_ed25519_file(const char *file_path, const char *sig_hex,
                                      const uint8_t pubkey[32]) {
    uint8_t sig[64];
    if (!decode_hex(sig_hex, sig, sizeof(sig)))
        return false;
    size_t len = 0;
    char *msg = kc_read_text(file_path, 16 * KC_MIB, &len);
    if (!msg)
        return false;

    EVP_PKEY *pkey = EVP_PKEY_new_raw_public_key(EVP_PKEY_ED25519, NULL, pubkey, 32);
    EVP_MD_CTX *mctx = EVP_MD_CTX_new();
    bool ok = false;
    if (pkey && mctx && EVP_DigestVerifyInit(mctx, NULL, NULL, NULL, pkey) == 1) {
        ok = (EVP_DigestVerify(mctx, sig, sizeof(sig), (const unsigned char *)msg, len) == 1);
    }
    EVP_MD_CTX_free(mctx);
    EVP_PKEY_free(pkey);
    free(msg);
    return ok;
}

struct dl_ctx {
    FILE *fp;
    uint64_t bytes;
    uint64_t limit;
    kaal_tbw_tracker_t *tbw;
};

static size_t write_cb(void *ptr, size_t size, size_t nmemb, void *userdata) {
    struct dl_ctx *d = (struct dl_ctx *)userdata;
    size_t total = size * nmemb;
    if (d->bytes + total > d->limit)
        return 0;
    size_t wrote = fwrite(ptr, 1, total, d->fp);
    d->bytes += wrote;
    if (d->tbw && wrote)
        kaal_tbw_record_updater_write(d->tbw, (uint64_t)wrote);
    return wrote;
}

static bool https_fetch_to_file(const char *url, const char *dest_path, unsigned timeout_sec,
                                kaal_tbw_tracker_t *tbw, uint64_t *bytes_out, char *err,
                                size_t err_sz) {
    if (strncmp(url, "https://", 8) != 0) {
        snprintf(err, err_sz, "Only HTTPS transport is permitted for signature feeds");
        return false;
    }
    CURL *curl = curl_easy_init();
    if (!curl) {
        snprintf(err, err_sz, "curl_easy_init failed");
        return false;
    }
    FILE *fp = fopen(dest_path, "wb");
    if (!fp) {
        curl_easy_cleanup(curl);
        snprintf(err, err_sz, "cannot open %s: %s", dest_path, strerror(errno));
        return false;
    }
    struct dl_ctx d = {.fp = fp, .bytes = 0, .limit = 128 * KC_MIB, .tbw = tbw};
    curl_easy_setopt(curl, CURLOPT_URL, url);
    curl_easy_setopt(curl, CURLOPT_WRITEFUNCTION, write_cb);
    curl_easy_setopt(curl, CURLOPT_WRITEDATA, &d);
    curl_easy_setopt(curl, CURLOPT_SSL_VERIFYPEER, 1L);
    curl_easy_setopt(curl, CURLOPT_SSL_VERIFYHOST, 2L);
    curl_easy_setopt(curl, CURLOPT_TIMEOUT, (long)(timeout_sec ? timeout_sec : 60));
    curl_easy_setopt(curl, CURLOPT_CONNECTTIMEOUT, 15L);
    curl_easy_setopt(curl, CURLOPT_USERAGENT, "KAALCLAMAV-Updater/" KC_VERSION);
    curl_easy_setopt(curl, CURLOPT_FOLLOWLOCATION, 0L);

    CURLcode res = curl_easy_perform(curl);
    long http_code = 0;
    curl_easy_getinfo(curl, CURLINFO_RESPONSE_CODE, &http_code);
    fclose(fp);
    curl_easy_cleanup(curl);

    if (res != CURLE_OK || http_code < 200 || http_code >= 300) {
        unlink(dest_path);
        snprintf(err, err_sz, "HTTPS fetch failed (curl=%s http=%ld)", curl_easy_strerror(res),
                 http_code);
        return false;
    }
    if (bytes_out)
        *bytes_out += d.bytes;
    return true;
}

static bool ensure_dir(const char *path) {
    return mkdir(path, 0700) == 0 || errno == EEXIST;
}

static bool atomic_swap_dir(const char *live, const char *staging, const char *backup,
                            bool *rolled_back) {
    struct stat st;
    bool had_live = (lstat(live, &st) == 0);
    if (had_live) {
        (void)unlink(backup);
        (void)rmdir(backup);
        if (rename(live, backup) != 0)
            return false;
    }
    if (rename(staging, live) != 0) {
        if (had_live && rename(backup, live) == 0 && rolled_back)
            *rolled_back = true;
        return false;
    }
    return true;
}

bool kaal_updater_run_once(struct kc_context *ctx, const kaal_updater_cfg_t *cfg,
                           kaal_tbw_tracker_t *tbw, kaal_updater_result_t *res) {
    memset(res, 0, sizeof(*res));
    res->timestamp_unix = (uint64_t)time(NULL);
    if (!cfg || !cfg->state_dir[0]) {
        snprintf(res->last_error, sizeof(res->last_error), "Invalid updater configuration");
        return false;
    }
    if (!cfg->feed_manifest_url[0]) {
        snprintf(res->last_error, sizeof(res->last_error),
                 "No custom feed manifest URL configured; pass --manifest-url URL and --pubkey "
                 "HEX (official ClamAV databases update via freshclam).");
        if (ctx)
            kc_emit(ctx, KC_INFO, "updater.no_custom_feed", "kaal-updater", "%s", res->last_error);
        return false;
    }
    if (cfg->verify_signatures && !cfg->allow_insecure_dev && strlen(cfg->trusted_pubkey_hex) != 64) {
        snprintf(res->last_error, sizeof(res->last_error),
                 "No valid 64-char Ed25519 public key configured (--pubkey HEX); refusing "
                 "unverified remote feed.");
        if (ctx)
            kc_emit(ctx, KC_GAP, "updater.missing_pubkey", cfg->feed_manifest_url, "%s",
                    res->last_error);
        return false;
    }
    (void)ensure_dir(cfg->state_dir);

    char feeds_dir[PATH_MAX], staging_dir[PATH_MAX], current_dir[PATH_MAX], prev_dir[PATH_MAX];
    char manifest_path[PATH_MAX], sig_path[PATH_MAX];
    if (!kc_path(feeds_dir, cfg->state_dir, "feeds") || !ensure_dir(feeds_dir) ||
        !kc_path(staging_dir, feeds_dir, "staging") ||
        !kc_path(current_dir, feeds_dir, "current") ||
        !kc_path(prev_dir, feeds_dir, "previous")) {
        snprintf(res->last_error, sizeof(res->last_error), "Path construction failed");
        return false;
    }
    (void)ensure_dir(staging_dir);

    if (!kc_path(manifest_path, staging_dir, "manifest.json") ||
        !kc_path(sig_path, staging_dir, "manifest.json.sig"))
        return false;

    char err[512] = {0};
    if (!https_fetch_to_file(cfg->feed_manifest_url, manifest_path, cfg->timeout_sec, tbw,
                             &res->bytes_written, err, sizeof(err))) {
        snprintf(res->last_error, sizeof(res->last_error), "%s", err);
        if (ctx)
            kc_emit(ctx, KC_GAP, "updater.manifest_unavailable", cfg->feed_manifest_url, "%s",
                    err);
        return false;
    }

    if (cfg->verify_signatures && !cfg->allow_insecure_dev) {
        char sig_url[1050];
        snprintf(sig_url, sizeof(sig_url), "%s.sig", cfg->feed_manifest_url);
        if (!https_fetch_to_file(sig_url, sig_path, cfg->timeout_sec, tbw, &res->bytes_written, err,
                                 sizeof(err))) {
            snprintf(res->last_error, sizeof(res->last_error), "Missing manifest signature: %.450s",
                     err);
            return false;
        }
        uint8_t pub[32];
        char *sig_txt = kc_read_text(sig_path, 512, NULL);
        bool sig_ok = false;
        if (sig_txt && decode_hex(cfg->trusted_pubkey_hex, pub, sizeof(pub))) {
            size_t slen = strlen(sig_txt);
            while (slen && (sig_txt[slen - 1] == '\n' || sig_txt[slen - 1] == '\r'))
                sig_txt[--slen] = '\0';
            sig_ok = kaal_updater_verify_ed25519_file(manifest_path, sig_txt, pub);
        }
        free(sig_txt);
        if (!sig_ok) {
            snprintf(res->last_error, sizeof(res->last_error),
                     "Ed25519 manifest signature verification FAILED; aborting update.");
            if (ctx)
                kc_emit(ctx, KC_ALERT, "updater.bad_signature", manifest_path, "%s",
                        res->last_error);
            return false;
        }
    }

    size_t mlen = 0;
    char *mtxt = kc_read_text(manifest_path, 1024 * 1024, &mlen);
    kaal_json_t *manifest = mtxt ? kaal_json_parse(mtxt, mlen) : NULL;
    free(mtxt);
    if (!manifest) {
        snprintf(res->last_error, sizeof(res->last_error), "Malformed feed manifest JSON");
        return false;
    }
    snprintf(res->version_tag, sizeof(res->version_tag), "%s",
             kaal_json_str(manifest, "version", "unknown"));

    const kaal_json_t *artifacts = kaal_json_get(manifest, "artifacts");
    if (artifacts && artifacts->type == KAAL_JSON_ARRAY) {
        for (size_t i = 0; i < artifacts->v.list.count; ++i) {
            const kaal_json_t *a = artifacts->v.list.items[i];
            const char *name = kaal_json_str(a, "name", "");
            const char *url = kaal_json_str(a, "url", "");
            const char *sha = kaal_json_str(a, "sha256", "");
            if (!*name || !*url || strlen(sha) != 64 || strchr(name, '/') || strstr(name, "..")) {
                snprintf(res->last_error, sizeof(res->last_error), "Unsafe artifact entry");
                kaal_json_free(manifest);
                return false;
            }
            char dest[PATH_MAX];
            if (!kc_path(dest, staging_dir, name) ||
                !https_fetch_to_file(url, dest, cfg->timeout_sec, tbw, &res->bytes_written, err,
                                     sizeof(err))) {
                snprintf(res->last_error, sizeof(res->last_error), "Artifact %.64s failed: %.400s",
                         name, err);
                kaal_json_free(manifest);
                return false;
            }
            char actual[65], why[256];
            if (!kc_sha256(dest, actual, why, sizeof(why)) || strcasecmp(actual, sha) != 0) {
                unlink(dest);
                snprintf(res->last_error, sizeof(res->last_error),
                         "SHA-256 mismatch for %s (expected=%s actual=%s)", name, sha, actual);
                kaal_json_free(manifest);
                return false;
            }
            if (strstr(name, ".yar"))
                res->yara_updated = true;
            if (strstr(name, ".ndjson"))
                res->iocs_updated = true;
        }
    }
    kaal_json_free(manifest);

    /* Validate staged YARA rules before atomic swap */
    kaal_yara_engine_t *test_yara = kaal_yara_create();
    unsigned loaded = 0;
    if (!test_yara || !kaal_yara_load_dir(test_yara, staging_dir, &loaded, err, sizeof(err))) {
        kaal_yara_destroy(test_yara);
        snprintf(res->last_error, sizeof(res->last_error), "Staged YARA validation failed: %.450s",
                 err);
        return false;
    }
    kaal_yara_destroy(test_yara);

    if (!atomic_swap_dir(current_dir, staging_dir, prev_dir, &res->rolled_back)) {
        snprintf(res->last_error, sizeof(res->last_error), "Atomic feed directory swap failed");
        return false;
    }
    if (ctx) {
        kc_emit(ctx, KC_INFO, "updater.feed_swapped", current_dir,
                "version=%s yara_rules=%u bytes_written=%llu", res->version_tag, loaded,
                (unsigned long long)res->bytes_written);
    }
    return true;
}

int kaal_updater_daemon(struct kc_context *ctx, const kaal_updater_cfg_t *cfg,
                        kaal_tbw_tracker_t *tbw) {
    while (!kc_stop) {
        kaal_updater_result_t res;
        (void)kaal_updater_run_once(ctx, cfg, tbw, &res);
        unsigned wait = cfg->interval_sec ? cfg->interval_sec : 14400;
        for (unsigned s = 0; s < wait && !kc_stop; ++s)
            sleep(1);
    }
    return 0;
}
