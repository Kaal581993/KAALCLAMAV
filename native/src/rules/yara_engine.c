/* SPDX-License-Identifier: GPL-2.0-or-later */
#include "kaal_rules.h"
#include "kaalclam.h"
#include <ctype.h>
#include <dirent.h>
#include <errno.h>
#include <fcntl.h>
#include <stdio.h>
#include <stdlib.h>
#include <string.h>
#include <sys/stat.h>
#include <unistd.h>

#ifdef KAAL_HAVE_YARA
#include <yara.h>
struct kaal_yara_engine {
    YR_COMPILER *compiler;
    YR_RULES *rules;
    unsigned rule_count;
};
const char *kaal_yara_backend_name(void) {
    return "libyara";
}

kaal_yara_engine_t *kaal_yara_create(void) {
    if (yr_initialize() != ERROR_SUCCESS)
        return NULL;
    kaal_yara_engine_t *eng = calloc(1, sizeof(*eng));
    if (!eng) {
        yr_finalize();
        return NULL;
    }
    if (yr_compiler_create(&eng->compiler) != ERROR_SUCCESS) {
        free(eng);
        yr_finalize();
        return NULL;
    }
    return eng;
}

void kaal_yara_destroy(kaal_yara_engine_t *eng) {
    if (!eng)
        return;
    if (eng->rules)
        yr_rules_destroy(eng->rules);
    if (eng->compiler)
        yr_compiler_destroy(eng->compiler);
    free(eng);
    yr_finalize();
}

bool kaal_yara_load_file(kaal_yara_engine_t *eng, const char *file_path, unsigned *loaded_rules,
                         char *err, size_t err_sz) {
    if (!eng || !eng->compiler || !file_path)
        return false;
    FILE *fp = fopen(file_path, "r");
    if (!fp) {
        snprintf(err, err_sz, "%s", strerror(errno));
        return false;
    }
    int errs = yr_compiler_add_file(eng->compiler, fp, NULL, file_path);
    fclose(fp);
    if (errs != 0) {
        snprintf(err, err_sz, "YARA compile errors (%d) in %s", errs, file_path);
        return false;
    }
    if (eng->rules) {
        yr_rules_destroy(eng->rules);
        eng->rules = NULL;
    }
    if (yr_compiler_get_rules(eng->compiler, &eng->rules) != ERROR_SUCCESS) {
        snprintf(err, err_sz, "yr_compiler_get_rules failed");
        return false;
    }
    ++eng->rule_count;
    if (loaded_rules)
        *loaded_rules += 1;
    return true;
}

struct yr_cb_ctx {
    const char *subject;
    struct kc_context *ctx;
    int alert_matches;
    int review_matches;
};

static bool kaal_yr_is_review(const YR_RULE *rule) {
    if (!rule)
        return false;
    const YR_META *meta = NULL;
    yr_rule_metas_foreach(rule, meta) {
        if (meta->identifier && !strcmp(meta->identifier, "severity") &&
            meta->type == META_TYPE_STRING && meta->string &&
            !strcmp(meta->string, "review"))
            return true;
    }
    return false;
}

static int kaal_yr_callback(YR_SCAN_CONTEXT *context, int message, void *message_data,
                            void *user_data) {
    (void)context;
    if (message == CALLBACK_MSG_RULE_MATCHING && message_data && user_data) {
        struct yr_cb_ctx *c = (struct yr_cb_ctx *)user_data;
        const YR_RULE *rule = (const YR_RULE *)message_data;
        bool is_review = kaal_yr_is_review(rule);
        if (is_review)
            ++c->review_matches;
        else
            ++c->alert_matches;
        if (c->ctx) {
            if (!is_review)
                ++c->ctx->stats.malware;
            kc_emit(c->ctx, is_review ? KC_REVIEW : KC_ALERT, "yara.rule_match",
                    c->subject ? c->subject : "buffer", "rule=%s backend=libyara",
                    rule->identifier ? rule->identifier : "unknown");
        }
    }
    return CALLBACK_CONTINUE;
}

int kaal_yara_scan_buffer_ex(const kaal_yara_engine_t *eng, const void *buf, size_t len,
                             const char *subject, struct kc_context *ctx,
                             int *out_alert_matches, int *out_review_matches) {
    if (out_alert_matches)
        *out_alert_matches = 0;
    if (out_review_matches)
        *out_review_matches = 0;
    if (!eng || !eng->rules || !buf || !len)
        return 0;
    struct yr_cb_ctx cb = {.subject = subject, .ctx = ctx, .alert_matches = 0, .review_matches = 0};
    (void)yr_rules_scan_mem(eng->rules, (const uint8_t *)buf, len, 0, kaal_yr_callback, &cb, 0);
    if (out_alert_matches)
        *out_alert_matches = cb.alert_matches;
    if (out_review_matches)
        *out_review_matches = cb.review_matches;
    return cb.alert_matches + cb.review_matches;
}

int kaal_yara_scan_buffer(const kaal_yara_engine_t *eng, const void *buf, size_t len,
                          const char *subject, struct kc_context *ctx) {
    return kaal_yara_scan_buffer_ex(eng, buf, len, subject, ctx, NULL, NULL);
}
#elif defined(KAAL_HAVE_YARA_X)
#include <yara_x.h>
struct kaal_yara_engine {
    YRX_RULES *rules;
    unsigned rule_count;
};
const char *kaal_yara_backend_name(void) {
    return "yara-x-capi";
}
#else
/* Portable C17 KaalYara-Compat evaluator (parses standard YARA meta/strings/condition blocks). */
#define KY_MAX_STRINGS 32
#define KY_MAX_RULES 256

typedef struct {
    uint8_t *bytes;
    size_t len;
    bool nocase;
} ky_pattern_t;

typedef enum { KY_COND_ANY = 0, KY_COND_ALL = 1, KY_COND_AT_LEAST = 2 } ky_cond_kind_t;

typedef struct {
    char name[128];
    char severity[16];
    char category[64];
    ky_pattern_t patterns[KY_MAX_STRINGS];
    size_t pattern_count;
    ky_cond_kind_t cond;
    size_t threshold;
} ky_rule_t;

struct kaal_yara_engine {
    ky_rule_t *rules;
    size_t count;
    size_t capacity;
};

const char *kaal_yara_backend_name(void) {
    return "KaalYara-Compat (C17)";
}
#endif

#if !defined(KAAL_HAVE_YARA) && !defined(KAAL_HAVE_YARA_X)
kaal_yara_engine_t *kaal_yara_create(void) {
    return calloc(1, sizeof(struct kaal_yara_engine));
}

void kaal_yara_destroy(kaal_yara_engine_t *eng) {
    if (!eng)
        return;
    for (size_t i = 0; i < eng->count; ++i) {
        for (size_t j = 0; j < eng->rules[i].pattern_count; ++j)
            free(eng->rules[i].patterns[j].bytes);
    }
    free(eng->rules);
    free(eng);
}

static int hex_val(char c) {
    if (c >= '0' && c <= '9')
        return c - '0';
    if (c >= 'a' && c <= 'f')
        return c - 'a' + 10;
    if (c >= 'A' && c <= 'F')
        return c - 'A' + 10;
    return -1;
}

static bool parse_quoted_str(const char *p, ky_pattern_t *pat) {
    const char *q = strchr(p, '"');
    if (!q)
        return false;
    ++q;
    size_t cap = strlen(q) + 1, len = 0;
    uint8_t *buf = malloc(cap);
    if (!buf)
        return false;
    while (*q && *q != '"') {
        if (*q == '\\' && q[1]) {
            ++q;
            switch (*q) {
            case 'n':
                buf[len++] = '\n';
                break;
            case 'r':
                buf[len++] = '\r';
                break;
            case 't':
                buf[len++] = '\t';
                break;
            case 'x':
                if (hex_val(q[1]) >= 0 && hex_val(q[2]) >= 0) {
                    buf[len++] = (uint8_t)((hex_val(q[1]) << 4) | hex_val(q[2]));
                    q += 2;
                }
                break;
            default:
                buf[len++] = (uint8_t)*q;
                break;
            }
        } else {
            buf[len++] = (uint8_t)*q;
        }
        ++q;
    }
    if (*q != '"' || !len) {
        free(buf);
        return false;
    }
    pat->bytes = buf;
    pat->len = len;
    pat->nocase = strstr(q + 1, "nocase") != NULL;
    return true;
}

static bool parse_hex_str(const char *p, ky_pattern_t *pat) {
    const char *l = strchr(p, '{'), *r = l ? strchr(l, '}') : NULL;
    if (!l || !r)
        return false;
    size_t cap = (size_t)(r - l) + 1, len = 0;
    uint8_t *buf = malloc(cap);
    if (!buf)
        return false;
    for (const char *s = l + 1; s < r;) {
        while (s < r && isspace((unsigned char)*s))
            ++s;
        if (s >= r)
            break;
        int a = hex_val(s[0]), b = (s + 1 < r) ? hex_val(s[1]) : -1;
        if (a < 0 || b < 0) {
            free(buf);
            return false;
        }
        buf[len++] = (uint8_t)((a << 4) | b);
        s += 2;
    }
    if (!len) {
        free(buf);
        return false;
    }
    pat->bytes = buf;
    pat->len = len;
    pat->nocase = false;
    return true;
}

static bool add_rule(kaal_yara_engine_t *eng, const ky_rule_t *r) {
    if (eng->count >= KY_MAX_RULES)
        return false;
    if (eng->count == eng->capacity) {
        size_t cap = eng->capacity ? eng->capacity * 2 : 16;
        ky_rule_t *arr = realloc(eng->rules, cap * sizeof(*arr));
        if (!arr)
            return false;
        eng->rules = arr;
        eng->capacity = cap;
    }
    eng->rules[eng->count++] = *r;
    return true;
}

bool kaal_yara_load_file(kaal_yara_engine_t *eng, const char *file_path, unsigned *loaded_rules,
                         char *err, size_t err_sz) {
    if (!eng || !file_path)
        return false;
    char *txt = kc_read_text(file_path, 4 * KC_MIB, NULL);
    if (!txt) {
        snprintf(err, err_sz, "%s", strerror(errno));
        return false;
    }
    unsigned added = 0;
    enum { SEC_NONE, SEC_META, SEC_STRINGS, SEC_COND } sec = SEC_NONE;
    bool in_rule = false;
    ky_rule_t cur;
    memset(&cur, 0, sizeof(cur));
    snprintf(cur.severity, sizeof(cur.severity), "alert");
    snprintf(cur.category, sizeof(cur.category), "yara");

    char *save = NULL;
    for (char *line = strtok_r(txt, "\n", &save); line; line = strtok_r(NULL, "\n", &save)) {
        while (isspace((unsigned char)*line))
            ++line;
        if (!*line || !strncmp(line, "//", 2) || !strncmp(line, "/*", 2))
            continue;
        if (!in_rule && !strncmp(line, "rule ", 5)) {
            memset(&cur, 0, sizeof(cur));
            snprintf(cur.severity, sizeof(cur.severity), "alert");
            snprintf(cur.category, sizeof(cur.category), "yara");
            cur.cond = KY_COND_ANY;
            sscanf(line + 5, "%127[A-Za-z0-9_]", cur.name);
            in_rule = true;
            sec = SEC_NONE;
            continue;
        }
        if (!in_rule)
            continue;
        if (line[0] == '}') {
            if (cur.name[0] && cur.pattern_count > 0 && add_rule(eng, &cur))
                ++added;
            else
                for (size_t j = 0; j < cur.pattern_count; ++j)
                    free(cur.patterns[j].bytes);
            in_rule = false;
            continue;
        }
        if (!strncmp(line, "meta:", 5)) {
            sec = SEC_META;
            continue;
        }
        if (!strncmp(line, "strings:", 8)) {
            sec = SEC_STRINGS;
            continue;
        }
        if (!strncmp(line, "condition:", 10)) {
            sec = SEC_COND;
            continue;
        }
        if (sec == SEC_META) {
            char *eq = strchr(line, '=');
            if (eq) {
                if (strstr(line, "severity")) {
                    if (strstr(eq, "review"))
                        snprintf(cur.severity, sizeof(cur.severity), "review");
                } else if (strstr(line, "category")) {
                    char *q1 = strchr(eq, '"'), *q2 = q1 ? strchr(q1 + 1, '"') : NULL;
                    if (q1 && q2 && (size_t)(q2 - q1 - 1) < sizeof(cur.category)) {
                        memcpy(cur.category, q1 + 1, (size_t)(q2 - q1 - 1));
                        cur.category[q2 - q1 - 1] = '\0';
                    }
                }
            }
        } else if (sec == SEC_STRINGS && line[0] == '$' && cur.pattern_count < KY_MAX_STRINGS) {
            char *eq = strchr(line, '=');
            if (eq) {
                ++eq;
                while (isspace((unsigned char)*eq))
                    ++eq;
                if (*eq == '"' && parse_quoted_str(eq, &cur.patterns[cur.pattern_count]))
                    ++cur.pattern_count;
                else if (*eq == '{' && parse_hex_str(eq, &cur.patterns[cur.pattern_count]))
                    ++cur.pattern_count;
            }
        } else if (sec == SEC_COND) {
            unsigned n = 0;
            if (strstr(line, "all of them"))
                cur.cond = KY_COND_ALL;
            else if (sscanf(line, "%u of them", &n) == 1 && n > 0) {
                cur.cond = KY_COND_AT_LEAST;
                cur.threshold = n;
            } else if (strstr(line, "any of them"))
                cur.cond = KY_COND_ANY;
        }
    }
    free(txt);
    if (loaded_rules)
        *loaded_rules += added;
    return true;
}

static bool match_pattern(const uint8_t *buf, size_t len, const ky_pattern_t *pat) {
    if (!pat->len || pat->len > len)
        return false;
    size_t limit = len - pat->len;
    if (!pat->nocase) {
        uint8_t first = pat->bytes[0];
        const uint8_t *p = buf;
        const uint8_t *end = buf + limit + 1;
        while (p < end) {
            const uint8_t *hit = memchr(p, first, (size_t)(end - p));
            if (!hit)
                return false;
            if (pat->len == 1 || memcmp(hit + 1, pat->bytes + 1, pat->len - 1) == 0)
                return true;
            p = hit + 1;
        }
        return false;
    }
    uint8_t f_lo = (uint8_t)tolower(pat->bytes[0]);
    uint8_t f_hi = (uint8_t)toupper(pat->bytes[0]);
    for (size_t i = 0; i <= limit; ++i) {
        uint8_t c = buf[i];
        if (c != f_lo && c != f_hi)
            continue;
        bool eq = true;
        for (size_t j = 1; j < pat->len; ++j) {
            if (tolower(buf[i + j]) != tolower(pat->bytes[j])) {
                eq = false;
                break;
            }
        }
        if (eq)
            return true;
    }
    return false;
}

int kaal_yara_scan_buffer_ex(const kaal_yara_engine_t *eng, const void *buf, size_t len,
                             const char *subject, struct kc_context *ctx,
                             int *out_alert_matches, int *out_review_matches) {
    if (out_alert_matches)
        *out_alert_matches = 0;
    if (out_review_matches)
        *out_review_matches = 0;
    if (!eng || !buf || !len)
        return 0;
    const uint8_t *data = (const uint8_t *)buf;
    int alert_matches = 0;
    int review_matches = 0;
    for (size_t i = 0; i < eng->count; ++i) {
        const ky_rule_t *r = &eng->rules[i];
        size_t hits = 0;
        for (size_t j = 0; j < r->pattern_count; ++j) {
            if (match_pattern(data, len, &r->patterns[j]))
                ++hits;
        }
        bool fired = false;
        if (r->cond == KY_COND_ALL)
            fired = (hits == r->pattern_count && hits > 0);
        else if (r->cond == KY_COND_AT_LEAST)
            fired = (hits >= r->threshold);
        else
            fired = (hits > 0);
        if (fired) {
            enum kc_level lvl = !strcmp(r->severity, "review") ? KC_REVIEW : KC_ALERT;
            if (lvl == KC_ALERT)
                ++alert_matches;
            else
                ++review_matches;
            if (ctx) {
                if (lvl == KC_ALERT)
                    ++ctx->stats.malware;
                kc_emit(ctx, lvl, "yara.rule_match", subject ? subject : "buffer",
                        "rule=%s category=%s backend=%s matched_strings=%zu/%zu", r->name,
                        r->category, kaal_yara_backend_name(), hits, r->pattern_count);
            }
        }
    }
    if (out_alert_matches)
        *out_alert_matches = alert_matches;
    if (out_review_matches)
        *out_review_matches = review_matches;
    return alert_matches + review_matches;
}

int kaal_yara_scan_buffer(const kaal_yara_engine_t *eng, const void *buf, size_t len,
                          const char *subject, struct kc_context *ctx) {
    return kaal_yara_scan_buffer_ex(eng, buf, len, subject, ctx, NULL, NULL);
}
#endif

bool kaal_yara_load_dir(kaal_yara_engine_t *eng, const char *dir_path, unsigned *loaded_rules,
                        char *err, size_t err_sz) {
    DIR *d = opendir(dir_path);
    if (!d) {
        snprintf(err, err_sz, "%s", strerror(errno));
        return false;
    }
    struct dirent *e;
    bool ok = true;
    while ((e = readdir(d))) {
        size_t n = strlen(e->d_name);
        if ((n > 4 && !strcmp(e->d_name + n - 4, ".yar")) ||
            (n > 5 && !strcmp(e->d_name + n - 5, ".yara"))) {
            char full[PATH_MAX];
            if (kc_path(full, dir_path, e->d_name)) {
                if (!kaal_yara_load_file(eng, full, loaded_rules, err, err_sz))
                    ok = false;
            }
        }
    }
    closedir(d);
    return ok;
}

int kaal_yara_scan_file_ex(const kaal_yara_engine_t *eng, const char *path, struct kc_context *ctx,
                           int *out_alert_matches, int *out_review_matches) {
    if (out_alert_matches)
        *out_alert_matches = 0;
    if (out_review_matches)
        *out_review_matches = 0;
    if (!eng || !path)
        return 0;
    size_t len = 0;
    size_t cap = ctx && ctx->cfg.max_file_bytes ? (size_t)ctx->cfg.max_file_bytes : 16 * KC_MIB;
    if (cap > 32 * KC_MIB)
        cap = 32 * KC_MIB;
    char *buf = kc_read_text(path, cap, &len);
    if (!buf)
        return 0;
    if (ctx)
        kaal_tbw_record_read(&ctx->tbw, len);
    int r = kaal_yara_scan_buffer_ex(eng, buf, len, path, ctx, out_alert_matches,
                                     out_review_matches);
    free(buf);
    return r;
}

int kaal_yara_scan_file(const kaal_yara_engine_t *eng, const char *path, struct kc_context *ctx) {
    return kaal_yara_scan_file_ex(eng, path, ctx, NULL, NULL);
}
