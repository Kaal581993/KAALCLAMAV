/* SPDX-License-Identifier: GPL-2.0-or-later */
#include "kaal_json.h"
#include "kaal_rules.h"
#include "kaalclam.h"
#include <ctype.h>
#include <errno.h>
#include <stdio.h>
#include <stdlib.h>
#include <string.h>

void kaal_ioc_init(kaal_ioc_store_t *store) {
    memset(store, 0, sizeof(*store));
}

void kaal_ioc_destroy(kaal_ioc_store_t *store) {
    if (!store)
        return;
    free(store->records);
    memset(store, 0, sizeof(*store));
}

static kaal_ioc_type_t parse_type(const char *s) {
    if (!strcmp(s, "cmdline"))
        return KAAL_IOC_CMDLINE;
    if (!strcmp(s, "path"))
        return KAAL_IOC_PATH;
    if (!strcmp(s, "domain"))
        return KAAL_IOC_DOMAIN;
    if (!strcmp(s, "ip"))
        return KAAL_IOC_IP;
    if (!strcmp(s, "sha256"))
        return KAAL_IOC_SHA256;
    if (!strcmp(s, "agentic_tool"))
        return KAAL_IOC_AGENTIC_TOOL;
    return KAAL_IOC_SPYWARE;
}

bool kaal_ioc_load_ndjson(kaal_ioc_store_t *store, const char *path, char *err, size_t err_sz) {
    if (!store || !path)
        return false;
    FILE *f = fopen(path, "r");
    if (!f) {
        snprintf(err, err_sz, "%s", strerror(errno));
        return false;
    }
    char line[4096];
    while (fgets(line, sizeof(line), f)) {
        size_t n = strlen(line);
        while (n && (line[n - 1] == '\n' || line[n - 1] == '\r'))
            line[--n] = '\0';
        if (!n || line[0] == '#')
            continue;
        kaal_json_t *obj = kaal_json_parse(line, n);
        if (!obj)
            continue;
        const char *pat = kaal_json_str(obj, "pattern", "");
        const char *type_s = kaal_json_str(obj, "type", "");
        if (*pat && *type_s) {
            if (store->count == store->capacity) {
                size_t cap = store->capacity ? store->capacity * 2 : 64;
                kaal_ioc_record_t *arr = realloc(store->records, cap * sizeof(*arr));
                if (!arr) {
                    kaal_json_free(obj);
                    fclose(f);
                    snprintf(err, err_sz, "out of memory");
                    return false;
                }
                store->records = arr;
                store->capacity = cap;
            }
            kaal_ioc_record_t *rec = &store->records[store->count++];
            memset(rec, 0, sizeof(*rec));
            snprintf(rec->id, sizeof(rec->id), "%s", kaal_json_str(obj, "id", "IOC-0"));
            snprintf(rec->name, sizeof(rec->name), "%s", kaal_json_str(obj, "name", "Unnamed IOC"));
            snprintf(rec->category, sizeof(rec->category), "%s",
                     kaal_json_str(obj, "category", "threat_intel"));
            snprintf(rec->severity, sizeof(rec->severity), "%s",
                     kaal_json_str(obj, "severity", "review"));
            rec->type = parse_type(type_s);
            snprintf(rec->pattern, sizeof(rec->pattern), "%s", pat);
        }
        kaal_json_free(obj);
    }
    fclose(f);
    return true;
}

static bool contains_nocase(const char *haystack, const char *needle) {
    if (!haystack || !needle || !*needle)
        return false;
    size_t nlen = strlen(needle), hlen = strlen(haystack);
    if (nlen > hlen)
        return false;
    for (size_t i = 0; i <= hlen - nlen; ++i) {
        size_t j = 0;
        while (j < nlen &&
               tolower((unsigned char)haystack[i + j]) == tolower((unsigned char)needle[j]))
            ++j;
        if (j == nlen)
            return true;
    }
    return false;
}

const kaal_ioc_record_t *kaal_ioc_match_text(const kaal_ioc_store_t *store, kaal_ioc_type_t type,
                                             const char *text) {
    if (!store || !text)
        return NULL;
    for (size_t i = 0; i < store->count; ++i) {
        const kaal_ioc_record_t *r = &store->records[i];
        if (r->type != type)
            continue;
        if (contains_nocase(text, r->pattern))
            return r;
    }
    return NULL;
}

const kaal_ioc_record_t *kaal_ioc_match_sha256(const kaal_ioc_store_t *store, const char *hex64) {
    if (!store || !hex64)
        return NULL;
    for (size_t i = 0; i < store->count; ++i) {
        const kaal_ioc_record_t *r = &store->records[i];
        if (r->type == KAAL_IOC_SHA256 && strcasecmp(r->pattern, hex64) == 0)
            return r;
    }
    return NULL;
}
