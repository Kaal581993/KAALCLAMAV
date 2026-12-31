/* SPDX-License-Identifier: GPL-2.0-or-later */
#ifndef KAAL_JSON_H
#define KAAL_JSON_H

#include <stdbool.h>
#include <stddef.h>
#include <stdint.h>

#ifdef __cplusplus
extern "C" {
#endif

typedef enum {
    KAAL_JSON_NULL = 0,
    KAAL_JSON_BOOL,
    KAAL_JSON_NUMBER,
    KAAL_JSON_STRING,
    KAAL_JSON_ARRAY,
    KAAL_JSON_OBJECT
} kaal_json_type_t;

typedef struct kaal_json {
    kaal_json_type_t type;
    char *key;
    union {
        bool boolean;
        double number;
        char *string;
        struct {
            struct kaal_json **items;
            size_t count;
        } list;
    } v;
} kaal_json_t;

kaal_json_t *kaal_json_parse(const char *text, size_t len);
void kaal_json_free(kaal_json_t *node);

const kaal_json_t *kaal_json_get(const kaal_json_t *obj, const char *key);
const char *kaal_json_str(const kaal_json_t *obj, const char *key, const char *fallback);
double kaal_json_num(const kaal_json_t *obj, const char *key, double fallback);
int64_t kaal_json_int(const kaal_json_t *obj, const char *key, int64_t fallback);
bool kaal_json_bool(const kaal_json_t *obj, const char *key, bool fallback);

#ifdef __cplusplus
}
#endif
#endif
