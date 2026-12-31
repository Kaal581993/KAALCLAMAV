/* SPDX-License-Identifier: GPL-2.0-or-later */
#include "kaal_json.h"
#include <ctype.h>
#include <stdio.h>
#include <stdlib.h>
#include <string.h>

#define KAAL_JSON_MAX_DEPTH 64

typedef struct {
    const char *p;
    const char *end;
    unsigned depth;
} jcur_t;

static void skip_ws(jcur_t *c) {
    while (c->p < c->end && (*c->p == ' ' || *c->p == '\t' || *c->p == '\r' || *c->p == '\n'))
        ++c->p;
}

static kaal_json_t *alloc_node(kaal_json_type_t type) {
    kaal_json_t *n = calloc(1, sizeof(*n));
    if (n)
        n->type = type;
    return n;
}

static char *parse_string_raw(jcur_t *c) {
    if (c->p >= c->end || *c->p != '"')
        return NULL;
    ++c->p;
    size_t cap = 64, len = 0;
    char *out = malloc(cap);
    if (!out)
        return NULL;
    while (c->p < c->end) {
        unsigned char ch = (unsigned char)*c->p++;
        if (ch == '"') {
            out[len] = 0;
            return out;
        }
        if (ch < 0x20) {
            free(out);
            return NULL;
        }
        if (ch == '\\') {
            if (c->p >= c->end) {
                free(out);
                return NULL;
            }
            char esc = *c->p++;
            switch (esc) {
            case '"':
            case '\\':
            case '/':
                ch = (unsigned char)esc;
                break;
            case 'b':
                ch = '\b';
                break;
            case 'f':
                ch = '\f';
                break;
            case 'n':
                ch = '\n';
                break;
            case 'r':
                ch = '\r';
                break;
            case 't':
                ch = '\t';
                break;
            case 'u': {
                if (c->end - c->p < 4) {
                    free(out);
                    return NULL;
                }
                unsigned code = 0;
                for (int i = 0; i < 4; ++i) {
                    char h = c->p[i];
                    code <<= 4;
                    if (h >= '0' && h <= '9')
                        code |= (unsigned)(h - '0');
                    else if (h >= 'a' && h <= 'f')
                        code |= (unsigned)(h - 'a' + 10);
                    else if (h >= 'A' && h <= 'F')
                        code |= (unsigned)(h - 'A' + 10);
                    else {
                        free(out);
                        return NULL;
                    }
                }
                c->p += 4;
                /* Encode BMP codepoint as UTF-8 */
                if (len + 4 >= cap) {
                    cap *= 2;
                    char *tmp = realloc(out, cap);
                    if (!tmp) {
                        free(out);
                        return NULL;
                    }
                    out = tmp;
                }
                if (code < 0x80) {
                    out[len++] = (char)code;
                } else if (code < 0x800) {
                    out[len++] = (char)(0xC0 | (code >> 6));
                    out[len++] = (char)(0x80 | (code & 0x3F));
                } else {
                    out[len++] = (char)(0xE0 | (code >> 12));
                    out[len++] = (char)(0x80 | ((code >> 6) & 0x3F));
                    out[len++] = (char)(0x80 | (code & 0x3F));
                }
                continue;
            }
            default:
                free(out);
                return NULL;
            }
        }
        if (len + 2 >= cap) {
            cap *= 2;
            char *tmp = realloc(out, cap);
            if (!tmp) {
                free(out);
                return NULL;
            }
            out = tmp;
        }
        out[len++] = (char)ch;
    }
    free(out);
    return NULL;
}

static kaal_json_t *parse_value(jcur_t *c);

static bool list_push(kaal_json_t *parent, kaal_json_t *child) {
    size_t n = parent->v.list.count;
    kaal_json_t **items = realloc(parent->v.list.items, (n + 1) * sizeof(*items));
    if (!items)
        return false;
    items[n] = child;
    parent->v.list.items = items;
    parent->v.list.count = n + 1;
    return true;
}

static kaal_json_t *parse_array(jcur_t *c) {
    if (++c->depth > KAAL_JSON_MAX_DEPTH)
        return NULL;
    ++c->p; /* '[' */
    kaal_json_t *arr = alloc_node(KAAL_JSON_ARRAY);
    if (!arr)
        return NULL;
    skip_ws(c);
    if (c->p < c->end && *c->p == ']') {
        ++c->p;
        --c->depth;
        return arr;
    }
    while (c->p < c->end) {
        kaal_json_t *item = parse_value(c);
        if (!item || !list_push(arr, item)) {
            kaal_json_free(item);
            kaal_json_free(arr);
            return NULL;
        }
        skip_ws(c);
        if (c->p < c->end && *c->p == ',') {
            ++c->p;
            continue;
        }
        if (c->p < c->end && *c->p == ']') {
            ++c->p;
            --c->depth;
            return arr;
        }
        break;
    }
    kaal_json_free(arr);
    return NULL;
}

static kaal_json_t *parse_object(jcur_t *c) {
    if (++c->depth > KAAL_JSON_MAX_DEPTH)
        return NULL;
    ++c->p; /* '{' */
    kaal_json_t *obj = alloc_node(KAAL_JSON_OBJECT);
    if (!obj)
        return NULL;
    skip_ws(c);
    if (c->p < c->end && *c->p == '}') {
        ++c->p;
        --c->depth;
        return obj;
    }
    while (c->p < c->end) {
        skip_ws(c);
        char *key = parse_string_raw(c);
        if (!key) {
            kaal_json_free(obj);
            return NULL;
        }
        skip_ws(c);
        if (c->p >= c->end || *c->p != ':') {
            free(key);
            kaal_json_free(obj);
            return NULL;
        }
        ++c->p;
        kaal_json_t *val = parse_value(c);
        if (!val) {
            free(key);
            kaal_json_free(obj);
            return NULL;
        }
        val->key = key;
        if (!list_push(obj, val)) {
            kaal_json_free(val);
            kaal_json_free(obj);
            return NULL;
        }
        skip_ws(c);
        if (c->p < c->end && *c->p == ',') {
            ++c->p;
            continue;
        }
        if (c->p < c->end && *c->p == '}') {
            ++c->p;
            --c->depth;
            return obj;
        }
        break;
    }
    kaal_json_free(obj);
    return NULL;
}

static kaal_json_t *parse_value(jcur_t *c) {
    skip_ws(c);
    if (c->p >= c->end)
        return NULL;
    char ch = *c->p;
    if (ch == '"') {
        char *s = parse_string_raw(c);
        if (!s)
            return NULL;
        kaal_json_t *n = alloc_node(KAAL_JSON_STRING);
        if (!n) {
            free(s);
            return NULL;
        }
        n->v.string = s;
        return n;
    }
    if (ch == '{')
        return parse_object(c);
    if (ch == '[')
        return parse_array(c);
    if (c->end - c->p >= 4 && !strncmp(c->p, "true", 4)) {
        c->p += 4;
        kaal_json_t *n = alloc_node(KAAL_JSON_BOOL);
        if (n)
            n->v.boolean = true;
        return n;
    }
    if (c->end - c->p >= 5 && !strncmp(c->p, "false", 5)) {
        c->p += 5;
        kaal_json_t *n = alloc_node(KAAL_JSON_BOOL);
        if (n)
            n->v.boolean = false;
        return n;
    }
    if (c->end - c->p >= 4 && !strncmp(c->p, "null", 4)) {
        c->p += 4;
        return alloc_node(KAAL_JSON_NULL);
    }
    if (ch == '-' || (ch >= '0' && ch <= '9')) {
        char buf[128];
        size_t i = 0;
        const char *start = c->p;
        while (c->p < c->end && i + 1 < sizeof(buf)) {
            char d = *c->p;
            if ((d >= '0' && d <= '9') || d == '-' || d == '+' || d == '.' || d == 'e' ||
                d == 'E') {
                buf[i++] = d;
                ++c->p;
            } else
                break;
        }
        if (c->p == start)
            return NULL;
        buf[i] = 0;
        char *endptr = NULL;
        double num = strtod(buf, &endptr);
        if (!endptr || *endptr != 0)
            return NULL;
        kaal_json_t *n = alloc_node(KAAL_JSON_NUMBER);
        if (n)
            n->v.number = num;
        return n;
    }
    return NULL;
}

kaal_json_t *kaal_json_parse(const char *text, size_t len) {
    if (!text)
        return NULL;
    jcur_t c = {.p = text, .end = text + len, .depth = 0};
    kaal_json_t *root = parse_value(&c);
    if (!root)
        return NULL;
    skip_ws(&c);
    if (c.p != c.end) {
        kaal_json_free(root);
        return NULL;
    }
    return root;
}

void kaal_json_free(kaal_json_t *node) {
    if (!node)
        return;
    free(node->key);
    if (node->type == KAAL_JSON_STRING) {
        free(node->v.string);
    } else if (node->type == KAAL_JSON_ARRAY || node->type == KAAL_JSON_OBJECT) {
        for (size_t i = 0; i < node->v.list.count; ++i)
            kaal_json_free(node->v.list.items[i]);
        free(node->v.list.items);
    }
    free(node);
}

const kaal_json_t *kaal_json_get(const kaal_json_t *obj, const char *key) {
    if (!obj || obj->type != KAAL_JSON_OBJECT || !key)
        return NULL;
    for (size_t i = 0; i < obj->v.list.count; ++i) {
        kaal_json_t *item = obj->v.list.items[i];
        if (item->key && !strcmp(item->key, key))
            return item;
    }
    return NULL;
}

const char *kaal_json_str(const kaal_json_t *obj, const char *key, const char *fallback) {
    const kaal_json_t *v = kaal_json_get(obj, key);
    return (v && v->type == KAAL_JSON_STRING && v->v.string) ? v->v.string : fallback;
}

double kaal_json_num(const kaal_json_t *obj, const char *key, double fallback) {
    const kaal_json_t *v = kaal_json_get(obj, key);
    return (v && v->type == KAAL_JSON_NUMBER) ? v->v.number : fallback;
}

int64_t kaal_json_int(const kaal_json_t *obj, const char *key, int64_t fallback) {
    const kaal_json_t *v = kaal_json_get(obj, key);
    return (v && v->type == KAAL_JSON_NUMBER) ? (int64_t)v->v.number : fallback;
}

bool kaal_json_bool(const kaal_json_t *obj, const char *key, bool fallback) {
    const kaal_json_t *v = kaal_json_get(obj, key);
    return (v && v->type == KAAL_JSON_BOOL) ? v->v.boolean : fallback;
}
