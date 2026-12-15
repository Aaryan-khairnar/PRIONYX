#pragma once

/*
 * Shared JSON document merge helper for PRIONYX output modules.
 * Include after the POSIX feature macros and standard headers.
 *
 * Each module renders only its own object block and calls jo_merge_module(),
 * which inserts or replaces that block inside "modules" while preserving all
 * other top-level members of an existing output.json.
 */

#include <stddef.h>
#include <stdio.h>
#include <stdlib.h>
#include <string.h>

struct json_member {
    char *name;
    const char *raw;
    size_t raw_len;
    const char *value;
    size_t value_len;
};

struct json_str {
    char *data;
    size_t len;
    size_t cap;
    int failed;
};

static void js_append(struct json_str *s, const char *p, size_t n)
{
    if (s->len + n + 1 > s->cap) {
        size_t newcap = s->cap ? s->cap : 4096;
        char *tmp;

        while (newcap < s->len + n + 1)
            newcap *= 2;
        tmp = realloc(s->data, newcap);
        if (tmp == NULL) {
            s->failed = 1;
            return;
        }
        s->data = tmp;
        s->cap = newcap;
    }

    memcpy(s->data + s->len, p, n);
    s->len += n;
    s->data[s->len] = '\0';
}

static void js_puts(struct json_str *s, const char *text)
{
    js_append(s, text, strlen(text));
}

static char *jo_dup_n(const char *s, size_t n)
{
    char *p = malloc(n + 1);

    if (p != NULL) {
        memcpy(p, s, n);
        p[n] = '\0';
    }
    return p;
}

static size_t jo_skip_ws(const char *s, size_t len, size_t i)
{
    while (i < len && (s[i] == ' ' || s[i] == '\t' ||
                       s[i] == '\n' || s[i] == '\r'))
        ++i;
    return i;
}

static int jo_scan_string(const char *s, size_t len, size_t *i)
{
    size_t p = *i;

    if (p >= len || s[p] != '"')
        return -1;
    ++p;
    while (p < len) {
        if (s[p] == '\\') {
            if (p + 1 >= len)
                return -1;
            p += 2;
        } else if (s[p] == '"') {
            *i = p + 1;
            return 0;
        } else {
            ++p;
        }
    }
    return -1;
}

static int jo_scan_value(const char *s, size_t len, size_t *i)
{
    size_t p = *i;
    int depth = 0;
    int in_string = 0;

    if (p >= len)
        return -1;

    if (s[p] == '"')
        return jo_scan_string(s, len, i);

    if (s[p] == '{' || s[p] == '[') {
        while (p < len) {
            char c = s[p];

            if (in_string) {
                if (c == '\\') {
                    if (p + 1 >= len)
                        return -1;
                    p += 2;
                    continue;
                }
                if (c == '"')
                    in_string = 0;
                ++p;
                continue;
            }
            if (c == '"') {
                in_string = 1;
                ++p;
                continue;
            }
            if (c == '{' || c == '[') {
                ++depth;
                ++p;
                continue;
            }
            if (c == '}' || c == ']') {
                --depth;
                ++p;
                if (depth == 0) {
                    *i = p;
                    return 0;
                }
                continue;
            }
            ++p;
        }
        return -1;
    }

    while (p < len && s[p] != ',' && s[p] != '}' && s[p] != ']' &&
           s[p] != ' ' && s[p] != '\t' && s[p] != '\n' && s[p] != '\r')
        ++p;
    if (p == *i)
        return -1;
    *i = p;
    return 0;
}

static void jo_free_members(struct json_member *members, size_t count)
{
    size_t i;

    for (i = 0; i < count; ++i)
        free(members[i].name);
    free(members);
}

static int jo_split_object(const char *s, size_t len,
                           struct json_member **out, size_t *count)
{
    struct json_member *members;
    size_t i;
    size_t n = 0;
    size_t cap = 8;

    i = jo_skip_ws(s, len, 0);
    if (i >= len || s[i] != '{')
        return -1;
    ++i;

    members = malloc(cap * sizeof(*members));
    if (members == NULL)
        return -1;

    for (;;) {
        size_t member_start;
        size_t key_start;
        size_t key_end;
        size_t value_start;

        i = jo_skip_ws(s, len, i);
        if (i >= len)
            goto fail;
        if (s[i] == '}') {
            ++i;
            break;
        }

        member_start = i;
        key_start = i;
        if (jo_scan_string(s, len, &i) != 0)
            goto fail;
        key_end = i - 1;

        i = jo_skip_ws(s, len, i);
        if (i >= len || s[i] != ':')
            goto fail;
        ++i;
        i = jo_skip_ws(s, len, i);
        value_start = i;
        if (jo_scan_value(s, len, &i) != 0)
            goto fail;

        if (n == cap) {
            struct json_member *tmp;
            size_t newcap = cap * 2;

            tmp = realloc(members, newcap * sizeof(*members));
            if (tmp == NULL)
                goto fail;
            members = tmp;
            cap = newcap;
        }

        members[n].name = jo_dup_n(s + key_start + 1,
                                   key_end - key_start - 1);
        if (members[n].name == NULL)
            goto fail;
        members[n].raw = s + member_start;
        members[n].raw_len = i - member_start;
        members[n].value = s + value_start;
        members[n].value_len = i - value_start;
        ++n;

        i = jo_skip_ws(s, len, i);
        if (i >= len)
            goto fail;
        if (s[i] == ',') {
            ++i;
            continue;
        }
        if (s[i] == '}') {
            ++i;
            break;
        }
        goto fail;
    }

    if (jo_skip_ws(s, len, i) != len)
        goto fail;

    *out = members;
    *count = n;
    return 0;

fail:
    jo_free_members(members, n);
    return -1;
}

static void jo_write_modules(struct json_str *out,
                             const struct json_member *mods, size_t mods_n,
                             const char *module_name, const char *block)
{
    size_t j;

    js_puts(out, "\"modules\": {\n");
    for (j = 0; j < mods_n; ++j) {
        if (strcmp(mods[j].name, module_name) == 0)
            continue;
        js_puts(out, "    ");
        js_append(out, mods[j].raw, mods[j].raw_len);
        js_puts(out, ",\n");
    }
    js_puts(out, "    \"");
    js_puts(out, module_name);
    js_puts(out, "\": ");
    js_puts(out, block);
    js_puts(out, "\n  }");
}

static int jo_merge_module(const char *path, const char *module_name,
                           const char *block)
{
    struct json_member *root = NULL;
    struct json_member *mods = NULL;
    size_t root_n = 0;
    size_t mods_n = 0;
    size_t mods_index;
    size_t i;
    size_t written = 0;
    char *doc = NULL;
    size_t doc_len = 0;
    size_t cap = 0;
    struct json_str out = {0, 0, 0, 0};
    FILE *f;
    int result = -1;

    f = fopen(path, "rb");
    if (f != NULL) {
        char buf[8192];
        size_t got;

        while ((got = fread(buf, 1, sizeof(buf), f)) > 0) {
            if (doc_len + got + 1 > cap) {
                size_t newcap = cap ? cap : 16384;
                char *tmp;

                while (newcap < doc_len + got + 1)
                    newcap *= 2;
                tmp = realloc(doc, newcap);
                if (tmp == NULL)
                    break;
                doc = tmp;
                cap = newcap;
            }
            memcpy(doc + doc_len, buf, got);
            doc_len += got;
        }
        if (doc != NULL)
            doc[doc_len] = '\0';
        fclose(f);
    }

    mods_index = root_n;
    if (doc != NULL && jo_split_object(doc, doc_len, &root, &root_n) == 0) {
        for (i = 0; i < root_n; ++i) {
            if (strcmp(root[i].name, "modules") != 0)
                continue;
            mods_index = i;
            if (root[i].value_len > 0 && root[i].value[0] == '{' &&
                jo_split_object(root[i].value, root[i].value_len,
                                &mods, &mods_n) == 0)
                break;
            mods_n = 0;
            break;
        }
    } else {
        root_n = 0;
    }

    js_puts(&out, "{\n");
    if (root_n == 0) {
        js_puts(&out, "  \"schema_version\": \"0.1.0\",\n");
        js_puts(&out, "  \"tool\": { \"name\": \"PRIONYX\", \"version\": \"0.1\" },\n");
        jo_write_modules(&out, mods, mods_n, module_name, block);
        js_puts(&out, "\n");
    } else {
        for (i = 0; i < root_n; ++i) {
            if (i != mods_index && strcmp(root[i].name, "modules") == 0)
                continue;
            if (written++ > 0)
                js_puts(&out, ",\n");
            js_puts(&out, "  ");
            if (i == mods_index)
                jo_write_modules(&out, mods, mods_n, module_name, block);
            else
                js_append(&out, root[i].raw, root[i].raw_len);
        }
        if (mods_index == root_n) {
            if (written > 0)
                js_puts(&out, ",\n");
            js_puts(&out, "  ");
            jo_write_modules(&out, mods, mods_n, module_name, block);
        }
        js_puts(&out, "\n");
    }
    js_puts(&out, "}\n");

    if (out.failed)
        goto done;

    f = fopen(path, "wb");
    if (f == NULL)
        goto done;
    if (fwrite(out.data, 1, out.len, f) != out.len) {
        fclose(f);
        goto done;
    }
    if (fclose(f) != 0)
        goto done;

    result = 0;

done:
    free(out.data);
    free(doc);
    jo_free_members(root, root_n);
    jo_free_members(mods, mods_n);
    return result;
}
