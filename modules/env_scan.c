/*
 * env_scan1.c
 *
 * JSON-output variant of env_scan.c. Enumerates the process environment,
 * classifies each variable and writes output.json using the module schema
 * from output.example.json.
 *
 * Build standalone:  gcc -Wall -Wextra -O2 env_scan1.c -o env_scan1
 * Build as a module: gcc -DENV_SCAN1_NO_MAIN -c env_scan1.c
 */

#define _POSIX_C_SOURCE 200809L
#define _DEFAULT_SOURCE

#include <errno.h>
#include <limits.h>
#include <stdio.h>
#include <stdlib.h>
#include <string.h>
#include <sys/types.h>
#include <time.h>
#include <unistd.h>

#include "json_output.h"

#define OUTPUT_PATH "../output.json"
#define MAX_ENV 200
#define MAX_ERRORS 16

#define KEY_SIZE 128
#define VALUE_SIZE 4096
#define ERROR_CODE_SIZE 32
#define ERROR_TARGET_SIZE 48
#define ERROR_MSG_SIZE 256

extern char **environ;

struct module_error {
    char code[ERROR_CODE_SIZE];
    char target[ERROR_TARGET_SIZE];
    char message[ERROR_MSG_SIZE];
    unsigned int count;
};

struct error_list {
    struct module_error items[MAX_ERRORS];
    size_t count;
};

struct env_var {
    char key[KEY_SIZE];
    char value[VALUE_SIZE];
    const char *importance;
};

struct env_scan {
    pid_t pid;
    size_t total;
    struct env_var vars[MAX_ENV];
    size_t count;
    char started_at[32];
    struct error_list errors;
};

static void copy_field(char *dst, size_t dst_size, const char *src,
                       const char *fallback)
{
    if (src == NULL || src[0] == '\0')
        src = (fallback != NULL) ? fallback : "unknown";

    snprintf(dst, dst_size, "%s", src);
    dst[dst_size - 1] = '\0';
}

static void add_error(struct error_list *list, const char *code,
                      const char *target, const char *message)
{
    size_t i;
    struct module_error *err;

    for (i = 0; i < list->count; ++i) {
        if (strcmp(list->items[i].target, target) == 0 &&
            strcmp(list->items[i].code, code) == 0) {
            if (list->items[i].count < UINT_MAX)
                ++list->items[i].count;
            return;
        }
    }

    if (list->count >= MAX_ERRORS)
        return;

    err = &list->items[list->count];
    copy_field(err->code, sizeof(err->code), code, "EIO");
    copy_field(err->target, sizeof(err->target), target, "unknown");
    copy_field(err->message, sizeof(err->message), message, "unknown");
    err->count = 1;
    ++list->count;
}

static void format_utc_now(char *buf, size_t size)
{
    time_t now = time(NULL);
    struct tm utc;

    if (now == (time_t)-1 || gmtime_r(&now, &utc) == NULL) {
        copy_field(buf, size, NULL, "unknown");
        return;
    }

    if (strftime(buf, size, "%Y-%m-%dT%H:%M:%SZ", &utc) == 0)
        copy_field(buf, size, NULL, "unknown");
}

static const char *classify_var(const char *key)
{
    if (strcmp(key, "PATH") == 0) return "high";
    if (strncmp(key, "LD_", 3) == 0) return "high";
    if (strcmp(key, "USER") == 0) return "high";
    if (strcmp(key, "LOGNAME") == 0) return "high";
    if (strcmp(key, "HOME") == 0) return "high";

    if (strcmp(key, "XAUTHORITY") == 0) return "interesting";
    if (strncmp(key, "DBUS_", 5) == 0) return "interesting";
    if (strcmp(key, "XDG_RUNTIME_DIR") == 0) return "interesting";
    if (strcmp(key, "DISPLAY") == 0) return "interesting";

    return "low";
}

static int importance_rank(const char *importance)
{
    if (strcmp(importance, "high") == 0) return 0;
    if (strcmp(importance, "interesting") == 0) return 1;
    return 2;
}

static void sort_by_importance(struct env_scan *scan)
{
    size_t i;
    size_t j;

    for (i = 1; i < scan->count; ++i) {
        struct env_var current = scan->vars[i];
        int rank = importance_rank(current.importance);

        j = i;
        while (j > 0 && importance_rank(scan->vars[j - 1].importance) > rank) {
            scan->vars[j] = scan->vars[j - 1];
            --j;
        }
        scan->vars[j] = current;
    }
}

static void store_entry(struct env_scan *scan, const char *entry, size_t index)
{
    struct env_var *var = &scan->vars[index];
    const char *eq = strchr(entry, '=');
    size_t key_len;
    size_t value_len;
    char errbuf[ERROR_MSG_SIZE];

    if (eq == NULL) {
        copy_field(var->key, sizeof(var->key), entry, "unknown");
        var->value[0] = '\0';
        snprintf(errbuf, sizeof(errbuf),
                 "environment entry %zu has no '=' separator", index);
        add_error(&scan->errors, "EINVAL", var->key, errbuf);
        var->importance = classify_var(var->key);
        return;
    }

    key_len = (size_t)(eq - entry);
    value_len = strlen(eq + 1);

    if (key_len == 0)
        add_error(&scan->errors, "EINVAL", "env_key",
                  "empty environment variable name");

    if (key_len >= sizeof(var->key)) {
        key_len = sizeof(var->key) - 1;
        snprintf(errbuf, sizeof(errbuf), "key truncated to %zu bytes", key_len);
        add_error(&scan->errors, "ERANGE", "env_key", errbuf);
    }
    memcpy(var->key, entry, key_len);
    var->key[key_len] = '\0';

    if (value_len >= sizeof(var->value)) {
        value_len = sizeof(var->value) - 1;
        snprintf(errbuf, sizeof(errbuf), "value for %s truncated to %zu bytes",
                 var->key, value_len);
        add_error(&scan->errors, "ERANGE", var->key, errbuf);
    }
    memcpy(var->value, eq + 1, value_len);
    var->value[value_len] = '\0';

    var->importance = classify_var(var->key);
}

static void collect_env_scan(struct env_scan *scan)
{
    char **env;

    memset(scan, 0, sizeof(*scan));
    format_utc_now(scan->started_at, sizeof(scan->started_at));

    scan->pid = getpid();

    if (environ == NULL) {
        add_error(&scan->errors, "EINVAL", "environ",
                  "environment pointer is NULL");
        return;
    }

    for (env = environ; *env != NULL; ++env) {
        ++scan->total;
        if (scan->count < MAX_ENV)
            store_entry(scan, *env, scan->count++);
    }

    if (scan->total > MAX_ENV) {
        char errbuf[ERROR_MSG_SIZE];
        snprintf(errbuf, sizeof(errbuf),
                 "environment list truncated to %d of %zu entries: %s",
                 MAX_ENV, scan->total, strerror(ERANGE));
        add_error(&scan->errors, "ERANGE", "environ", errbuf);
    }

    sort_by_importance(scan);
}

static void json_write_string(FILE *f, const char *s)
{
    const unsigned char *p = (const unsigned char *)s;

    fputc('"', f);
    while (*p != '\0') {
        switch (*p) {
        case '"':  fputs("\\\"", f); break;
        case '\\': fputs("\\\\", f); break;
        case '\b': fputs("\\b", f); break;
        case '\f': fputs("\\f", f); break;
        case '\n': fputs("\\n", f); break;
        case '\r': fputs("\\r", f); break;
        case '\t': fputs("\\t", f); break;
        default:
            if (*p < 0x20)
                fprintf(f, "\\u%04x", (unsigned int)*p);
            else
                fputc((int)*p, f);
            break;
        }
        ++p;
    }
    fputc('"', f);
}

static const char *module_status(const struct env_scan *scan)
{
    return (scan->errors.count == 0) ? "ok" : "partial";
}

static void write_errors(FILE *f, const struct env_scan *scan)
{
    size_t i;
    const struct module_error *err;

    if (scan->errors.count == 0) {
        fputs("      \"errors\": [],\n", f);
        return;
    }

    fputs("      \"errors\": [\n", f);
    for (i = 0; i < scan->errors.count; ++i) {
        err = &scan->errors.items[i];
        fputs("        {\n", f);
        fputs("          \"code\": ", f);
        json_write_string(f, err->code);
        fputs(",\n          \"target\": ", f);
        json_write_string(f, err->target);
        fputs(",\n          \"message\": ", f);
        json_write_string(f, err->message);
        fprintf(f, ",\n          \"count\": %u\n", err->count);
        fputs("        }", f);
        if (i + 1 < scan->errors.count)
            fputc(',', f);
        fputc('\n', f);
    }
    fputs("      ],\n", f);
}

static void write_data(FILE *f, const struct env_scan *scan)
{
    size_t i;
    const struct env_var *var;

    fputs("      \"data\": {\n", f);
    fputs("        \"source\": { \"type\": \"self\", \"pid\": ", f);
    fprintf(f, "%ld", (long)scan->pid);
    fputs(" },\n", f);
    fprintf(f, "        \"total\": %zu,\n", scan->total);

    if (scan->count == 0) {
        fputs("        \"vars\": []\n", f);
    } else {
        fputs("        \"vars\": [\n", f);
        for (i = 0; i < scan->count; ++i) {
            var = &scan->vars[i];
            fputs("          { \"key\": ", f);
            json_write_string(f, var->key);
            fputs(", \"value\": ", f);
            json_write_string(f, var->value);
            fputs(", \"importance\": ", f);
            json_write_string(f, var->importance);
            fputs(" }", f);
            if (i + 1 < scan->count)
                fputc(',', f);
            fputc('\n', f);
        }
        fputs("        ]\n", f);
    }
    fputs("      }\n", f);
}

static void write_block(FILE *f, const struct env_scan *scan)
{
    fputs("{\n", f);
    fprintf(f, "      \"status\": \"%s\",\n", module_status(scan));
    fputs("      \"started_at\": ", f);
    json_write_string(f, scan->started_at);
    fputs(",\n", f);
    write_errors(f, scan);
    write_data(f, scan);
    fputs("    }", f);
}

static char *render_block(const struct env_scan *scan)
{
    char *block = NULL;
    size_t len = 0;
    FILE *f = open_memstream(&block, &len);

    if (f == NULL)
        return NULL;

    write_block(f, scan);
    if (fclose(f) != 0) {
        free(block);
        return NULL;
    }
    return block;
}

int run_env_scan_json(const char *path)
{
    static struct env_scan scan;
    char *block;

    if (path == NULL || path[0] == '\0')
        path = OUTPUT_PATH;

    collect_env_scan(&scan);
    block = render_block(&scan);
    if (block == NULL) {
        fprintf(stderr, "[-] Failed to render env_scan JSON block\n");
        return -1;
    }

    if (jo_merge_module(path, "env_scan", block) != 0) {
        fprintf(stderr, "[-] Failed to write %s: %s\n", path, strerror(errno));
        free(block);
        return -1;
    }

    free(block);
    return 0;
}

#ifndef ENV_SCAN1_NO_MAIN
int main(void)
{
    return (run_env_scan_json(OUTPUT_PATH) == 0) ? 0 : 1;
}
#endif
