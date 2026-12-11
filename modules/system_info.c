/*
 * system_info1.c
 *
 * JSON-output variant of system_info.c. Collects the same host, identity and
 * process context and writes it to output.json using the module schema from
 * output.example.json.
 *
 * Build standalone:  gcc -Wall -Wextra -O2 system_info1.c -o system_info1
 * Build as a module: gcc -DSYSTEM_INFO1_NO_MAIN -c system_info1.c
 */

#define _POSIX_C_SOURCE 200809L
#define _DEFAULT_SOURCE

#include <errno.h>
#include <grp.h>
#include <limits.h>
#include <pwd.h>
#include <stdio.h>
#include <string.h>
#include <sys/types.h>
#include <sys/utsname.h>
#include <time.h>
#include <unistd.h>

#define OUTPUT_PATH "../output.json"
#define MAX_GROUPS 250
#define MAX_ERRORS 16

#define FIELD_SIZE 128
#define NAME_SIZE 65
#define ERROR_CODE_SIZE 32
#define ERROR_TARGET_SIZE 48
#define ERROR_MSG_SIZE 160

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

struct system_info {
    uid_t uid;
    uid_t euid;
    gid_t gid;
    gid_t egid;
    char username[FIELD_SIZE];
    char home[FIELD_SIZE];
    char shell[FIELD_SIZE];
    char login_name[FIELD_SIZE];
    int have_passwd;

    pid_t pid;
    pid_t ppid;
    pid_t pgrp;
    pid_t sid;

    char hostname[FIELD_SIZE];
    long host_id;
    int have_host_id;
    char sysname[NAME_SIZE];
    char nodename[NAME_SIZE];
    char kernel_release[NAME_SIZE];
    char kernel_version[NAME_SIZE];
    char architecture[NAME_SIZE];

    gid_t groups[MAX_GROUPS];
    char group_names[MAX_GROUPS][NAME_SIZE];
    size_t group_count;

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

static void collect_system_info(struct system_info *info)
{
    struct passwd *pwd;
    struct utsname uts;
    struct group *grp;
    char errbuf[ERROR_MSG_SIZE];
    int saved_errno;
    int requested;
    int got;
    size_t i;

    memset(info, 0, sizeof(*info));
    format_utc_now(info->started_at, sizeof(info->started_at));

    info->uid = getuid();
    info->euid = geteuid();
    info->gid = getgid();
    info->egid = getegid();
    info->pid = getpid();
    info->ppid = getppid();
    info->pgrp = getpgrp();

    errno = 0;
    info->sid = getsid(0);
    if (info->sid == (pid_t)-1) {
        saved_errno = errno;
        snprintf(errbuf, sizeof(errbuf), "getsid failed: %s",
                 saved_errno ? strerror(saved_errno) : "unknown error");
        add_error(&info->errors, "EINVAL", "getsid", errbuf);
    }

    errno = 0;
    pwd = getpwuid(info->uid);
    if (pwd != NULL) {
        info->have_passwd = 1;
        copy_field(info->username, sizeof(info->username), pwd->pw_name, "unknown");
        copy_field(info->home, sizeof(info->home), pwd->pw_dir, "unknown");
        copy_field(info->shell, sizeof(info->shell), pwd->pw_shell, "unknown");
    } else {
        saved_errno = errno;
        copy_field(info->username, sizeof(info->username), NULL, "unknown");
        copy_field(info->home, sizeof(info->home), NULL, "unknown");
        copy_field(info->shell, sizeof(info->shell), NULL, "unknown");
        snprintf(errbuf, sizeof(errbuf),
                 "no passwd entry for uid %ld: %s", (long)info->uid,
                 saved_errno ? strerror(saved_errno) : "not found");
        add_error(&info->errors, "ENOENT", "getpwuid", errbuf);
    }

    if (getlogin_r(info->login_name, sizeof(info->login_name)) == 0) {
        info->login_name[sizeof(info->login_name) - 1] = '\0';
        if (info->login_name[0] == '\0')
            copy_field(info->login_name, sizeof(info->login_name),
                       info->have_passwd ? info->username : NULL, "unknown");
    } else {
        copy_field(info->login_name, sizeof(info->login_name),
                   info->have_passwd ? info->username : NULL, "unknown");
    }

    errno = 0;
    info->host_id = gethostid();
    if (info->host_id == -1) {
        info->have_host_id = 0;
        add_error(&info->errors, "ENOSYS", "gethostid",
                  "host identifier unavailable (gethostid returned -1)");
    } else {
        info->have_host_id = 1;
    }

    errno = 0;
    if (gethostname(info->hostname, sizeof(info->hostname)) == 0) {
        info->hostname[sizeof(info->hostname) - 1] = '\0';
        if (info->hostname[0] == '\0')
            copy_field(info->hostname, sizeof(info->hostname), NULL, "unknown");
    } else {
        saved_errno = errno;
        copy_field(info->hostname, sizeof(info->hostname), NULL, "unknown");
        snprintf(errbuf, sizeof(errbuf), "gethostname failed: %s",
                 saved_errno ? strerror(saved_errno) : "unknown error");
        add_error(&info->errors, "EINVAL", "gethostname", errbuf);
    }

    errno = 0;
    if (uname(&uts) == 0) {
        copy_field(info->sysname, sizeof(info->sysname), uts.sysname, "unknown");
        copy_field(info->nodename, sizeof(info->nodename), uts.nodename, "unknown");
        copy_field(info->kernel_release, sizeof(info->kernel_release),
                   uts.release, "unknown");
        copy_field(info->kernel_version, sizeof(info->kernel_version),
                   uts.version, "unknown");
        copy_field(info->architecture, sizeof(info->architecture),
                   uts.machine, "unknown");
    } else {
        saved_errno = errno;
        copy_field(info->sysname, sizeof(info->sysname), NULL, "unknown");
        copy_field(info->nodename, sizeof(info->nodename), NULL, "unknown");
        copy_field(info->kernel_release, sizeof(info->kernel_release), NULL, "unknown");
        copy_field(info->kernel_version, sizeof(info->kernel_version), NULL, "unknown");
        copy_field(info->architecture, sizeof(info->architecture), NULL, "unknown");
        snprintf(errbuf, sizeof(errbuf), "uname failed: %s",
                 saved_errno ? strerror(saved_errno) : "unknown error");
        add_error(&info->errors, "EINVAL", "uname", errbuf);
    }

    errno = 0;
    requested = getgroups(0, NULL);
    if (requested < 0) {
        saved_errno = errno;
        snprintf(errbuf, sizeof(errbuf), "getgroups count failed: %s",
                 saved_errno ? strerror(saved_errno) : "unknown error");
        add_error(&info->errors, "EINVAL", "getgroups", errbuf);
        requested = 0;
    } else if (requested > MAX_GROUPS) {
        add_error(&info->errors, "ERANGE", "getgroups",
                  "supplementary group list truncated to 250 entries");
        requested = MAX_GROUPS;
    }

    info->group_count = 0;
    if (requested > 0) {
        errno = 0;
        got = getgroups(requested, info->groups);
        if (got < 0) {
            saved_errno = errno;
            snprintf(errbuf, sizeof(errbuf), "getgroups fetch failed: %s",
                     saved_errno ? strerror(saved_errno) : "unknown error");
            add_error(&info->errors, "EINVAL", "getgroups", errbuf);
        } else {
            info->group_count = (size_t)got;
        }
    }

    for (i = 0; i < info->group_count; ++i) {
        grp = getgrgid(info->groups[i]);
        copy_field(info->group_names[i], sizeof(info->group_names[i]),
                   (grp != NULL) ? grp->gr_name : NULL, "unknown");
    }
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

static const char *module_status(const struct system_info *info)
{
    return (info->errors.count == 0) ? "ok" : "partial";
}

static void write_errors(FILE *f, const struct system_info *info)
{
    size_t i;
    const struct module_error *err;

    if (info->errors.count == 0) {
        fputs("      \"errors\": [],\n", f);
        return;
    }

    fputs("      \"errors\": [\n", f);
    for (i = 0; i < info->errors.count; ++i) {
        err = &info->errors.items[i];
        fputs("        {\n", f);
        fputs("          \"code\": ", f);
        json_write_string(f, err->code);
        fputs(",\n          \"target\": ", f);
        json_write_string(f, err->target);
        fputs(",\n          \"message\": ", f);
        json_write_string(f, err->message);
        fprintf(f, ",\n          \"count\": %u\n", err->count);
        fputs("        }", f);
        if (i + 1 < info->errors.count)
            fputc(',', f);
        fputc('\n', f);
    }
    fputs("      ],\n", f);
}

static void write_identity(FILE *f, const struct system_info *info)
{
    size_t i;

    fputs("        \"identity\": {\n", f);
    fprintf(f, "          \"uid\": %ld,\n", (long)info->uid);
    fprintf(f, "          \"euid\": %ld,\n", (long)info->euid);
    fprintf(f, "          \"gid\": %ld,\n", (long)info->gid);
    fprintf(f, "          \"egid\": %ld,\n", (long)info->egid);
    fputs("          \"username\": ", f);
    json_write_string(f, info->username);
    fputs(",\n          \"home\": ", f);
    json_write_string(f, info->home);
    fputs(",\n          \"shell\": ", f);
    json_write_string(f, info->shell);
    fputs(",\n          \"login_name\": ", f);
    json_write_string(f, info->login_name);
    fputs(",\n", f);

    if (info->group_count == 0) {
        fputs("          \"groups\": []\n", f);
    } else {
        fputs("          \"groups\": [\n", f);
        for (i = 0; i < info->group_count; ++i) {
            fprintf(f, "            { \"gid\": %ld, \"name\": ",
                    (long)info->groups[i]);
            json_write_string(f, info->group_names[i]);
            fputs(" }", f);
            if (i + 1 < info->group_count)
                fputc(',', f);
            fputc('\n', f);
        }
        fputs("          ]\n", f);
    }
    fputs("        },\n", f);
}

static void write_process_context(FILE *f, const struct system_info *info)
{
    fputs("        \"process_context\": {\n", f);
    fprintf(f, "          \"pid\": %ld,\n", (long)info->pid);
    fprintf(f, "          \"ppid\": %ld,\n", (long)info->ppid);
    fprintf(f, "          \"pgrp\": %ld,\n", (long)info->pgrp);
    fprintf(f, "          \"sid\": %ld\n", (long)info->sid);
    fputs("        },\n", f);
}

static void write_host(FILE *f, const struct system_info *info)
{
    fputs("        \"host\": {\n", f);
    fputs("          \"hostname\": ", f);
    json_write_string(f, info->hostname);
    fputs(",\n          \"host_id\": ", f);
    if (info->have_host_id)
        fprintf(f, "%ld", info->host_id);
    else
        fputs("null", f);
    fputs(",\n          \"sysname\": ", f);
    json_write_string(f, info->sysname);
    fputs(",\n          \"nodename\": ", f);
    json_write_string(f, info->nodename);
    fputs(",\n          \"kernel_release\": ", f);
    json_write_string(f, info->kernel_release);
    fputs(",\n          \"kernel_version\": ", f);
    json_write_string(f, info->kernel_version);
    fputs(",\n          \"architecture\": ", f);
    json_write_string(f, info->architecture);
    fputs("\n        }\n", f);
}

static int write_json(const struct system_info *info, const char *path,
                      int *saved_errno)
{
    FILE *f = fopen(path, "w");

    if (f == NULL) {
        *saved_errno = errno;
        return -1;
    }

    fputs("{\n", f);
    fputs("  \"schema_version\": \"0.1.0\",\n", f);
    fputs("  \"tool\": { \"name\": \"PRIONYX\", \"version\": \"0.1\" },\n", f);
    fputs("  \"modules\": {\n", f);
    fputs("    \"system_info\": {\n", f);
    fprintf(f, "      \"status\": \"%s\",\n", module_status(info));
    fputs("      \"started_at\": ", f);
    json_write_string(f, info->started_at);
    fputs(",\n", f);
    write_errors(f, info);
    fputs("      \"data\": {\n", f);
    write_identity(f, info);
    write_process_context(f, info);
    write_host(f, info);
    fputs("      }\n", f);
    fputs("    }\n", f);
    fputs("  }\n", f);
    fputs("}\n", f);

    if (ferror(f)) {
        *saved_errno = (errno != 0) ? errno : EIO;
        fclose(f);
        return -1;
    }
    if (fclose(f) != 0) {
        *saved_errno = errno;
        return -1;
    }

    *saved_errno = 0;
    return 0;
}

int run_system_info_json(const char *path)
{
    struct system_info info;
    int saved_errno;

    if (path == NULL || path[0] == '\0')
        path = OUTPUT_PATH;

    collect_system_info(&info);

    if (write_json(&info, path, &saved_errno) != 0) {
        fprintf(stderr, "[-] Failed to write %s: %s\n", path,
                strerror(saved_errno));
        return -1;
    }

    return 0;
}

#ifndef SYSTEM_INFO1_NO_MAIN
int main(void)
{
    return (run_system_info_json(OUTPUT_PATH) == 0) ? 0 : 1;
}
#endif
