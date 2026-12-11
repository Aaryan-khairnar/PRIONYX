#define _POSIX_C_SOURCE 200809L
#define _DEFAULT_SOURCE

#include <ctype.h>
#include <dirent.h>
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
#define MAX_ERRORS 16
#define MAX_PROCESSES 8192
#define MAX_ARGV 32
#define MAX_LINKS 8
#define MAX_SOCKETS 4096
#define PATH_SIZE 1024
#define NAME_SIZE 256
#define CMD_SIZE 4096
#define ARG_SIZE 512
#define ID_SIZE 128
#define ERROR_CODE_SIZE 32
#define ERROR_TARGET_SIZE 256
#define ERROR_MSG_SIZE 256

enum issue_id {
    ISS_UID_ROOT,
    ISS_HIDDEN_CMDLINE,
    ISS_TMP_EXEC,
    ISS_ORPHAN_ROOT,
    ISS_HIGH_FD,
    ISS_MEMFD_EXEC,
    ISS_EXEC_DELETED,
    ISS_NAME_MISMATCH,
    ISS_BASE64_DECODE,
    ISS_DEV_TCP_SHELL,
    ISS_COUNT
};

static const struct {
    const char *tag;
    int weight;
} ISSUES[ISS_COUNT] = {
    { "UID_ROOT",       1 },
    { "HIDDEN_CMDLINE", 3 },
    { "TMP_EXEC",       4 },
    { "ORPHAN_ROOT",    2 },
    { "HIGH_FD",        2 },
    { "MEMFD_EXEC",     5 },
    { "EXEC_DELETED",   4 },
    { "NAME_MISMATCH",  3 },
    { "BASE64_DECODE",  4 },
    { "DEV_TCP_SHELL",  5 }
};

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

struct socket_ref {
    unsigned long inode;
    char id[ID_SIZE];
};

struct links {
    char network[MAX_LINKS][ID_SIZE];
    size_t network_count;
    char files[MAX_LINKS][ID_SIZE];
    size_t files_count;
    char persistence[MAX_LINKS][ID_SIZE];
    size_t persistence_count;
};

struct process_entry {
    char id[ID_SIZE];
    int pid;
    int ppid;
    int uid;
    char name[NAME_SIZE];
    char state;
    int threads;
    unsigned long start_ticks;
    char start_time[32];
    char binpath[PATH_SIZE];
    char cwd[PATH_SIZE];
    char cmdline[CMD_SIZE];
    char argv[MAX_ARGV][ARG_SIZE];
    size_t argc;
    int fd_count;
    int score;
    unsigned int issues;
    struct links links;
};

struct process_scan {
    size_t seen;
    size_t flagged;
    size_t skipped;
    size_t unreadable;
    struct process_entry **items;
    size_t count;
    size_t cap;
    char started_at[32];
    time_t boot_time;
    long clk_tck;
    struct error_list errors;
};

static struct socket_ref sockets[MAX_SOCKETS];
static size_t socket_count;

static void copy_field(char *dst, size_t dst_size, const char *src,
                       const char *fallback)
{
    if (src == NULL || src[0] == '\0')
        src = (fallback != NULL) ? fallback : "unknown";

    size_t len = strlen(src);

    if (len >= dst_size)
        len = dst_size - 1;
    memcpy(dst, src, len);
    dst[len] = '\0';
}

static const char *error_code(int err)
{
    switch (err) {
    case EACCES: return "EACCES";
    case EPERM:  return "EPERM";
    case ENOENT: return "ENOENT";
    case ESRCH:  return "ESRCH";
    case ERANGE: return "ERANGE";
    case ENOMEM: return "ENOMEM";
    case EINVAL: return "EINVAL";
    default:     return "EIO";
    }
}

static void add_error(struct error_list *list, int err, const char *target)
{
    size_t i;
    struct module_error *entry;

    for (i = 0; i < list->count; ++i) {
        if (strcmp(list->items[i].code, error_code(err)) == 0 &&
            strcmp(list->items[i].target, target) == 0) {
            if (list->items[i].count < UINT_MAX)
                ++list->items[i].count;
            return;
        }
    }

    if (list->count >= MAX_ERRORS)
        return;

    entry = &list->items[list->count];
    copy_field(entry->code, sizeof(entry->code), error_code(err), "EIO");
    copy_field(entry->target, sizeof(entry->target), target, "unknown");
    copy_field(entry->message, sizeof(entry->message), strerror(err), "unknown");
    entry->count = 1;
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

static void join_path(char *dst, size_t dst_size, const char *dir,
                      const char *name)
{
    size_t dir_len = strlen(dir);
    size_t name_len = strlen(name);

    if (dir_len > dst_size - 2)
        dir_len = dst_size - 2;
    memcpy(dst, dir, dir_len);
    dst[dir_len++] = '/';
    if (name_len > dst_size - 1 - dir_len)
        name_len = dst_size - 1 - dir_len;
    memcpy(dst + dir_len, name, name_len);
    dst[dir_len + name_len] = '\0';
}

static const char *skip_ws(const char *s)
{
    while (*s == ' ' || *s == '\t')
        ++s;
    return s;
}

static void trim_line(char *s)
{
    size_t n = strlen(s);

    while (n > 0 && (s[n - 1] == '\n' || s[n - 1] == '\r' ||
                     s[n - 1] == ' ' || s[n - 1] == '\t'))
        s[--n] = '\0';
}

static time_t compute_boot_time(long *ticks)
{
    FILE *f;
    double uptime = 0.0;

    *ticks = sysconf(_SC_CLK_TCK);
    if (*ticks <= 0)
        *ticks = 100;

    f = fopen("/proc/uptime", "r");
    if (f != NULL) {
        if (fscanf(f, "%lf", &uptime) != 1)
            uptime = 0.0;
        fclose(f);
    }

    return time(NULL) - (time_t)uptime;
}

static void load_sockets(void)
{
    static const char *const files[] = {
        "/proc/net/tcp", "/proc/net/tcp6", "/proc/net/udp", "/proc/net/udp6", NULL
    };
    int i;

    socket_count = 0;
    for (i = 0; files[i] != NULL; ++i) {
        const char *proto = strstr(files[i], "tcp") != NULL ? "tcp" : "udp";
        char line[1024];
        FILE *f = fopen(files[i], "r");

        if (f == NULL)
            continue;
        if (fgets(line, sizeof(line), f) == NULL) {
            fclose(f);
            continue;
        }

        while (fgets(line, sizeof(line), f) != NULL) {
            char local[128];
            unsigned long inode;
            char *colon;
            char *end;
            unsigned long port;

            if (sscanf(line, "%*s %127s %*s %*s %*s %*s %*s %*s %*s %lu",
                       local, &inode) != 2)
                continue;
            colon = strrchr(local, ':');
            if (colon == NULL)
                continue;
            errno = 0;
            port = strtoul(colon + 1, &end, 16);
            if (errno != 0 || end == colon + 1 || *end != '\0' || port > 65535)
                continue;
            if (socket_count >= MAX_SOCKETS)
                break;

            sockets[socket_count].inode = inode;
            snprintf(sockets[socket_count].id, sizeof(sockets[socket_count].id),
                     "net:%s:%lu", proto, port);
            ++socket_count;
        }
        fclose(f);
    }
}

static void add_link(char items[][ID_SIZE], size_t *count, const char *value)
{
    size_t i;

    if (value == NULL || value[0] == '\0' || *count >= MAX_LINKS)
        return;
    for (i = 0; i < *count; ++i) {
        if (strcmp(items[i], value) == 0)
            return;
    }

    copy_field(items[*count], ID_SIZE, value, NULL);
    ++*count;
}

static void read_status_fields(struct process_entry *p, struct error_list *errors,
                               size_t *unreadable)
{
    char path[PATH_SIZE];
    char line[1024];
    FILE *f;

    snprintf(path, sizeof(path), "/proc/%d/status", p->pid);
    f = fopen(path, "r");
    if (f == NULL) {
        add_error(errors, errno, path);
        ++*unreadable;
        return;
    }

    while (fgets(line, sizeof(line), f) != NULL) {
        const char *value;

        if (strncmp(line, "Name:", 5) == 0) {
            value = skip_ws(line + 5);
            copy_field(p->name, sizeof(p->name), value, "unknown");
            trim_line(p->name);
        } else if (strncmp(line, "Uid:", 4) == 0) {
            value = skip_ws(line + 4);
            p->uid = (int)strtol(value, NULL, 10);
        } else if (strncmp(line, "State:", 6) == 0) {
            value = skip_ws(line + 6);
            p->state = (*value != '\0') ? *value : '?';
        } else if (strncmp(line, "Threads:", 8) == 0) {
            value = skip_ws(line + 8);
            p->threads = (int)strtol(value, NULL, 10);
        }
    }
    fclose(f);
}

static void read_stat_fields(struct process_entry *p, struct error_list *errors,
                             size_t *unreadable)
{
    char path[PATH_SIZE];
    char buf[8192];
    char *close;
    char *save = NULL;
    char *token;
    FILE *f;
    size_t got;
    int field;

    snprintf(path, sizeof(path), "/proc/%d/stat", p->pid);
    f = fopen(path, "r");
    if (f == NULL) {
        add_error(errors, errno, path);
        ++*unreadable;
        return;
    }

    got = fread(buf, 1, sizeof(buf) - 1, f);
    buf[got] = '\0';
    fclose(f);

    close = strrchr(buf, ')');
    if (close == NULL) {
        add_error(errors, EINVAL, path);
        ++*unreadable;
        return;
    }

    field = 3;
    for (token = strtok_r(close + 1, " \n", &save);
         token != NULL && field <= 22;
         token = strtok_r(NULL, " \n", &save), ++field) {
        if (field == 3) {
            if (token[0] != '\0')
                p->state = token[0];
        } else if (field == 4) {
            p->ppid = (int)strtol(token, NULL, 10);
        } else if (field == 22) {
            p->start_ticks = strtoul(token, NULL, 10);
        }
    }
}

static void read_symlink(int pid, const char *name, char *dst, size_t dst_size,
                         struct error_list *errors, size_t *unreadable)
{
    char path[PATH_SIZE];
    ssize_t len;

    snprintf(path, sizeof(path), "/proc/%d/%s", pid, name);
    len = readlink(path, dst, dst_size - 1);
    if (len < 0) {
        add_error(errors, errno, path);
        ++*unreadable;
        copy_field(dst, dst_size, NULL, "[unreadable]");
        return;
    }
    dst[len] = '\0';
}

static void read_commandline(struct process_entry *p, struct error_list *errors,
                             size_t *unreadable)
{
    char path[PATH_SIZE];
    char buf[CMD_SIZE];
    FILE *f;
    size_t got;
    size_t i;
    size_t pos = 0;

    snprintf(path, sizeof(path), "/proc/%d/cmdline", p->pid);
    f = fopen(path, "rb");
    if (f == NULL) {
        add_error(errors, errno, path);
        ++*unreadable;
        p->cmdline[0] = '\0';
        return;
    }

    got = fread(buf, 1, sizeof(buf) - 1, f);
    buf[got] = '\0';
    fclose(f);
    if (got == sizeof(buf) - 1)
        add_error(errors, ERANGE, path);

    i = 0;
    while (i < got && p->argc < MAX_ARGV) {
        size_t start = i;
        size_t len;

        while (i < got && buf[i] != '\0')
            ++i;
        len = i - start;
        if (len > 0) {
            if (len >= sizeof(p->argv[0])) {
                len = sizeof(p->argv[0]) - 1;
                add_error(errors, ERANGE, path);
            }
            memcpy(p->argv[p->argc], buf + start, len);
            p->argv[p->argc][len] = '\0';

            if (pos > 0 && pos + 1 < sizeof(p->cmdline))
                p->cmdline[pos++] = ' ';
            if (pos < sizeof(p->cmdline) - 1) {
                size_t room = sizeof(p->cmdline) - 1 - pos;
                size_t copy_len = len < room ? len : room;

                memcpy(p->cmdline + pos, p->argv[p->argc], copy_len);
                pos += copy_len;
            }
            ++p->argc;
        }
        if (i < got && buf[i] == '\0')
            ++i;
    }
    p->cmdline[pos] = '\0';
}

static void read_fd_links(struct process_entry *p, struct error_list *errors,
                          size_t *unreadable)
{
    char dir_path[PATH_SIZE];
    char link_path[PATH_SIZE];
    struct dirent *entry;
    DIR *dir;

    snprintf(dir_path, sizeof(dir_path), "/proc/%d/fd", p->pid);
    dir = opendir(dir_path);
    if (dir == NULL) {
        add_error(errors, errno, dir_path);
        ++*unreadable;
        return;
    }

    while ((entry = readdir(dir)) != NULL) {
        char target[PATH_SIZE];
        unsigned long inode;
        ssize_t len;
        size_t i;

        if (strcmp(entry->d_name, ".") == 0 || strcmp(entry->d_name, "..") == 0)
            continue;
        ++p->fd_count;

        join_path(link_path, sizeof(link_path), dir_path, entry->d_name);
        len = readlink(link_path, target, sizeof(target) - 1);
        if (len < 0)
            continue;
        target[len] = '\0';

        if (sscanf(target, "socket:[%lu]", &inode) != 1)
            continue;
        for (i = 0; i < socket_count; ++i) {
            if (sockets[i].inode == inode) {
                add_link(p->links.network, &p->links.network_count,
                         sockets[i].id);
                break;
            }
        }
    }
    closedir(dir);
}

static int path_under(const char *path, const char *prefix)
{
    size_t n = strlen(prefix);

    return strncmp(path, prefix, n) == 0 &&
           (path[n] == '/' || path[n] == '\0');
}

static int in_temp_dir(const char *path)
{
    return path_under(path, "/tmp") || path_under(path, "/var/tmp") ||
           path_under(path, "/dev/shm");
}

static int names_match(const char *name, const char *binpath)
{
    char proc_name[NAME_SIZE];
    char file_name[NAME_SIZE];
    const char *base;
    char *colon;
    char *deleted;

    copy_field(proc_name, sizeof(proc_name), name, "");
    copy_field(file_name, sizeof(file_name), binpath, "");
    base = strrchr(file_name, '/');
    if (base != NULL)
        memmove(file_name, base + 1, strlen(base));

    colon = strchr(proc_name, ':');
    if (colon != NULL)
        *colon = '\0';
    deleted = strstr(file_name, " (deleted)");
    if (deleted != NULL)
        *deleted = '\0';

    if (proc_name[0] == '\0' || file_name[0] == '\0')
        return 1;
    return strstr(proc_name, file_name) != NULL ||
           strstr(file_name, proc_name) != NULL;
}

static void add_issue(struct process_entry *p, enum issue_id id)
{
    p->issues |= 1u << id;
    p->score += ISSUES[id].weight;
}

static void score_process(struct process_entry *p)
{
    if (p->pid == 2 || p->ppid == 2 || p->ppid < 0)
        return;

    if (p->uid == 0)
        add_issue(p, ISS_UID_ROOT);
    if (p->cmdline[0] == '\0')
        add_issue(p, ISS_HIDDEN_CMDLINE);
    if (in_temp_dir(p->binpath))
        add_issue(p, ISS_TMP_EXEC);
    if (p->ppid == 1)
        add_issue(p, ISS_ORPHAN_ROOT);
    if (p->fd_count > 100)
        add_issue(p, ISS_HIGH_FD);
    if (strncmp(p->binpath, "/memfd:", 7) == 0)
        add_issue(p, ISS_MEMFD_EXEC);
    if (strstr(p->binpath, "(deleted)") != NULL)
        add_issue(p, ISS_EXEC_DELETED);
    if (strcmp(p->binpath, "[unreadable]") != 0 &&
        !names_match(p->name, p->binpath))
        add_issue(p, ISS_NAME_MISMATCH);

    if (strstr(p->cmdline, "base64 -d") != NULL ||
        strstr(p->cmdline, "base64 --decode") != NULL)
        add_issue(p, ISS_BASE64_DECODE);
    if (strstr(p->cmdline, "/dev/tcp/") != NULL ||
        strstr(p->cmdline, "/dev/udp/") != NULL)
        add_issue(p, ISS_DEV_TCP_SHELL);
}

static void format_start_time(struct process_entry *p, time_t boot, long ticks)
{
    time_t when;
    struct tm utc;

    if (ticks <= 0)
        ticks = 100;
    when = boot + (time_t)(p->start_ticks / (unsigned long)ticks);
    if (gmtime_r(&when, &utc) == NULL ||
        strftime(p->start_time, sizeof(p->start_time),
                 "%Y-%m-%dT%H:%M:%SZ", &utc) == 0)
        copy_field(p->start_time, sizeof(p->start_time), NULL, "unknown");
}

static struct process_entry *store_process(struct process_scan *scan)
{
    struct process_entry *item;

    if (scan->count == scan->cap) {
        size_t newcap = scan->cap != 0 ? scan->cap * 2 : 64;
        struct process_entry **tmp;

        tmp = realloc(scan->items, newcap * sizeof(*tmp));
        if (tmp == NULL)
            return NULL;
        scan->items = tmp;
        scan->cap = newcap;
    }

    item = calloc(1, sizeof(*item));
    if (item == NULL)
        return NULL;
    scan->items[scan->count++] = item;
    return item;
}

static int compare_scores(const void *a, const void *b)
{
    const struct process_entry *left = *(const struct process_entry * const *)a;
    const struct process_entry *right = *(const struct process_entry * const *)b;

    if (left->score != right->score)
        return left->score > right->score ? -1 : 1;
    if (left->pid != right->pid)
        return left->pid > right->pid ? 1 : -1;
    return 0;
}

static void collect_process_scan(struct process_scan *scan)
{
    struct dirent *entry;
    DIR *dir;

    memset(scan, 0, sizeof(*scan));
    format_utc_now(scan->started_at, sizeof(scan->started_at));
    scan->boot_time = compute_boot_time(&scan->clk_tck);
    load_sockets();

    dir = opendir("/proc");
    if (dir == NULL) {
        add_error(&scan->errors, errno, "/proc");
        return;
    }

    while ((entry = readdir(dir)) != NULL) {
        struct process_entry candidate;
        struct process_entry *stored;
        size_t unreadable = 0;
        char *end;
        long pid;

        if (!isdigit((unsigned char)entry->d_name[0]))
            continue;
        errno = 0;
        pid = strtol(entry->d_name, &end, 10);
        if (errno != 0 || *end != '\0' || pid <= 0 || pid > INT_MAX)
            continue;

        ++scan->seen;
        if (scan->seen > MAX_PROCESSES) {
            add_error(&scan->errors, ERANGE, "/proc");
            ++scan->skipped;
            continue;
        }

        memset(&candidate, 0, sizeof(candidate));
        candidate.pid = (int)pid;
        read_status_fields(&candidate, &scan->errors, &unreadable);
        read_stat_fields(&candidate, &scan->errors, &unreadable);
        read_symlink(candidate.pid, "exe", candidate.binpath,
                     sizeof(candidate.binpath), &scan->errors, &unreadable);
        read_symlink(candidate.pid, "cwd", candidate.cwd,
                     sizeof(candidate.cwd), &scan->errors, &unreadable);
        read_commandline(&candidate, &scan->errors, &unreadable);
        read_fd_links(&candidate, &scan->errors, &unreadable);
        score_process(&candidate);
        format_start_time(&candidate, scan->boot_time, scan->clk_tck);
        snprintf(candidate.id, sizeof(candidate.id), "proc:%d:%lu",
                 candidate.pid, candidate.start_ticks);
        if (strcmp(candidate.binpath, "[unreadable]") != 0)
            add_link(candidate.links.files, &candidate.links.files_count,
                     candidate.binpath);

        if (candidate.score < 1) {
            ++scan->skipped;
            continue;
        }

        stored = store_process(scan);
        if (stored == NULL) {
            add_error(&scan->errors, ENOMEM, "/proc");
            ++scan->skipped;
            continue;
        }
        *stored = candidate;
        scan->unreadable += unreadable;
        ++scan->flagged;
    }
    closedir(dir);

    qsort(scan->items, scan->count, sizeof(scan->items[0]), compare_scores);
}

static void free_process_scan(struct process_scan *scan)
{
    size_t i;

    for (i = 0; i < scan->count; ++i)
        free(scan->items[i]);
    free(scan->items);
    scan->items = NULL;
    scan->count = 0;
    scan->cap = 0;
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

static const char *severity(int score)
{
    if (score >= 6)
        return "high";
    if (score >= 3)
        return "medium";
    return "low";
}

static const char *module_status(const struct process_scan *scan)
{
    return scan->errors.count == 0 ? "ok" : "partial";
}

static void write_errors(FILE *f, const struct process_scan *scan)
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

static void write_link_array(FILE *f, const char *name,
                             const char items[][ID_SIZE], size_t count,
                             int comma)
{
    size_t i;

    fputs("              \"", f);
    fputs(name, f);
    fputs("\": [", f);
    if (count > 0) {
        fputc('\n', f);
        for (i = 0; i < count; ++i) {
            fputs("                ", f);
            json_write_string(f, items[i]);
            fputs(i + 1 < count ? ",\n" : "\n", f);
        }
        fputs("              ", f);
    }
    fputc(']', f);
    fputs(comma ? ",\n" : "\n", f);
}

static void write_process(FILE *f, const struct process_entry *p, int comma)
{
    size_t i;
    int first = 1;
    char state[2];

    state[0] = p->state != '\0' ? p->state : '?';
    state[1] = '\0';

    fputs("          {\n", f);
    fputs("            \"id\": ", f);
    json_write_string(f, p->id);
    fprintf(f, ",\n            \"pid\": %d, \"ppid\": %d, \"uid\": %d,\n",
            p->pid, p->ppid, p->uid);
    fputs("            \"name\": ", f);
    json_write_string(f, p->name);
    fputs(",\n            \"state\": ", f);
    json_write_string(f, state);
    fprintf(f, ",\n            \"threads\": %d,\n", p->threads);
    fprintf(f, "            \"start_ticks\": %lu, \"start_time\": ",
            p->start_ticks);
    json_write_string(f, p->start_time);
    fputs(",\n            \"binpath\": ", f);
    json_write_string(f, p->binpath);
    fputs(",\n            \"cwd\": ", f);
    json_write_string(f, p->cwd);
    fputs(",\n            \"cmdline\": ", f);
    json_write_string(f, p->cmdline);

    if (p->argc == 0) {
        fputs(",\n            \"argv\": [],\n", f);
    } else {
        fputs(",\n            \"argv\": [\n", f);
        for (i = 0; i < p->argc; ++i) {
            fputs("              ", f);
            json_write_string(f, p->argv[i]);
            fputs(i + 1 < p->argc ? ",\n" : "\n", f);
        }
        fputs("            ],\n", f);
    }

    fprintf(f, "            \"fd_count\": %d, \"score\": %d, \"severity\": \"%s\",\n",
            p->fd_count, p->score, severity(p->score));
    fputs("            \"issues\": [", f);
    for (i = 0; i < ISS_COUNT; ++i) {
        if ((p->issues & (1u << i)) == 0)
            continue;
        fprintf(f, "%s{ \"tag\": \"%s\", \"weight\": %d }",
                first ? "" : ", ", ISSUES[i].tag, ISSUES[i].weight);
        first = 0;
    }
    fputs("],\n", f);

    fputs("            \"links\": {\n", f);
    write_link_array(f, "network", p->links.network, p->links.network_count, 1);
    write_link_array(f, "files", p->links.files, p->links.files_count, 1);
    write_link_array(f, "persistence", p->links.persistence,
                     p->links.persistence_count, 0);
    fputs("            }\n", f);
    fputs("          }", f);
    if (comma)
        fputc(',', f);
    fputc('\n', f);
}

static void write_data(FILE *f, const struct process_scan *scan)
{
    size_t high = 0;
    size_t medium = 0;
    size_t low = 0;
    size_t i;

    for (i = 0; i < scan->count; ++i) {
        if (scan->items[i]->score >= 6)
            ++high;
        else if (scan->items[i]->score >= 3)
            ++medium;
        else
            ++low;
    }

    fputs("      \"data\": {\n", f);
    fputs("        \"stats\": {\n", f);
    fprintf(f, "          \"seen\": %zu,\n", scan->seen);
    fprintf(f, "          \"flagged\": %zu,\n", scan->flagged);
    fprintf(f, "          \"skipped_not_interesting\": %zu,\n", scan->skipped);
    fprintf(f, "          \"unreadable_fields\": %zu\n", scan->unreadable);
    fputs("        },\n", f);
    fprintf(f, "        \"risk_summary\": { \"high\": %zu, \"medium\": %zu, \"low\": %zu },\n",
            high, medium, low);

    if (scan->count == 0) {
        fputs("        \"processes\": []\n", f);
    } else {
        fputs("        \"processes\": [\n", f);
        for (i = 0; i < scan->count; ++i)
            write_process(f, scan->items[i], i + 1 < scan->count);
        fputs("        ]\n", f);
    }
    fputs("      }\n", f);
}

static void write_block(FILE *f, const struct process_scan *scan)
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

static char *render_block(const struct process_scan *scan)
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

int run_process_scan_json(const char *path)
{
    struct process_scan scan;
    char *block;
    int rc;

    if (path == NULL || path[0] == '\0')
        path = OUTPUT_PATH;

    collect_process_scan(&scan);
    block = render_block(&scan);
    free_process_scan(&scan);

    if (block == NULL) {
        fprintf(stderr, "[-] Failed to render process_scan JSON block\n");
        return -1;
    }

    rc = jo_merge_module(path, "process_scan", block);
    if (rc != 0)
        fprintf(stderr, "[-] Failed to write %s: %s\n", path, strerror(errno));
    free(block);
    return rc;
}

#ifndef PROCESS_SCAN1_NO_MAIN
int main(void)
{
    return run_process_scan_json(OUTPUT_PATH) == 0 ? 0 : 1;
}
#endif
