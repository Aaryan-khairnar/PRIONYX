/*
 * cron_scan.c - Scheduled-task / persistence triage for PRIONYX
 *
 * Enumerates everything that can run code on a timer, without crontab(1),
 * atq(1) or systemctl(1):
 *   - /etc/crontab and the files in /etc/cron.d (system format, has a user field)
 *   - /var/spool/cron[/crontabs]/<user>        (per-user crontabs)
 *   - /etc/cron.{hourly,daily,weekly,monthly}  (run-parts scripts, content-scanned)
 *   - /etc/anacrontab
 *   - at jobs (/var/spool/at, /var/spool/atjobs, /var/spool/cron/atjobs)
 *   - systemd timers in /etc/systemd/system, /run/systemd/system and every
 *     user's ~/.config/systemd/user, resolved to the ExecStart of their unit
 *
 * Every entry is scored: persistence tricks (@reboot), payload staging in
 * /tmp, download-and-execute, reverse-shell idioms, writable/missing/odd-owner
 * targets, and so on. Entry ids ("cron:<file>:<line>", "timer:<file>") are
 * stable keys other modules can link to via links.persistence.
 *
 * Output: terminal summary + "cron_scan" block merged into output.json.
 *
 * Standalone build:
 *   gcc -Wall -Wextra -O2 -DCRON_SCAN_STANDALONE cron_scan.c -o cron_scan
 */
#define _POSIX_C_SOURCE 200809L
#define _DEFAULT_SOURCE
 
#include <ctype.h>
#include <dirent.h>
#include <errno.h>
#include <limits.h>
#include <pwd.h>
#include <stdint.h>
#include <stdio.h>
#include <stdlib.h>
#include <string.h>
#include <sys/stat.h>
#include <sys/types.h>
#include <time.h>
#include <unistd.h>
 
#include "cron_scan.h"
#include "json_output.h"
 
#ifndef OUTPUT_PATH
#define OUTPUT_PATH "../output.json"
#endif
 
#define MAX_ERRORS 16
#define MAX_ENTRIES 4096
#define MAX_HOMES 128
#define PATH_SIZE 512
#define CMD_SIZE 1024
#define ID_SIZE 640
#define USER_SIZE 64
#define SCHED_SIZE 96
#define ERROR_CODE_SIZE 32
#define ERROR_TARGET_SIZE 256
#define ERROR_MSG_SIZE 256
#define SCRIPT_MAX_BYTES 32768
 
/* ------------------------------------------------------------- issues */
enum issue_id {
    ISS_REBOOT,
    ISS_FREQUENT,
    ISS_TMP_EXEC,
    ISS_TMP_REF,
    ISS_PIPE_TO_SHELL,
    ISS_REMOTE_FETCH,
    ISS_BASE64_DECODE,
    ISS_DEV_TCP_SHELL,
    ISS_NETCAT,
    ISS_INLINE_INTERP,
    ISS_CHMOD_SUID,
    ISS_ACCOUNT_TAMPER,
    ISS_SSH_KEY_TAMPER,
    ISS_HIDDEN_TARGET,
    ISS_TARGET_MISSING,
    ISS_TARGET_WRITABLE,
    ISS_TARGET_NONROOT,
    ISS_FILE_WRITABLE,
    ISS_FILE_NONROOT,
    ISS_USER_UNIT,
    ISS_COUNT
};
 
static const struct {
    const char *tag;
    int weight;
} ISSUES[ISS_COUNT] = {
    [ISS_REBOOT]         = { "REBOOT_PERSISTENCE", 2 },  /* @reboot / OnBootSec: classic persistence */
    [ISS_FREQUENT]       = { "EVERY_MINUTE",       1 },  /* beaconing cadence */
    [ISS_TMP_EXEC]       = { "TMP_EXEC",           5 },  /* job executes something from /tmp, /var/tmp, /dev/shm */
    [ISS_TMP_REF]        = { "TMP_REFERENCE",      1 },
    [ISS_PIPE_TO_SHELL]  = { "PIPE_TO_SHELL",      6 },  /* curl|sh, wget|bash */
    [ISS_REMOTE_FETCH]   = { "REMOTE_FETCH",       2 },
    [ISS_BASE64_DECODE]  = { "BASE64_DECODE",      4 },
    [ISS_DEV_TCP_SHELL]  = { "DEV_TCP_SHELL",      6 },  /* bash /dev/tcp reverse shell */
    [ISS_NETCAT]         = { "NETCAT_SOCAT",       4 },
    [ISS_INLINE_INTERP]  = { "INLINE_INTERPRETER", 3 },  /* python -c, perl -e ... */
    [ISS_CHMOD_SUID]     = { "CHMOD_SUID",         5 },
    [ISS_ACCOUNT_TAMPER] = { "ACCOUNT_TAMPER",     5 },  /* useradd, writes to passwd/shadow/sudoers */
    [ISS_SSH_KEY_TAMPER] = { "SSH_KEY_TAMPER",     4 },
    [ISS_HIDDEN_TARGET]  = { "HIDDEN_TARGET",      3 },  /* payload is a dot-file */
    [ISS_TARGET_MISSING] = { "TARGET_MISSING",     2 },  /* scheduled payload no longer exists */
    [ISS_TARGET_WRITABLE]= { "TARGET_WRITABLE",    5 },  /* world-writable payload (privesc) */
    [ISS_TARGET_NONROOT] = { "TARGET_NONROOT",     3 },  /* root job runs a file owned by someone else */
    [ISS_FILE_WRITABLE]  = { "FILE_WRITABLE",      5 },  /* the cron/timer file is group/world-writable */
    [ISS_FILE_NONROOT]   = { "FILE_NONROOT",       3 },  /* system schedule file not owned by root */
    [ISS_USER_UNIT]      = { "USER_TIMER",         2 },  /* user-scope systemd timer */
};
 
/* wrappers / interpreters skipped when looking for the real payload path */
static const char *const WRAPPERS[] = {
    "sh", "bash", "dash", "zsh", "ksh", "env", "nice", "ionice", "flock",
    "timeout", "sudo", "nohup", "setsid", "python", "python2", "python3",
    "perl", "ruby", "php", "node", "test", "[", "cd", "exec", "time",
    "chronic", "cronic", "run-parts", "command", NULL
};
 
/* -------------------------------------------------------------- types */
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
 
struct cron_entry {
    char id[ID_SIZE];
    char kind[20];
    char source[PATH_SIZE];
    int line;
    char user[USER_SIZE];
    char schedule[SCHED_SIZE];
    char command[CMD_SIZE];
    char unit[96];
    int has_src;
    unsigned int src_mode;
    int src_uid;
    char target[PATH_SIZE];
    int target_exists;
    unsigned int target_mode;
    int target_uid;
    int score;
    unsigned int issues;
};
 
struct cron_scan {
    struct cron_entry **items;
    size_t count;
    size_t cap;
    size_t files_read;
    size_t flagged;
    char started_at[32];
    struct error_list errors;
};
 
/* ------------------------------------------------------------ helpers */
static void copy_field(char *dst, size_t dst_size, const char *src,
                       const char *fallback)
{
    size_t len;
 
    if (src == NULL || src[0] == '\0')
        src = (fallback != NULL) ? fallback : "unknown";
 
    len = strlen(src);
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
    case EMFILE: return "EMFILE";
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
 
static int in_list(const char *const *list, const char *s)
{
    size_t i;
 
    for (i = 0; list[i] != NULL; ++i) {
        if (strcmp(list[i], s) == 0)
            return 1;
    }
    return 0;
}
 
static const char *base_name(const char *path)
{
    const char *slash = strrchr(path, '/');
 
    return slash != NULL ? slash + 1 : path;
}
 
static void raise_issue(struct cron_entry *e, enum issue_id id)
{
    if (e->issues & (1u << id))
        return;
    e->issues |= 1u << id;
    e->score += ISSUES[id].weight;
}
 
static const char *severity(int score)
{
    if (score >= 6)
        return "high";
    if (score >= 3)
        return "medium";
    return "low";
}
 
static char *next_token(char **pp)
{
    char *p = *pp;
    char *start;
 
    while (*p == ' ' || *p == '\t')
        ++p;
    if (*p == '\0') {
        *pp = p;
        return NULL;
    }
    start = p;
    while (*p != '\0' && *p != ' ' && *p != '\t')
        ++p;
    if (*p != '\0')
        *p++ = '\0';
    *pp = p;
    return start;
}
 
static int is_env_assignment(const char *s)
{
    if (!(isalpha((unsigned char)*s) || *s == '_'))
        return 0;
    while (isalnum((unsigned char)*s) || *s == '_')
        ++s;
    while (*s == ' ' || *s == '\t')
        ++s;
    return *s == '=';
}
 
/* whole-word match so "nc" does not hit "sync" or "--nc-foo" */
static int has_word(const char *text, const char *word)
{
    size_t n = strlen(word);
    const char *p = text;
 
    while ((p = strstr(p, word)) != NULL) {
        int before = (p == text) ||
                     !(isalnum((unsigned char)p[-1]) || p[-1] == '_' ||
                       p[-1] == '-' || p[-1] == '.');
        int after = !(isalnum((unsigned char)p[n]) || p[n] == '_' ||
                      p[n] == '-' || p[n] == '.');
 
        if (before && after)
            return 1;
        p += n;
    }
    return 0;
}
 
static int has_any(const char *text, const char *const *needles)
{
    size_t i;
 
    for (i = 0; needles[i] != NULL; ++i) {
        if (strstr(text, needles[i]) != NULL)
            return 1;
    }
    return 0;
}
 
/* ------------------------------------------------ command heuristics */
static void analyze_text(struct cron_entry *e, const char *t)
{
    static const char *const tmp_dirs[] = { "/tmp/", "/var/tmp/", "/dev/shm/", NULL };
    static const char *const fetchers[] = { "curl ", "wget ", NULL };
    static const char *const shell_pipes[] = {
        "| sh", "|sh", "| bash", "|bash", "| python", "|python", "| perl", "|perl",
        "| /bin/sh", "| /bin/bash", NULL
    };
    static const char *const b64[] = { "base64 -d", "base64 --decode", "base64 -D", NULL };
    static const char *const devtcp[] = { "/dev/tcp/", "/dev/udp/", NULL };
    static const char *const inline_interp[] = {
        "python -c", "python3 -c", "python2 -c", "perl -e", "ruby -e",
        "php -r", "node -e", NULL
    };
    static const char *const suid[] = {
        "chmod +s", "chmod u+s", "chmod g+s", "chmod 47", "chmod 67", NULL
    };
    static const char *const acct_cmds[] = { "useradd ", "adduser ", "chpasswd", NULL };
    static const char *const acct_files[] = { "/etc/passwd", "/etc/shadow", "/etc/sudoers", NULL };
 
    if (has_any(t, tmp_dirs))
        raise_issue(e, ISS_TMP_REF);
    if (has_any(t, fetchers)) {
        raise_issue(e, ISS_REMOTE_FETCH);
        if (has_any(t, shell_pipes))
            raise_issue(e, ISS_PIPE_TO_SHELL);
    }
    if (has_any(t, b64))
        raise_issue(e, ISS_BASE64_DECODE);
    if (has_any(t, devtcp))
        raise_issue(e, ISS_DEV_TCP_SHELL);
    if (has_word(t, "nc") || has_word(t, "ncat") || has_word(t, "netcat") ||
        has_word(t, "socat"))
        raise_issue(e, ISS_NETCAT);
    if (has_any(t, inline_interp))
        raise_issue(e, ISS_INLINE_INTERP);
    if (has_any(t, suid))
        raise_issue(e, ISS_CHMOD_SUID);
    if (has_any(t, acct_cmds) || (has_any(t, acct_files) && strchr(t, '>') != NULL))
        raise_issue(e, ISS_ACCOUNT_TAMPER);
    if (strstr(t, "authorized_keys") != NULL)
        raise_issue(e, ISS_SSH_KEY_TAMPER);
}
 
/* Scan a script's non-comment lines with the same heuristics. */
static void analyze_script(struct cron_entry *e, const char *path)
{
    FILE *f = fopen(path, "r");
    char line[2048];
    size_t total = 0;
    int first = 1;
 
    if (f == NULL)
        return;
    while (fgets(line, sizeof(line), f) != NULL && total < SCRIPT_MAX_BYTES) {
        const char *p = skip_ws(line);
 
        total += strlen(line);
        if (first) {
            first = 0;
            if (strncmp(p, "#!", 2) != 0) {      /* binary or non-script: nothing to read */
                break;
            }
            continue;
        }
        if (*p == '#' || *p == '\n' || *p == '\0')
            continue;
        analyze_text(e, p);
    }
    fclose(f);
}
 
/* First absolute path in the command that is not a shell/interpreter. */
static void find_target(const char *command, char *out, size_t size)
{
    char buf[CMD_SIZE];
    char *p = buf;
    char *tok;
 
    out[0] = '\0';
    copy_field(buf, sizeof(buf), command, "");
 
    while ((tok = next_token(&p)) != NULL) {
        size_t n;
 
        while (*tok == '(' || *tok == '{' || *tok == '"' || *tok == '\'')
            ++tok;
        if (*tok == '\0' || *tok == '|' || *tok == '&' || *tok == ';' || *tok == '-')
            continue;
        if (is_env_assignment(tok))
            continue;
        if (*tok == '/') {
            if (in_list(WRAPPERS, base_name(tok)))
                continue;
            copy_field(out, size, tok, NULL);
            n = strlen(out);
            while (n > 0 && strchr(";)&|\"'", out[n - 1]) != NULL)
                out[--n] = '\0';
            return;
        }
        if (in_list(WRAPPERS, tok))
            continue;
        return;              /* bare command name or relative path: cannot resolve safely */
    }
}
 
static int has_guard(const char *command)
{
    return strstr(command, "test -") != NULL || strstr(command, "[ -") != NULL;
}
 
static void analyze_target(struct cron_entry *e)
{
    struct stat st;
 
    find_target(e->command, e->target, sizeof(e->target));
    if (e->target[0] == '\0')
        return;
 
    if (in_temp_dir(e->target))
        raise_issue(e, ISS_TMP_EXEC);
    if (base_name(e->target)[0] == '.')
        raise_issue(e, ISS_HIDDEN_TARGET);
    if (strpbrk(e->target, "*?[$`%{") != NULL)
        return;
 
    if (stat(e->target, &st) != 0) {
        if (errno == ENOENT && !has_guard(e->command))
            raise_issue(e, ISS_TARGET_MISSING);
        return;
    }
 
    e->target_exists = 1;
    e->target_mode = st.st_mode & 07777;
    e->target_uid = (int)st.st_uid;
    if (!S_ISREG(st.st_mode))
        return;
 
    if (st.st_mode & S_IWOTH)
        raise_issue(e, ISS_TARGET_WRITABLE);
    if (strcmp(e->user, "root") == 0 && st.st_uid != 0)
        raise_issue(e, ISS_TARGET_NONROOT);
    analyze_script(e, e->target);
}
 
/* ------------------------------------------------------- entry store */
static struct cron_entry *add_entry(struct cron_scan *scan, const char *kind,
                                    const char *source, int line,
                                    const char *user, const char *schedule,
                                    const char *command, const char *unit,
                                    int check_owner)
{
    struct cron_entry *e;
    struct stat st;
 
    if (scan->count >= MAX_ENTRIES) {
        add_error(&scan->errors, ERANGE, "entries");
        return NULL;
    }
    if (scan->count == scan->cap) {
        size_t newcap = scan->cap ? scan->cap * 2 : 64;
        struct cron_entry **tmp = realloc(scan->items, newcap * sizeof(*tmp));
 
        if (tmp == NULL) {
            add_error(&scan->errors, ENOMEM, "entries");
            return NULL;
        }
        scan->items = tmp;
        scan->cap = newcap;
    }
    e = calloc(1, sizeof(*e));
    if (e == NULL) {
        add_error(&scan->errors, ENOMEM, "entries");
        return NULL;
    }
 
    copy_field(e->kind, sizeof(e->kind), kind, NULL);
    copy_field(e->source, sizeof(e->source), source, NULL);
    e->line = line;
    copy_field(e->user, sizeof(e->user), user, "root");
    copy_field(e->schedule, sizeof(e->schedule), schedule, "unknown");
    copy_field(e->command, sizeof(e->command), command, "");
    if (unit != NULL)
        copy_field(e->unit, sizeof(e->unit), unit, "");
 
    if (strcmp(kind, "systemd_timer") == 0)
        snprintf(e->id, sizeof(e->id), "timer:%s", source);
    else if (line > 0)
        snprintf(e->id, sizeof(e->id), "cron:%s:%d", source, line);
    else
        snprintf(e->id, sizeof(e->id), "cron:%s", source);
 
    if (stat(source, &st) == 0) {
        e->has_src = 1;
        e->src_mode = st.st_mode & 07777;
        e->src_uid = (int)st.st_uid;
        if (st.st_mode & (S_IWOTH | S_IWGRP))
            raise_issue(e, ISS_FILE_WRITABLE);
        if (check_owner && st.st_uid != 0)
            raise_issue(e, ISS_FILE_NONROOT);
    }
 
    if (strncmp(e->schedule, "@reboot", 7) == 0)
        raise_issue(e, ISS_REBOOT);
    if (strcmp(e->schedule, "* * * * *") == 0 || strcmp(e->schedule, "*/1 * * * *") == 0)
        raise_issue(e, ISS_FREQUENT);
 
    analyze_text(e, e->command);
    analyze_target(e);
 
    scan->items[scan->count++] = e;
    return e;
}
 
/* ------------------------------------------------------ cron parsers */
static void parse_crontab(struct cron_scan *scan, const char *path,
                          const char *kind, int has_user,
                          const char *default_user, int check_owner)
{
    FILE *f = fopen(path, "r");
    char line[4096];
    int lineno = 0;
 
    if (f == NULL) {
        if (errno != ENOENT && errno != ENOTDIR)
            add_error(&scan->errors, errno, path);
        return;
    }
    ++scan->files_read;
 
    while (fgets(line, sizeof(line), f) != NULL) {
        char *p = line;
        char sched[SCHED_SIZE];
        char user[USER_SIZE];
        char *tok;
 
        ++lineno;
        trim_line(line);
        p = (char *)skip_ws(p);
        if (*p == '\0' || *p == '#' || is_env_assignment(p))
            continue;
 
        if (*p == '@') {
            tok = next_token(&p);
            copy_field(sched, sizeof(sched), tok, NULL);
        } else {
            char *fld[5];
            int i;
 
            for (i = 0; i < 5; ++i) {
                fld[i] = next_token(&p);
                if (fld[i] == NULL)
                    break;
            }
            if (i < 5)
                continue;
            snprintf(sched, sizeof(sched), "%s %s %s %s %s",
                     fld[0], fld[1], fld[2], fld[3], fld[4]);
        }
 
        if (has_user) {
            tok = next_token(&p);
            if (tok == NULL)
                continue;
            copy_field(user, sizeof(user), tok, NULL);
        } else {
            copy_field(user, sizeof(user), default_user, "unknown");
        }
 
        p = (char *)skip_ws(p);
        if (*p == '\0')
            continue;
        add_entry(scan, kind, path, lineno, user, sched, p, NULL, check_owner);
    }
    fclose(f);
}
 
/* /etc/anacrontab: period delay job-id command */
static void parse_anacrontab(struct cron_scan *scan, const char *path)
{
    FILE *f = fopen(path, "r");
    char line[4096];
    int lineno = 0;
 
    if (f == NULL) {
        if (errno != ENOENT)
            add_error(&scan->errors, errno, path);
        return;
    }
    ++scan->files_read;
 
    while (fgets(line, sizeof(line), f) != NULL) {
        char *p = line;
        char *period;
        char *delay;
        char *job;
        char sched[SCHED_SIZE];
 
        ++lineno;
        trim_line(line);
        p = (char *)skip_ws(p);
        if (*p == '\0' || *p == '#' || is_env_assignment(p))
            continue;
        period = next_token(&p);
        delay = next_token(&p);
        job = next_token(&p);
        p = (char *)skip_ws(p);
        if (period == NULL || delay == NULL || job == NULL || *p == '\0')
            continue;
        snprintf(sched, sizeof(sched), "anacron every %s day(s), delay %s min", period, delay);
        add_entry(scan, "anacron", path, lineno, "root", sched, p, NULL, 1);
    }
    fclose(f);
}
 
/* run-parts directories: every executable file is an entry; content is scanned */
static void scan_periodic_dir(struct cron_scan *scan, const char *dir,
                              const char *period)
{
    DIR *d = opendir(dir);
    struct dirent *de;
 
    if (d == NULL) {
        if (errno != ENOENT && errno != ENOTDIR)
            add_error(&scan->errors, errno, dir);
        return;
    }
    while ((de = readdir(d)) != NULL) {
        char path[PATH_SIZE];
        char sched[SCHED_SIZE];
        struct stat st;
        struct cron_entry *e;
 
        if (de->d_name[0] == '.')
            continue;
        join_path(path, sizeof(path), dir, de->d_name);
        if (stat(path, &st) != 0 || !S_ISREG(st.st_mode))
            continue;
        if ((st.st_mode & (S_IXUSR | S_IXGRP | S_IXOTH)) == 0)
            continue;           /* run-parts skips non-executables */
        ++scan->files_read;
        snprintf(sched, sizeof(sched), "run-parts %s", period);
        e = add_entry(scan, "periodic", path, 0, "root", sched, path, NULL, 1);
        (void)e;
    }
    closedir(d);
}
 
/* per-user crontabs: file name is the user name */
static void scan_user_crontabs(struct cron_scan *scan, const char *dir)
{
    DIR *d = opendir(dir);
    struct dirent *de;
 
    if (d == NULL) {
        if (errno != ENOENT && errno != ENOTDIR)
            add_error(&scan->errors, errno, dir);
        return;
    }
    while ((de = readdir(d)) != NULL) {
        char path[PATH_SIZE];
        struct stat st;
 
        if (de->d_name[0] == '.')
            continue;
        join_path(path, sizeof(path), dir, de->d_name);
        if (stat(path, &st) != 0 || !S_ISREG(st.st_mode))
            continue;
        parse_crontab(scan, path, "user_crontab", 0, de->d_name, 0);
    }
    closedir(d);
}
 
/* at jobs: keep the payload lines, drop the environment preamble */
static void scan_at_dir(struct cron_scan *scan, const char *dir)
{
    DIR *d = opendir(dir);
    struct dirent *de;
 
    if (d == NULL) {
        if (errno != ENOENT && errno != ENOTDIR)
            add_error(&scan->errors, errno, dir);
        return;
    }
    while ((de = readdir(d)) != NULL) {
        char path[PATH_SIZE];
        char cmd[CMD_SIZE];
        char sched[SCHED_SIZE];
        char line[2048];
        struct stat st;
        struct passwd *pw;
        const char *user;
        size_t used = 0;
        FILE *f;
 
        if (de->d_name[0] == '.' || strcmp(de->d_name, "spool") == 0)
            continue;
        join_path(path, sizeof(path), dir, de->d_name);
        if (stat(path, &st) != 0 || !S_ISREG(st.st_mode))
            continue;
        f = fopen(path, "r");
        if (f == NULL) {
            add_error(&scan->errors, errno, path);
            continue;
        }
        ++scan->files_read;
 
        cmd[0] = '\0';
        while (fgets(line, sizeof(line), f) != NULL) {
            const char *p = skip_ws(line);
            size_t len;
 
            if (*p == '#' || *p == '\n' || *p == '\0' ||
                strncmp(p, "export ", 7) == 0 || strncmp(p, "declare ", 8) == 0 ||
                strncmp(p, "umask ", 6) == 0 || strncmp(p, "cd ", 3) == 0 ||
                strncmp(p, "unset ", 6) == 0 || strncmp(p, "exit ", 5) == 0 ||
                strncmp(p, "echo 'Execution directory", 25) == 0 ||
                *p == '}' || strstr(p, "; export ") != NULL)
                continue;
            trim_line(line);
            len = strlen(p);
            if (used + len + 3 >= sizeof(cmd))
                break;
            if (used > 0) {
                memcpy(cmd + used, "; ", 2);
                used += 2;
            }
            memcpy(cmd + used, p, len + 1);
            used += len;
        }
        fclose(f);
 
        pw = getpwuid(st.st_uid);
        user = (pw != NULL) ? pw->pw_name : "unknown";
 
        /* filename: queue letter + 5 hex job id + 8 hex run time (minutes since epoch) */
        if (strlen(de->d_name) >= 14) {
            time_t when = (time_t)(strtoul(de->d_name + 6, NULL, 16) * 60UL);
            struct tm utc;
            char ts[32];
 
            if (gmtime_r(&when, &utc) != NULL &&
                strftime(ts, sizeof(ts), "%Y-%m-%dT%H:%MZ", &utc) > 0)
                snprintf(sched, sizeof(sched), "at %s", ts);
            else
                copy_field(sched, sizeof(sched), "at (unknown time)", NULL);
        } else {
            copy_field(sched, sizeof(sched), "at (unknown time)", NULL);
        }
        add_entry(scan, "at", path, 0, user, sched, cmd[0] ? cmd : "(empty job)", NULL, 0);
    }
    closedir(d);
}
 
/* ---------------------------------------------------- systemd timers */
static int ini_value(const char *path, const char *key, char *out, size_t size)
{
    FILE *f = fopen(path, "r");
    char line[1024];
    size_t klen = strlen(key);
 
    out[0] = '\0';
    if (f == NULL)
        return 0;
    while (fgets(line, sizeof(line), f) != NULL) {
        const char *p = skip_ws(line);
 
        if (strncmp(p, key, klen) == 0) {
            const char *q = skip_ws(p + klen);
 
            if (*q == '=') {
                copy_field(out, size, skip_ws(q + 1), "");
                trim_line(out);
                fclose(f);
                return out[0] != '\0';
            }
        }
    }
    fclose(f);
    return 0;
}
 
static int find_unit(const char *first_dir, const char *unit, char *out, size_t size)
{
    const char *dirs[5];
    size_t i;
 
    dirs[0] = first_dir;
    dirs[1] = "/etc/systemd/system";
    dirs[2] = "/run/systemd/system";
    dirs[3] = "/usr/lib/systemd/system";
    dirs[4] = "/lib/systemd/system";
    for (i = 0; i < 5; ++i) {
        struct stat st;
 
        join_path(out, size, dirs[i], unit);
        if (stat(out, &st) == 0 && S_ISREG(st.st_mode))
            return 1;
    }
    out[0] = '\0';
    return 0;
}
 
static void scan_timer_dir(struct cron_scan *scan, const char *dir,
                           int user_scope, const char *owner)
{
    static const char *const keys[] = {
        "OnCalendar", "OnBootSec", "OnStartupSec", "OnActiveSec",
        "OnUnitActiveSec", "OnUnitInactiveSec", NULL
    };
    DIR *d = opendir(dir);
    struct dirent *de;
 
    if (d == NULL) {
        if (errno != ENOENT && errno != ENOTDIR)
            add_error(&scan->errors, errno, dir);
        return;
    }
    while ((de = readdir(d)) != NULL) {
        char path[PATH_SIZE];
        char svc[PATH_SIZE];
        char unit[96];
        char value[64];
        char sched[SCHED_SIZE];
        char exec[CMD_SIZE];
        char user[USER_SIZE];
        struct cron_entry *e;
        size_t n = strlen(de->d_name);
        size_t k;
        int found;
 
        if (n < 7 || strcmp(de->d_name + n - 6, ".timer") != 0)
            continue;
        join_path(path, sizeof(path), dir, de->d_name);
        ++scan->files_read;
 
        copy_field(sched, sizeof(sched), "(no trigger key)", NULL);
        for (k = 0; keys[k] != NULL; ++k) {
            if (ini_value(path, keys[k], value, sizeof(value))) {
                snprintf(sched, sizeof(sched), "%s=%s", keys[k], value);
                break;
            }
        }
 
        if (!ini_value(path, "Unit", unit, sizeof(unit))) {
            copy_field(unit, sizeof(unit), de->d_name, NULL);
            unit[strlen(unit) - 6] = '\0';       /* strip ".timer" */
            strncat(unit, ".service", sizeof(unit) - strlen(unit) - 1);
        }
 
        exec[0] = '\0';
        copy_field(user, sizeof(user), user_scope ? owner : "root", "root");
        found = find_unit(dir, unit, svc, sizeof(svc));
        if (found) {
            char *p;
            char svc_user[USER_SIZE];
 
            ini_value(svc, "ExecStart", exec, sizeof(exec));
            p = exec;
            while (*p != '\0' && strchr("@-:+!", *p) != NULL)
                ++p;
            memmove(exec, p, strlen(p) + 1);
            if (ini_value(svc, "User", svc_user, sizeof(svc_user)))
                copy_field(user, sizeof(user), svc_user, NULL);
        } else {
            snprintf(exec, sizeof(exec), "(unit file not found: %s)", unit);
        }
 
        e = add_entry(scan, "systemd_timer", path, 0, user, sched, exec, unit, !user_scope);
        if (e != NULL) {
            if (!found)
                raise_issue(e, ISS_TARGET_MISSING);
            if (user_scope)
                raise_issue(e, ISS_USER_UNIT);
            if (strncmp(sched, "OnBootSec", 9) == 0 || strncmp(sched, "OnStartupSec", 12) == 0)
                raise_issue(e, ISS_REBOOT);
        }
    }
    closedir(d);
}
 
static void scan_user_timers(struct cron_scan *scan)
{
    static char homes[MAX_HOMES][256];
    size_t nhomes = 0;
    struct passwd *pw;
 
    setpwent();
    while ((pw = getpwent()) != NULL) {
        char dir[PATH_SIZE];
        char name[USER_SIZE];
        size_t i;
        int seen = 0;
 
        if (pw->pw_dir == NULL || pw->pw_dir[0] != '/' || strcmp(pw->pw_dir, "/") == 0)
            continue;
        for (i = 0; i < nhomes; ++i) {
            if (strcmp(homes[i], pw->pw_dir) == 0) {
                seen = 1;
                break;
            }
        }
        if (seen || nhomes >= MAX_HOMES)
            continue;
        copy_field(homes[nhomes++], sizeof(homes[0]), pw->pw_dir, NULL);
        copy_field(name, sizeof(name), pw->pw_name, NULL);
        snprintf(dir, sizeof(dir), "%s/.config/systemd/user", pw->pw_dir);
        scan_timer_dir(scan, dir, 1, name);
    }
    endpwent();
}
 
/* ------------------------------------------------------ orchestration */
static int compare_entries(const void *a, const void *b)
{
    const struct cron_entry *x = *(const struct cron_entry * const *)a;
    const struct cron_entry *y = *(const struct cron_entry * const *)b;
    int c;
 
    if (x->score != y->score)
        return x->score > y->score ? -1 : 1;
    c = strcmp(x->source, y->source);
    if (c != 0)
        return c;
    return x->line - y->line;
}
 
static void collect_cron_scan(struct cron_scan *scan)
{
    memset(scan, 0, sizeof(*scan));
    format_utc_now(scan->started_at, sizeof(scan->started_at));
 
    parse_crontab(scan, "/etc/crontab", "crontab", 1, "root", 1);
 
    {
        DIR *d = opendir("/etc/cron.d");
        struct dirent *de;
 
        if (d == NULL) {
            if (errno != ENOENT)
                add_error(&scan->errors, errno, "/etc/cron.d");
        } else {
            while ((de = readdir(d)) != NULL) {
                char path[PATH_SIZE];
                struct stat st;
 
                if (de->d_name[0] == '.')
                    continue;
                join_path(path, sizeof(path), "/etc/cron.d", de->d_name);
                if (stat(path, &st) == 0 && S_ISREG(st.st_mode))
                    parse_crontab(scan, path, "cron_d", 1, "root", 1);
            }
            closedir(d);
        }
    }
 
    scan_periodic_dir(scan, "/etc/cron.hourly", "hourly");
    scan_periodic_dir(scan, "/etc/cron.daily", "daily");
    scan_periodic_dir(scan, "/etc/cron.weekly", "weekly");
    scan_periodic_dir(scan, "/etc/cron.monthly", "monthly");
    parse_anacrontab(scan, "/etc/anacrontab");
 
    scan_user_crontabs(scan, "/var/spool/cron/crontabs");   /* Debian/Ubuntu */
    scan_user_crontabs(scan, "/var/spool/cron");            /* RHEL/Fedora/Arch (regular files only) */
 
    scan_at_dir(scan, "/var/spool/at");
    scan_at_dir(scan, "/var/spool/atjobs");
    scan_at_dir(scan, "/var/spool/cron/atjobs");
 
    scan_timer_dir(scan, "/etc/systemd/system", 0, "root");
    scan_timer_dir(scan, "/run/systemd/system", 0, "root");
    scan_user_timers(scan);
 
    {
        size_t i;
 
        for (i = 0; i < scan->count; ++i) {
            if (scan->items[i]->score > 0)
                ++scan->flagged;
        }
    }
    qsort(scan->items, scan->count, sizeof(scan->items[0]), compare_entries);
}
 
static void free_cron_scan(struct cron_scan *scan)
{
    size_t i;
 
    for (i = 0; i < scan->count; ++i)
        free(scan->items[i]);
    free(scan->items);
    scan->items = NULL;
    scan->count = scan->cap = 0;
}
 
static void count_risk(const struct cron_scan *scan, size_t *high, size_t *med,
                       size_t *low)
{
    size_t i;
 
    *high = *med = *low = 0;
    for (i = 0; i < scan->count; ++i) {
        int score = scan->items[i]->score;
 
        if (score == 0)
            continue;               /* inventory only, not a finding */
        if (score >= 6)
            ++*high;
        else if (score >= 3)
            ++*med;
        else
            ++*low;
    }
}
 
/* ------------------------------------------------------ JSON output */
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
 
static void write_errors(FILE *f, const struct cron_scan *scan)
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
 
static void write_entry(FILE *f, const struct cron_entry *e, int comma)
{
    int first = 1;
    int i;
 
    fputs("          {\n", f);
    fputs("            \"id\": ", f);
    json_write_string(f, e->id);
    fprintf(f, ",\n            \"kind\": \"%s\", \"line\": %d,\n", e->kind, e->line);
    fputs("            \"source\": ", f);
    json_write_string(f, e->source);
    fputs(",\n            \"user\": ", f);
    json_write_string(f, e->user);
    fputs(",\n            \"schedule\": ", f);
    json_write_string(f, e->schedule);
    fputs(",\n            \"command\": ", f);
    json_write_string(f, e->command);
    fputs(",\n            \"unit\": ", f);
    if (e->unit[0] != '\0')
        json_write_string(f, e->unit);
    else
        fputs("null", f);
 
    if (e->has_src)
        fprintf(f, ",\n            \"file\": { \"owner_uid\": %d, \"mode\": \"%04o\" }",
                e->src_uid, e->src_mode);
    else
        fputs(",\n            \"file\": null", f);
 
    if (e->target[0] != '\0') {
        fputs(",\n            \"target\": { \"path\": ", f);
        json_write_string(f, e->target);
        if (e->target_exists)
            fprintf(f, ", \"exists\": true, \"mode\": \"%04o\", \"owner_uid\": %d }",
                    e->target_mode, e->target_uid);
        else
            fputs(", \"exists\": false }", f);
    } else {
        fputs(",\n            \"target\": null", f);
    }
 
    fprintf(f, ",\n            \"score\": %d, \"severity\": \"%s\", \"issues\": [",
            e->score, severity(e->score));
    for (i = 0; i < ISS_COUNT; ++i) {
        if ((e->issues & (1u << i)) == 0)
            continue;
        fprintf(f, "%s{ \"tag\": \"%s\", \"weight\": %d }",
                first ? "" : ", ", ISSUES[i].tag, ISSUES[i].weight);
        first = 0;
    }
    fputs("],\n            \"links\": { \"files\": [", f);
    if (e->target[0] != '\0') {
        fputs("\"file:", f);
        {
            /* json_write_string adds quotes; emit the "file:" prefix inside them */
            const unsigned char *p = (const unsigned char *)e->target;
 
            for (; *p != '\0'; ++p) {
                if (*p == '"' || *p == '\\')
                    fputc('\\', f);
                if (*p < 0x20)
                    fprintf(f, "\\u%04x", (unsigned int)*p);
                else
                    fputc((int)*p, f);
            }
        }
        fputc('"', f);
    }
    fputs("] }\n          }", f);
    if (comma)
        fputc(',', f);
    fputc('\n', f);
}
 
static void write_data(FILE *f, const struct cron_scan *scan)
{
    size_t high, med, low;
    size_t i;
 
    count_risk(scan, &high, &med, &low);
 
    fputs("      \"data\": {\n", f);
    fputs("        \"stats\": {\n", f);
    fprintf(f, "          \"sources_read\": %zu,\n", scan->files_read);
    fprintf(f, "          \"entries\": %zu,\n", scan->count);
    fprintf(f, "          \"flagged\": %zu\n", scan->flagged);
    fputs("        },\n", f);
    fprintf(f, "        \"risk_summary\": { \"high\": %zu, \"medium\": %zu, \"low\": %zu },\n",
            high, med, low);
 
    if (scan->count == 0) {
        fputs("        \"entries\": []\n", f);
    } else {
        fputs("        \"entries\": [\n", f);
        for (i = 0; i < scan->count; ++i)
            write_entry(f, scan->items[i], i + 1 < scan->count);
        fputs("        ]\n", f);
    }
    fputs("      }\n", f);
}
 
static void write_block(FILE *f, const struct cron_scan *scan)
{
    fputs("{\n", f);
    fprintf(f, "      \"status\": \"%s\",\n", scan->errors.count == 0 ? "ok" : "partial");
    fputs("      \"started_at\": ", f);
    json_write_string(f, scan->started_at);
    fputs(",\n", f);
    write_errors(f, scan);
    write_data(f, scan);
    fputs("    }", f);
}
 
static char *render_block(const struct cron_scan *scan)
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
 
static int emit_json(const struct cron_scan *scan, const char *path)
{
    char *block = render_block(scan);
    int rc;
 
    if (block == NULL) {
        fprintf(stderr, "[-] Failed to render cron_scan JSON block\n");
        return -1;
    }
    rc = jo_merge_module(path, "cron_scan", block);
    if (rc != 0)
        fprintf(stderr, "[-] Failed to write %s: %s\n", path, strerror(errno));
    free(block);
    return rc;
}
 
/* ---------------------------------------------------- terminal output */
static void print_safe(const char *s, size_t max)
{
    const unsigned char *p;
    size_t n = 0;
 
    for (p = (const unsigned char *)s; *p && n < max; ++p, ++n) {
        if (*p >= 0x20 && *p < 0x7f)
            putchar(*p);
        else
            printf("\\x%02x", *p);
    }
    if (*p)
        fputs("...", stdout);
}
 
static void issue_string(unsigned int mask, char *buf, size_t cap)
{
    size_t used = 0;
    int i;
 
    buf[0] = '\0';
    for (i = 0; i < ISS_COUNT; ++i) {
        int n;
 
        if ((mask & (1u << i)) == 0)
            continue;
        n = snprintf(buf + used, cap - used, "%s%s", used ? "|" : "", ISSUES[i].tag);
        if (n < 0 || (size_t)n >= cap - used)
            break;
        used += (size_t)n;
    }
}
 
static void print_results(const struct cron_scan *scan)
{
    size_t high, med, low, i;
 
    count_risk(scan, &high, &med, &low);
 
    printf("========== SCHEDULED TASK SCAN ==========\n");
    printf("Sources read : %zu\n", scan->files_read);
    printf("Entries      : %zu  (flagged %zu: high %zu / medium %zu / low %zu)\n",
           scan->count, scan->flagged, high, med, low);
    for (i = 0; i < scan->errors.count; ++i)
        printf("  [%s x%u] %s\n", scan->errors.items[i].code,
               scan->errors.items[i].count, scan->errors.items[i].target);
 
    printf("\nSCORE SEV    KIND           USER         SCHEDULE                   COMMAND  [ISSUES]\n");
    for (i = 0; i < scan->count; ++i) {
        const struct cron_entry *e = scan->items[i];
        char issues[256];
 
        issue_string(e->issues, issues, sizeof(issues));
        printf("[%3d] %-6s %-14s %-12.12s %-26.26s ", e->score, severity(e->score),
               e->kind, e->user, e->schedule);
        print_safe(e->command, 70);
        if (issues[0] != '\0')
            printf("  [%s]", issues);
        putchar('\n');
    }
    printf("\n");
}
 
/* ----------------------------------------------------------- entry points */
int run_cron_scan_json(const char *path)
{
    struct cron_scan scan;
    int rc;
 
    if (path == NULL || path[0] == '\0')
        path = OUTPUT_PATH;
 
    collect_cron_scan(&scan);
    rc = emit_json(&scan, path);
    free_cron_scan(&scan);
    return rc;
}
 
void run_cron_scan(void)
{
    struct cron_scan scan;
 
    collect_cron_scan(&scan);
    print_results(&scan);
    if (emit_json(&scan, OUTPUT_PATH) == 0)
        printf("[+] cron_scan written to %s\n", OUTPUT_PATH);
    free_cron_scan(&scan);
}
 
#ifdef CRON_SCAN_STANDALONE
int main(void)
{
    run_cron_scan();
    return 0;
}
#endif
 