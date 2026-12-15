/*
 * log_collector.c - Incident-relevant log triage for PRIONYX
 *
 * Collects the evidence an analyst reaches for first, without journalctl,
 * last, lastb, dmesg or grep:
 *
 *   - Text logs (auth.log / secure, messages / syslog, kern.log, cron,
 *     audit.log, sudo.log, fail2ban ...): reads the newest window of each
 *     file and keeps only lines that match an incident pattern (failed and
 *     root logins, break-in attempts, sudo, account/group changes, kernel
 *     taint and promiscuous mode, audit anomalies, crontab edits ...).
 *   - Kernel ring buffer via klogctl(2).
 *   - Login records: /var/log/wtmp (history), /var/log/btmp (failed logins,
 *     aggregated per user+host) and /run/utmp (sessions right now). A
 *     successful login from a host that was brute-forcing is flagged.
 *   - Shell history of every login-capable user, with attacker-idiom matching
 *     and anti-forensics checks (history -> /dev/null, HISTFILE unset).
 *   - Log tampering indicators: logs symlinked to /dev/null, emptied,
 *     future-dated or world-writable.
 *   - Inventory of systemd journal files. The binary journal format is NOT
 *     parsed (no libsystemd, by design); the output says so explicitly.
 *
 * Log text is attacker-influenced (usernames in failed logins, shell
 * history), so every captured line is reduced to printable ASCII.
 *
 * Output: terminal summary + "log_collector" block merged into output.json.
 * Run as root: btmp, audit.log, secure and other users' history are root-only.
 *
 * Standalone build:
 *   gcc -Wall -Wextra -O2 -DLOG_COLLECTOR_STANDALONE log_collector.c -o log_collector
 */
#define _POSIX_C_SOURCE 200809L
#define _DEFAULT_SOURCE

#include <dirent.h>
#include <errno.h>
#include <limits.h>
#include <pwd.h>
#include <stdint.h>
#include <stdio.h>
#include <stdlib.h>
#include <string.h>
#include <sys/klog.h>
#include <sys/stat.h>
#include <sys/types.h>
#include <time.h>
#include <unistd.h>
#include <utmpx.h>

#include "log_collector.h"
#include "json_output.h"

#ifndef OUTPUT_PATH
#define OUTPUT_PATH "output.json"
#endif

#define MAX_ERRORS 16
#define TAIL_BYTES (1u << 20)          /* newest 1 MiB of each log */
#define HIST_BYTES (1u << 18)          /* newest 256 KiB of each history file */
#define UTMP_RECORDS 5000
#define MAX_EVENTS 600
#define PER_SOURCE 40
#define MAX_FILES 96
#define MAX_LOGINS 100
#define MAX_FAILS 256
#define MAX_SESSIONS 64
#define MAX_TAGS 96
#define MAX_HOMES 128
#define MAX_ITEMS 6
#define LINE_SIZE 384
#define PATH_SIZE 320
#define ERROR_CODE_SIZE 32
#define ERROR_TARGET_SIZE 256
#define ERROR_MSG_SIZE 256

/* ---------------------------------------------------- pattern tables */
/* A line matches when it contains ANY needle of any1 AND (any2 == NULL OR any needle of any2).
 * Needles are separated by '\n'. First matching pattern wins, so order is specificity. */
struct pattern {
    const char *tag;
    int weight;
    const char *any1;
    const char *any2;
};

static const struct pattern LOG_PATTERNS[] = {
    { "BREAKIN_ATTEMPT",     4, "POSSIBLE BREAK-IN", NULL },
    { "ROOT_REMOTE_LOGIN",   5, "Accepted password for root\nAccepted publickey for root\nAccepted keyboard-interactive/pam for root", NULL },
    { "SSH_LOGIN_OK",        1, "Accepted password for\nAccepted publickey for\nAccepted keyboard-interactive", NULL },
    { "SUDO_AUTH_FAILURE",   3, "incorrect password attempt\nauthentication failure", "sudo" },
    { "AUTH_FAILURE",        2, "Failed password\nauthentication failure\nFAILED LOGIN\nFailed publickey", NULL },
    { "SSH_INVALID_USER",    2, "Invalid user\ninvalid user", NULL },
    { "PRIV_GROUP_ADD",      6, "to group 'wheel'\nto group 'sudo'\nto group 'root'\nto group 'adm'\nto shadow group", "add '" },
    { "ACCOUNT_CREATED",     5, "new user: name=", NULL },
    { "GROUP_CREATED",       3, "new group: name=", NULL },
    { "ACCOUNT_REMOVED",     4, "delete user '\nremoved user\nuserdel[", NULL },
    { "PASSWORD_CHANGED",    3, "password changed for\nchauthtok", NULL },
    { "SU_TO_ROOT",          2, "session opened for user root", "pam_unix(su" },
    { "SUDO_COMMAND",        1, "COMMAND=", "sudo" },
    { "CRON_MODIFIED",       3, "REPLACE (\nBEGIN EDIT (\nDELETE (\nEND EDIT", "crontab\ncron\nCROND" },
    { "AUDIT_ANOMALY",       4, "type=ANOM_", NULL },
    { "AUDIT_ACCOUNT_CHANGE",5, "type=ADD_USER\ntype=DEL_USER\ntype=ADD_GROUP\ntype=DEL_GROUP\ntype=USER_MGMT\ntype=GRP_MGMT", NULL },
    { "AUDIT_CONFIG_CHANGE", 4, "type=CONFIG_CHANGE\ntype=MAC_POLICY_LOAD\ntype=MAC_STATUS\ntype=MAC_CONFIG_CHANGE", NULL },
    { "AUDIT_EXEC_FROM_TMP", 5, "type=EXECVE", "=\"/tmp/\n=\"/dev/shm/\n=\"/var/tmp/" },
    { "AUDIT_AUTH_FAILED",   2, "res=failed\nres=fail", "type=USER_AUTH\ntype=USER_LOGIN\ntype=USER_ACCT" },
    { "AUDIT_SECCOMP",       3, "type=SECCOMP", NULL },
    { "KERNEL_TAINT_MODULE", 4, "module verification failed\nout-of-tree module\ntaints kernel\nunsigned module", NULL },
    { "PROMISCUOUS_MODE",    3, "entered promiscuous mode\nleft promiscuous mode\nANOM_PROMISCUOUS", NULL },
    { "KERNEL_OOPS",         3, "Kernel panic\nBUG: \nOops:\nGeneral protection fault\nkernel BUG at", NULL },
    { "SELINUX_APPARMOR_DENIAL", 2, "avc:  denied\navc: denied\napparmor=\"DENIED\"", NULL },
    { "OOM_KILL",            2, "Out of memory: Killed process\noom-kill:", NULL },
    { "SEGFAULT",            2, "segfault at", NULL },
    { "CLOCK_STEP",          3, "System clock was stepped\nTime has been changed", NULL },
    { "SYN_FLOOD",           2, "possible SYN flooding", NULL },
    { "FAIL2BAN_BAN",        2, "] Ban ", NULL },
    { "SSH_PROBE",           1, "Did not receive identification string\nUnable to negotiate\nBad protocol version identification", NULL },
};
#define N_LOG_PATTERNS ((int)(sizeof(LOG_PATTERNS) / sizeof(LOG_PATTERNS[0])))

static const struct pattern HIST_PATTERNS[] = {
    { "HIST_ANTI_FORENSICS", 6, "history -c\nhistory -w /dev/null\nunset HISTFILE\nHISTFILE=/dev/null\nHISTSIZE=0\nshred \nrm -rf /var/log\ntruncate -s 0\nln -sf /dev/null\nln -s /dev/null", NULL },
    { "HIST_REVERSE_SHELL",  6, "/dev/tcp/\n/dev/udp/\nnc -e\nncat -e\nnc -c\nbash -i >&\nsh -i >&\nsocat exec\nsocat tcp\nsocat TCP\nmkfifo /tmp", NULL },
    { "HIST_PIPE_TO_SHELL",  5, "curl \nwget ", "| sh\n|sh\n| bash\n|bash\n| python\n| perl" },
    { "HIST_BASE64_DECODE",  4, "base64 -d\nbase64 --decode", NULL },
    { "HIST_SUID_CHANGE",    5, "chmod +s\nchmod u+s\nchmod g+s\nchmod 47\nchmod 67", NULL },
    { "HIST_LD_PRELOAD",     5, "LD_PRELOAD=\n/etc/ld.so.preload", NULL },
    { "HIST_ATTACK_TOOL",    4, "nmap \nmasscan\nhydra \nmedusa \nsqlmap\nnikto\nmsfconsole\nmsfvenom\nchisel\nproxychains\nlinpeas\nlinenum\npspy\nmimipenguin\nmimikatz", NULL },
    { "HIST_ACCOUNT_CHANGE", 4, "useradd \nadduser \nusermod \nchpasswd\nvisudo", NULL },
    { "HIST_SSH_KEY_ADD",    4, "authorized_keys", NULL },
    { "HIST_SHADOW_ACCESS",  4, "/etc/shadow", NULL },
    { "HIST_TMP_EXEC",       4, "/tmp/\n/dev/shm/\n/var/tmp/", "chmod +x\nchmod 7\nchmod 5\n./" },
    { "HIST_PRIVESC_ENUM",   3, "find / -perm\ngetcap -r\nsudo -l\nsudo -i\nsudo su", NULL },
    { "HIST_KERNEL_MODULE",  3, "insmod \nmodprobe \nrmmod ", NULL },
    { "HIST_PERSISTENCE",    3, "crontab -e\ncrontab -\n/etc/rc.local\nsystemctl enable\n/etc/cron", NULL },
    { "HIST_REMOTE_FETCH",   2, "curl \nwget \nscp \ntftp ", NULL },
};
#define N_HIST_PATTERNS ((int)(sizeof(HIST_PATTERNS) / sizeof(HIST_PATTERNS[0])))

struct log_source {
    const char *path;
    const char *category;
    int extract;               /* 1 = scan text for events, 0 = inventory only */
};

static const struct log_source SOURCES[] = {
    { "/var/log/auth.log",          "auth",    1 },
    { "/var/log/secure",            "auth",    1 },
    { "/var/log/sudo.log",          "auth",    1 },
    { "/var/log/fail2ban.log",      "auth",    1 },
    { "/var/log/messages",          "system",  1 },
    { "/var/log/syslog",            "system",  1 },
    { "/var/log/kern.log",          "kernel",  1 },
    { "/var/log/dmesg",             "kernel",  1 },
    { "/var/log/cron",              "cron",    1 },
    { "/var/log/cron.log",          "cron",    1 },
    { "/var/log/audit/audit.log",   "audit",   1 },
    { "/var/log/boot.log",          "system",  0 },
    { "/var/log/wtmp",              "login",   0 },
    { "/var/log/btmp",              "login",   0 },
    { "/var/log/lastlog",           "login",   0 },
    { "/var/log/apt/history.log",   "package", 0 },
    { "/var/log/dpkg.log",          "package", 0 },
    { "/var/log/dnf.log",           "package", 0 },
    { "/var/log/yum.log",           "package", 0 },
    { NULL, NULL, 0 }
};

static const char *const HISTORY_FILES[] = {
    ".bash_history", ".zsh_history", ".local/share/fish/fish_history", NULL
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

struct issue_item {
    const char *tag;
    int weight;
};

struct issue_set {
    struct issue_item items[MAX_ITEMS];
    size_t n;
    int score;
};

struct file_info {
    char path[PATH_SIZE];
    const char *category;
    const char *kind;          /* "log" | "history" */
    char owner[40];            /* user for history files */
    int is_symlink;
    char link_target[PATH_SIZE];
    long long size;
    unsigned int mode;
    int uid;
    time_t mtime;
    int read_attempted;
    size_t events;
    struct issue_set is;
};

struct event {
    char source[PATH_SIZE];
    const char *category;
    const char *tag;
    int weight;
    unsigned int seq;
    char line[LINE_SIZE];
};

struct tag_count {
    const char *tag;
    size_t count;
};

struct login {
    const char *type;
    char user[33];
    char line[33];
    char host[257];
    time_t when;
    struct issue_set is;
};

struct fail_agg {
    char user[33];
    char host[257];
    unsigned int count;
    time_t last;
    struct issue_set is;
};

struct session {
    char user[33];
    char line[33];
    char host[257];
    time_t since;
};

struct log_scan {
    struct file_info files[MAX_FILES];
    size_t file_count;
    struct event *events;
    size_t event_count;
    struct event local[PER_SOURCE];
    size_t local_count;
    unsigned int seq;
    size_t events_matched;
    size_t events_dropped;
    struct tag_count tags[MAX_TAGS];
    size_t tag_count;
    struct login logins[MAX_LOGINS];
    size_t login_count;
    size_t logins_seen;
    struct fail_agg fails[MAX_FAILS];
    size_t fail_count;
    size_t fails_total;
    struct session sessions[MAX_SESSIONS];
    size_t session_count;
    int journal_persistent;
    int journal_volatile;
    size_t journal_files;
    long long journal_bytes;
    int kernel_buffer_read;
    size_t bytes_read;
    size_t sources_read;
    time_t now;
    char started_at[32];
    struct error_list errors;
};

static char *tail_buf;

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

static void format_time(time_t t, char *buf, size_t size)
{
    struct tm utc;

    if (gmtime_r(&t, &utc) == NULL ||
        strftime(buf, size, "%Y-%m-%dT%H:%M:%SZ", &utc) == 0)
        copy_field(buf, size, NULL, "unknown");
}

static const char *severity(int score)
{
    if (score >= 6)
        return "high";
    if (score >= 3)
        return "medium";
    return "low";
}

static void add_issue(struct issue_set *is, const char *tag, int weight)
{
    size_t i;

    for (i = 0; i < is->n; ++i) {
        if (strcmp(is->items[i].tag, tag) == 0)
            return;
    }
    if (is->n < MAX_ITEMS) {
        is->items[is->n].tag = tag;
        is->items[is->n].weight = weight;
        ++is->n;
        is->score += weight;
    }
}

/* attacker-controlled bytes -> printable ASCII only */
static void sanitize_copy(char *dst, size_t dst_size, const char *src, size_t len)
{
    size_t i;
    size_t o = 0;

    for (i = 0; i < len && o + 1 < dst_size; ++i) {
        unsigned char c = (unsigned char)src[i];

        dst[o++] = (c >= 0x20 && c < 0x7f) ? (char)c : (c == '\t' ? ' ' : '?');
    }
    dst[o] = '\0';
}

static int has_any_list(const char *line, const char *list)
{
    const char *seg = list;

    while (*seg != '\0') {
        const char *nl = strchr(seg, '\n');
        size_t n = (nl != NULL) ? (size_t)(nl - seg) : strlen(seg);
        char needle[128];

        if (n > 0 && n < sizeof(needle)) {
            memcpy(needle, seg, n);
            needle[n] = '\0';
            if (strstr(line, needle) != NULL)
                return 1;
        }
        if (nl == NULL)
            break;
        seg = nl + 1;
    }
    return 0;
}

static int pattern_matches(const char *line, const struct pattern *p)
{
    return has_any_list(line, p->any1) &&
           (p->any2 == NULL || has_any_list(line, p->any2));
}

static void bump_tag(struct log_scan *scan, const char *tag)
{
    size_t i;

    for (i = 0; i < scan->tag_count; ++i) {
        if (strcmp(scan->tags[i].tag, tag) == 0) {
            ++scan->tags[i].count;
            return;
        }
    }
    if (scan->tag_count < MAX_TAGS) {
        scan->tags[scan->tag_count].tag = tag;
        scan->tags[scan->tag_count].count = 1;
        ++scan->tag_count;
    }
}

/* ------------------------------------------------------ event capture */
static void local_add(struct log_scan *scan, const char *source,
                      const char *category, const struct pattern *p,
                      const char *line, size_t len)
{
    struct event ev;
    size_t i;

    memset(&ev, 0, sizeof(ev));
    copy_field(ev.source, sizeof(ev.source), source, NULL);
    ev.category = category;
    ev.tag = p->tag;
    ev.weight = p->weight;
    ev.seq = ++scan->seq;
    sanitize_copy(ev.line, sizeof(ev.line), line, len);

    if (scan->local_count < PER_SOURCE) {
        scan->local[scan->local_count++] = ev;
        return;
    }
    /* full: evict the lowest-weight (oldest among equals) if the newcomer is at least as heavy */
    {
        size_t lowest = 0;

        for (i = 1; i < scan->local_count; ++i) {
            if (scan->local[i].weight < scan->local[lowest].weight)
                lowest = i;
        }
        if (ev.weight >= scan->local[lowest].weight)
            scan->local[lowest] = ev;
        ++scan->events_dropped;
    }
}

static void flush_local(struct log_scan *scan, struct file_info *fi)
{
    size_t i;

    if (fi != NULL)
        fi->events += scan->local_count;
    for (i = 0; i < scan->local_count; ++i) {
        if (scan->event_count >= MAX_EVENTS) {
            ++scan->events_dropped;
            continue;
        }
        scan->events[scan->event_count++] = scan->local[i];
    }
    scan->local_count = 0;
}

/* Scan a NUL-terminated text window line by line. */
static void scan_text(struct log_scan *scan, const char *source,
                      const char *category, char *buf, size_t len,
                      const struct pattern *patterns, int npat)
{
    char *line = buf;
    char *end = buf + len;

    while (line < end) {
        char *nl = memchr(line, '\n', (size_t)(end - line));
        size_t n = (nl != NULL) ? (size_t)(nl - line) : (size_t)(end - line);
        int k;

        if (nl != NULL)
            *nl = '\0';
        for (k = 0; k < npat; ++k) {
            if (pattern_matches(line, &patterns[k])) {
                bump_tag(scan, patterns[k].tag);
                ++scan->events_matched;
                local_add(scan, source, category, &patterns[k], line, n);
                break;
            }
        }
        line = (nl != NULL) ? nl + 1 : end;
    }
}

/* Read the newest `window` bytes of a regular file into tail_buf. */
static int read_tail(struct log_scan *scan, const char *path, size_t window,
                     char **start_out, size_t *len_out)
{
    FILE *f = fopen(path, "rb");
    struct stat st;
    off_t start;
    size_t got;
    size_t skip = 0;

    if (f == NULL) {
        add_error(&scan->errors, errno, path);
        return -1;
    }
    if (fstat(fileno(f), &st) != 0 || !S_ISREG(st.st_mode)) {
        fclose(f);
        return -1;
    }
    start = (st.st_size > (off_t)window) ? st.st_size - (off_t)window : 0;
    if (start > 0 && fseeko(f, start, SEEK_SET) != 0) {
        add_error(&scan->errors, errno, path);
        fclose(f);
        return -1;
    }
    got = fread(tail_buf, 1, window, f);
    fclose(f);
    tail_buf[got] = '\0';
    scan->bytes_read += got;
    ++scan->sources_read;

    if (start > 0) {                       /* drop the partial first line */
        char *nl = memchr(tail_buf, '\n', got);

        skip = (nl != NULL) ? (size_t)(nl - tail_buf) + 1 : got;
    }
    *start_out = tail_buf + skip;
    *len_out = got - skip;
    return 0;
}

/* --------------------------------------------- file inventory + tamper */
static struct file_info *inventory_file(struct log_scan *scan, const char *path,
                                        const char *category, const char *kind,
                                        const char *owner)
{
    struct file_info *fi;
    struct stat st;

    if (lstat(path, &st) != 0) {
        if (errno != ENOENT && errno != ENOTDIR)
            add_error(&scan->errors, errno, path);
        return NULL;
    }
    if (scan->file_count >= MAX_FILES)
        return NULL;

    fi = &scan->files[scan->file_count++];
    memset(fi, 0, sizeof(*fi));
    copy_field(fi->path, sizeof(fi->path), path, NULL);
    fi->category = category;
    fi->kind = kind;
    if (owner != NULL)
        copy_field(fi->owner, sizeof(fi->owner), owner, NULL);
    fi->mode = st.st_mode & 07777;
    fi->uid = (int)st.st_uid;
    fi->mtime = st.st_mtime;
    fi->size = (long long)st.st_size;

    if (S_ISLNK(st.st_mode)) {
        ssize_t n = readlink(path, fi->link_target, sizeof(fi->link_target) - 1);

        fi->is_symlink = 1;
        if (n >= 0) {
            fi->link_target[n] = '\0';
            if (strcmp(fi->link_target, "/dev/null") == 0)
                add_issue(&fi->is, strcmp(kind, "history") == 0 ? "HISTORY_NULLED" : "LOG_NULLED", 6);
        }
        if (stat(path, &st) == 0) {
            fi->size = (long long)st.st_size;
            fi->mtime = st.st_mtime;
        }
    } else {
        if (st.st_mtime > scan->now + 300)
            add_issue(&fi->is, "FUTURE_MTIME", 3);
        if (strcmp(kind, "log") == 0 && (st.st_mode & S_IWOTH))
            add_issue(&fi->is, "LOG_WORLD_WRITABLE", 3);
        if (S_ISREG(st.st_mode) && st.st_size == 0 && strcmp(kind, "log") == 0 &&
            strcmp(category, "package") != 0)
            add_issue(&fi->is, "LOG_EMPTY", 2);
    }
    return fi;
}

static void collect_log_files(struct log_scan *scan)
{
    size_t i;

    for (i = 0; SOURCES[i].path != NULL; ++i) {
        struct file_info *fi = inventory_file(scan, SOURCES[i].path,
                                              SOURCES[i].category, "log", NULL);
        char *text;
        size_t len;

        if (fi == NULL || !SOURCES[i].extract)
            continue;
        fi->read_attempted = 1;
        if (read_tail(scan, SOURCES[i].path, TAIL_BYTES, &text, &len) == 0) {
            scan_text(scan, SOURCES[i].path, SOURCES[i].category, text, len,
                      LOG_PATTERNS, N_LOG_PATTERNS);
            flush_local(scan, fi);
        }
    }
}

static void collect_kernel_buffer(struct log_scan *scan)
{
    int size = klogctl(10 /* SYSLOG_ACTION_SIZE_BUFFER */, NULL, 0);
    int got;
    size_t window;

    if (size <= 0) {
        add_error(&scan->errors, errno != 0 ? errno : EIO, "klogctl");
        return;
    }
    window = ((size_t)size < TAIL_BYTES) ? (size_t)size : TAIL_BYTES;
    got = klogctl(3 /* SYSLOG_ACTION_READ_ALL */, tail_buf, (int)window);
    if (got < 0) {
        add_error(&scan->errors, errno, "klogctl");
        return;
    }
    tail_buf[got] = '\0';
    scan->kernel_buffer_read = 1;
    scan->bytes_read += (size_t)got;
    scan_text(scan, "kernel:ring-buffer", "kernel", tail_buf, (size_t)got,
              LOG_PATTERNS, N_LOG_PATTERNS);
    flush_local(scan, NULL);
}

/* ---------------------------------------------------------- history */
static int login_capable(const char *shell)
{
    size_t n;

    if (shell == NULL || shell[0] == '\0')
        return 0;
    n = strlen(shell);
    return !((n >= 7 && strcmp(shell + n - 7, "/nologin") == 0) ||
             (n >= 6 && strcmp(shell + n - 6, "/false") == 0) ||
             (n >= 5 && strcmp(shell + n - 5, "/sync") == 0) ||
             (n >= 9 && strcmp(shell + n - 9, "/shutdown") == 0) ||
             (n >= 5 && strcmp(shell + n - 5, "/halt") == 0));
}

static void collect_history(struct log_scan *scan)
{
    static char homes[MAX_HOMES][PATH_SIZE];
    static char names[MAX_HOMES][40];
    size_t nhomes = 0;
    size_t i, k;
    struct passwd *pw;

    setpwent();
    while ((pw = getpwent()) != NULL && nhomes < MAX_HOMES) {
        size_t j;
        int seen = 0;

        if (pw->pw_dir == NULL || pw->pw_dir[0] != '/' ||
            strcmp(pw->pw_dir, "/") == 0 || !login_capable(pw->pw_shell))
            continue;
        for (j = 0; j < nhomes; ++j) {
            if (strcmp(homes[j], pw->pw_dir) == 0) {
                seen = 1;
                break;
            }
        }
        if (seen)
            continue;
        copy_field(homes[nhomes], sizeof(homes[0]), pw->pw_dir, NULL);
        copy_field(names[nhomes], sizeof(names[0]), pw->pw_name, NULL);
        ++nhomes;
    }
    endpwent();

    for (i = 0; i < nhomes; ++i) {
        for (k = 0; HISTORY_FILES[k] != NULL; ++k) {
            char path[PATH_SIZE];
            struct file_info *fi;
            char *text;
            size_t len;
            int n = snprintf(path, sizeof(path), "%s/%s", homes[i], HISTORY_FILES[k]);

            if (n < 0 || (size_t)n >= sizeof(path))
                continue;
            fi = inventory_file(scan, path, "history", "history", names[i]);
            if (fi == NULL)
                continue;
            if (!fi->is_symlink && fi->size == 0)
                add_issue(&fi->is, "HISTORY_EMPTY", 2);
            fi->read_attempted = 1;
            if (read_tail(scan, path, HIST_BYTES, &text, &len) == 0) {
                scan_text(scan, path, "history", text, len, HIST_PATTERNS, N_HIST_PATTERNS);
                flush_local(scan, fi);
            }
        }
    }
}

/* ------------------------------------------------------- login records */
static struct utmpx *read_utmp_tail(struct log_scan *scan, const char *path,
                                    size_t max_records, size_t *count)
{
    FILE *f = fopen(path, "rb");
    struct stat st;
    struct utmpx *recs;
    size_t total;
    size_t start;
    size_t got;

    *count = 0;
    if (f == NULL) {
        if (errno != ENOENT)
            add_error(&scan->errors, errno, path);
        return NULL;
    }
    if (fstat(fileno(f), &st) != 0 || !S_ISREG(st.st_mode) || st.st_size <= 0) {
        fclose(f);
        return NULL;
    }
    total = (size_t)st.st_size / sizeof(struct utmpx);
    start = (total > max_records) ? total - max_records : 0;
    if (start > 0 && fseeko(f, (off_t)(start * sizeof(struct utmpx)), SEEK_SET) != 0) {
        fclose(f);
        return NULL;
    }
    recs = calloc(total - start + 1, sizeof(*recs));
    if (recs == NULL) {
        fclose(f);
        add_error(&scan->errors, ENOMEM, path);
        return NULL;
    }
    got = fread(recs, sizeof(*recs), total - start, f);
    fclose(f);
    ++scan->sources_read;
    scan->bytes_read += got * sizeof(*recs);
    *count = got;
    return recs;
}

static void copy_utmp_str(char *dst, size_t dst_size, const char *src, size_t src_max)
{
    size_t n = strnlen(src, src_max);

    sanitize_copy(dst, dst_size, src, n);
}

static void collect_failed_logins(struct log_scan *scan)
{
    size_t n, i, k;
    struct utmpx *recs = read_utmp_tail(scan, "/var/log/btmp", UTMP_RECORDS, &n);

    for (i = 0; recs != NULL && i < n; ++i) {
        char user[33];
        char host[257];
        struct fail_agg *fa = NULL;

        if (recs[i].ut_type != USER_PROCESS && recs[i].ut_type != LOGIN_PROCESS)
            continue;
        copy_utmp_str(user, sizeof(user), recs[i].ut_user, sizeof(recs[i].ut_user));
        copy_utmp_str(host, sizeof(host), recs[i].ut_host, sizeof(recs[i].ut_host));
        ++scan->fails_total;

        for (k = 0; k < scan->fail_count; ++k) {
            if (strcmp(scan->fails[k].user, user) == 0 &&
                strcmp(scan->fails[k].host, host) == 0) {
                fa = &scan->fails[k];
                break;
            }
        }
        if (fa == NULL) {
            if (scan->fail_count >= MAX_FAILS)
                continue;
            fa = &scan->fails[scan->fail_count++];
            memset(fa, 0, sizeof(*fa));
            copy_field(fa->user, sizeof(fa->user), user, "?");
            copy_field(fa->host, sizeof(fa->host), host, "-");
        }
        ++fa->count;
        if (recs[i].ut_tv.tv_sec > fa->last)
            fa->last = (time_t)recs[i].ut_tv.tv_sec;
    }
    free(recs);

    for (k = 0; k < scan->fail_count; ++k) {
        struct fail_agg *fa = &scan->fails[k];

        if (fa->count >= 10)
            add_issue(&fa->is, "BRUTE_FORCE", 4);
        if (strcmp(fa->user, "root") == 0 && fa->count >= 3)
            add_issue(&fa->is, "ROOT_TARGETED", 3);
    }
}

static int host_is_remote(const char *host)
{
    return host[0] != '\0' && host[0] != ':' && strcmp(host, "localhost") != 0;
}

static void collect_logins(struct log_scan *scan)
{
    size_t n, i, k;
    struct login *ring = scan->logins;
    size_t total = 0;
    struct utmpx *recs = read_utmp_tail(scan, "/var/log/wtmp", UTMP_RECORDS, &n);
    struct login tmp[MAX_LOGINS];
    size_t first;
    size_t count;

    for (i = 0; recs != NULL && i < n; ++i) {
        struct login *lg = &ring[total % MAX_LOGINS];
        const char *type;

        switch (recs[i].ut_type) {
        case USER_PROCESS: type = "login"; break;
        case BOOT_TIME:    type = "boot"; break;
        case NEW_TIME:
        case OLD_TIME:     type = "time_change"; break;
        default:           continue;
        }
        memset(lg, 0, sizeof(*lg));
        lg->type = type;
        copy_utmp_str(lg->user, sizeof(lg->user), recs[i].ut_user, sizeof(recs[i].ut_user));
        copy_utmp_str(lg->line, sizeof(lg->line), recs[i].ut_line, sizeof(recs[i].ut_line));
        copy_utmp_str(lg->host, sizeof(lg->host), recs[i].ut_host, sizeof(recs[i].ut_host));
        lg->when = (time_t)recs[i].ut_tv.tv_sec;
        ++total;
    }
    free(recs);
    scan->logins_seen = total;

    /* un-rotate the ring into chronological order */
    count = (total > MAX_LOGINS) ? MAX_LOGINS : total;
    first = (total > MAX_LOGINS) ? total % MAX_LOGINS : 0;
    for (i = 0; i < count; ++i)
        tmp[i] = ring[(first + i) % MAX_LOGINS];
    memcpy(ring, tmp, count * sizeof(ring[0]));
    scan->login_count = count;

    for (i = 0; i < count; ++i) {
        struct login *lg = &ring[i];

        if (strcmp(lg->type, "time_change") == 0)
            add_issue(&lg->is, "CLOCK_CHANGE", 3);
        if (strcmp(lg->type, "login") != 0 || !host_is_remote(lg->host))
            continue;
        add_issue(&lg->is, "REMOTE_LOGIN", 1);
        if (strcmp(lg->user, "root") == 0)
            add_issue(&lg->is, "ROOT_REMOTE_LOGIN", 5);
        for (k = 0; k < scan->fail_count; ++k) {
            if (strcmp(scan->fails[k].host, lg->host) == 0 && scan->fails[k].count >= 5) {
                add_issue(&lg->is, "LOGIN_AFTER_FAILURES", 6);
                break;
            }
        }
    }
}

static void collect_sessions(struct log_scan *scan)
{
    static const char *const paths[] = { "/run/utmp", "/var/run/utmp", NULL };
    size_t i, n, p;

    for (p = 0; paths[p] != NULL; ++p) {
        struct utmpx *recs = read_utmp_tail(scan, paths[p], UTMP_RECORDS, &n);

        if (recs == NULL)
            continue;
        for (i = 0; i < n && scan->session_count < MAX_SESSIONS; ++i) {
            struct session *s;

            if (recs[i].ut_type != USER_PROCESS)
                continue;
            s = &scan->sessions[scan->session_count++];
            copy_utmp_str(s->user, sizeof(s->user), recs[i].ut_user, sizeof(recs[i].ut_user));
            copy_utmp_str(s->line, sizeof(s->line), recs[i].ut_line, sizeof(recs[i].ut_line));
            copy_utmp_str(s->host, sizeof(s->host), recs[i].ut_host, sizeof(recs[i].ut_host));
            s->since = (time_t)recs[i].ut_tv.tv_sec;
        }
        free(recs);
        return;
    }
}

/* ------------------------------------------------------------ journal */
static void count_journal_dir(struct log_scan *scan, const char *dir, int *flag)
{
    DIR *d = opendir(dir);
    struct dirent *de;

    if (d == NULL) {
        if (errno != ENOENT && errno != ENOTDIR)
            add_error(&scan->errors, errno, dir);
        return;
    }
    *flag = 1;
    while ((de = readdir(d)) != NULL) {
        char sub[PATH_SIZE];
        DIR *d2;
        struct dirent *de2;

        if (de->d_name[0] == '.')
            continue;
        snprintf(sub, sizeof(sub), "%s/%s", dir, de->d_name);
        d2 = opendir(sub);
        if (d2 == NULL)
            continue;
        while ((de2 = readdir(d2)) != NULL) {
            size_t n = strlen(de2->d_name);
            char path[PATH_SIZE + 256];
            struct stat st;

            if (n < 9 || strcmp(de2->d_name + n - 8, ".journal") != 0)
                if (n < 10 || strcmp(de2->d_name + n - 9, ".journal~") != 0)
                    continue;
            snprintf(path, sizeof(path), "%s/%s", sub, de2->d_name);
            if (stat(path, &st) == 0) {
                ++scan->journal_files;
                scan->journal_bytes += (long long)st.st_size;
            }
        }
        closedir(d2);
    }
    closedir(d);
}

/* ------------------------------------------------------ orchestration */
static int compare_events(const void *a, const void *b)
{
    const struct event *x = a;
    const struct event *y = b;
    int c;

    if (x->weight != y->weight)
        return y->weight - x->weight;
    c = strcmp(x->source, y->source);
    if (c != 0)
        return c;
    return (x->seq < y->seq) ? -1 : (x->seq > y->seq);
}

static int compare_fails(const void *a, const void *b)
{
    const struct fail_agg *x = a;
    const struct fail_agg *y = b;

    if (x->count != y->count)
        return y->count > x->count ? 1 : -1;
    return strcmp(x->user, y->user);
}

static int collect_log_collector(struct log_scan *scan)
{
    memset(scan, 0, sizeof(*scan));
    scan->now = time(NULL);
    format_time(scan->now, scan->started_at, sizeof(scan->started_at));

    scan->events = calloc(MAX_EVENTS, sizeof(*scan->events));
    tail_buf = malloc((size_t)TAIL_BYTES + 1);
    if (scan->events == NULL || tail_buf == NULL) {
        add_error(&scan->errors, ENOMEM, "log_collector");
        free(scan->events);
        free(tail_buf);
        scan->events = NULL;
        tail_buf = NULL;
        return -1;
    }

    collect_log_files(scan);
    collect_kernel_buffer(scan);
    collect_history(scan);
    collect_failed_logins(scan);      /* before collect_logins: it correlates against it */
    collect_logins(scan);
    collect_sessions(scan);
    count_journal_dir(scan, "/var/log/journal", &scan->journal_persistent);
    count_journal_dir(scan, "/run/log/journal", &scan->journal_volatile);

    if (scan->event_count > 1)
        qsort(scan->events, scan->event_count, sizeof(scan->events[0]), compare_events);
    if (scan->fail_count > 1)
        qsort(scan->fails, scan->fail_count, sizeof(scan->fails[0]), compare_fails);
    free(tail_buf);
    tail_buf = NULL;
    return 0;
}

static void free_log_collector(struct log_scan *scan)
{
    free(scan->events);
    scan->events = NULL;
    scan->event_count = 0;
}

static void count_risk(const struct log_scan *scan, size_t *high, size_t *med,
                       size_t *low)
{
    size_t i;

    *high = *med = *low = 0;
#define TALLY(s) do { int sc_ = (s); if (sc_ <= 0) break; \
    if (sc_ >= 6) ++*high; else if (sc_ >= 3) ++*med; else ++*low; } while (0)
    for (i = 0; i < scan->file_count; ++i)
        TALLY(scan->files[i].is.score);
    for (i = 0; i < scan->event_count; ++i)
        TALLY(scan->events[i].weight);
    for (i = 0; i < scan->login_count; ++i)
        TALLY(scan->logins[i].is.score);
    for (i = 0; i < scan->fail_count; ++i)
        TALLY(scan->fails[i].is.score);
#undef TALLY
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

static void write_errors(FILE *f, const struct log_scan *scan)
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

static void write_issue_set(FILE *f, const struct issue_set *is)
{
    size_t i;

    fprintf(f, "\"score\": %d, \"severity\": \"%s\", \"issues\": [", is->score,
            severity(is->score));
    for (i = 0; i < is->n; ++i)
        fprintf(f, "%s{ \"tag\": \"%s\", \"weight\": %d }", i ? ", " : "",
                is->items[i].tag, is->items[i].weight);
    fputs("]", f);
}

static void write_files(FILE *f, const struct log_scan *scan)
{
    size_t i;

    if (scan->file_count == 0) {
        fputs("        \"files\": [],\n", f);
        return;
    }
    fputs("        \"files\": [\n", f);
    for (i = 0; i < scan->file_count; ++i) {
        const struct file_info *fi = &scan->files[i];
        char mt[32];

        format_time(fi->mtime, mt, sizeof(mt));
        fputs("          { \"id\": ", f);
        {
            char id[PATH_SIZE + 8];

            snprintf(id, sizeof(id), "log:%s", fi->path);
            json_write_string(f, id);
        }
        fprintf(f, ", \"kind\": \"%s\", \"category\": \"%s\",\n", fi->kind, fi->category);
        fputs("            \"path\": ", f);
        json_write_string(f, fi->path);
        fputs(", \"owner\": ", f);
        if (fi->owner[0] != '\0')
            json_write_string(f, fi->owner);
        else
            fputs("null", f);
        fprintf(f, ", \"symlink\": %s, \"link_target\": ", fi->is_symlink ? "true" : "false");
        if (fi->is_symlink)
            json_write_string(f, fi->link_target);
        else
            fputs("null", f);
        fprintf(f, ",\n            \"size\": %lld, \"mode\": \"%04o\", \"owner_uid\": %d, \"mtime\": \"%s\",\n",
                fi->size, fi->mode, fi->uid, mt);
        fprintf(f, "            \"events_captured\": %zu, ", fi->events);
        write_issue_set(f, &fi->is);
        fputs(" }", f);
        fputs(i + 1 < scan->file_count ? ",\n" : "\n", f);
    }
    fputs("        ],\n", f);
}

static void write_events(FILE *f, const struct log_scan *scan)
{
    size_t i;

    if (scan->event_count == 0) {
        fputs("        \"events\": [],\n", f);
        return;
    }
    fputs("        \"events\": [\n", f);
    for (i = 0; i < scan->event_count; ++i) {
        const struct event *ev = &scan->events[i];

        fprintf(f, "          { \"id\": \"logevt:%zu\", \"category\": \"%s\", \"tag\": \"%s\", "
                   "\"weight\": %d, \"severity\": \"%s\",\n            \"source\": ",
                i + 1, ev->category, ev->tag, ev->weight, severity(ev->weight));
        json_write_string(f, ev->source);
        fputs(",\n            \"line\": ", f);
        json_write_string(f, ev->line);
        fputs(" }", f);
        fputs(i + 1 < scan->event_count ? ",\n" : "\n", f);
    }
    fputs("        ],\n", f);
}

static void write_tag_counts(FILE *f, const struct log_scan *scan)
{
    size_t i;

    fputs("        \"tag_counts\": {", f);
    for (i = 0; i < scan->tag_count; ++i)
        fprintf(f, "%s \"%s\": %zu", i ? "," : "", scan->tags[i].tag, scan->tags[i].count);
    fputs(" },\n", f);
}

static void write_logins(FILE *f, const struct log_scan *scan)
{
    size_t i;

    if (scan->login_count == 0) {
        fputs("        \"logins\": [],\n", f);
        return;
    }
    fputs("        \"logins\": [\n", f);
    for (i = 0; i < scan->login_count; ++i) {
        const struct login *lg = &scan->logins[i];
        char ts[32];

        format_time(lg->when, ts, sizeof(ts));
        fprintf(f, "          { \"id\": \"login:%zu\", \"type\": \"%s\", \"time\": \"%s\", \"user\": ",
                i + 1, lg->type, ts);
        json_write_string(f, lg->user);
        fputs(", \"line\": ", f);
        json_write_string(f, lg->line);
        fputs(", \"host\": ", f);
        json_write_string(f, lg->host);
        fputs(",\n            ", f);
        write_issue_set(f, &lg->is);
        fputs(" }", f);
        fputs(i + 1 < scan->login_count ? ",\n" : "\n", f);
    }
    fputs("        ],\n", f);
}

static void write_failed(FILE *f, const struct log_scan *scan)
{
    size_t i;
    size_t top = scan->fail_count < 25 ? scan->fail_count : 25;

    fprintf(f, "        \"failed_logins\": { \"total\": %zu, \"unique_user_host\": %zu, \"top\": [",
            scan->fails_total, scan->fail_count);
    for (i = 0; i < top; ++i) {
        const struct fail_agg *fa = &scan->fails[i];
        char ts[32];

        format_time(fa->last, ts, sizeof(ts));
        fputs(i ? ",\n            { \"user\": " : "\n            { \"user\": ", f);
        json_write_string(f, fa->user);
        fputs(", \"host\": ", f);
        json_write_string(f, fa->host);
        fprintf(f, ", \"count\": %u, \"last_seen\": \"%s\", ", fa->count, ts);
        write_issue_set(f, &fa->is);
        fputs(" }", f);
    }
    fputs(top ? "\n        ] },\n" : "] },\n", f);
}

static void write_sessions(FILE *f, const struct log_scan *scan)
{
    size_t i;

    fputs("        \"sessions\": [", f);
    for (i = 0; i < scan->session_count; ++i) {
        const struct session *s = &scan->sessions[i];
        char ts[32];

        format_time(s->since, ts, sizeof(ts));
        fputs(i ? ",\n          { \"user\": " : "\n          { \"user\": ", f);
        json_write_string(f, s->user);
        fputs(", \"line\": ", f);
        json_write_string(f, s->line);
        fputs(", \"host\": ", f);
        json_write_string(f, s->host);
        fprintf(f, ", \"since\": \"%s\" }", ts);
    }
    fputs(scan->session_count ? "\n        ],\n" : "],\n", f);
}

static void write_data(FILE *f, const struct log_scan *scan)
{
    size_t high, med, low;

    count_risk(scan, &high, &med, &low);

    fputs("      \"data\": {\n", f);
    fputs("        \"stats\": {\n", f);
    fprintf(f, "          \"sources_read\": %zu,\n", scan->sources_read);
    fprintf(f, "          \"bytes_read\": %zu,\n", scan->bytes_read);
    fprintf(f, "          \"files_inventoried\": %zu,\n", scan->file_count);
    fprintf(f, "          \"events_matched\": %zu,\n", scan->events_matched);
    fprintf(f, "          \"events_stored\": %zu,\n", scan->event_count);
    fprintf(f, "          \"events_dropped\": %zu,\n", scan->events_dropped);
    fprintf(f, "          \"wtmp_records_of_interest\": %zu,\n", scan->logins_seen);
    fprintf(f, "          \"kernel_ring_buffer_read\": %s\n",
            scan->kernel_buffer_read ? "true" : "false");
    fputs("        },\n", f);
    fprintf(f, "        \"risk_summary\": { \"high\": %zu, \"medium\": %zu, \"low\": %zu },\n",
            high, med, low);
    fprintf(f, "        \"journal\": { \"persistent\": %s, \"volatile\": %s, \"files\": %zu, "
               "\"bytes\": %lld, \"parsed\": false,\n"
               "                     \"note\": \"binary journald files are inventoried, not parsed; "
               "use journalctl on the host for them\" },\n",
            scan->journal_persistent ? "true" : "false",
            scan->journal_volatile ? "true" : "false",
            scan->journal_files, scan->journal_bytes);
    write_files(f, scan);
    write_tag_counts(f, scan);
    write_events(f, scan);
    write_logins(f, scan);
    write_failed(f, scan);
    write_sessions(f, scan);
    fputs("        \"collection_window\": { \"text_log_bytes\": ", f);
    fprintf(f, "%u, \"history_bytes\": %u, \"utmp_records\": %u }\n",
            (unsigned int)TAIL_BYTES, (unsigned int)HIST_BYTES, (unsigned int)UTMP_RECORDS);
    fputs("      }\n", f);
}

static void write_block(FILE *f, const struct log_scan *scan)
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

static char *render_block(const struct log_scan *scan)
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

static int emit_json(const struct log_scan *scan, const char *path)
{
    char *block = render_block(scan);
    int rc;

    if (block == NULL) {
        fprintf(stderr, "[-] Failed to render log_collector JSON block\n");
        return -1;
    }
    rc = jo_merge_module(path, "log_collector", block);
    if (rc != 0)
        fprintf(stderr, "[-] Failed to write %s: %s\n", path, strerror(errno));
    free(block);
    return rc;
}

/* ----------------------------------------------------------- entry points */
int run_log_collector_json(const char *path)
{
    struct log_scan *scan = malloc(sizeof(*scan));
    int rc = -1;

    if (scan == NULL)
        return -1;
    if (path == NULL || path[0] == '\0')
        path = OUTPUT_PATH;
    if (collect_log_collector(scan) == 0)
        rc = emit_json(scan, path);
    free_log_collector(scan);
    free(scan);
    return rc;
}


/*
int main(void)
{
    run_log_collector();
    return 0;
}
*/
