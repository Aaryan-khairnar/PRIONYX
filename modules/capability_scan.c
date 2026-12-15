/*
 * capability_scan.c - Linux capability abuse triage for PRIONYX
 *
 * Two views, no libcap and no getcap/capsh:
 *
 *  1. FILE capabilities. Walks the usual roots, reads the "security.capability"
 *     xattr of every executable regular file with getxattr(2), decodes the
 *     vfs_cap_data blob (v1/v2/v3) and scores what it grants. A binary that
 *     carries CAP_SETUID, CAP_SYS_ADMIN, CAP_DAC_READ_SEARCH, ... is a
 *     delegated privilege that can usually be turned into root; interpreters
 *     and GTFOBins-style tools with capabilities are scored as near-certain
 *     privilege escalation.
 *
 *  2. PROCESS capabilities. Reads CapInh/CapPrm/CapEff/CapBnd/CapAmb from
 *     /proc/<pid>/status and flags unprivileged processes holding effective
 *     capabilities, ambient capabilities (inherited across execve), and
 *     capability-holding processes running from /tmp, memfd or deleted files.
 *     Ordinary root daemons with a full set are counted but not flagged.
 *
 * Every flagged item carries "notes": a one-line explanation of how the
 * capability is typically abused, so an analyst can triage without a lookup.
 *
 * Ids match other modules: "file:<path>" (file_perm_enum) and
 * "proc:<pid>:<start_ticks>" (process_scan).
 *
 * Output: terminal summary + "capability_scan" block merged into output.json.
 *
 * Standalone build:
 *   gcc -Wall -Wextra -O2 -DCAPABILITY_SCAN_STANDALONE capability_scan.c -o capability_scan
 */
#define _POSIX_C_SOURCE 200809L
#define _DEFAULT_SOURCE

#include <ctype.h>
#include <dirent.h>
#include <errno.h>
#include <limits.h>
#include <stdint.h>
#include <stdio.h>
#include <stdlib.h>
#include <string.h>
#include <sys/stat.h>
#include <sys/types.h>
#include <sys/xattr.h>
#include <time.h>
#include <unistd.h>

#include "capability_scan.h"
#include "json_output.h"

#ifndef OUTPUT_PATH
#define OUTPUT_PATH "output.json"
#endif

#define MAX_ERRORS 16
#define MAX_DEPTH 64
#define MAX_ISSUES 24
#define MAX_PROCS 4096
#define PATH_SIZE 512
#define NAME_SIZE 64
#define ID_SIZE 640
#define ERROR_CODE_SIZE 32
#define ERROR_TARGET_SIZE 256
#define ERROR_MSG_SIZE 256

#define VFS_CAP_REVISION_MASK  0xFF000000u
#define VFS_CAP_REVISION_1     0x01000000u
#define VFS_CAP_REVISION_2     0x02000000u
#define VFS_CAP_REVISION_3     0x03000000u
#define VFS_CAP_FLAGS_EFFECTIVE 0x000001u

#define XATTR_CAP_NAME "security.capability"

/* ------------------------------------------------------ capability table */
struct cap_info {
    const char *name;
    int weight;            /* how bad is holding it unexpectedly */
    const char *abuse;     /* one-line abuse note */
};

/* index == capability number (linux/capability.h) */
static const struct cap_info CAPS[] = {
    /*  0 */ { "CAP_CHOWN", 4, "chown any file: take over /etc/shadow, sudoers or service binaries" },
    /*  1 */ { "CAP_DAC_OVERRIDE", 5, "bypasses file read/write/execute checks: edit /etc/passwd, sudoers, root's authorized_keys" },
    /*  2 */ { "CAP_DAC_READ_SEARCH", 5, "read any file (shadow, SSH keys); open_by_handle_at() container escape" },
    /*  3 */ { "CAP_FOWNER", 4, "bypasses owner checks: chmod/utime any file, set SUID on own payload" },
    /*  4 */ { "CAP_FSETID", 1, "keeps setuid/setgid bits when modifying files" },
    /*  5 */ { "CAP_KILL", 2, "signal any process: stop auditd, EDR or log shippers" },
    /*  6 */ { "CAP_SETGID", 5, "become any group (shadow, disk, wheel)" },
    /*  7 */ { "CAP_SETUID", 6, "setuid(0): trivial root, e.g. python -c 'import os;os.setuid(0);os.system(\"/bin/sh\")'" },
    /*  8 */ { "CAP_SETPCAP", 3, "alter capability sets of itself/others, can lift bounding-set limits" },
    /*  9 */ { "CAP_LINUX_IMMUTABLE", 3, "set/clear immutable and append-only flags: protect a backdoor or unlock logs for tampering" },
    /* 10 */ { "CAP_NET_BIND_SERVICE", 1, "bind ports below 1024 (baseline for web/DNS daemons)" },
    /* 11 */ { "CAP_NET_BROADCAST", 1, "multicast/broadcast" },
    /* 12 */ { "CAP_NET_ADMIN", 4, "reconfigure interfaces, firewall and routing; promiscuous mode; traffic redirection" },
    /* 13 */ { "CAP_NET_RAW", 3, "raw/packet sockets: sniffing, spoofing, ICMP tunnels" },
    /* 14 */ { "CAP_IPC_LOCK", 1, "lock memory (baseline for keyrings/databases)" },
    /* 15 */ { "CAP_IPC_OWNER", 2, "bypass SysV IPC permission checks" },
    /* 16 */ { "CAP_SYS_MODULE", 6, "load kernel modules: kernel-level code execution and rootkits" },
    /* 17 */ { "CAP_SYS_RAWIO", 5, "raw I/O: /dev/mem, /dev/kmem, ioperm/iopl" },
    /* 18 */ { "CAP_SYS_CHROOT", 2, "chroot(); classic helper for jail escapes" },
    /* 19 */ { "CAP_SYS_PTRACE", 5, "attach to / inject into other processes and read their memory (credential theft)" },
    /* 20 */ { "CAP_SYS_PACCT", 1, "process accounting" },
    /* 21 */ { "CAP_SYS_ADMIN", 6, "catch-all, effectively root: mount, namespaces, many ioctls, container escapes" },
    /* 22 */ { "CAP_SYS_BOOT", 2, "reboot / kexec_load" },
    /* 23 */ { "CAP_SYS_NICE", 1, "scheduling priority" },
    /* 24 */ { "CAP_SYS_RESOURCE", 2, "override resource limits and quotas" },
    /* 25 */ { "CAP_SYS_TIME", 2, "change the system clock: skews log timelines" },
    /* 26 */ { "CAP_SYS_TTY_CONFIG", 1, "VT configuration" },
    /* 27 */ { "CAP_MKNOD", 3, "create device nodes: raw access to disks" },
    /* 28 */ { "CAP_LEASE", 1, "file leases" },
    /* 29 */ { "CAP_AUDIT_WRITE", 1, "write audit records" },
    /* 30 */ { "CAP_AUDIT_CONTROL", 4, "reconfigure or disable the audit subsystem" },
    /* 31 */ { "CAP_SETFCAP", 5, "set file capabilities: grant privileges to any payload binary" },
    /* 32 */ { "CAP_MAC_OVERRIDE", 4, "override mandatory access control" },
    /* 33 */ { "CAP_MAC_ADMIN", 4, "change SELinux/AppArmor/Smack policy" },
    /* 34 */ { "CAP_SYSLOG", 2, "read the kernel log (kASLR leaks)" },
    /* 35 */ { "CAP_WAKE_ALARM", 1, "wake alarms" },
    /* 36 */ { "CAP_BLOCK_SUSPEND", 1, "block system suspend" },
    /* 37 */ { "CAP_AUDIT_READ", 2, "read the audit log" },
    /* 38 */ { "CAP_PERFMON", 3, "perf and eBPF tracing: side channels, process snooping" },
    /* 39 */ { "CAP_BPF", 4, "load eBPF programs" },
    /* 40 */ { "CAP_CHECKPOINT_RESTORE", 3, "checkpoint/restore; read /proc/<pid>/map_files" },
};
#define KNOWN_CAPS ((int)(sizeof(CAPS) / sizeof(CAPS[0])))
#define DANGEROUS_WEIGHT 3

/* capabilities that are normal for specific well-known binaries */
static const struct { const char *base; int bit; } EXPECTED[] = {
    { "ping", 13 }, { "ping6", 13 }, { "arping", 13 }, { "clockdiff", 13 },
    { "mtr-packet", 13 }, { "traceroute", 13 }, { "dumpcap", 13 }, { "dumpcap", 12 },
    { "newuidmap", 7 }, { "newgidmap", 6 }, { "gnome-keyring-daemon", 14 },
    { "gst-ptp-helper", 10 }, { "gst-ptp-helper", 23 }, { "gst-ptp-helper", 12 },
    { NULL, 0 }
};

/* interpreters / GTFOBins-style tools: any capability on these is a direct escalation */
static const char *const INTERPRETERS[] = {
    "python", "perl", "ruby", "php", "node", "nodejs", "bash", "sh", "dash",
    "zsh", "ksh", "tclsh", "lua", "vim", "vi", "view", "less", "more", "awk",
    "gawk", "mawk", "find", "env", "gdb", "strace", "ltrace", "tar", "zip",
    "openssl", "busybox", "expect", "rsync", "cp", "mv", "dd", "tee", NULL
};

/* ------------------------------------------------------------- types */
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
    char tag[48];
    int weight;
};

struct finding {
    struct issue_item issues[MAX_ISSUES];
    size_t n_issues;
    const char *notes[MAX_ISSUES];
    size_t n_notes;
    int score;
};

struct file_entry {
    char *path;
    int uid;
    int gid;
    unsigned int mode;
    long long size;
    uint64_t perm;
    uint64_t inh;
    int effective;
    unsigned int revision;
    int has_rootid;
    uint32_t rootid;
    struct finding fd;
};

struct proc_entry {
    char id[ID_SIZE];
    int pid;
    int ppid;
    int uid;
    int euid;
    char name[NAME_SIZE];
    char exe[PATH_SIZE];
    unsigned long start_ticks;
    uint64_t inh, prm, eff, bnd, amb;
    int nnp;
    int seccomp;
    struct finding fd;
};

struct cap_scan {
    struct file_entry *files;
    size_t file_count;
    size_t file_cap;
    struct proc_entry *procs;
    size_t proc_count;
    size_t proc_cap;
    struct proc_entry self;
    int cap_last;
    uint64_t full;
    size_t files_probed;
    size_t dirs;
    size_t mounts_skipped;
    size_t trees_skipped;
    size_t procs_seen;
    size_t root_procs;
    size_t unreadable;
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
    case ELOOP:  return "ELOOP";
    case ENOTDIR: return "ENOTDIR";
    case ENAMETOOLONG: return "ENAMETOOLONG";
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

static int in_user_area(const char *path)
{
    return in_temp_dir(path) || path_under(path, "/home") || path_under(path, "/root");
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

static const char *severity(int score)
{
    if (score >= 6)
        return "high";
    if (score >= 3)
        return "medium";
    return "low";
}

static const char *cap_name(int bit, char *buf, size_t size)
{
    if (bit >= 0 && bit < KNOWN_CAPS)
        return CAPS[bit].name;
    snprintf(buf, size, "CAP_%d", bit);
    return buf;
}

static void add_item(struct finding *fd, const char *tag, int weight,
                     const char *note)
{
    size_t i;

    for (i = 0; i < fd->n_issues; ++i) {
        if (strcmp(fd->issues[i].tag, tag) == 0)
            return;
    }
    if (fd->n_issues < MAX_ISSUES) {
        copy_field(fd->issues[fd->n_issues].tag, sizeof(fd->issues[0].tag), tag, NULL);
        fd->issues[fd->n_issues].weight = weight;
        ++fd->n_issues;
        fd->score += weight;
    }
    if (note != NULL && fd->n_notes < MAX_ISSUES)
        fd->notes[fd->n_notes++] = note;
}

static uint32_t le32(const unsigned char *p)
{
    return (uint32_t)p[0] | ((uint32_t)p[1] << 8) |
           ((uint32_t)p[2] << 16) | ((uint32_t)p[3] << 24);
}

/* basename with trailing version digits stripped: "python3.12" -> "python" */
static void stem_name(const char *path, char *out, size_t size)
{
    const char *slash = strrchr(path, '/');
    size_t n;

    copy_field(out, size, slash != NULL ? slash + 1 : path, "");
    n = strlen(out);
    while (n > 1 && (isdigit((unsigned char)out[n - 1]) || out[n - 1] == '.'))
        out[--n] = '\0';
}

static int is_expected(const char *base, int bit)
{
    size_t i;

    for (i = 0; EXPECTED[i].base != NULL; ++i) {
        if (EXPECTED[i].bit == bit && strcmp(EXPECTED[i].base, base) == 0)
            return 1;
    }
    return 0;
}

/* ------------------------------------------------ file capability scoring */
static void score_file(struct file_entry *fe, uint64_t full)
{
    char stem[NAME_SIZE];
    char buf[24];
    const char *slash = strrchr(fe->path, '/');
    const char *base = slash != NULL ? slash + 1 : fe->path;
    uint64_t all = fe->perm | fe->inh;
    int bit;

    stem_name(fe->path, stem, sizeof(stem));

    if (full != 0 && (fe->perm & full) == full) {
        add_item(&fe->fd, "ALL_CAPABILITIES", 8,
                 "holds every capability: equivalent to a root-owned binary that anyone can run");
    } else {
        for (bit = 0; bit < 64; ++bit) {
            const char *name;
            char tag[48];
            int weight;
            int inh_only;

            if (!(all & (1ULL << bit)))
                continue;
            name = cap_name(bit, buf, sizeof(buf));
            weight = (bit < KNOWN_CAPS) ? CAPS[bit].weight : 2;
            inh_only = !(fe->perm & (1ULL << bit));
            if (inh_only) {
                weight = weight > 1 ? weight / 2 : 1;
                snprintf(tag, sizeof(tag), "%s:INHERITABLE", name);
            } else {
                copy_field(tag, sizeof(tag), name, NULL);
            }
            if (is_expected(base, bit))
                add_item(&fe->fd, tag, 1, NULL);        /* normal for this binary */
            else
                add_item(&fe->fd, tag, weight,
                         (bit < KNOWN_CAPS && weight >= DANGEROUS_WEIGHT) ? CAPS[bit].abuse : NULL);
        }
    }

    if (in_list(INTERPRETERS, stem))
        add_item(&fe->fd, "INTERPRETER_WITH_CAPS", 6,
                 "interpreter / GTFOBins-style tool with capabilities: usually a one-liner to root");
    if (in_user_area(fe->path))
        add_item(&fe->fd, "CAPS_IN_USER_AREA", 5,
                 "file capabilities on a binary under /tmp, /dev/shm, /home or /root: nothing legitimate lives here");
    if (fe->mode & (S_IWOTH | S_IWGRP))
        add_item(&fe->fd, "CAPS_ON_WRITABLE_FILE", 6,
                 "group/world-writable file with capabilities: replace the contents, inherit the privilege");
    if (fe->uid != 0)
        add_item(&fe->fd, "CAPS_NONROOT_OWNER", 3,
                 "owner is not root: the owner can swap or re-link the binary");
    if (fe->has_rootid && fe->rootid != 0)
        add_item(&fe->fd, "NAMESPACED_CAPS", 1, NULL);
}

static int parse_filecap(const unsigned char *buf, ssize_t len, struct file_entry *fe)
{
    uint32_t magic;
    uint32_t rev;

    if (len < 12)
        return -1;
    magic = le32(buf);
    rev = magic & VFS_CAP_REVISION_MASK;
    fe->effective = (magic & VFS_CAP_FLAGS_EFFECTIVE) != 0;
    fe->revision = rev >> 24;

    if (rev == VFS_CAP_REVISION_1) {
        fe->perm = le32(buf + 4);
        fe->inh = le32(buf + 8);
        return 0;
    }
    if ((rev == VFS_CAP_REVISION_2 && len >= 20) ||
        (rev == VFS_CAP_REVISION_3 && len >= 24)) {
        fe->perm = (uint64_t)le32(buf + 4) | ((uint64_t)le32(buf + 12) << 32);
        fe->inh = (uint64_t)le32(buf + 8) | ((uint64_t)le32(buf + 16) << 32);
        if (rev == VFS_CAP_REVISION_3) {
            fe->has_rootid = 1;
            fe->rootid = le32(buf + 20);
        }
        return 0;
    }
    return -1;
}

/* --------------------------------------------------------- file walker */
static const char *const DEFAULT_ROOTS[] = {
    "/bin", "/sbin", "/usr", "/lib", "/lib64", "/etc", "/var", "/opt", "/srv",
    "/home", "/root", "/tmp", "/dev/shm", NULL
};

/* container/image stores hold millions of files and are not host persistence */
static int is_bulk_tree(const char *path, const char *name)
{
    return strcmp(name, "overlay2") == 0 ||
           strstr(path, "/containers/storage") != NULL ||
           path_under(path, "/var/lib/docker") ||
           path_under(path, "/var/lib/containers") ||
           path_under(path, "/var/lib/flatpak");
}

static int store_file(struct cap_scan *scan, const struct file_entry *fe)
{
    if (scan->file_count == scan->file_cap) {
        size_t newcap = scan->file_cap ? scan->file_cap * 2 : 64;
        struct file_entry *tmp = realloc(scan->files, newcap * sizeof(*tmp));

        if (tmp == NULL)
            return -1;
        scan->files = tmp;
        scan->file_cap = newcap;
    }
    scan->files[scan->file_count++] = *fe;
    return 0;
}

static void visit_directory(struct cap_scan *scan, const char *dirpath,
                            int depth, dev_t root_dev)
{
    DIR *dp;
    struct dirent *entry;

    if (depth > MAX_DEPTH) {
        add_error(&scan->errors, ERANGE, dirpath);
        return;
    }
    dp = opendir(dirpath);
    if (dp == NULL) {
        add_error(&scan->errors, errno, dirpath);
        return;
    }
    ++scan->dirs;

    while ((entry = readdir(dp)) != NULL) {
        char path[PATH_MAX];
        struct stat st;
        int n;

        if (strcmp(entry->d_name, ".") == 0 || strcmp(entry->d_name, "..") == 0)
            continue;
        n = snprintf(path, sizeof(path), "%s/%s", dirpath, entry->d_name);
        if (n < 0 || (size_t)n >= sizeof(path)) {
            add_error(&scan->errors, ENAMETOOLONG, dirpath);
            continue;
        }
        if (lstat(path, &st) != 0) {
            add_error(&scan->errors, errno, path);
            continue;
        }
        if (S_ISLNK(st.st_mode))
            continue;
        if (S_ISDIR(st.st_mode)) {
            if (st.st_dev != root_dev) {
                ++scan->mounts_skipped;
                continue;
            }
            if (is_bulk_tree(path, entry->d_name)) {
                ++scan->trees_skipped;
                continue;
            }
            visit_directory(scan, path, depth + 1, root_dev);
            continue;
        }
        if (!S_ISREG(st.st_mode) ||
            (st.st_mode & (S_IXUSR | S_IXGRP | S_IXOTH)) == 0)
            continue;               /* capabilities only matter on executables */

        {
            unsigned char xbuf[64];
            ssize_t got;
            struct file_entry fe;

            ++scan->files_probed;
            got = getxattr(path, XATTR_CAP_NAME, xbuf, sizeof(xbuf));
            if (got < 0) {
                if (errno != ENODATA && errno != ENOTSUP && errno != ENOENT)
                    add_error(&scan->errors, errno, path);
                continue;
            }
            memset(&fe, 0, sizeof(fe));
            if (parse_filecap(xbuf, got, &fe) != 0) {
                add_error(&scan->errors, EINVAL, path);
                continue;
            }
            fe.path = strdup(path);
            if (fe.path == NULL) {
                add_error(&scan->errors, ENOMEM, path);
                continue;
            }
            fe.uid = (int)st.st_uid;
            fe.gid = (int)st.st_gid;
            fe.mode = st.st_mode & 07777;
            fe.size = (long long)st.st_size;
            score_file(&fe, scan->full);
            if (store_file(scan, &fe) != 0) {
                free(fe.path);
                add_error(&scan->errors, ENOMEM, path);
            }
        }
    }
    closedir(dp);
}

static void scan_files(struct cap_scan *scan)
{
    size_t i;

    for (i = 0; DEFAULT_ROOTS[i] != NULL; ++i) {
        struct stat st;

        if (lstat(DEFAULT_ROOTS[i], &st) != 0)
            continue;
        if (S_ISLNK(st.st_mode) || !S_ISDIR(st.st_mode))
            continue;           /* merged-/usr symlinks: /usr already covers them */
        visit_directory(scan, DEFAULT_ROOTS[i], 0, st.st_dev);
    }
}

/* ------------------------------------------------------ process scan */
static void read_cap_last(struct cap_scan *scan)
{
    FILE *f = fopen("/proc/sys/kernel/cap_last_cap", "r");
    int last = 40;

    if (f != NULL) {
        if (fscanf(f, "%d", &last) != 1)
            last = 40;
        fclose(f);
    }
    if (last < 0 || last > 63)
        last = 40;
    scan->cap_last = last;
    scan->full = (last >= 63) ? ~0ULL : ((1ULL << (last + 1)) - 1ULL);
}

static int read_proc(struct cap_scan *scan, const char *pid_dir, int pid,
                     struct proc_entry *p)
{
    char path[PATH_SIZE];
    char line[512];
    char buf[4096];
    FILE *f;
    char *close;
    ssize_t n;

    memset(p, 0, sizeof(*p));
    p->pid = pid;
    p->ppid = -1;

    snprintf(path, sizeof(path), "/proc/%s/status", pid_dir);
    f = fopen(path, "r");
    if (f == NULL) {
        if (errno != ENOENT && errno != ESRCH)
            add_error(&scan->errors, errno, "/proc/*/status");
        return -1;
    }
    while (fgets(line, sizeof(line), f) != NULL) {
        const char *v;

        if (strncmp(line, "Name:", 5) == 0) {
            copy_field(p->name, sizeof(p->name), skip_ws(line + 5), "unknown");
            trim_line(p->name);
        } else if (strncmp(line, "PPid:", 5) == 0) {
            p->ppid = (int)strtol(line + 5, NULL, 10);
        } else if (strncmp(line, "Uid:", 4) == 0) {
            v = skip_ws(line + 4);
            if (sscanf(v, "%d %d", &p->uid, &p->euid) != 2)
                p->euid = p->uid;
        } else if (strncmp(line, "CapInh:", 7) == 0) {
            p->inh = strtoull(skip_ws(line + 7), NULL, 16);
        } else if (strncmp(line, "CapPrm:", 7) == 0) {
            p->prm = strtoull(skip_ws(line + 7), NULL, 16);
        } else if (strncmp(line, "CapEff:", 7) == 0) {
            p->eff = strtoull(skip_ws(line + 7), NULL, 16);
        } else if (strncmp(line, "CapBnd:", 7) == 0) {
            p->bnd = strtoull(skip_ws(line + 7), NULL, 16);
        } else if (strncmp(line, "CapAmb:", 7) == 0) {
            p->amb = strtoull(skip_ws(line + 7), NULL, 16);
        } else if (strncmp(line, "NoNewPrivs:", 11) == 0) {
            p->nnp = (int)strtol(line + 11, NULL, 10);
        } else if (strncmp(line, "Seccomp:", 8) == 0) {
            p->seccomp = (int)strtol(line + 8, NULL, 10);
        }
    }
    fclose(f);

    snprintf(path, sizeof(path), "/proc/%s/stat", pid_dir);
    f = fopen(path, "r");
    if (f != NULL) {
        size_t got = fread(buf, 1, sizeof(buf) - 1, f);

        buf[got] = '\0';
        fclose(f);
        close = strrchr(buf, ')');
        if (close != NULL) {
            char *save = NULL;
            char *tok;
            int field = 3;

            for (tok = strtok_r(close + 1, " \n", &save); tok != NULL && field <= 22;
                 tok = strtok_r(NULL, " \n", &save), ++field) {
                if (field == 22)
                    p->start_ticks = strtoul(tok, NULL, 10);
            }
        }
    }

    snprintf(path, sizeof(path), "/proc/%s/exe", pid_dir);
    n = readlink(path, p->exe, sizeof(p->exe) - 1);
    if (n < 0) {
        copy_field(p->exe, sizeof(p->exe), NULL, "[unreadable]");
        ++scan->unreadable;
    } else {
        p->exe[n] = '\0';
    }

    snprintf(p->id, sizeof(p->id), "proc:%d:%lu", pid, p->start_ticks);
    return 0;
}

static int max_danger(uint64_t mask)
{
    int bit;
    int best = 0;

    for (bit = 0; bit < KNOWN_CAPS; ++bit) {
        if ((mask & (1ULL << bit)) && CAPS[bit].weight >= DANGEROUS_WEIGHT &&
            CAPS[bit].weight > best)
            best = CAPS[bit].weight;
    }
    return best;
}

static void note_dangerous(struct finding *fd, uint64_t mask)
{
    int bit;

    for (bit = 0; bit < KNOWN_CAPS; ++bit) {
        if ((mask & (1ULL << bit)) && CAPS[bit].weight >= DANGEROUS_WEIGHT &&
            fd->n_notes < MAX_ISSUES)
            fd->notes[fd->n_notes++] = CAPS[bit].abuse;
    }
}

static void score_proc(struct proc_entry *p)
{
    int nonroot = (p->euid != 0);
    int danger_eff = max_danger(p->eff);
    int danger_amb = max_danger(p->amb);

    if (nonroot && p->eff != 0)
        add_item(&p->fd, "NONROOT_EFFECTIVE_CAPS", 4,
                 "unprivileged UID holds effective capabilities: delegated or leaked privilege");
    if (nonroot && danger_eff > 0) {
        add_item(&p->fd, "DANGEROUS_EFFECTIVE_CAP", danger_eff, NULL);
        note_dangerous(&p->fd, p->eff);
    }
    if (p->amb != 0) {
        add_item(&p->fd, "AMBIENT_CAPS", 3,
                 "ambient capabilities survive execve() for unprivileged children: capability inheritance without SUID");
        if (danger_amb > 0 && (!nonroot || danger_amb > danger_eff)) {
            add_item(&p->fd, "DANGEROUS_AMBIENT_CAP", danger_amb, NULL);
            note_dangerous(&p->fd, p->amb);
        }
    }
    if (p->eff != 0 &&
        (in_temp_dir(p->exe) || strstr(p->exe, "(deleted)") != NULL ||
         strncmp(p->exe, "/memfd:", 7) == 0))
        add_item(&p->fd, "CAPS_FROM_TEMP_EXEC", 5,
                 "capability-holding process runs from /tmp, memfd or a deleted file: typical of staged payloads");
}

static int store_proc(struct cap_scan *scan, const struct proc_entry *p)
{
    if (scan->proc_count >= MAX_PROCS)
        return -1;
    if (scan->proc_count == scan->proc_cap) {
        size_t newcap = scan->proc_cap ? scan->proc_cap * 2 : 64;
        struct proc_entry *tmp = realloc(scan->procs, newcap * sizeof(*tmp));

        if (tmp == NULL)
            return -1;
        scan->procs = tmp;
        scan->proc_cap = newcap;
    }
    scan->procs[scan->proc_count++] = *p;
    return 0;
}

static void scan_processes(struct cap_scan *scan)
{
    DIR *dir = opendir("/proc");
    struct dirent *entry;

    if (dir == NULL) {
        add_error(&scan->errors, errno, "/proc");
        return;
    }
    while ((entry = readdir(dir)) != NULL) {
        struct proc_entry p;
        char *end;
        long pid;

        if (!isdigit((unsigned char)entry->d_name[0]))
            continue;
        errno = 0;
        pid = strtol(entry->d_name, &end, 10);
        if (errno != 0 || *end != '\0' || pid <= 0 || pid > INT_MAX)
            continue;
        if (read_proc(scan, entry->d_name, (int)pid, &p) != 0)
            continue;

        ++scan->procs_seen;
        if (p.euid == 0)
            ++scan->root_procs;
        if (p.pid == 2 || p.ppid == 2 || p.pid == (int)getpid())
            continue;           /* kernel threads and ourselves (reported under "self") */

        score_proc(&p);
        if (p.fd.score > 0 && store_proc(scan, &p) != 0)
            add_error(&scan->errors, ENOMEM, "/proc");
    }
    closedir(dir);
}

/* ------------------------------------------------------ orchestration */
static int compare_files(const void *a, const void *b)
{
    const struct file_entry *x = a;
    const struct file_entry *y = b;

    if (x->fd.score != y->fd.score)
        return y->fd.score - x->fd.score;
    return strcmp(x->path, y->path);
}

static int compare_procs(const void *a, const void *b)
{
    const struct proc_entry *x = a;
    const struct proc_entry *y = b;

    if (x->fd.score != y->fd.score)
        return y->fd.score - x->fd.score;
    return x->pid - y->pid;
}

static void collect_capability_scan(struct cap_scan *scan)
{
    memset(scan, 0, sizeof(*scan));
    format_utc_now(scan->started_at, sizeof(scan->started_at));
    read_cap_last(scan);

    read_proc(scan, "self", (int)getpid(), &scan->self);
    scan_files(scan);
    scan_processes(scan);

    if (scan->file_count > 1)
        qsort(scan->files, scan->file_count, sizeof(scan->files[0]), compare_files);
    if (scan->proc_count > 1)
        qsort(scan->procs, scan->proc_count, sizeof(scan->procs[0]), compare_procs);
}

static void free_capability_scan(struct cap_scan *scan)
{
    size_t i;

    for (i = 0; i < scan->file_count; ++i)
        free(scan->files[i].path);
    free(scan->files);
    free(scan->procs);
    scan->files = NULL;
    scan->procs = NULL;
    scan->file_count = scan->file_cap = 0;
    scan->proc_count = scan->proc_cap = 0;
}

static void count_risk(const struct cap_scan *scan, size_t *high, size_t *med,
                       size_t *low)
{
    size_t i;

    *high = *med = *low = 0;
    for (i = 0; i < scan->file_count + scan->proc_count; ++i) {
        int score = (i < scan->file_count) ? scan->files[i].fd.score
                                           : scan->procs[i - scan->file_count].fd.score;

        if (score >= 6)
            ++*high;
        else if (score >= 3)
            ++*med;
        else
            ++*low;
    }
}

/* ------------------------------------------------------ JSON output */
static void json_write_escaped(FILE *f, const char *s)
{
    const unsigned char *p = (const unsigned char *)s;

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
}

static void json_write_string(FILE *f, const char *s)
{
    fputc('"', f);
    json_write_escaped(f, s);
    fputc('"', f);
}

static void write_errors(FILE *f, const struct cap_scan *scan)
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

static void write_cap_names(FILE *f, uint64_t mask, uint64_t full)
{
    int bit;
    int first = 1;
    char buf[24];

    fputc('[', f);
    if (mask != 0 && full != 0 && (mask & full) == full) {
        fputs("\"ALL\"", f);
    } else {
        for (bit = 0; bit < 64; ++bit) {
            if (!(mask & (1ULL << bit)))
                continue;
            fputs(first ? "" : ", ", f);
            json_write_string(f, cap_name(bit, buf, sizeof(buf)));
            first = 0;
        }
    }
    fputc(']', f);
}

static void write_cap_set(FILE *f, const char *key, uint64_t mask, uint64_t full,
                          int comma)
{
    fprintf(f, "\"%s\": { \"hex\": \"0x%016llx\", \"names\": ", key,
            (unsigned long long)mask);
    write_cap_names(f, mask, full);
    fputs(comma ? " }, " : " }", f);
}

static void write_finding(FILE *f, const struct finding *fd, const char *indent)
{
    size_t i;

    fprintf(f, "%s\"score\": %d, \"severity\": \"%s\", \"issues\": [", indent,
            fd->score, severity(fd->score));
    for (i = 0; i < fd->n_issues; ++i) {
        fputs(i ? ", " : "", f);
        fputs("{ \"tag\": ", f);
        json_write_string(f, fd->issues[i].tag);
        fprintf(f, ", \"weight\": %d }", fd->issues[i].weight);
    }
    fprintf(f, "],\n%s\"notes\": [", indent);
    for (i = 0; i < fd->n_notes; ++i) {
        fputs(i ? ", " : "", f);
        json_write_string(f, fd->notes[i]);
    }
    fputs("]", f);
}

static void write_proc_caps(FILE *f, const struct proc_entry *p, uint64_t full,
                            const char *indent)
{
    fprintf(f, "%s\"caps\": { ", indent);
    write_cap_set(f, "permitted", p->prm, full, 1);
    write_cap_set(f, "effective", p->eff, full, 1);
    write_cap_set(f, "ambient", p->amb, full, 1);
    fprintf(f, "\"inheritable\": \"0x%016llx\", \"bounding\": \"0x%016llx\" },\n",
            (unsigned long long)p->inh, (unsigned long long)p->bnd);
}

static void write_file_entry(FILE *f, const struct file_entry *fe, uint64_t full,
                             int comma)
{
    fputs("          { \"id\": \"file:", f);
    json_write_escaped(f, fe->path);
    fputs("\", \"path\": ", f);
    json_write_string(f, fe->path);
    fprintf(f, ",\n            \"mode\": \"%04o\", \"owner_uid\": %d, \"owner_gid\": %d, \"size\": %lld,\n",
            fe->mode, fe->uid, fe->gid, fe->size);
    fputs("            \"caps\": { ", f);
    write_cap_set(f, "permitted", fe->perm, full, 1);
    write_cap_set(f, "inheritable", fe->inh, full, 1);
    fprintf(f, "\"effective_flag\": %s, \"revision\": %u, \"rootid\": ",
            fe->effective ? "true" : "false", fe->revision);
    if (fe->has_rootid)
        fprintf(f, "%u", fe->rootid);
    else
        fputs("null", f);
    fputs(" },\n", f);
    write_finding(f, &fe->fd, "            ");
    fputs(" }", f);
    if (comma)
        fputc(',', f);
    fputc('\n', f);
}

static void write_proc_entry(FILE *f, const struct proc_entry *p, uint64_t full,
                             int comma)
{
    fputs("          { \"id\": ", f);
    json_write_string(f, p->id);
    fprintf(f, ", \"pid\": %d, \"ppid\": %d, \"uid\": %d, \"euid\": %d,\n",
            p->pid, p->ppid, p->uid, p->euid);
    fputs("            \"name\": ", f);
    json_write_string(f, p->name);
    fputs(", \"exe\": ", f);
    json_write_string(f, p->exe);
    fprintf(f, ",\n            \"no_new_privs\": %s, \"seccomp\": %d,\n",
            p->nnp ? "true" : "false", p->seccomp);
    write_proc_caps(f, p, full, "            ");
    write_finding(f, &p->fd, "            ");
    fputs(" }", f);
    if (comma)
        fputc(',', f);
    fputc('\n', f);
}

static void write_data(FILE *f, const struct cap_scan *scan)
{
    size_t high, med, low;
    size_t i;

    count_risk(scan, &high, &med, &low);

    fputs("      \"data\": {\n", f);
    fputs("        \"stats\": {\n", f);
    fprintf(f, "          \"cap_last_cap\": %d,\n", scan->cap_last);
    fprintf(f, "          \"dirs_visited\": %zu,\n", scan->dirs);
    fprintf(f, "          \"executables_probed\": %zu,\n", scan->files_probed);
    fprintf(f, "          \"files_with_caps\": %zu,\n", scan->file_count);
    fprintf(f, "          \"mounts_skipped\": %zu,\n", scan->mounts_skipped);
    fprintf(f, "          \"container_trees_skipped\": %zu,\n", scan->trees_skipped);
    fprintf(f, "          \"processes_seen\": %zu,\n", scan->procs_seen);
    fprintf(f, "          \"root_processes\": %zu,\n", scan->root_procs);
    fprintf(f, "          \"processes_flagged\": %zu,\n", scan->proc_count);
    fprintf(f, "          \"unreadable_fields\": %zu\n", scan->unreadable);
    fputs("        },\n", f);
    fprintf(f, "        \"risk_summary\": { \"high\": %zu, \"medium\": %zu, \"low\": %zu },\n",
            high, med, low);

    fputs("        \"self\": { \"pid\": ", f);
    fprintf(f, "%d, \"euid\": %d, \"privileged\": %s,\n", scan->self.pid,
            scan->self.euid, scan->self.euid == 0 ? "true" : "false");
    write_proc_caps(f, &scan->self, scan->full, "          ");
    fputs("          \"coverage_note\": ", f);
    json_write_string(f, scan->self.euid == 0
                             ? "scan ran as root: every directory and /proc entry was readable"
                             : "scan ran unprivileged: unreadable directories and processes are listed under errors");
    fputs(" },\n", f);

    if (scan->file_count == 0) {
        fputs("        \"files\": [],\n", f);
    } else {
        fputs("        \"files\": [\n", f);
        for (i = 0; i < scan->file_count; ++i)
            write_file_entry(f, &scan->files[i], scan->full, i + 1 < scan->file_count);
        fputs("        ],\n", f);
    }

    if (scan->proc_count == 0) {
        fputs("        \"processes\": []\n", f);
    } else {
        fputs("        \"processes\": [\n", f);
        for (i = 0; i < scan->proc_count; ++i)
            write_proc_entry(f, &scan->procs[i], scan->full, i + 1 < scan->proc_count);
        fputs("        ]\n", f);
    }
    fputs("      }\n", f);
}

static void write_block(FILE *f, const struct cap_scan *scan)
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

static char *render_block(const struct cap_scan *scan)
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

static int emit_json(const struct cap_scan *scan, const char *path)
{
    char *block = render_block(scan);
    int rc;

    if (block == NULL) {
        fprintf(stderr, "[-] Failed to render capability_scan JSON block\n");
        return -1;
    }
    rc = jo_merge_module(path, "capability_scan", block);
    if (rc != 0)
        fprintf(stderr, "[-] Failed to write %s: %s\n", path, strerror(errno));
    free(block);
    return rc;
}

/* ----------------------------------------------------------- entry points */
int run_capability_scan_json(const char *path)
{
    struct cap_scan scan;
    int rc;

    if (path == NULL || path[0] == '\0')
        path = OUTPUT_PATH;

    collect_capability_scan(&scan);
    rc = emit_json(&scan, path);
    free_capability_scan(&scan);
    return rc;
}

/*
int main(void)
{
    run_capability_scan();
    return 0;
}
*/