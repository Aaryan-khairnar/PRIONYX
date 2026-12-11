/*
 * file_perm_enum.c - SUID/SGID + risky-permission enumeration (fixed version)
 *
 * Standalone test build:
 *   gcc -Wall -Wextra -O2 -DFPE_STANDALONE file_perm_enum.c -o fpe
 *   ./fpe /some/dir /another/dir      (no args = default system roots)
 */
#define _POSIX_C_SOURCE 200809L
#define _DEFAULT_SOURCE

#include <dirent.h>
#include <errno.h>
#include <limits.h>
#include <stdio.h>
#include <stdlib.h>
#include <string.h>
#include <sys/stat.h>
#include <sys/types.h>
#include <time.h>
#include <unistd.h>

#include "file_perm_enum.h"
#include "json_output.h"

#define OUTPUT_PATH "../output.json"

/* Keep this module's public symbols separate from the original terminal module. */
#define file_perm_enum_scan        file_perm_enum1_scan
#define file_perm_enum_scan_roots  file_perm_enum1_scan_roots
#define file_perm_enum_free        file_perm_enum1_free
#define file_perm_enum_write_json  file_perm_enum1_write_json

#define MAX_DEPTH      64     /* directory nesting limit (each level holds one open fd) */
#define MAX_ERR_KINDS  16
#define ERR_SAMPLE     256
#define ERR_DEPTH_LIMIT (-1)  /* our own pseudo-errno */

/* ---------------------------------------------------------------- roots */
static const char *const DEFAULT_ROOTS[] = {
    "/bin", "/sbin", "/usr", "/etc", "/var", "/tmp", "/dev/shm",
    "/home", "/root", "/opt", "/srv", NULL
};

/* --------------------------------------------- issues: ONE table for tag+weight */
enum issue_id {
    ISS_SUID_WRITABLE, ISS_SUID_OTHER_USER, ISS_SUID_USER_AREA, ISS_EXEC_WRITABLE,
    ISS_EXEC_IN_TMP, ISS_WORLD_WRITABLE, ISS_HIDDEN_EXEC, ISS_SUID_ROOT, ISS_SGID,
    ISS_COUNT
};

static const struct { const char *tag; int weight; } ISSUES[ISS_COUNT] = {
    [ISS_SUID_WRITABLE]   = { "SUID_WRITABLE",   6 },
    [ISS_SUID_OTHER_USER] = { "SUID_OTHER_USER", 5 },
    [ISS_SUID_USER_AREA]  = { "SUID_USER_AREA",  5 },  /* SUID/SGID under /tmp, /home, ... */
    [ISS_EXEC_WRITABLE]   = { "EXEC_WRITABLE",   5 },
    [ISS_EXEC_IN_TMP]     = { "EXEC_IN_TMP",     4 },
    [ISS_WORLD_WRITABLE]  = { "WORLD_WRITABLE",  3 },
    [ISS_HIDDEN_EXEC]     = { "HIDDEN_EXEC",     3 },
    [ISS_SUID_ROOT]       = { "SUID_ROOT",       2 },  /* baseline: normal on every system */
    [ISS_SGID]            = { "SGID",            1 },
};

/* ------------------------------------------------------------- data */
struct FileMetadata {
    char   *path;               /* heap, full length, never truncated */
    uid_t   uid;
    gid_t   gid;
    mode_t  mode;
    off_t   size;
    nlink_t nlink;
    ino_t   inode;
    dev_t   device;
    time_t  mtime, ctime, atime;
    unsigned issues;            /* bitmask of enum issue_id */
    int      score;
};

struct scan_error { int err; unsigned count; char sample[ERR_SAMPLE]; };

static struct FileMetadata *results;
static size_t result_count, result_cap;

static struct scan_error errs[MAX_ERR_KINDS];
static int error_kinds;

static struct { size_t dirs, files, mounts_skipped, roots_skipped; } stats;
static char started_at[24];

/* ------------------------------------------------------- small helpers */
static void fmt_time(time_t t, char *buf, size_t cap)
{
    struct tm tm;
    if (gmtime_r(&t, &tm) == NULL || strftime(buf, cap, "%Y-%m-%dT%H:%M:%SZ", &tm) == 0)
        snprintf(buf, cap, "unknown");
}

static void note_error(int err, const char *path)
{
    for (int i = 0; i < error_kinds; i++) {
        if (errs[i].err == err) { errs[i].count++; return; }
    }
    if (error_kinds >= MAX_ERR_KINDS) return;
    errs[error_kinds].err = err;
    errs[error_kinds].count = 1;
    snprintf(errs[error_kinds].sample, ERR_SAMPLE, "%s", path);
    error_kinds++;
}

static const char *err_code(int e)
{
    switch (e) {
    case EACCES:       return "EACCES";
    case ENOENT:       return "ENOENT";
    case ENOTDIR:      return "ENOTDIR";
    case ELOOP:        return "ELOOP";
    case EMFILE:       return "EMFILE";
    case ENOMEM:       return "ENOMEM";
    case ENAMETOOLONG: return "ENAMETOOLONG";
    case ERR_DEPTH_LIMIT: return "EDEPTH";
    default:           return "EIO";
    }
}

static const char *err_msg(int e)
{
    return (e == ERR_DEPTH_LIMIT) ? "directory nesting exceeds MAX_DEPTH, subtree not scanned"
                                  : strerror(e);
}

static const char *severity(int score)
{
    return score >= 6 ? "high" : score >= 3 ? "medium" : "low";
}

static void count_risk(size_t *high, size_t *med, size_t *low)
{
    *high = *med = *low = 0;
    for (size_t i = 0; i < result_count; i++) {
        if (results[i].score >= 6)      (*high)++;
        else if (results[i].score >= 3) (*med)++;
        else                            (*low)++;
    }
}

/* "/tmp" matches "/tmp" and "/tmp/x" but NOT "/tmpfoo" */
static int path_under(const char *path, const char *prefix)
{
    size_t n = strlen(prefix);
    return strncmp(path, prefix, n) == 0 && (path[n] == '/' || path[n] == '\0');
}

static int in_temp_dir(const char *p)
{
    return path_under(p, "/tmp") || path_under(p, "/var/tmp") || path_under(p, "/dev/shm");
}

static int in_user_area(const char *p)
{
    return in_temp_dir(p) || path_under(p, "/home") || path_under(p, "/root");
}

/* ---------------------------------------------------------- scoring */
static void add_issue(struct FileMetadata *f, enum issue_id id)
{
    f->issues |= 1u << id;
    f->score  += ISSUES[id].weight;
}

static void score_file(struct FileMetadata *f, const char *path)
{
    mode_t m     = f->mode;
    int suid     = (m & S_ISUID) != 0;
    int sgid     = (m & S_ISGID) != 0;
    int world_w  = (m & S_IWOTH) != 0;
    int group_w  = (m & S_IWGRP) != 0;
    int exec     = (m & (S_IXUSR | S_IXGRP | S_IXOTH)) != 0;
    const char *base = strrchr(path, '/');
    base = base ? base + 1 : path;

    if (suid && (world_w || group_w))     add_issue(f, ISS_SUID_WRITABLE);
    if (suid && f->uid != 0)              add_issue(f, ISS_SUID_OTHER_USER);
    if ((suid || sgid) && in_user_area(path)) add_issue(f, ISS_SUID_USER_AREA);
    if (world_w && exec)                  add_issue(f, ISS_EXEC_WRITABLE);
    if (world_w)                          add_issue(f, ISS_WORLD_WRITABLE);
    if (exec && in_temp_dir(path))        add_issue(f, ISS_EXEC_IN_TMP);
    if (exec && base[0] == '.')           add_issue(f, ISS_HIDDEN_EXEC);
    if (suid && f->uid == 0)              add_issue(f, ISS_SUID_ROOT);
    if (sgid)                             add_issue(f, ISS_SGID);
}

/* ------------------------------------------------------- storing */
static int is_duplicate(const struct FileMetadata *f)   /* hard links only */
{
    for (size_t i = 0; i < result_count; i++)
        if (results[i].inode == f->inode && results[i].device == f->device)
            return 1;
    return 0;
}

static void record_file(const struct stat *st, const char *path)
{
    struct FileMetadata f;
    memset(&f, 0, sizeof f);
    f.uid = st->st_uid;   f.gid = st->st_gid;   f.mode = st->st_mode;
    f.size = st->st_size; f.nlink = st->st_nlink;
    f.inode = st->st_ino; f.device = st->st_dev;
    f.mtime = st->st_mtime; f.ctime = st->st_ctime; f.atime = st->st_atime;

    score_file(&f, path);
    if (f.score == 0) return;                          /* not interesting */
    if (f.nlink > 1 && is_duplicate(&f)) return;       /* same inode, already stored */

    f.path = strdup(path);
    if (f.path == NULL) { note_error(ENOMEM, path); return; }

    if (result_count == result_cap) {
        size_t ncap = result_cap ? result_cap * 2 : 256;
        struct FileMetadata *tmp = realloc(results, ncap * sizeof *tmp);
        if (tmp == NULL) {                  /* 'results' is still valid: don't lose it */
            free(f.path);
            note_error(ENOMEM, path);
            return;
        }
        results = tmp;
        result_cap = ncap;
    }
    results[result_count++] = f;
}

/* ------------------------------------------------------- walking */
static void visit_directory(const char *dirpath, int depth, dev_t root_dev)
{
    if (depth > MAX_DEPTH) { note_error(ERR_DEPTH_LIMIT, dirpath); return; }

    DIR *dp = opendir(dirpath);
    if (dp == NULL) { note_error(errno, dirpath); return; }
    stats.dirs++;

    struct dirent *entry;
    while ((entry = readdir(dp)) != NULL) {
        if (strcmp(entry->d_name, ".") == 0 || strcmp(entry->d_name, "..") == 0)
            continue;

        char path[PATH_MAX];
        int n = snprintf(path, sizeof path, "%s/%s", dirpath, entry->d_name);
        if (n < 0 || (size_t)n >= sizeof path) {       /* would be truncated: skip, never guess */
            note_error(ENAMETOOLONG, dirpath);
            continue;
        }

        struct stat st;
        if (lstat(path, &st) != 0) { note_error(errno, path); continue; }

        if (S_ISLNK(st.st_mode)) continue;
        if (S_ISDIR(st.st_mode)) {
            if (st.st_dev != root_dev) { stats.mounts_skipped++; continue; }
            visit_directory(path, depth + 1, root_dev);
            continue;
        }
        if (!S_ISREG(st.st_mode)) continue;

        stats.files++;
        record_file(&st, path);
    }
    closedir(dp);
}

static int compare_files(const void *a, const void *b)
{
    const struct FileMetadata *x = a, *y = b;
    if (x->score != y->score) return y->score - x->score;   /* high risk first */
    return strcmp(x->path, y->path);                        /* stable between runs */
}

static void issue_string(unsigned issues, char *buf, size_t cap)
{
    size_t used = 0;
    buf[0] = '\0';
    for (int i = 0; i < ISS_COUNT; i++) {
        if (!(issues & (1u << i))) continue;
        int n = snprintf(buf + used, cap - used, "%s%s", used ? "|" : "", ISSUES[i].tag);
        if (n < 0 || (size_t)n >= cap - used) break;
        used += (size_t)n;
    }
}

/* ------------------------------------------------------- public API */
void file_perm_enum_free(void)
{
    for (size_t i = 0; i < result_count; i++) free(results[i].path);
    free(results);
    results = NULL;
    result_count = result_cap = 0;
    error_kinds = 0;
    memset(errs, 0, sizeof errs);
    memset(&stats, 0, sizeof stats);
}

static void print_safe(const char *s)   /* never send raw attacker-controlled bytes to a terminal */
{
    for (const unsigned char *p = (const unsigned char *)s; *p; p++) {
        if (*p >= 0x20 && *p < 0x7f) putchar(*p);
        else                          printf("\\x%02x", *p);
    }
}

static void print_results(void)
{
    size_t high, med, low;
    count_risk(&high, &med, &low);

    printf("\n========== FILE PERMISSION SCAN ==========\n");
    printf("Directories visited : %zu\n", stats.dirs);
    printf("Regular files seen  : %zu\n", stats.files);
    printf("Flagged files       : %zu  (high %zu / medium %zu / low %zu)\n",
           result_count, high, med, low);
    printf("Other filesystems skipped : %zu   Roots skipped : %zu\n",
           stats.mounts_skipped, stats.roots_skipped);
    for (int i = 0; i < error_kinds; i++)
        { printf("  [%s x%u] e.g. ", err_code(errs[i].err), errs[i].count);
            print_safe(errs[i].sample); putchar('\n'); }

    printf("\nSCORE SEV    ISSUES                               UID:GID         SIZE  PATH\n");
    for (size_t i = 0; i < result_count; i++) {
        const struct FileMetadata *r = &results[i];
        char issues[256], ids[32];
        issue_string(r->issues, issues, sizeof issues);
        snprintf(ids, sizeof ids, "%u:%u", (unsigned)r->uid, (unsigned)r->gid);
        printf("[%3d] %-6s %-36s %-11s %9lldB  ", r->score, severity(r->score),
               issues, ids, (long long)r->size);
        print_safe(r->path);                                /* path last: never truncated */
        putchar('\n');
    }
    printf("\n");
}

void file_perm_enum_scan_roots(const char *const *roots)
{
    file_perm_enum_free();                       /* safe to call twice */
    fmt_time(time(NULL), started_at, sizeof started_at);

    for (; *roots != NULL; roots++) {
        struct stat st;
        if (lstat(*roots, &st) != 0) {
            if (errno != ENOENT) note_error(errno, *roots);
            stats.roots_skipped++;
            continue;
        }
        /* /bin -> usr/bin on merged-usr systems: /usr already covers it */
        if (S_ISLNK(st.st_mode) || !S_ISDIR(st.st_mode)) { stats.roots_skipped++; continue; }
        visit_directory(*roots, 0, st.st_dev);
    }
    qsort(results, result_count, sizeof *results, compare_files);
}

void file_perm_enum_scan(void)
{
    file_perm_enum_scan_roots(DEFAULT_ROOTS);
    print_results();
}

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

/* Writes ONE module block (no trailing comma/newline): the caller owns the file wrapper. */
void file_perm_enum_write_json(FILE *f)
{
    size_t high, med, low;
    count_risk(&high, &med, &low);

    fputs("{\n", f);
    fprintf(f, "      \"status\": \"%s\",\n", error_kinds ? "partial" : "ok");
    fprintf(f, "      \"started_at\": \"%s\",\n", started_at);

    if (error_kinds == 0) {
        fputs("      \"errors\": [],\n", f);
    } else {
        fputs("      \"errors\": [\n", f);
        for (int i = 0; i < error_kinds; i++) {
            fputs(i ? ",\n" : "", f);
            fprintf(f, "        { \"code\": \"%s\", \"target\": ", err_code(errs[i].err));
            json_write_string(f, errs[i].sample);
            fputs(", \"message\": ", f);
            json_write_string(f, err_msg(errs[i].err));
            fprintf(f, ", \"count\": %u }", errs[i].count);
        }
        fputs("\n      ],\n", f);
    }

    fputs("      \"data\": {\n", f);
    fprintf(f, "        \"stats\": { \"dirs_visited\": %zu, \"files_seen\": %zu, \"files_flagged\": %zu, "
               "\"mounts_skipped\": %zu, \"roots_skipped\": %zu,\n", stats.dirs, stats.files,
            result_count, stats.mounts_skipped, stats.roots_skipped);
    fprintf(f, "                   \"risk_summary\": { \"high\": %zu, \"medium\": %zu, \"low\": %zu } },\n",
            high, med, low);
    fputs("        \"files\": [\n", f);

    for (size_t i = 0; i < result_count; i++) {
        const struct FileMetadata *r = &results[i];
        char mt[24], ct[24], at[24];
        fmt_time(r->mtime, mt, sizeof mt);
        fmt_time(r->ctime, ct, sizeof ct);
        fmt_time(r->atime, at, sizeof at);

        fputs(i ? ",\n" : "", f);                       /* comma BEFORE every item but the first */
        fputs("          { \"id\": \"file:", f);
        json_write_escaped(f, r->path);
        fputs("\", \"path\": ", f);
        json_write_string(f, r->path);
        fprintf(f, ",\n            \"mode\": \"%04o\", \"owner_uid\": %u, \"owner_gid\": %u, "
                   "\"size\": %lld, \"nlink\": %lu,\n",
                (unsigned)(r->mode & 07777), (unsigned)r->uid, (unsigned)r->gid,
                (long long)r->size, (unsigned long)r->nlink);
        fprintf(f, "            \"mtime\": \"%s\", \"ctime\": \"%s\", \"atime\": \"%s\",\n", mt, ct, at);
        fprintf(f, "            \"device\": %llu, \"inode\": %llu,\n",
                (unsigned long long)r->device, (unsigned long long)r->inode);
        fprintf(f, "            \"score\": %d, \"severity\": \"%s\", \"issues\": [",
                r->score, severity(r->score));
        int first = 1;
        for (int k = 0; k < ISS_COUNT; k++) {
            if (!(r->issues & (1u << k))) continue;
            fprintf(f, "%s{ \"tag\": \"%s\", \"weight\": %d }", first ? "" : ", ",
                    ISSUES[k].tag, ISSUES[k].weight);
            first = 0;
        }
        fputs("] }", f);
    }
    fputs(result_count ? "\n        ]\n" : "        ]\n", f);
    fputs("      }\n    }", f);
}

static char *render_block(void)
{
    char *block = NULL;
    size_t len = 0;
    FILE *f = open_memstream(&block, &len);

    if (f == NULL)
        return NULL;

    file_perm_enum_write_json(f);
    if (fclose(f) != 0) {
        free(block);
        return NULL;
    }
    return block;
}

static int emit_json(const char *path)
{
    char *block = render_block();
    int rc;

    if (block == NULL) {
        fprintf(stderr, "[-] Failed to render file_perm_enum JSON block\n");
        return -1;
    }
    rc = jo_merge_module(path, "file_perm_enum", block);
    free(block);
    return rc;
}

int run_file_perm_enum_json(const char *path)
{
    int rc;

    if (path == NULL || path[0] == '\0')
        path = OUTPUT_PATH;

    file_perm_enum_scan_roots(DEFAULT_ROOTS);
    rc = emit_json(path);
    file_perm_enum_free();
    return rc;
}

#ifdef FPE_STANDALONE
int main(int argc, char **argv)
{
    int rc;

    if (argc > 1) file_perm_enum_scan_roots((const char *const *)(argv + 1)); /* argv ends in NULL */
    else          file_perm_enum_scan_roots(DEFAULT_ROOTS);
    print_results();

    rc = emit_json(OUTPUT_PATH);
    file_perm_enum_free();
    return rc == 0 ? 0 : 1;
}
#endif