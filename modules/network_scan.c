/*
 * network_scan.c - Network exposure and socket-ownership triage for PRIONYX
 *
 * What it does (no ss/netstat/ip/lsof, only /proc and libc):
 *   - Parses /proc/net/{tcp,tcp6,udp,udp6,raw,raw6,packet}
 *   - Maps every socket inode to its owning process via /proc/<pid>/fd
 *   - Formats addresses and resolves service names with getnameinfo()
 *     (NI_NUMERICHOST: never performs a DNS lookup, so it cannot hang or
 *     leak queries from a suspect host). gethostbyname()/getservbyname()
 *     and friends are obsolete (see TLPI p.1205) and are not used.
 *   - Lists interfaces with getifaddrs() and flags promiscuous mode
 *   - Reads resolver config (/etc/resolv.conf) and /etc/hosts overrides
 *
 * Output: terminal summary + "network_scan" block merged into output.json.
 * Run as root for full socket->process attribution.
 *
 * Standalone build:
 *   gcc -Wall -Wextra -O2 -DNETWORK_SCAN_STANDALONE network_scan.c -o network_scan
 */

#define _POSIX_C_SOURCE 200809L
#define _DEFAULT_SOURCE
 
#include <arpa/inet.h>
#include <ctype.h>
#include <dirent.h>
#include <errno.h>
#include <ifaddrs.h>
#include <limits.h>
#include <net/if.h>
#include <netdb.h>
#include <netinet/in.h>
#include <stdint.h>
#include <stdio.h>
#include <stdlib.h>
#include <string.h>
#include <sys/socket.h>
#include <sys/types.h>
#include <time.h>
#include <unistd.h>
 
#include "network_scan.h"
#include "json_output.h"
 
#ifndef OUTPUT_PATH
#define OUTPUT_PATH "../output.json"
#endif
 
#define MAX_ERRORS 16
#define MAX_SOCKETS 4096
#define MAX_OWNERS 131072
#define MAX_IFACES 64
#define MAX_ADDRS 6
#define MAX_DNS 8
#define MAX_HOSTS 64
#define ADDR_SIZE 64
#define SERV_SIZE 32
#define NAME_SIZE 64
#define PATH_SIZE 512
#define ID_SIZE 96
#define ERROR_CODE_SIZE 32
#define ERROR_TARGET_SIZE 256
#define ERROR_MSG_SIZE 256
 
/* ------------------------------------------------------------- issues */
enum issue_id {
    ISS_LISTEN_ANY,
    ISS_EXTERNAL_CONN,
    ISS_BAD_PORT,
    ISS_TMP_OWNER,
    ISS_SHELL_OWNER,
    ISS_RAW_SOCKET,
    ISS_PACKET_SOCKET,
    ISS_PROMISC_IFACE,
    ISS_HOSTS_OVERRIDE,
    ISS_COUNT
};
 
static const struct {
    const char *tag;
    int weight;
} ISSUES[ISS_COUNT] = {
    [ISS_LISTEN_ANY]     = { "LISTEN_ANY",      1 },  /* wildcard bind: exposed on every interface */
    [ISS_EXTERNAL_CONN]  = { "EXTERNAL_CONN",   2 },  /* established to a public address */
    [ISS_BAD_PORT]       = { "BAD_PORT",        4 },  /* well-known backdoor / C2 default port */
    [ISS_TMP_OWNER]      = { "TMP_OWNER",       5 },  /* owner runs from /tmp, /dev/shm, memfd or a deleted file */
    [ISS_SHELL_OWNER]    = { "SHELL_OWNER",     5 },  /* a shell / nc / socat owns the socket (reverse shell) */
    [ISS_RAW_SOCKET]     = { "RAW_SOCKET",      3 },  /* raw IP socket (ICMP tunnel, scanner, sniffer) */
    [ISS_PACKET_SOCKET]  = { "PACKET_SNIFFER",  3 },  /* AF_PACKET bound to ETH_P_ALL */
    [ISS_PROMISC_IFACE]  = { "PROMISC_IFACE",   4 },  /* interface in promiscuous mode */
    [ISS_HOSTS_OVERRIDE] = { "HOSTS_OVERRIDE",  2 },  /* /etc/hosts maps a name to a routable address */
};
 
static const unsigned int BAD_PORTS[] = {
    1337, 4444, 4445, 5555, 6666, 6667, 12345, 31337, 54321, 0
};
 
static const char *const SHELL_NAMES[] = {
    "sh", "bash", "dash", "zsh", "ksh", "csh", "tcsh", "fish",
    "nc", "ncat", "netcat", "socat", NULL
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
 
struct owner {
    unsigned long inode;
    int pid;
};
 
struct sock_entry {
    char id[ID_SIZE];
    char proto[8];                 /* tcp tcp6 udp udp6 raw raw6 packet */
    char state[16];
    char local_addr[ADDR_SIZE];
    unsigned int local_port;       /* raw/packet: protocol number */
    char local_service[SERV_SIZE];
    char remote_addr[ADDR_SIZE];
    unsigned int remote_port;
    int uid;
    unsigned long inode;
    int pid;                       /* -1 = unresolved */
    char owner_name[NAME_SIZE];
    char owner_exe[PATH_SIZE];
    int listening;
    int score;
    unsigned int issues;
};
 
struct iface_entry {
    char name[IF_NAMESIZE];
    unsigned int flags;
    char addrs[MAX_ADDRS][ADDR_SIZE];
    size_t naddr;
    int score;
    unsigned int issues;
};
 
struct host_override {
    char ip[ADDR_SIZE];
    char names[192];
    int score;
    unsigned int issues;
};
 
struct net_scan {
    struct sock_entry *socks;
    size_t sock_count;
    size_t sock_cap;
    struct iface_entry ifaces[MAX_IFACES];
    size_t iface_count;
    char nameservers[MAX_DNS][ADDR_SIZE];
    size_t ns_count;
    struct host_override hosts[MAX_HOSTS];
    size_t host_count;
    size_t hosts_neutral;
    struct owner *owners;
    size_t owner_count;
    size_t owner_cap;
    size_t seen;
    size_t listening;
    size_t established;
    size_t skipped;
    size_t unresolved;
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
 
static int is_bad_port(unsigned int port)
{
    size_t i;
 
    for (i = 0; BAD_PORTS[i] != 0; ++i) {
        if (BAD_PORTS[i] == port)
            return 1;
    }
    return 0;
}
 
static void raise_issue(unsigned int *mask, int *score, enum issue_id id)
{
    if (*mask & (1u << id))
        return;
    *mask |= 1u << id;
    *score += ISSUES[id].weight;
}
 
static const char *severity(int score)
{
    if (score >= 6)
        return "high";
    if (score >= 3)
        return "medium";
    return "low";
}
 
/* ------------------------------------------------- address handling */
static int parse_hex_addr(const char *hex, int v6, struct sockaddr_storage *ss,
                          socklen_t *len, unsigned int port)
{
    memset(ss, 0, sizeof(*ss));
 
    if (!v6) {
        struct sockaddr_in *sin = (struct sockaddr_in *)ss;
        unsigned int word;
 
        if (strlen(hex) != 8 || sscanf(hex, "%8x", &word) != 1)
            return -1;
        sin->sin_family = AF_INET;
        sin->sin_addr.s_addr = word;   /* the kernel prints the raw u32, so reading it back as u32 is exact */
        sin->sin_port = htons((uint16_t)port);
        *len = sizeof(*sin);
    } else {
        struct sockaddr_in6 *sin6 = (struct sockaddr_in6 *)ss;
        uint32_t words[4];
        int i;
 
        if (strlen(hex) != 32)
            return -1;
        for (i = 0; i < 4; ++i) {
            char chunk[9];
 
            memcpy(chunk, hex + 8 * i, 8);
            chunk[8] = '\0';
            words[i] = (uint32_t)strtoul(chunk, NULL, 16);
        }
        sin6->sin6_family = AF_INET6;
        memcpy(&sin6->sin6_addr, words, sizeof(words));
        sin6->sin6_port = htons((uint16_t)port);
        *len = sizeof(*sin6);
    }
    return 0;
}
 
static int v4_is_local_or_private(uint32_t a)
{
    return a == 0 ||
           (a >> 24) == 127 ||                 /* loopback */
           (a >> 24) == 10 ||                  /* 10/8 */
           (a >> 20) == 0xAC1 ||               /* 172.16/12 */
           (a >> 16) == 0xC0A8 ||              /* 192.168/16 */
           (a >> 16) == 0xA9FE ||              /* link-local */
           (a >= 0x64400000u && a <= 0x647FFFFFu) ||   /* 100.64/10 CGNAT/Tailscale */
           (a >> 28) == 0xE ||                 /* multicast */
           a == 0xFFFFFFFFu;
}
 
static int is_local_or_private(const struct sockaddr_storage *ss)
{
    if (ss->ss_family == AF_INET) {
        const struct sockaddr_in *sin = (const struct sockaddr_in *)ss;
 
        return v4_is_local_or_private(ntohl(sin->sin_addr.s_addr));
    } else {
        const struct sockaddr_in6 *sin6 = (const struct sockaddr_in6 *)ss;
        const unsigned char *b = sin6->sin6_addr.s6_addr;
 
        if (IN6_IS_ADDR_UNSPECIFIED(&sin6->sin6_addr) ||
            IN6_IS_ADDR_LOOPBACK(&sin6->sin6_addr))
            return 1;
        if (b[0] == 0xfe && (b[1] & 0xc0) == 0x80)   /* fe80::/10 */
            return 1;
        if ((b[0] & 0xfe) == 0xfc)                   /* fc00::/7 */
            return 1;
        if (b[0] == 0xff)                            /* multicast */
            return 1;
        if (IN6_IS_ADDR_V4MAPPED(&sin6->sin6_addr)) {
            uint32_t v4;
 
            memcpy(&v4, b + 12, sizeof(v4));
            return v4_is_local_or_private(ntohl(v4));
        }
    }
    return 0;
}
 
static int is_wildcard(const struct sockaddr_storage *ss)
{
    if (ss->ss_family == AF_INET)
        return ((const struct sockaddr_in *)ss)->sin_addr.s_addr == 0;
    return IN6_IS_ADDR_UNSPECIFIED(&((const struct sockaddr_in6 *)ss)->sin6_addr);
}
 
/* getnameinfo() with NI_NUMERICHOST never touches DNS. When want_service is
 * set the port is translated through /etc/services (still local only). */
static void describe_addr(const struct sockaddr_storage *ss, socklen_t len,
                          int dgram, int want_service,
                          char *addr, size_t addr_size,
                          char *serv, size_t serv_size)
{
    int flags = NI_NUMERICHOST;
    char tmp[SERV_SIZE];
 
    if (dgram)
        flags |= NI_DGRAM;
    if (!want_service)
        flags |= NI_NUMERICSERV;
 
    serv[0] = '\0';
    if (getnameinfo((const struct sockaddr *)ss, len, addr, (socklen_t)addr_size,
                    tmp, sizeof(tmp), flags) != 0) {
        copy_field(addr, addr_size, NULL, "unknown");
        return;
    }
    if (want_service && !isdigit((unsigned char)tmp[0]))
        copy_field(serv, serv_size, tmp, NULL);
}
 
static int ip_is_loopback_or_any(const char *ip)
{
    struct in_addr a4;
    struct in6_addr a6;
 
    if (inet_pton(AF_INET, ip, &a4) == 1) {
        uint32_t h = ntohl(a4.s_addr);
 
        return h == 0 || (h >> 24) == 127;
    }
    if (inet_pton(AF_INET6, ip, &a6) == 1)
        return IN6_IS_ADDR_UNSPECIFIED(&a6) || IN6_IS_ADDR_LOOPBACK(&a6);
    return 1;   /* unparseable: ignore */
}
 
/* ------------------------------------------------- socket -> process */
static int compare_owner(const void *a, const void *b)
{
    const struct owner *x = a;
    const struct owner *y = b;
 
    if (x->inode != y->inode)
        return x->inode < y->inode ? -1 : 1;
    if (x->pid != y->pid)
        return x->pid < y->pid ? -1 : 1;
    return 0;
}
 
static void push_owner(struct net_scan *scan, unsigned long inode, int pid)
{
    if (scan->owner_count >= MAX_OWNERS)
        return;
    if (scan->owner_count == scan->owner_cap) {
        size_t newcap = scan->owner_cap ? scan->owner_cap * 2 : 1024;
        struct owner *tmp = realloc(scan->owners, newcap * sizeof(*tmp));
 
        if (tmp == NULL) {
            add_error(&scan->errors, ENOMEM, "/proc/*/fd");
            return;
        }
        scan->owners = tmp;
        scan->owner_cap = newcap;
    }
    scan->owners[scan->owner_count].inode = inode;
    scan->owners[scan->owner_count].pid = pid;
    ++scan->owner_count;
}
 
static void build_owner_table(struct net_scan *scan)
{
    DIR *proc = opendir("/proc");
    struct dirent *entry;
 
    if (proc == NULL) {
        add_error(&scan->errors, errno, "/proc");
        return;
    }
 
    while ((entry = readdir(proc)) != NULL) {
        char fd_dir[64];
        struct dirent *fd_entry;
        DIR *fds;
        char *end;
        long pid;
 
        if (!isdigit((unsigned char)entry->d_name[0]))
            continue;
        errno = 0;
        pid = strtol(entry->d_name, &end, 10);
        if (errno != 0 || *end != '\0' || pid <= 0 || pid > INT_MAX)
            continue;
 
        snprintf(fd_dir, sizeof(fd_dir), "/proc/%ld/fd", pid);
        fds = opendir(fd_dir);
        if (fds == NULL) {
            if (errno != ENOENT && errno != ESRCH)
                add_error(&scan->errors, errno, "/proc/*/fd");   /* aggregated: one row, many pids */
            ++scan->unreadable;
            continue;
        }
 
        while ((fd_entry = readdir(fds)) != NULL) {
            char link_path[PATH_SIZE];
            char target[128];
            unsigned long inode;
            ssize_t len;
 
            if (fd_entry->d_name[0] == '.')
                continue;
            join_path(link_path, sizeof(link_path), fd_dir, fd_entry->d_name);
            len = readlink(link_path, target, sizeof(target) - 1);
            if (len < 0)
                continue;
            target[len] = '\0';
            if (sscanf(target, "socket:[%lu]", &inode) == 1)
                push_owner(scan, inode, (int)pid);
        }
        closedir(fds);
    }
    closedir(proc);
 
    qsort(scan->owners, scan->owner_count, sizeof(scan->owners[0]), compare_owner);
}
 
static const struct owner *find_owner(const struct net_scan *scan, unsigned long inode)
{
    size_t lo = 0;
    size_t hi = scan->owner_count;
 
    while (lo < hi) {
        size_t mid = lo + (hi - lo) / 2;
 
        if (scan->owners[mid].inode < inode)
            lo = mid + 1;
        else
            hi = mid;
    }
    if (lo < scan->owner_count && scan->owners[lo].inode == inode)
        return &scan->owners[lo];
    return NULL;
}
 
static void read_owner_details(struct sock_entry *s)
{
    char path[64];
    FILE *f;
    ssize_t n;
 
    snprintf(path, sizeof(path), "/proc/%d/comm", s->pid);
    f = fopen(path, "r");
    if (f != NULL) {
        if (fgets(s->owner_name, sizeof(s->owner_name), f) != NULL)
            trim_line(s->owner_name);
        fclose(f);
    }
    if (s->owner_name[0] == '\0')
        copy_field(s->owner_name, sizeof(s->owner_name), NULL, "unknown");
 
    snprintf(path, sizeof(path), "/proc/%d/exe", s->pid);
    n = readlink(path, s->owner_exe, sizeof(s->owner_exe) - 1);
    if (n < 0)
        copy_field(s->owner_exe, sizeof(s->owner_exe), NULL, "[unreadable]");
    else
        s->owner_exe[n] = '\0';
}
 
static void score_owner(struct sock_entry *s)
{
    if (s->pid < 0)
        return;
    if (in_temp_dir(s->owner_exe) || strstr(s->owner_exe, "(deleted)") != NULL ||
        strncmp(s->owner_exe, "/memfd:", 7) == 0)
        raise_issue(&s->issues, &s->score, ISS_TMP_OWNER);
    if (in_list(SHELL_NAMES, s->owner_name))
        raise_issue(&s->issues, &s->score, ISS_SHELL_OWNER);
}
 
/* ---------------------------------------------------- socket tables */
static const char *tcp_state_name(unsigned int st)
{
    switch (st) {
    case 0x01: return "ESTABLISHED";
    case 0x02: return "SYN_SENT";
    case 0x03: return "SYN_RECV";
    case 0x04: return "FIN_WAIT1";
    case 0x05: return "FIN_WAIT2";
    case 0x06: return "TIME_WAIT";
    case 0x07: return "CLOSE";
    case 0x08: return "CLOSE_WAIT";
    case 0x09: return "LAST_ACK";
    case 0x0A: return "LISTEN";
    case 0x0B: return "CLOSING";
    case 0x0C: return "NEW_SYN_RECV";
    default:   return "UNKNOWN";
    }
}
 
static int store_socket(struct net_scan *scan, const struct sock_entry *e)
{
    if (scan->sock_count >= MAX_SOCKETS) {
        add_error(&scan->errors, ERANGE, "/proc/net");
        return -1;
    }
    if (scan->sock_count == scan->sock_cap) {
        size_t newcap = scan->sock_cap ? scan->sock_cap * 2 : 128;
        struct sock_entry *tmp = realloc(scan->socks, newcap * sizeof(*tmp));
 
        if (tmp == NULL) {
            add_error(&scan->errors, ENOMEM, "/proc/net");
            return -1;
        }
        scan->socks = tmp;
        scan->sock_cap = newcap;
    }
    scan->socks[scan->sock_count++] = *e;
    return 0;
}
 
static void attach_owner(struct net_scan *scan, struct sock_entry *e)
{
    const struct owner *own = (e->inode != 0) ? find_owner(scan, e->inode) : NULL;
 
    e->pid = -1;
    e->owner_name[0] = '\0';
    e->owner_exe[0] = '\0';
    if (own != NULL) {
        e->pid = own->pid;
        read_owner_details(e);
    }
}
 
static void parse_inet_table(struct net_scan *scan, const char *path,
                             const char *proto, int v6)
{
    FILE *f = fopen(path, "r");
    char line[512];
    const int is_tcp = (proto[0] == 't');
    const int is_raw = (proto[0] == 'r');
    const int dgram = (proto[0] == 'u');
 
    if (f == NULL) {
        if (errno != ENOENT)
            add_error(&scan->errors, errno, path);
        return;
    }
    if (fgets(line, sizeof(line), f) == NULL) {   /* header */
        fclose(f);
        return;
    }
 
    while (fgets(line, sizeof(line), f) != NULL) {
        char lhex[64];
        char rhex[64];
        char unused[SERV_SIZE];
        unsigned int lport, rport, st;
        int uid;
        unsigned long inode;
        struct sockaddr_storage lss, rss;
        socklen_t llen, rlen;
        struct sock_entry e;
        int established;
 
        if (sscanf(line, "%*d: %63[0-9A-Fa-f]:%x %63[0-9A-Fa-f]:%x %x %*s %*s %*s %d %*d %lu",
                   lhex, &lport, rhex, &rport, &st, &uid, &inode) != 7)
            continue;
        if (parse_hex_addr(lhex, v6, &lss, &llen, lport) != 0 ||
            parse_hex_addr(rhex, v6, &rss, &rlen, rport) != 0)
            continue;
 
        ++scan->seen;
        memset(&e, 0, sizeof(e));
        copy_field(e.proto, sizeof(e.proto), proto, NULL);
        e.local_port = lport;
        e.remote_port = rport;
        e.uid = uid;
        e.inode = inode;
 
        if (is_tcp) {
            copy_field(e.state, sizeof(e.state), tcp_state_name(st), NULL);
            e.listening = (st == 0x0A);
        } else {
            copy_field(e.state, sizeof(e.state),
                       st == 0x07 ? "UNCONN" : (st == 0x01 ? "ESTABLISHED" : "OTHER"), NULL);
            e.listening = (st == 0x07);
        }
        established = (st == 0x01);
 
        if (e.listening)
            ++scan->listening;
        if (established)
            ++scan->established;
 
        describe_addr(&lss, llen, dgram, e.listening && !is_raw,
                      e.local_addr, sizeof(e.local_addr),
                      e.local_service, sizeof(e.local_service));
        describe_addr(&rss, rlen, dgram, 0, e.remote_addr, sizeof(e.remote_addr),
                      unused, sizeof(unused));
 
        if (e.listening && is_wildcard(&lss))
            raise_issue(&e.issues, &e.score, ISS_LISTEN_ANY);
        if (established && !is_raw && !is_local_or_private(&rss))
            raise_issue(&e.issues, &e.score, ISS_EXTERNAL_CONN);
        if (!is_raw && ((e.listening && is_bad_port(lport)) ||
                        (established && (is_bad_port(rport) || is_bad_port(lport)))))
            raise_issue(&e.issues, &e.score, ISS_BAD_PORT);
        if (is_raw)
            raise_issue(&e.issues, &e.score, ISS_RAW_SOCKET);
 
        attach_owner(scan, &e);
        score_owner(&e);
        if ((e.listening || established) && e.pid < 0)
            ++scan->unresolved;
 
        /* Keep every listener (the exposure inventory) plus anything scored. */
        if (!e.listening && e.score == 0) {
            ++scan->skipped;
            continue;
        }
        store_socket(scan, &e);
    }
    fclose(f);
}
 
/* /proc/net/packet: sk RefCnt Type Proto Iface R Rmem User Inode */
static void parse_packet_table(struct net_scan *scan)
{
    FILE *f = fopen("/proc/net/packet", "r");
    char line[512];
 
    if (f == NULL) {
        if (errno != ENOENT)
            add_error(&scan->errors, errno, "/proc/net/packet");
        return;
    }
    if (fgets(line, sizeof(line), f) == NULL) {
        fclose(f);
        return;
    }
 
    while (fgets(line, sizeof(line), f) != NULL) {
        unsigned int proto;
        int uid;
        unsigned long inode;
        struct sock_entry e;
 
        if (sscanf(line, "%*s %*d %*d %x %*d %*d %*d %d %lu", &proto, &uid, &inode) != 3)
            continue;
        ++scan->seen;
        if (proto != 0x0003) {          /* only ETH_P_ALL = sniff everything */
            ++scan->skipped;
            continue;
        }
 
        memset(&e, 0, sizeof(e));
        copy_field(e.proto, sizeof(e.proto), "packet", NULL);
        copy_field(e.state, sizeof(e.state), "BOUND", NULL);
        copy_field(e.local_addr, sizeof(e.local_addr), "ETH_P_ALL", NULL);
        copy_field(e.remote_addr, sizeof(e.remote_addr), "-", NULL);
        e.local_port = proto;
        e.uid = uid;
        e.inode = inode;
        raise_issue(&e.issues, &e.score, ISS_PACKET_SOCKET);
        attach_owner(scan, &e);
        score_owner(&e);
        if (e.pid < 0)
            ++scan->unresolved;
        store_socket(scan, &e);
    }
    fclose(f);
}
 
/* ------------------------------------------- interfaces / dns / hosts */
static void collect_interfaces(struct net_scan *scan)
{
    struct ifaddrs *list = NULL;
    struct ifaddrs *ifa;
    size_t i;
 
    if (getifaddrs(&list) != 0) {
        add_error(&scan->errors, errno, "getifaddrs");
        return;
    }
 
    for (ifa = list; ifa != NULL; ifa = ifa->ifa_next) {
        struct iface_entry *e = NULL;
 
        if (ifa->ifa_name == NULL)
            continue;
        for (i = 0; i < scan->iface_count; ++i) {
            if (strcmp(scan->ifaces[i].name, ifa->ifa_name) == 0) {
                e = &scan->ifaces[i];
                break;
            }
        }
        if (e == NULL) {
            if (scan->iface_count >= MAX_IFACES)
                continue;
            e = &scan->ifaces[scan->iface_count++];
            memset(e, 0, sizeof(*e));
            copy_field(e->name, sizeof(e->name), ifa->ifa_name, NULL);
        }
        e->flags |= ifa->ifa_flags;
 
        if (ifa->ifa_addr != NULL && e->naddr < MAX_ADDRS &&
            (ifa->ifa_addr->sa_family == AF_INET ||
             ifa->ifa_addr->sa_family == AF_INET6)) {
            socklen_t len = (ifa->ifa_addr->sa_family == AF_INET)
                                ? sizeof(struct sockaddr_in)
                                : sizeof(struct sockaddr_in6);
 
            if (getnameinfo(ifa->ifa_addr, len, e->addrs[e->naddr],
                            sizeof(e->addrs[0]), NULL, 0, NI_NUMERICHOST) == 0)
                ++e->naddr;
        }
    }
    freeifaddrs(list);
 
    for (i = 0; i < scan->iface_count; ++i) {
        if (scan->ifaces[i].flags & IFF_PROMISC)
            raise_issue(&scan->ifaces[i].issues, &scan->ifaces[i].score,
                        ISS_PROMISC_IFACE);
    }
}
 
static void read_resolver(struct net_scan *scan)
{
    FILE *f = fopen("/etc/resolv.conf", "r");
    char line[512];
 
    if (f == NULL) {
        if (errno != ENOENT)
            add_error(&scan->errors, errno, "/etc/resolv.conf");
        return;
    }
    while (fgets(line, sizeof(line), f) != NULL && scan->ns_count < MAX_DNS) {
        char ip[ADDR_SIZE];
 
        if (strncmp(line, "nameserver", 10) == 0 &&
            sscanf(line + 10, "%63s", ip) == 1)
            copy_field(scan->nameservers[scan->ns_count++], ADDR_SIZE, ip, NULL);
    }
    fclose(f);
}
 
static void read_hosts(struct net_scan *scan)
{
    FILE *f = fopen("/etc/hosts", "r");
    char line[512];
 
    if (f == NULL) {
        if (errno != ENOENT)
            add_error(&scan->errors, errno, "/etc/hosts");
        return;
    }
    while (fgets(line, sizeof(line), f) != NULL) {
        char ip[ADDR_SIZE];
        char names[192];
        const char *p = skip_ws(line);
 
        if (*p == '#' || *p == '\n' || *p == '\0')
            continue;
        if (sscanf(p, "%63s %191[^#\n]", ip, names) != 2)
            continue;
        if (ip_is_loopback_or_any(ip)) {      /* localhost, ad-block sinkholes */
            ++scan->hosts_neutral;
            continue;
        }
        if (scan->host_count >= MAX_HOSTS)
            continue;
        copy_field(scan->hosts[scan->host_count].ip, ADDR_SIZE, ip, NULL);
        copy_field(scan->hosts[scan->host_count].names,
                   sizeof(scan->hosts[0].names), names, NULL);
        trim_line(scan->hosts[scan->host_count].names);
        raise_issue(&scan->hosts[scan->host_count].issues,
                    &scan->hosts[scan->host_count].score, ISS_HOSTS_OVERRIDE);
        ++scan->host_count;
    }
    fclose(f);
}
 
/* ------------------------------------------------- orchestration */
static int compare_sockets(const void *a, const void *b)
{
    const struct sock_entry *x = a;
    const struct sock_entry *y = b;
 
    if (x->score != y->score)
        return x->score > y->score ? -1 : 1;
    if (x->listening != y->listening)
        return x->listening ? -1 : 1;
    if (x->local_port != y->local_port)
        return x->local_port < y->local_port ? -1 : 1;
    return strcmp(x->proto, y->proto);
}
 
/* Ids match process_scan's link ids ("net:tcp:<local port>"); a numeric
 * inode suffix is appended only when the plain id is already taken. */
static void assign_ids(struct net_scan *scan)
{
    size_t i, j;
 
    for (i = 0; i < scan->sock_count; ++i) {
        struct sock_entry *s = &scan->socks[i];
        const char *cls = (s->proto[0] == 't') ? "tcp" :
                          (s->proto[0] == 'u') ? "udp" :
                          (s->proto[0] == 'r') ? "raw" : "packet";
 
        snprintf(s->id, sizeof(s->id), "net:%s:%u", cls, s->local_port);
        for (j = 0; j < i; ++j) {
            if (strcmp(scan->socks[j].id, s->id) == 0) {
                snprintf(s->id, sizeof(s->id), "net:%s:%u:%lu", cls,
                         s->local_port, s->inode);
                break;
            }
        }
    }
}
 
static void collect_network_scan(struct net_scan *scan)
{
    memset(scan, 0, sizeof(*scan));
    format_utc_now(scan->started_at, sizeof(scan->started_at));
 
    build_owner_table(scan);
    parse_inet_table(scan, "/proc/net/tcp", "tcp", 0);
    parse_inet_table(scan, "/proc/net/tcp6", "tcp6", 1);
    parse_inet_table(scan, "/proc/net/udp", "udp", 0);
    parse_inet_table(scan, "/proc/net/udp6", "udp6", 1);
    parse_inet_table(scan, "/proc/net/raw", "raw", 0);
    parse_inet_table(scan, "/proc/net/raw6", "raw6", 1);
    parse_packet_table(scan);
    collect_interfaces(scan);
    read_resolver(scan);
    read_hosts(scan);
 
    qsort(scan->socks, scan->sock_count, sizeof(scan->socks[0]), compare_sockets);
    assign_ids(scan);
}
 
static void free_network_scan(struct net_scan *scan)
{
    free(scan->socks);
    free(scan->owners);
    scan->socks = NULL;
    scan->owners = NULL;
    scan->sock_count = scan->sock_cap = 0;
    scan->owner_count = scan->owner_cap = 0;
}
 
static void count_risk(const struct net_scan *scan, size_t *high, size_t *med,
                       size_t *low)
{
    size_t i;
    int score;
 
    *high = *med = *low = 0;
    for (i = 0; i < scan->sock_count + scan->iface_count + scan->host_count; ++i) {
        if (i < scan->sock_count)
            score = scan->socks[i].score;
        else if (i < scan->sock_count + scan->iface_count)
            score = scan->ifaces[i - scan->sock_count].score;
        else
            score = scan->hosts[i - scan->sock_count - scan->iface_count].score;
 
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
 
static void write_errors(FILE *f, const struct net_scan *scan)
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
 
static void write_issues(FILE *f, unsigned int mask)
{
    int first = 1;
    int i;
 
    fputs("[", f);
    for (i = 0; i < ISS_COUNT; ++i) {
        if ((mask & (1u << i)) == 0)
            continue;
        fprintf(f, "%s{ \"tag\": \"%s\", \"weight\": %d }",
                first ? "" : ", ", ISSUES[i].tag, ISSUES[i].weight);
        first = 0;
    }
    fputs("]", f);
}
 
static void write_socket(FILE *f, const struct sock_entry *s, int comma)
{
    fputs("          {\n", f);
    fputs("            \"id\": ", f);
    json_write_string(f, s->id);
    fprintf(f, ",\n            \"proto\": \"%s\", \"state\": \"%s\",\n", s->proto, s->state);
    fputs("            \"local\": { \"addr\": ", f);
    json_write_string(f, s->local_addr);
    fprintf(f, ", \"port\": %u, \"service\": ", s->local_port);
    if (s->local_service[0] != '\0')
        json_write_string(f, s->local_service);
    else
        fputs("null", f);
    fputs(" },\n            \"remote\": { \"addr\": ", f);
    json_write_string(f, s->remote_addr);
    fprintf(f, ", \"port\": %u },\n", s->remote_port);
    fprintf(f, "            \"uid\": %d, \"inode\": %lu, \"listening\": %s,\n",
            s->uid, s->inode, s->listening ? "true" : "false");
    if (s->pid >= 0) {
        fprintf(f, "            \"owner\": { \"pid\": %d, \"name\": ", s->pid);
        json_write_string(f, s->owner_name);
        fputs(", \"exe\": ", f);
        json_write_string(f, s->owner_exe);
        fputs(" },\n", f);
    } else {
        fputs("            \"owner\": null,\n", f);
    }
    fprintf(f, "            \"score\": %d, \"severity\": \"%s\", \"issues\": ",
            s->score, severity(s->score));
    write_issues(f, s->issues);
    fputs("\n          }", f);
    if (comma)
        fputc(',', f);
    fputc('\n', f);
}
 
static void write_interfaces(FILE *f, const struct net_scan *scan)
{
    size_t i, k;
 
    if (scan->iface_count == 0) {
        fputs("        \"interfaces\": [],\n", f);
        return;
    }
    fputs("        \"interfaces\": [\n", f);
    for (i = 0; i < scan->iface_count; ++i) {
        const struct iface_entry *e = &scan->ifaces[i];
 
        fputs("          { \"name\": ", f);
        json_write_string(f, e->name);
        fprintf(f, ", \"up\": %s, \"loopback\": %s, \"promiscuous\": %s,\n",
                (e->flags & IFF_UP) ? "true" : "false",
                (e->flags & IFF_LOOPBACK) ? "true" : "false",
                (e->flags & IFF_PROMISC) ? "true" : "false");
        fputs("            \"addresses\": [", f);
        for (k = 0; k < e->naddr; ++k) {
            if (k > 0)
                fputs(", ", f);
            json_write_string(f, e->addrs[k]);
        }
        fprintf(f, "], \"score\": %d, \"severity\": \"%s\", \"issues\": ",
                e->score, severity(e->score));
        write_issues(f, e->issues);
        fputs(" }", f);
        fputs(i + 1 < scan->iface_count ? ",\n" : "\n", f);
    }
    fputs("        ],\n", f);
}
 
static void write_dns(FILE *f, const struct net_scan *scan)
{
    size_t i;
 
    fputs("        \"dns\": {\n          \"nameservers\": [", f);
    for (i = 0; i < scan->ns_count; ++i) {
        if (i > 0)
            fputs(", ", f);
        json_write_string(f, scan->nameservers[i]);
    }
    fputs("],\n", f);
    fprintf(f, "          \"hosts_neutral_entries\": %zu,\n", scan->hosts_neutral);
    fputs("          \"hosts_overrides\": [", f);
    for (i = 0; i < scan->host_count; ++i) {
        const struct host_override *h = &scan->hosts[i];
 
        fputs(i ? ",\n            " : "\n            ", f);
        fputs("{ \"ip\": ", f);
        json_write_string(f, h->ip);
        fputs(", \"names\": ", f);
        json_write_string(f, h->names);
        fprintf(f, ", \"score\": %d, \"severity\": \"%s\", \"issues\": ",
                h->score, severity(h->score));
        write_issues(f, h->issues);
        fputs(" }", f);
    }
    fputs(scan->host_count ? "\n          ]\n        },\n" : "]\n        },\n", f);
}
 
static void write_data(FILE *f, const struct net_scan *scan)
{
    size_t high, med, low;
    size_t i;
 
    count_risk(scan, &high, &med, &low);
 
    fputs("      \"data\": {\n", f);
    fputs("        \"stats\": {\n", f);
    fprintf(f, "          \"seen\": %zu,\n", scan->seen);
    fprintf(f, "          \"stored\": %zu,\n", scan->sock_count);
    fprintf(f, "          \"listening\": %zu,\n", scan->listening);
    fprintf(f, "          \"established\": %zu,\n", scan->established);
    fprintf(f, "          \"skipped_not_interesting\": %zu,\n", scan->skipped);
    fprintf(f, "          \"unresolved_owners\": %zu,\n", scan->unresolved);
    fprintf(f, "          \"unreadable_fd_dirs\": %zu\n", scan->unreadable);
    fputs("        },\n", f);
    fprintf(f, "        \"risk_summary\": { \"high\": %zu, \"medium\": %zu, \"low\": %zu },\n",
            high, med, low);
    write_interfaces(f, scan);
    write_dns(f, scan);
 
    if (scan->sock_count == 0) {
        fputs("        \"sockets\": []\n", f);
    } else {
        fputs("        \"sockets\": [\n", f);
        for (i = 0; i < scan->sock_count; ++i)
            write_socket(f, &scan->socks[i], i + 1 < scan->sock_count);
        fputs("        ]\n", f);
    }
    fputs("      }\n", f);
}
 
static void write_block(FILE *f, const struct net_scan *scan)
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
 
static char *render_block(const struct net_scan *scan)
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
 
static int emit_json(const struct net_scan *scan, const char *path)
{
    char *block = render_block(scan);
    int rc;
 
    if (block == NULL) {
        fprintf(stderr, "[-] Failed to render network_scan JSON block\n");
        return -1;
    }
    rc = jo_merge_module(path, "network_scan", block);
    if (rc != 0)
        fprintf(stderr, "[-] Failed to write %s: %s\n", path, strerror(errno));
    free(block);
    return rc;
}
 
/* ---------------------------------------------------- terminal output */
static void print_safe(const char *s)
{
    const unsigned char *p;
 
    for (p = (const unsigned char *)s; *p; ++p) {
        if (*p >= 0x20 && *p < 0x7f)
            putchar(*p);
        else
            printf("\\x%02x", *p);
    }
}
 
static void format_endpoint(char *buf, size_t size, const char *addr,
                            unsigned int port)
{
    if (strchr(addr, ':') != NULL)
        snprintf(buf, size, "[%s]:%u", addr, port);
    else
        snprintf(buf, size, "%s:%u", addr, port);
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
 
static void print_results(const struct net_scan *scan)
{
    size_t high, med, low, i, k;
 
    count_risk(scan, &high, &med, &low);
 
    printf("========== NETWORK SCAN ==========\n");
    printf("Sockets seen : %zu   stored: %zu   listening: %zu   established: %zu\n",
           scan->seen, scan->sock_count, scan->listening, scan->established);
    printf("Findings     : high %zu / medium %zu / low %zu\n", high, med, low);
    printf("Owners unresolved: %zu (run as root for full attribution)\n", scan->unresolved);
 
    printf("\nInterfaces:\n");
    for (i = 0; i < scan->iface_count; ++i) {
        const struct iface_entry *e = &scan->ifaces[i];
 
        printf("  %-12s %-4s%s ", e->name, (e->flags & IFF_UP) ? "UP" : "DOWN",
               (e->flags & IFF_PROMISC) ? " PROMISC" : "");
        for (k = 0; k < e->naddr; ++k)
            printf("%s ", e->addrs[k]);
        putchar('\n');
    }
 
    printf("\nResolvers   :");
    for (i = 0; i < scan->ns_count; ++i)
        printf(" %s", scan->nameservers[i]);
    printf("\n/etc/hosts overrides: %zu\n", scan->host_count);
    for (i = 0; i < scan->host_count; ++i) {
        printf("  %s -> ", scan->hosts[i].ip);
        print_safe(scan->hosts[i].names);
        putchar('\n');
    }
 
    printf("\nSCORE SEV    PROTO  STATE        LOCAL                        REMOTE                       PID/PROCESS          ISSUES\n");
    for (i = 0; i < scan->sock_count; ++i) {
        const struct sock_entry *s = &scan->socks[i];
        char local[ADDR_SIZE + 16];
        char remote[ADDR_SIZE + 16];
        char owner[NAME_SIZE + 16];
        char issues[256];
 
        format_endpoint(local, sizeof(local), s->local_addr, s->local_port);
        format_endpoint(remote, sizeof(remote), s->remote_addr, s->remote_port);
        if (s->pid >= 0)
            snprintf(owner, sizeof(owner), "%d/%s", s->pid, s->owner_name);
        else
            snprintf(owner, sizeof(owner), "-");
        issue_string(s->issues, issues, sizeof(issues));
 
        printf("[%3d] %-6s %-6s %-12s %-28s %-28s ", s->score, severity(s->score),
               s->proto, s->state, local, remote);
        print_safe(owner);
        printf("  %s\n", issues);
    }
    printf("\n");
}
 
/* ----------------------------------------------------------- entry points */
int run_network_scan_json(const char *path)
{
    struct net_scan scan;
    int rc;
 
    if (path == NULL || path[0] == '\0')
        path = OUTPUT_PATH;
 
    collect_network_scan(&scan);
    rc = emit_json(&scan, path);
    free_network_scan(&scan);
    return rc;
}
 
void run_network_scan(void)
{
    struct net_scan scan;
 
    collect_network_scan(&scan);
    print_results(&scan);
    if (emit_json(&scan, OUTPUT_PATH) == 0)
        printf("[+] network_scan written to %s\n", OUTPUT_PATH);
    free_network_scan(&scan);
}
 
#ifdef NETWORK_SCAN_STANDALONE
int main(void)
{
    run_network_scan();
    return 0;
}
#endif
 