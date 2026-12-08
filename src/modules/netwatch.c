/*
 * NETWORK WATCH - read-only view of TCP connections and their owning processes (GetExtendedTcpTable).
 * Flags: activity from malware staging folders, ports typical for C2 / miners / Tor, publicly exposed listeners.
 * No packet capture, no driver, no firewall changes.
 */
#include <winsock2.h>
#include <ws2tcpip.h>
#include <iphlpapi.h>
#include <ctype.h>
#include "watchdogs/netwatch.h"
#include "watchdogs/scanner.h"
#include "watchdogs/report.h"

typedef struct {
    int v6;
    BYTE la[16], ra[16];
    unsigned lport, rport;
    DWORD state, pid;
} CONN;

static const unsigned BAD_PORTS[] = { 4444, 5555, 1337, 31337, 6666, 6667, 9001, 9050, 3333, 14444, 8333, 12345, 54321, 0 };
static const wchar_t *STAGING[] = { L"\\temp\\", L"\\appdata\\", L"\\downloads\\", L"\\users\\public\\", L"\\programdata\\", NULL };

static int bad_port(unsigned p) {
    int i;
    for (i = 0; BAD_PORTS[i]; i++) if (BAD_PORTS[i] == p) return 1;
    return 0;
}

static int priv4(const BYTE *b) {
    return b[0] == 10 || b[0] == 127 || b[0] == 0 || (b[0] == 172 && b[1] >= 16 && b[1] <= 31) || (b[0] == 192 && b[1] == 168) || (b[0] == 169 && b[1] == 254);
}

static int priv6(const BYTE *b) {
    static const BYTE zero[16] = { 0 };
    BYTE loop[16] = { 0 };
    loop[15] = 1;
    if (!memcmp(b, zero, 16) || !memcmp(b, loop, 16)) return 1;
    if (b[0] == 0xFE && (b[1] & 0xC0) == 0x80) return 1;      /* link-local */
    if ((b[0] & 0xFE) == 0xFC) return 1;                      /* unique local */
    if (b[0] == 0 && b[10] == 0xFF && b[11] == 0xFF) return priv4(b + 12);   /* v4-mapped */
    return 0;
}

static int is_private(const CONN *c) { return c->v6 ? priv6(c->ra) : priv4(c->ra); }
static int any_local(const CONN *c) {
    static const BYTE zero[16] = { 0 };
    return c->v6 ? !memcmp(c->la, zero, 16) : !memcmp(c->la, zero, 4);
}

static void fmt_addr(const CONN *c, int remote, wchar_t *out, size_t n) {
    const BYTE *a = remote ? c->ra : c->la;
    unsigned port = remote ? c->rport : c->lport;
    wchar_t ip[64];
    if (c->v6) { if (!InetNtopW(AF_INET6, a, ip, 64)) wcscpy(ip, L"?"); }
    else _snwprintf(ip, 64, L"%u.%u.%u.%u", a[0], a[1], a[2], a[3]);
    _snwprintf(out, n, L"%ls:%u", ip, port);
}

static int fetch(CONN **out) {
    int total = 0, cap = 0, fam;
    CONN *arr = NULL;
    for (fam = 0; fam < 2; fam++) {
        DWORD sz = 0, rc, i;
        BYTE *buf;
        int af = fam ? AF_INET6 : AF_INET;
        GetExtendedTcpTable(NULL, &sz, TRUE, af, TCP_TABLE_OWNER_PID_ALL, 0);
        if (!sz) continue;
        buf = (BYTE *)malloc(sz + 4096);
        if (!buf) continue;
        sz += 4096;
        rc = GetExtendedTcpTable(buf, &sz, TRUE, af, TCP_TABLE_OWNER_PID_ALL, 0);
        if (rc == NO_ERROR) {
            DWORD cnt = *(DWORD *)buf;
            for (i = 0; i < cnt; i++) {
                CONN c;
                memset(&c, 0, sizeof c);
                if (!fam) {
                    MIB_TCPROW_OWNER_PID *r = &((MIB_TCPTABLE_OWNER_PID *)buf)->table[i];
                    c.v6 = 0; memcpy(c.la, &r->dwLocalAddr, 4); memcpy(c.ra, &r->dwRemoteAddr, 4);
                    c.lport = ntohs((u_short)r->dwLocalPort); c.rport = ntohs((u_short)r->dwRemotePort);
                    c.state = r->dwState; c.pid = r->dwOwningPid;
                } else {
                    MIB_TCP6ROW_OWNER_PID *r = &((MIB_TCP6TABLE_OWNER_PID *)buf)->table[i];
                    c.v6 = 1; memcpy(c.la, r->ucLocalAddr, 16); memcpy(c.ra, r->ucRemoteAddr, 16);
                    c.lport = ntohs((u_short)r->dwLocalPort); c.rport = ntohs((u_short)r->dwRemotePort);
                    c.state = r->dwState; c.pid = r->dwOwningPid;
                }
                if (total == cap) {
                    CONN *t = (CONN *)realloc(arr, (size_t)(cap ? cap * 2 : 256) * sizeof(CONN));
                    if (!t) break;
                    arr = t; cap = cap ? cap * 2 : 256;
                }
                arr[total++] = c;
            }
        }
        free(buf);
    }
    *out = arr;
    return total;
}

static int proc_path(DWORD pid, wchar_t *out, size_t n) {
    HANDLE h;
    DWORD len = (DWORD)n;
    if (pid <= 4) { wcscpy(out, L"System"); return 0; }
    h = OpenProcess(PROCESS_QUERY_LIMITED_INFORMATION, FALSE, pid);
    if (!h) { wcscpy(out, L"(inaccessible)"); return 0; }
    if (!QueryFullProcessImageNameW(h, 0, out, &len)) { wcscpy(out, L"(unknown)"); CloseHandle(h); return 0; }
    CloseHandle(h);
    return 1;
}

static unsigned long long key_of(const CONN *c) {
    unsigned long long h = 1469598103934665603ULL;
    int i;
    const BYTE *p = (const BYTE *)c;
    for (i = 0; i < (int)offsetof(CONN, state); i++) { h ^= p[i]; h *= 1099511628211ULL; }
    h ^= c->pid; h *= 1099511628211ULL;
    return h;
}

static const wchar_t *state_name(DWORD s) {
    switch (s) { case 2: return L"LISTEN"; case 5: return L"ESTAB"; case 8: return L"CLOSE_WAIT"; case 6: return L"FIN_WAIT"; case 11: return L"TIME_WAIT"; default: return L"OTHER"; }
}

/* analyse one connection; prints a row; returns 1 when extra risk reasons were found */
static int show(const CONN *c, const WD_CONFIG *cfg, int is_new, int *flagged) {
    wchar_t path[WD_PATH], low[WD_PATH], loc[96], rem[96];
    const wchar_t *base;
    WD_RESULT *r;
    int risky = 0, i, readable;
    readable = proc_path(c->pid, path, WD_PATH);
    for (i = 0; path[i] && i < WD_PATH - 1; i++) low[i] = (wchar_t)towlower(path[i]);
    low[i] = 0;
    base = wcsrchr(path, L'\\');
    base = base ? base + 1 : path;
    fmt_addr(c, 0, loc, 96);
    fmt_addr(c, 1, rem, 96);
    r = (WD_RESULT *)calloc(1, sizeof(WD_RESULT));
    if (!r) return 0;
    if (readable) wd_scan_file(path, cfg, r);
    if (c->state == 5 && !is_private(c)) {
        int st = 0, k;
        for (k = 0; STAGING[k]; k++) if (wcsstr(low, STAGING[k])) st = 1;
        if (st && !wd_is_trusted_path(path)) { wd_result_add(r, 25, "Network activity from a process running in a malware staging location"); risky = 1; }
        if (bad_port(c->rport)) { wd_result_add(r, 20, "Remote port %u is commonly used by C2 frameworks, miners or Tor", c->rport); risky = 1; }
    }
    if (c->state == 2 && any_local(c)) {
        int st = 0, k;
        for (k = 0; STAGING[k]; k++) if (wcsstr(low, STAGING[k])) st = 1;
        if (st && !wd_is_trusted_path(path)) { wd_result_add(r, 25, "Listening on all interfaces from a malware staging location"); risky = 1; }
        if (bad_port(c->lport)) { wd_result_add(r, 20, "Listening on port %u, a default for backdoors and remote-access tools", c->lport); risky = 1; }
    }
    wd_clear_status();
    wd_print(L"  %ls%-5lu%ls %-24.24ls %-34ls %-40ls %ls%ls%ls%ls\n", C_D, (unsigned long)c->pid, C_X, base, loc, c->state == 2 ? L"*" : rem, risky ? C_Y : C_G, state_name(c->state), C_X, is_new ? L"  +NEW" : L"");
    wd_result_finalize(r, path);
    if (r->score >= cfg->min_score && (risky || r->score >= 70)) {
        wchar_t tag[160];
        wd_count_detection(r->score);
        _snwprintf(tag, 160, L"NETWORK PID %lu %ls", (unsigned long)c->pid, c->state == 2 ? L"LISTEN" : rem);
        tag[159] = 0;
        wd_report_detection(path, r, NULL, tag);
        (*flagged)++;
    }
    free(r);
    return risky;
}

int wd_netwatch_run(const WD_CONFIG *cfg, int follow) {
    static unsigned long long seen[8192];
    int nseen = 0, flagged = 0, first = 1;
    wd_phase(L"NETWORK WATCH - TCP connections with owning process (read-only)");
    wd_print(L"  %ls%-5ls %-24ls %-34ls %-40ls %ls%ls\n", C_D, L"PID", L"PROCESS", L"LOCAL", L"REMOTE", L"STATE", C_X);
    do {
        CONN *arr = NULL;
        int n = fetch(&arr), i, shown = 0;
        for (i = 0; i < n && !g_stop; i++) {
            const CONN *c = &arr[i];
            unsigned long long k = key_of(c);
            int k2, known = 0;
            if (!((c->state == 5 && !is_private(c)) || (c->state == 2 && any_local(c)))) continue;
            for (k2 = 0; k2 < nseen; k2++) if (seen[k2] == k) { known = 1; break; }
            if (known && !first) continue;
            if (!known && nseen < 8192) seen[nseen++] = k;
            show(c, cfg, !first, &flagged);
            shown++;
        }
        if (first) wd_print(L"\n  %ls%d connection(s) of interest (established to public hosts, listeners on all interfaces). %d flagged.%ls\n", C_D, shown, flagged, C_X);
        free(arr);
        first = 0;
        if (follow && !g_stop) {
            if (!nseen) nseen = 0;
            wd_print(L"  %lsfollowing new connections... Ctrl+C to stop%ls\r", C_D, C_X);
            WaitForSingleObject(g_stop_event, 3000);
        }
    } while (follow && !g_stop);
    return flagged ? 2 : 0;
}
