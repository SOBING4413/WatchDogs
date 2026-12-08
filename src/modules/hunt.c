/*
 * SYSTEM HUNT - read-only inspection of the running system.
 *   1. process interrogation   (impersonation of system processes, staging-folder execution, file scan)
 *   2. persistence hunt        (Run/RunOnce keys, Winlogon Shell/Userinit, Startup folders, Scheduled Tasks)
 *   3. hosts file integrity    (security vendor / update domains redirected)
 *   4. defensive posture       (Defender policy tampering, risky Defender exclusions)
 * Nothing is modified: registry access is KEY_READ only, files are opened read-only.
 */
#include "watchdogs/hunt.h"
#include "watchdogs/scanner.h"
#include "watchdogs/report.h"
#include <psapi.h>
#include <ctype.h>

static const wchar_t *SYSPROC[] = { L"svchost.exe", L"lsass.exe", L"csrss.exe", L"winlogon.exe", L"services.exe", L"smss.exe",
                                    L"wininit.exe", L"taskhostw.exe", L"spoolsv.exe", NULL };
static const wchar_t *STAGING[] = { L"\\temp\\", L"\\appdata\\", L"\\downloads\\", L"\\users\\public\\", L"\\programdata\\", NULL };
static const char *SEC_DOMAINS[] = { "windowsupdate", "update.microsoft", "defender", "kaspersky", "avast", "avg.com", "malwarebytes",
                                     "eset.com", "norton", "mcafee", "bitdefender", "virustotal", "sophos", "trendmicro", "avira", "microsoft.com", NULL };

static wchar_t g_sysroot[WD_PATH];

static void lowerw(wchar_t *dst, const wchar_t *src, size_t n) {
    size_t i;
    for (i = 0; src[i] && i < n - 1; i++) dst[i] = (wchar_t)towlower(src[i]);
    dst[i] = 0;
}

static int is_staging(const wchar_t *low) {
    int i;
    for (i = 0; STAGING[i]; i++) if (wcsstr(low, STAGING[i])) return 1;
    return 0;
}

static int in_list(const wchar_t *s, const wchar_t *const *l) {
    for (; *l; l++) if (!wcscmp(s, *l)) return 1;
    return 0;
}

static void emit(const wchar_t *shown, WD_RESULT *r, const wchar_t *tag, const WD_CONFIG *cfg, int *flagged) {
    wd_result_finalize(r, shown);
    if (r->score >= cfg->min_score) {
        wd_count_detection(r->score);
        wd_report_detection(shown, r, NULL, tag);
        (*flagged)++;
    }
}

static void done_line(const wchar_t *what, int checked, int flagged) {
    wd_print(L"  %ls[ OK ]%ls %d %ls checked, %d contact(s)\n", flagged ? C_Y : C_G, C_X, checked, what, flagged);
}

/* ------------------------------------------------------------------ phase 1: processes */
static void phase_processes(const WD_CONFIG *cfg) {
    static wchar_t seen[1024][WD_PATH];
    DWORD pids[4096], need = 0;
    int n, i, nseen = 0, checked = 0, flagged = 0, denied = 0;
    wd_phase(L"PHASE 1 // PROCESS INTERROGATION - live process verification");
    if (!EnumProcesses(pids, sizeof pids, &need)) { wd_print(L"  %ls[WARN]%ls cannot enumerate processes\n", C_Y, C_X); return; }
    n = (int)(need / sizeof(DWORD));
    for (i = 0; i < n && !g_stop; i++) {
        wchar_t exe[WD_PATH], low[WD_PATH], tag[64];
        const wchar_t *base;
        DWORD len = WD_PATH, t0 = GetTickCount();
        HANDLE h;
        WD_RESULT *r;
        int dup = 0, k;
        if (pids[i] <= 4) continue;
        h = OpenProcess(PROCESS_QUERY_LIMITED_INFORMATION, FALSE, pids[i]);
        if (!h) { denied++; continue; }
        if (!QueryFullProcessImageNameW(h, 0, exe, &len)) { CloseHandle(h); denied++; continue; }
        CloseHandle(h);
        for (k = 0; k < nseen; k++) if (!_wcsicmp(seen[k], exe)) { dup = 1; break; }
        if (dup) continue;
        if (nseen < 1024) wcscpy(seen[nseen++], exe);
        lowerw(low, exe, WD_PATH);
        base = wcsrchr(low, L'\\');
        base = base ? base + 1 : low;
        r = (WD_RESULT *)calloc(1, sizeof(WD_RESULT));
        if (!r) return;
        wd_scan_file(exe, cfg, r);
        if (in_list(base, SYSPROC)) {
            wchar_t sys32[WD_PATH];
            _snwprintf(sys32, WD_PATH, L"%ls\\system32\\", g_sysroot);
            if (!wd_starts_with_i(low, sys32)) wd_result_add(r, 75, "Impersonating system process '%ls' but running outside System32", base);
        }
        if (!wcscmp(base, L"explorer.exe")) {
            wchar_t ex[WD_PATH];
            _snwprintf(ex, WD_PATH, L"%ls\\explorer.exe", g_sysroot);
            if (_wcsicmp(low, ex)) wd_result_add(r, 70, "Impersonating explorer.exe from an unauthorized location");
        }
        if (is_staging(low) && !wd_is_trusted_path(exe)) wd_result_add(r, 10, "Process running from a common malware staging location (Temp/AppData/Downloads)");
        _snwprintf(tag, 64, L"PROCESS PID %lu", (unsigned long)pids[i]);
        emit(exe, r, tag, cfg, &flagged);
        free(r);
        checked++;
        wd_throttle_after(GetTickCount() - t0, cfg);
    }
    done_line(L"unique process images", checked, flagged);
    if (denied) wd_print(L"  %ls%d process(es) not accessible (run as Administrator to inspect them)%ls\n", C_D, denied, C_X);
}

/* ------------------------------------------------------------------ phase 2: persistence */
static void extract_exe(const wchar_t *cmd_in, wchar_t *out, size_t n) {
    wchar_t cmd[WD_PATH * 2], low[WD_PATH * 2];
    static const wchar_t *EXT[] = { L".exe", L".bat", L".cmd", L".vbs", L".js", L".ps1", L".scr", L".com", L".dll", L".lnk", L".hta", NULL };
    const wchar_t *best = NULL;
    size_t bl = 0;
    int i;
    out[0] = 0;
    wd_expand(cmd_in, cmd, WD_PATH * 2);
    {
        wchar_t *c = cmd;
        while (*c == L' ') c++;
        if (*c == L'"') {
            wchar_t *q = wcschr(c + 1, L'"');
            size_t l = q ? (size_t)(q - c - 1) : wcslen(c + 1);
            if (l >= n) l = n - 1;
            wcsncpy(out, c + 1, l); out[l] = 0;
            return;
        }
        lowerw(low, c, WD_PATH * 2);
        for (i = 0; EXT[i]; i++) {
            const wchar_t *p = wcsstr(low, EXT[i]);
            if (p && (!best || p < best)) { best = p; bl = wcslen(EXT[i]); }
        }
        if (best) {
            size_t l = (size_t)(best - low) + bl;
            if (l >= n) l = n - 1;
            wcsncpy(out, c, l); out[l] = 0;
        } else {
            size_t l = wcscspn(c, L" ");
            if (l >= n) l = n - 1;
            wcsncpy(out, c, l); out[l] = 0;
        }
    }
}

static void check_command(const wchar_t *source, const wchar_t *cmd, const WD_CONFIG *cfg, int *flagged, int *checked) {
    wchar_t exe[WD_PATH], elow[WD_PATH], shown[WD_PATH], tag[260];
    char c8[WD_PATH * 3], clow[WD_PATH * 3];
    WD_RESULT *r = (WD_RESULT *)calloc(1, sizeof(WD_RESULT)), *t = (WD_RESULT *)calloc(1, sizeof(WD_RESULT));
    int exists, i;
    static const char *LOL[] = { "powershell", "mshta", "wscript", "cscript", "rundll32", "regsvr32", NULL };
    static const char *HOT[] = { "http://", "https://", " -enc", "-encodedcommand", "\\temp\\", "\\appdata\\", NULL };
    if (!r || !t) { free(r); free(t); return; }
    (*checked)++;
    extract_exe(cmd, exe, WD_PATH);
    exists = exe[0] && GetFileAttributesW(exe) != INVALID_FILE_ATTRIBUTES && !(GetFileAttributesW(exe) & FILE_ATTRIBUTE_DIRECTORY);
    if (exists) wd_scan_file(exe, cfg, r);
    wd_utf8(cmd, c8, sizeof c8);
    wd_scan_text((const BYTE *)c8, strlen(c8), t);
    for (i = 0; i < t->n; i++) wd_result_add(r, t->r[i].pts, "Command line: %s", t->r[i].text);
    for (i = 0; c8[i] && i < (int)sizeof clow - 1; i++) clow[i] = (char)tolower((unsigned char)c8[i]);
    clow[i] = 0;
    {
        int lol = 0, hot = 0, k;
        for (k = 0; LOL[k]; k++) if (strstr(clow, LOL[k])) lol = 1;
        for (k = 0; HOT[k]; k++) if (strstr(clow, HOT[k])) hot = 1;
        if (lol && hot) wd_result_add(r, 30, "Autostart uses a LOLBin with a remote / encoded / unusual-path payload");
    }
    if (exists) {
        lowerw(elow, exe, WD_PATH);
        if (is_staging(elow) && !wd_is_trusted_path(exe)) wd_result_add(r, 15, "Autostart points to a file in a malware staging location");
        wcscpy(shown, exe);
    } else {
        wcsncpy(shown, cmd, WD_PATH - 1); shown[WD_PATH - 1] = 0;
    }
    _snwprintf(tag, 260, L"AUTOSTART %ls", source);
    tag[259] = 0;
    emit(shown, r, tag, cfg, flagged);
    free(r); free(t);
}

static void reg_run(HKEY root, const wchar_t *rname, const wchar_t *sub, REGSAM view, const WD_CONFIG *cfg, int *flagged, int *checked) {
    HKEY k;
    DWORD i;
    if (RegOpenKeyExW(root, sub, 0, KEY_READ | view, &k) != ERROR_SUCCESS) return;
    for (i = 0; !g_stop; i++) {
        wchar_t name[256], data[4096], src[400];
        DWORD nl = 256, dl = sizeof data - 2, type = 0;
        LONG rc = RegEnumValueW(k, i, name, &nl, NULL, &type, (LPBYTE)data, &dl);
        if (rc == ERROR_NO_MORE_ITEMS) break;
        if (rc != ERROR_SUCCESS || (type != REG_SZ && type != REG_EXPAND_SZ)) continue;
        data[dl / sizeof(wchar_t)] = 0;
        _snwprintf(src, 400, L"%ls\\%ls\\%ls", rname, wcsrchr(sub, L'\\') + 1, name);
        check_command(src, data, cfg, flagged, checked);
    }
    RegCloseKey(k);
}

static wchar_t *read_text_any(const wchar_t *path) {
    HANDLE h = CreateFileW(path, GENERIC_READ, FILE_SHARE_READ | FILE_SHARE_WRITE | FILE_SHARE_DELETE, NULL, OPEN_EXISTING, FILE_ATTRIBUTE_NORMAL, NULL);
    BYTE *raw;
    DWORD got = 0;
    wchar_t *w = NULL;
    if (h == INVALID_HANDLE_VALUE) return NULL;
    raw = (BYTE *)malloc(262146);
    if (!raw) { CloseHandle(h); return NULL; }
    if (!ReadFile(h, raw, 262144, &got, NULL) || got < 2) { free(raw); CloseHandle(h); return NULL; }
    CloseHandle(h);
    if (raw[0] == 0xFF && raw[1] == 0xFE) {
        size_t cnt = (got - 2) / 2;
        w = (wchar_t *)malloc((cnt + 1) * sizeof(wchar_t));
        if (w) { memcpy(w, raw + 2, cnt * 2); w[cnt] = 0; }
    } else {
        int wn = MultiByteToWideChar(CP_UTF8, 0, (char *)raw, (int)got, NULL, 0);
        w = (wchar_t *)malloc(((size_t)wn + 1) * sizeof(wchar_t));
        if (w) { MultiByteToWideChar(CP_UTF8, 0, (char *)raw, (int)got, w, wn); w[wn] = 0; }
    }
    free(raw);
    return w;
}

static void tasks_walk(const wchar_t *dir, const wchar_t *rel, const WD_CONFIG *cfg, int *flagged, int *checked, int *budget, int depth) {
    wchar_t pat[WD_PATH];
    WIN32_FIND_DATAW fd;
    HANDLE h;
    if (depth > 8 || *budget <= 0) return;
    _snwprintf(pat, WD_PATH, L"%ls\\*", dir);
    h = FindFirstFileW(pat, &fd);
    if (h == INVALID_HANDLE_VALUE) return;
    do {
        wchar_t full[WD_PATH], r2[WD_PATH];
        if (!wcscmp(fd.cFileName, L".") || !wcscmp(fd.cFileName, L"..")) continue;
        _snwprintf(full, WD_PATH, L"%ls\\%ls", dir, fd.cFileName);
        _snwprintf(r2, WD_PATH, L"%ls%ls%ls", rel, rel[0] ? L"\\" : L"", fd.cFileName);
        if (fd.dwFileAttributes & FILE_ATTRIBUTE_REPARSE_POINT) continue;
        if (fd.dwFileAttributes & FILE_ATTRIBUTE_DIRECTORY) { tasks_walk(full, r2, cfg, flagged, checked, budget, depth + 1); continue; }
        (*budget)--;
        {
            wchar_t *xml = read_text_any(full);
            if (xml) {
                wchar_t *c = wcsstr(xml, L"<Command>");
                if (c) {
                    wchar_t cmd[WD_PATH * 2], *e = wcsstr(c, L"</Command>"), *a = wcsstr(xml, L"<Arguments>"), *ae = a ? wcsstr(a, L"</Arguments>") : NULL;
                    size_t l = e ? (size_t)(e - (c + 9)) : 0, pos;
                    if (l > WD_PATH - 1) l = WD_PATH - 1;
                    wcsncpy(cmd, c + 9, l); cmd[l] = 0;
                    pos = l;
                    if (a && ae && pos + 2 < WD_PATH * 2) {
                        size_t al = (size_t)(ae - (a + 11));
                        if (pos + 1 + al >= WD_PATH * 2) al = WD_PATH * 2 - pos - 2;
                        cmd[pos++] = L' ';
                        wcsncpy(cmd + pos, a + 11, al); cmd[pos + al] = 0;
                    }
                    wd_xml_unescape_w(cmd);
                    {
                        wchar_t src[400];
                        _snwprintf(src, 400, L"TASK %ls", r2); src[399] = 0;
                        check_command(src, cmd, cfg, flagged, checked);
                    }
                }
                free(xml);
            }
        }
    } while (!g_stop && *budget > 0 && FindNextFileW(h, &fd));
    FindClose(h);
}

static void phase_persistence(const WD_CONFIG *cfg) {
    int flagged = 0, checked = 0, budget = 3000;
    wchar_t dirs[2][WD_PATH], tasks[WD_PATH];
    int d;
    wd_phase(L"PHASE 2 // PERSISTENCE HUNT - autostart, Winlogon, startup folders, scheduled tasks");
    reg_run(HKEY_CURRENT_USER, L"HKCU", L"Software\\Microsoft\\Windows\\CurrentVersion\\Run", KEY_WOW64_64KEY, cfg, &flagged, &checked);
    reg_run(HKEY_CURRENT_USER, L"HKCU", L"Software\\Microsoft\\Windows\\CurrentVersion\\RunOnce", KEY_WOW64_64KEY, cfg, &flagged, &checked);
    reg_run(HKEY_LOCAL_MACHINE, L"HKLM", L"Software\\Microsoft\\Windows\\CurrentVersion\\Run", KEY_WOW64_64KEY, cfg, &flagged, &checked);
    reg_run(HKEY_LOCAL_MACHINE, L"HKLM", L"Software\\Microsoft\\Windows\\CurrentVersion\\RunOnce", KEY_WOW64_64KEY, cfg, &flagged, &checked);
    reg_run(HKEY_LOCAL_MACHINE, L"HKLM(32)", L"Software\\Microsoft\\Windows\\CurrentVersion\\Run", KEY_WOW64_32KEY, cfg, &flagged, &checked);

    {   /* Winlogon hijack: Shell and Userinit must keep their stock values */
        HKEY k;
        if (RegOpenKeyExW(HKEY_LOCAL_MACHINE, L"Software\\Microsoft\\Windows NT\\CurrentVersion\\Winlogon", 0, KEY_READ | KEY_WOW64_64KEY, &k) == ERROR_SUCCESS) {
            const wchar_t *vals[2] = { L"Shell", L"Userinit" };
            int v;
            for (v = 0; v < 2; v++) {
                wchar_t data[1024], low[1024], path[300];
                DWORD dl = sizeof data - 2, type = 0;
                if (RegQueryValueExW(k, vals[v], NULL, &type, (LPBYTE)data, &dl) != ERROR_SUCCESS || type != REG_SZ) continue;
                data[dl / sizeof(wchar_t)] = 0;
                lowerw(low, data, 1024);
                {
                    int bad = 0;
                    if (v == 0) bad = wcscmp(low, L"explorer.exe") != 0;
                    else {
                        wchar_t exp[WD_PATH];
                        _snwprintf(exp, WD_PATH, L"%ls\\system32\\userinit.exe,", g_sysroot);
                        bad = wcscmp(low, exp) != 0 && wcsncmp(low, exp, wcslen(exp) - 1) != 0;
                        if (!bad && wcslen(low) > wcslen(exp)) bad = 1;
                    }
                    if (bad) {
                        WD_RESULT *r = (WD_RESULT *)calloc(1, sizeof(WD_RESULT));
                        if (r) {
                            wd_result_add(r, 60, "Winlogon %ls value differs from the Windows default: %ls", vals[v], data);
                            _snwprintf(path, 300, L"HKLM\\...\\Winlogon\\%ls", vals[v]);
                            emit(path, r, L"PERSISTENCE", cfg, &flagged);
                            free(r);
                        }
                    }
                    checked++;
                }
            }
            RegCloseKey(k);
        }
    }

    wd_expand(L"%APPDATA%\\Microsoft\\Windows\\Start Menu\\Programs\\Startup", dirs[0], WD_PATH);
    wd_expand(L"%ProgramData%\\Microsoft\\Windows\\Start Menu\\Programs\\StartUp", dirs[1], WD_PATH);
    for (d = 0; d < 2; d++) {
        wchar_t pat[WD_PATH];
        WIN32_FIND_DATAW fd;
        HANDLE h;
        _snwprintf(pat, WD_PATH, L"%ls\\*", dirs[d]);
        h = FindFirstFileW(pat, &fd);
        if (h == INVALID_HANDLE_VALUE) continue;
        do {
            wchar_t full[WD_PATH];
            WD_RESULT *r;
            if ((fd.dwFileAttributes & FILE_ATTRIBUTE_DIRECTORY) || !_wcsicmp(fd.cFileName, L"desktop.ini")) continue;
            _snwprintf(full, WD_PATH, L"%ls\\%ls", dirs[d], fd.cFileName);
            r = (WD_RESULT *)calloc(1, sizeof(WD_RESULT));
            if (!r) continue;
            wd_scan_file(full, cfg, r);
            if (wcsstr(fd.cFileName, L".exe") || wcsstr(fd.cFileName, L".bat") || wcsstr(fd.cFileName, L".vbs") || wcsstr(fd.cFileName, L".ps1") || wcsstr(fd.cFileName, L".js"))
                wd_result_add(r, 15, "Executable or script placed directly in a Startup folder");
            emit(full, r, L"STARTUP FOLDER", cfg, &flagged);
            free(r);
            checked++;
        } while (!g_stop && FindNextFileW(h, &fd));
        FindClose(h);
    }

    _snwprintf(tasks, WD_PATH, L"%ls\\System32\\Tasks", g_sysroot);
    tasks_walk(tasks, L"", cfg, &flagged, &checked, &budget, 0);
    done_line(L"persistence entries", checked, flagged);
}

/* ------------------------------------------------------------------ phase 3: hosts */
static void phase_hosts(const WD_CONFIG *cfg) {
    wchar_t hp[WD_PATH], *doc, *line, *ctx = NULL;
    int flagged = 0, lines = 0;
    wd_phase(L"PHASE 3 // NETWORK INTEGRITY - hosts file");
    _snwprintf(hp, WD_PATH, L"%ls\\System32\\drivers\\etc\\hosts", g_sysroot);
    doc = wd_read_text_file(hp, 4u << 20);
    if (!doc) { wd_print(L"  %ls[ -- ]%ls hosts file not readable\n", C_D, C_X); return; }
    for (line = wcstok_s(doc, L"\r\n", &ctx); line; line = wcstok_s(NULL, L"\r\n", &ctx)) {
        wchar_t *hash = wcschr(line, L'#'), lowline[1024];
        char l8[2048];
        int k, hit = 0;
        if (hash) *hash = 0;
        lowerw(lowline, line, 1024);
        if (!wcschr(lowline, L' ') && !wcschr(lowline, L'\t')) continue;
        lines++;
        wd_utf8(lowline, l8, sizeof l8);
        for (k = 0; SEC_DOMAINS[k]; k++) if (strstr(l8, SEC_DOMAINS[k])) { hit = 1; break; }
        if (hit) {
            WD_RESULT *r = (WD_RESULT *)calloc(1, sizeof(WD_RESULT));
            if (r) {
                wd_result_add(r, 45, "hosts entry redirects / blocks a security or update domain: %s", l8);
                emit(hp, r, L"HOSTS", cfg, &flagged);
                free(r);
            }
        }
    }
    free(doc);
    done_line(L"hosts entries", lines, flagged);
}

/* ------------------------------------------------------------------ phase 4: defensive posture */
static DWORD reg_dword(HKEY root, const wchar_t *sub, const wchar_t *val, int *found) {
    HKEY k;
    DWORD v = 0, sz = sizeof v, type = 0;
    *found = 0;
    if (RegOpenKeyExW(root, sub, 0, KEY_READ | KEY_WOW64_64KEY, &k) == ERROR_SUCCESS) {
        if (RegQueryValueExW(k, val, NULL, &type, (LPBYTE)&v, &sz) == ERROR_SUCCESS && type == REG_DWORD) *found = 1;
        RegCloseKey(k);
    }
    return v;
}

static void phase_defenses(const WD_CONFIG *cfg) {
    int flagged = 0, checked = 0, found;
    HKEY k;
    wd_phase(L"PHASE 4 // DEFENSIVE POSTURE - Windows Defender tampering");
    {
        DWORD v = reg_dword(HKEY_LOCAL_MACHINE, L"SOFTWARE\\Policies\\Microsoft\\Windows Defender", L"DisableAntiSpyware", &found);
        checked++;
        if (found && v == 1) {
            WD_RESULT *r = (WD_RESULT *)calloc(1, sizeof(WD_RESULT));
            if (r) { wd_result_add(r, 45, "Defender is disabled by policy (DisableAntiSpyware=1). Expected only if another AV is managing the system"); emit(L"HKLM\\SOFTWARE\\Policies\\Microsoft\\Windows Defender", r, L"DEFENSES", cfg, &flagged); free(r); }
        }
        v = reg_dword(HKEY_LOCAL_MACHINE, L"SOFTWARE\\Policies\\Microsoft\\Windows Defender\\Real-Time Protection", L"DisableRealtimeMonitoring", &found);
        checked++;
        if (found && v == 1) {
            WD_RESULT *r = (WD_RESULT *)calloc(1, sizeof(WD_RESULT));
            if (r) { wd_result_add(r, 45, "Defender real-time monitoring disabled by policy (DisableRealtimeMonitoring=1)"); emit(L"HKLM\\...\\Windows Defender\\Real-Time Protection", r, L"DEFENSES", cfg, &flagged); free(r); }
        }
    }
    if (RegOpenKeyExW(HKEY_LOCAL_MACHINE, L"SOFTWARE\\Microsoft\\Windows Defender\\Exclusions\\Paths", 0, KEY_READ | KEY_WOW64_64KEY, &k) == ERROR_SUCCESS) {
        DWORD i;
        for (i = 0; !g_stop; i++) {
            wchar_t name[WD_PATH], low[WD_PATH];
            DWORD nl = WD_PATH;
            if (RegEnumValueW(k, i, name, &nl, NULL, NULL, NULL, NULL) != ERROR_SUCCESS) break;
            checked++;
            lowerw(low, name, WD_PATH);
            if (is_staging(low) || (wcslen(low) <= 3 && low[1] == L':')) {
                WD_RESULT *r = (WD_RESULT *)calloc(1, sizeof(WD_RESULT));
                if (r) { wd_result_add(r, 45, "Defender exclusion on a risky path (malware often hides here): %ls", name); emit(name, r, L"DEFENDER EXCLUSION", cfg, &flagged); free(r); }
            }
        }
        RegCloseKey(k);
    } else wd_print(L"  %ls(Defender exclusion list is only readable as Administrator)%ls\n", C_D, C_X);
    done_line(L"defense settings", checked, flagged);
}

void wd_hunt_run(const WD_CONFIG *cfg) {
    wchar_t tmp[WD_PATH];
    if (GetEnvironmentVariableW(L"SystemRoot", tmp, WD_PATH - 1)) lowerw(g_sysroot, tmp, WD_PATH); else wcscpy(g_sysroot, L"c:\\windows");
    phase_processes(cfg);
    if (!g_stop) phase_persistence(cfg);
    if (!g_stop) phase_hosts(cfg);
    if (!g_stop) phase_defenses(cfg);
}
