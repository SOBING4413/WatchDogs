/*
 * WATCH DOGS - user-mode threat guard
 * Created by sobing4413 | Contributors: oemar, whydick | Published by 4.20
 */
#include "common.h"
#include "scanner.h"
#include "queue.h"
#include "walk.h"
#include "report.h"
#include "quarantine.h"
#include "monitor.h"
#include <shellapi.h>
#include <time.h>

typedef struct { const wchar_t *r[6]; } GLYPH;
static const GLYPH G_W = { { L"██╗    ██╗", L"██║    ██║", L"██║ █╗ ██║", L"██║███╗██║", L"╚███╔███╔╝", L" ╚══╝╚══╝ " } };
static const GLYPH G_A = { { L" █████╗ ", L"██╔══██╗", L"███████║", L"██╔══██║", L"██║  ██║", L"╚═╝  ╚═╝" } };
static const GLYPH G_T = { { L"████████╗", L"╚══██╔══╝", L"   ██║   ", L"   ██║   ", L"   ██║   ", L"   ╚═╝   " } };
static const GLYPH G_C = { { L" ██████╗", L"██╔════╝", L"██║     ", L"██║     ", L"╚██████╗", L" ╚═════╝" } };
static const GLYPH G_H = { { L"██╗  ██╗", L"██║  ██║", L"███████║", L"██╔══██║", L"██║  ██║", L"╚═╝  ╚═╝" } };
static const GLYPH G_SP = { { L"    ", L"    ", L"    ", L"    ", L"    ", L"    " } };
static const GLYPH G_D = { { L"██████╗ ", L"██╔══██╗", L"██║  ██║", L"██║  ██║", L"██████╔╝", L"╚═════╝ " } };
static const GLYPH G_O = { { L" ██████╗ ", L"██╔═══██╗", L"██║   ██║", L"██║   ██║", L"╚██████╔╝", L" ╚═════╝ " } };
static const GLYPH G_G = { { L" ██████╗ ", L"██╔════╝ ", L"██║  ███╗", L"██║   ██║", L"╚██████╔╝", L" ╚═════╝ " } };
static const GLYPH G_S = { { L"███████╗", L"██╔════╝", L"███████╗", L"╚════██║", L"███████║", L"╚══════╝" } };

static void banner(void) {
    const GLYPH *word[] = { &G_W, &G_A, &G_T, &G_C, &G_H, &G_SP, &G_D, &G_O, &G_G, &G_S };
    int row, k;
    wd_print(L"\n");
    for (row = 0; row < 6; row++) {
        wchar_t line[256] = L"  ";
        for (k = 0; k < 10; k++) {
            size_t w = 0, i;
            int m;
            for (m = 0; m < 6; m++) { size_t l = wcslen(word[k]->r[m]); if (l > w) w = l; }
            wcscat(line, word[k]->r[row]);
            for (i = wcslen(word[k]->r[row]); i < w; i++) wcscat(line, L" ");
        }
        wd_print_gradient(line, 0, 255, 200, 255, 40, 120);
        if (g_vt) Sleep(55);
    }
    {
        wchar_t bar[80];
        int i;
        for (i = 0; i < 70; i++) bar[i] = L'\x2501';
        bar[70] = 0;
        wd_print_gradient(bar, 255, 40, 120, 0, 255, 200);
    }
    wd_print(L"  %lsTHREAT GUARD%ls %lsv%hs   //   USER-MODE   //   READ-ONLY   //   LOW-SIGNATURE%ls\n", C_BO, C_X, C_D, WD_VERSION, C_X);
    wd_print(L"  %lsOPERATOR      %ls%ls%ls%hs%ls\n", C_D, C_X, C_GOLD, C_BO, WD_AUTHOR, C_X);
    wd_print(L"  %lsCONTRIBUTORS  %ls%ls%ls%hs%ls\n", C_D, C_X, C_W, C_BO, WD_CONTRIB, C_X);
    wd_print(L"  %lsPUBLISHED BY  %ls%ls%ls%hs%ls\n", C_D, C_X, C_PINK, C_BO, WD_PUBLISHER, C_X);
    wd_print(L"  %lsSTATUS    %lsARMED%ls   |   MODE  PASSIVE-DETECT   |   CLASS  DEFENSIVE%ls\n\n", C_D, C_G, C_D, C_X);
}

static BOOL WINAPI ctrl_handler(DWORD type) {
    (void)type;
    InterlockedExchange(&g_stop, 1);
    SetEvent(g_stop_event);
    return TRUE;
}

static void help(void) {
    wd_print(L"  USAGE   watchdogs <command> [options]\n\n"
             L"  %lsCOMMANDS%ls\n"
             L"    guard             real-time protection of the folders in watchdogs.xml (+ USB insertion scan)\n"
             L"    recon             quick scan: Downloads, Desktop, Documents, Temp, AppData\n"
             L"    sweep             full scan of all fixed drives\n"
             L"    scan <path...>    targeted scan of folders / drives\n"
             L"    qlist             list quarantined items\n"
             L"    restore <id>      restore a quarantined item to its original path\n\n"
             L"  %lsOPTIONS%ls\n"
             L"    --config <file>   XML configuration (default: watchdogs.xml next to the exe)\n"
             L"    --min-score <n>   report threshold 1-100 (default 40)\n"
             L"    --report <file>   write an XML report (opens nicely in a browser with watchdogs-report.xsl)\n"
             L"    --quarantine      move HOSTILE files (score>=70) into quarantine. OFF by default, reversible, never touches system paths\n"
             L"    --workers <n>     scan threads (default 2)\n"
             L"    --duty <n>        percent of time spent working, 2-100 (default 40)\n"
             L"    --full-speed      disable throttling and background priority\n"
             L"    --no-color        plain output\n\n", C_BO, C_X, C_BO, C_X);
}

static void quick_roots(wchar_t roots[][WD_PATH], int *n) {
    const wchar_t *t[] = { L"%USERPROFILE%\\Downloads", L"%USERPROFILE%\\Desktop", L"%USERPROFILE%\\Documents", L"%TEMP%", L"%APPDATA%" };
    int i;
    *n = 0;
    for (i = 0; i < 5; i++) {
        wchar_t p[WD_PATH];
        DWORD a;
        wd_expand(t[i], p, WD_PATH);
        a = GetFileAttributesW(p);
        if (a != INVALID_FILE_ATTRIBUTES && (a & FILE_ATTRIBUTE_DIRECTORY)) wcscpy(roots[(*n)++], p);
    }
}

static void fixed_drives(wchar_t roots[][WD_PATH], int *n) {
    DWORD mask = GetLogicalDrives();
    int b;
    *n = 0;
    for (b = 0; b < 26 && *n < WD_MAX_LIST; b++) {
        if (mask & (1u << b)) {
            wchar_t r[4] = { (wchar_t)(L'A' + b), L':', L'\\', 0 };
            if (GetDriveTypeW(r) == DRIVE_FIXED) wcscpy(roots[(*n)++], r);
        }
    }
}

typedef struct { wchar_t (*roots)[WD_PATH]; int n; const WD_CONFIG *cfg; volatile LONG done; } WALKJOB;

static DWORD WINAPI walk_thread(LPVOID p) {
    WALKJOB *j = (WALKJOB *)p;
    int i;
    if (!j->cfg->full_speed) wd_lower_priority_thread();
    for (i = 0; i < j->n && !g_stop; i++) wd_walk(j->roots[i], j->cfg);
    InterlockedExchange(&j->done, 1);
    return 0;
}

static void summary(double secs, const wchar_t *mode, int aborted) {
    wchar_t sz[32];
    const wchar_t *lvl = L"SECURE", *lc = C_G;
    wchar_t bar[80];
    int i;
    if (g_stats.hostile >= 3) { lvl = L"CRITICAL"; lc = C_R; }
    else if (g_stats.hostile > 0) { lvl = L"SEVERE"; lc = C_R; }
    else if (g_stats.suspect > 0) { lvl = L"ELEVATED"; lc = C_Y; }
    wd_fmt_size((unsigned long long)g_stats.bytes, sz, 32);
    for (i = 0; i < 70; i++) bar[i] = L'\x2550';
    bar[70] = 0;
    wd_clear_status();
    wd_print(L"\n");
    wd_print_gradient(bar, 0, 255, 200, 255, 40, 120);
    wd_print(L"  %lsMISSION DEBRIEF%ls%ls\n", C_BO, C_X, aborted ? L" (STOOD DOWN)" : L"");
    wd_print_gradient(bar, 0, 255, 200, 255, 40, 120);
    wd_print(L"  Mode           : %ls\n  Files scanned  : %ld\n  Data read      : %ls\n  Unreadable     : %ld  (run as Administrator for full access)\n  Duration       : %.1f s\n",
             mode, (long)g_stats.scanned, sz, (long)g_stats.errors, secs);
    wd_print(L"  %lsHOSTILE        : %ld%ls\n  %lsSUSPECT        : %ld%ls\n  THREAT LEVEL   : %ls%ls[ %ls ]%ls\n",
             C_R, (long)g_stats.hostile, C_X, C_Y, (long)g_stats.suspect, C_X, lc, C_BO, lvl, C_X);
    wd_print(L"\n  %lsOffline heuristics: SUSPECT is not confirmed hostile. Verify before removal. Nothing was deleted.%ls\n", C_D, C_X);
    wd_print(L"  %lsWATCH DOGS v%hs  //  operator %ls%ls%ls%hs%ls%ls  //  contributors %hs  //  published by %hs%ls\n\n",
             C_D, WD_VERSION, C_X, C_GOLD, C_BO, WD_AUTHOR, C_X, C_D, WD_CONTRIB, WD_PUBLISHER, C_X);
}

static int run_sweep(WD_CONFIG *cfg, wchar_t roots[][WD_PATH], int n) {
    WALKJOB job;
    HANDLE th;
    ULONGLONG t0 = GetTickCount64();
    const wchar_t *spin = L"|/-\\";
    int tick = 0, i, aborted;
    if (n == 0) { wd_print(L"  %ls[FAIL]%ls nothing to scan\n", C_R, C_X); return 1; }
    wd_print(L"  %lsTarget   :%ls", C_CY, C_X);
    for (i = 0; i < n; i++) wd_print(L" %ls", roots[i]);
    wd_print(L"\n  %lsMode     :%ls %ls\n", C_CY, C_X, cfg->full_speed ? L"FULL SPEED" : L"STEALTH (background priority, throttled)");
    wd_print(L"  %lsPolicy   :%ls read-only scan%ls\n", C_CY, C_X, cfg->quarantine ? L", quarantine ENABLED (reversible)" : L", report only");
    wd_print(L"  %lsCtrl+C to abort.%ls\n\n", C_D, C_X);
    wd_queue_init(1024);
    wd_report_open(cfg);
    wd_workers_start(cfg);
    job.roots = roots; job.n = n; job.cfg = cfg; job.done = 0;
    th = CreateThread(NULL, 0, walk_thread, &job, 0, NULL);
    while (!g_stop && (!job.done || wd_queue_pending() > 0)) {
        double el = (double)(GetTickCount64() - t0) / 1000.0;
        if (g_vt) wd_print(L"\r\x1b[2K%ls%lc %ld scanned | %.0f/s | %ld contacts | %lds%ls", C_D, spin[tick++ & 3], (long)g_stats.scanned,
                           el > 0.1 ? (double)g_stats.scanned / el : 0.0, (long)g_stats.flagged, (long)el, C_X);
        WaitForSingleObject(g_stop_event, 250);
    }
    if (th) { WaitForSingleObject(th, g_stop ? 3000 : INFINITE); CloseHandle(th); }
    aborted = g_stop ? 1 : 0;
    wd_workers_stop();
    {
        double secs = (double)(GetTickCount64() - t0) / 1000.0;
        wd_report_close(secs);
        summary(secs, L"SWEEP", aborted);
    }
    if (cfg->report_path[0]) wd_print(L"  XML report saved : %ls\n\n", cfg->report_path);
    return g_stats.hostile ? 2 : 0;
}

static int run_guard(WD_CONFIG *cfg) {
    ULONGLONG t0 = GetTickCount64();
    wd_print(L"  %lsMode     :%ls REAL-TIME GUARD (ReadDirectoryChangesW, user-mode)\n", C_CY, C_X);
    wd_print(L"  %lsPolicy   :%ls read-only scan%ls\n\n", C_CY, C_X, cfg->quarantine ? L", quarantine ENABLED (reversible)" : L", report only");
    wd_queue_init(1024);
    wd_report_open(cfg);
    wd_workers_start(cfg);
    wd_monitor_run(cfg);
    wd_workers_stop();
    {
        double secs = (double)(GetTickCount64() - t0) / 1000.0;
        wd_report_close(secs);
        summary(secs, L"GUARD", 1);
    }
    return 0;
}

static void default_report(WD_CONFIG *cfg) {
    wchar_t dir[WD_PATH];
    time_t t = time(NULL);
    struct tm *tmv = localtime(&t);
    wd_exe_dir(dir, WD_PATH);
    _snwprintf(cfg->report_path, WD_PATH, L"%ls\\watchdogs-report-%04d%02d%02d-%02d%02d%02d.xml", dir,
               tmv->tm_year + 1900, tmv->tm_mon + 1, tmv->tm_mday, tmv->tm_hour, tmv->tm_min, tmv->tm_sec);
}

int wmain(int argc, wchar_t **argv) {
    WD_CONFIG *cfg = (WD_CONFIG *)calloc(1, sizeof(WD_CONFIG));
    static wchar_t roots[WD_MAX_LIST][WD_PATH];
    wchar_t exe_dir[WD_PATH], cmd[32] = L"", arg_path[WD_PATH] = L"";
    int i, n_roots = 0, want_color = 1, rc = 0, interactive = 0, explicit_report = 0;
    if (!cfg) return 1;

    for (i = 1; i < argc; i++) if (!wcscmp(argv[i], L"--no-color")) want_color = 0;
    wd_console_init(want_color);
    wd_config_defaults(cfg);
    wd_exe_dir(exe_dir, WD_PATH);
    _snwprintf(cfg->config_path, WD_PATH, L"%ls\\watchdogs.xml", exe_dir);

    /* first pass: options that change where the config comes from */
    for (i = 1; i < argc; i++) if (!wcscmp(argv[i], L"--config") && i + 1 < argc) { wcsncpy(cfg->config_path, argv[i + 1], WD_PATH - 1); }
    wd_config_load(cfg, cfg->config_path);

    for (i = 1; i < argc; i++) {
        const wchar_t *a = argv[i];
        if (!wcscmp(a, L"--config") || !wcscmp(a, L"--no-color")) { if (!wcscmp(a, L"--config")) i++; }
        else if (!wcscmp(a, L"--min-score") && i + 1 < argc) { cfg->min_score = _wtoi(argv[++i]); if (cfg->min_score < 1) cfg->min_score = 1; if (cfg->min_score > 100) cfg->min_score = 100; }
        else if (!wcscmp(a, L"--workers") && i + 1 < argc) { cfg->workers = _wtoi(argv[++i]); if (cfg->workers < 1) cfg->workers = 1; if (cfg->workers > 8) cfg->workers = 8; }
        else if (!wcscmp(a, L"--duty") && i + 1 < argc) { cfg->duty_percent = _wtoi(argv[++i]); if (cfg->duty_percent < 2) cfg->duty_percent = 2; if (cfg->duty_percent > 100) cfg->duty_percent = 100; }
        else if (!wcscmp(a, L"--report") && i + 1 < argc) { wcsncpy(cfg->report_path, argv[++i], WD_PATH - 1); explicit_report = 1; }
        else if (!wcscmp(a, L"--quarantine")) cfg->quarantine = 1;
        else if (!wcscmp(a, L"--full-speed")) cfg->full_speed = 1;
        else if (a[0] == L'-') { wd_print(L"  %ls[FAIL]%ls unknown option %ls\n", C_R, C_X, a); free(cfg); return 1; }
        else if (!cmd[0]) wcsncpy(cmd, a, 31);
        else if (!wcscmp(cmd, L"scan") && n_roots < WD_MAX_LIST) wcsncpy(roots[n_roots++], a, WD_PATH - 1);
        else if (!arg_path[0]) wcsncpy(arg_path, a, WD_PATH - 1);
    }
    (void)explicit_report;

    g_stop_event = CreateEventW(NULL, TRUE, FALSE, NULL);
    SetConsoleCtrlHandler(ctrl_handler, TRUE);
    wd_scanner_init();
    banner();

    if (!cmd[0]) {      /* interactive menu */
        wchar_t ch[16];
        wd_print(L"  %lsSELECT OPERATION%ls\n", C_BO, C_X);
        wd_print(L"   %ls[1]%ls GUARD         real-time protection\n   %ls[2]%ls RECON         quick scan of high-risk folders\n"
                 L"   %ls[3]%ls FULL SWEEP    all fixed drives\n   %ls[4]%ls TARGETED      custom folder / drive\n"
                 L"   %ls[5]%ls QUARANTINE    list isolated items\n   %ls[0]%ls Stand down\n\n  watchdogs > ",
                 C_CY, C_X, C_CY, C_X, C_CY, C_X, C_CY, C_X, C_CY, C_X, C_D, C_X);
        if (!wd_read_line(ch, 16)) { free(cfg); return 0; }
        interactive = 1;
        if (ch[0] == L'1') wcscpy(cmd, L"guard");
        else if (ch[0] == L'2') wcscpy(cmd, L"recon");
        else if (ch[0] == L'3') wcscpy(cmd, L"sweep");
        else if (ch[0] == L'4') {
            wchar_t p[WD_PATH];
            wd_print(L"  Path > ");
            if (wd_read_line(p, WD_PATH) && p[0]) {
                if (p[0] == L'"') { size_t l = wcslen(p); if (l > 1 && p[l - 1] == L'"') p[l - 1] = 0; memmove(p, p + 1, (wcslen(p)) * sizeof(wchar_t)); }
                wcscpy(cmd, L"scan"); wcscpy(roots[0], p); n_roots = 1;
            }
        } else if (ch[0] == L'5') wcscpy(cmd, L"qlist");
        else { wd_print(L"\n  %lsStand down.%ls // %hs\n\n", C_D, C_X, WD_AUTHOR); free(cfg); return 0; }
        wd_print(L"\n");
    }

    if (!cfg->full_speed && wcscmp(cmd, L"qlist") && wcscmp(cmd, L"restore")) wd_lower_priority_process();

    if (!wcscmp(cmd, L"help") || !wcscmp(cmd, L"--help")) help();
    else if (!wcscmp(cmd, L"qlist")) wd_quarantine_list(cfg);
    else if (!wcscmp(cmd, L"restore")) { if (!arg_path[0]) { wd_print(L"  usage: watchdogs restore <id>   (see: watchdogs qlist)\n"); rc = 1; } else rc = wd_quarantine_restore(cfg, arg_path); }
    else if (!wcscmp(cmd, L"guard") || !wcscmp(cmd, L"watch")) { if (!cfg->report_path[0]) default_report(cfg); rc = run_guard(cfg); }
    else if (!wcscmp(cmd, L"recon")) { quick_roots(roots, &n_roots); if (!cfg->report_path[0]) default_report(cfg); rc = run_sweep(cfg, roots, n_roots); }
    else if (!wcscmp(cmd, L"sweep")) { fixed_drives(roots, &n_roots); if (!cfg->report_path[0]) default_report(cfg); rc = run_sweep(cfg, roots, n_roots); }
    else if (!wcscmp(cmd, L"scan")) { if (!cfg->report_path[0]) default_report(cfg); rc = run_sweep(cfg, roots, n_roots); }
    else { wd_print(L"  %ls[FAIL]%ls unknown command '%ls'\n\n", C_R, C_X, cmd); help(); rc = 1; }

    if (interactive) { wchar_t t[8]; wd_print(L"  %lsPress Enter to stand down...%ls", C_D, C_X); wd_read_line(t, 8); }
    free(cfg);
    return rc;
}
