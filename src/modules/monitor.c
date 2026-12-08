/*
 * Real-time guard. Uses ReadDirectoryChangesW (pure user-mode notifications) on the configured folders,
 * debounces events until a file stops changing, then hands it to the background workers.
 * Newly inserted removable drives are scanned once. Nothing is hooked, injected or installed.
 */
#include "watchdogs/monitor.h"
#include "watchdogs/scanner.h"
#include "watchdogs/queue.h"
#include "watchdogs/walk.h"
#include "watchdogs/report.h"

#define DEBOUNCE_MS 1500
#define TABLE_MAX   512

typedef struct {
    HANDLE h;
    OVERLAPPED ov;
    DWORD buf[16384];
    wchar_t dir[WD_PATH];
} WATCH;

typedef struct { wchar_t path[WD_PATH]; DWORD tick; int used; } PENDING;

static PENDING g_tab[TABLE_MAX];
static CRITICAL_SECTION g_tab_cs;
static const WD_CONFIG *g_cfg;

/* ---- ransomware canary: many DISTINCT files changing inside a short window ---- */
static unsigned long long g_win[2048];
static int g_win_n;
static ULONGLONG g_win_start, g_last_alert;

static unsigned long long fnv_lower(const wchar_t *s) {
    unsigned long long h = 1469598103934665603ULL;
    for (; *s; s++) { h ^= (unsigned long long)towlower(*s); h *= 1099511628211ULL; }
    return h;
}

static void canary(const wchar_t *dir, const wchar_t *path) {
    ULONGLONG now = GetTickCount64();
    unsigned long long k = fnv_lower(path);
    int i;
    if (now - g_win_start > (ULONGLONG)g_cfg->mass_secs * 1000ull) { g_win_start = now; g_win_n = 0; }
    for (i = 0; i < g_win_n; i++) if (g_win[i] == k) return;
    if (g_win_n < 2048) g_win[g_win_n++] = k;
    if (g_win_n >= g_cfg->mass_files && now - g_last_alert > 60000ull) {
        WD_RESULT *r = (WD_RESULT *)calloc(1, sizeof(WD_RESULT));
        g_last_alert = now;
        wd_clear_status();
        wd_print(L"  %ls%ls[ ALERT ]%ls %d distinct files changed within %d s in %ls : possible RANSOMWARE activity\n", C_R, C_BO, C_X, g_win_n, g_cfg->mass_secs, dir);
        if (r) {
            wd_result_add(r, 80, "Mass modification burst: %d distinct files changed within %d seconds (ransomware behavior)", g_win_n, g_cfg->mass_secs);
            wd_result_finalize(r, NULL);
            wd_count_detection(r->score);
            wd_report_detection(dir, r, NULL, L"RANSOMWARE CANARY");
            free(r);
        }
    }
}

static void touch(const wchar_t *path) {
    int i, free_slot = -1;
    DWORD now = GetTickCount();
    EnterCriticalSection(&g_tab_cs);
    for (i = 0; i < TABLE_MAX; i++) {
        if (g_tab[i].used && !_wcsicmp(g_tab[i].path, path)) { g_tab[i].tick = now; LeaveCriticalSection(&g_tab_cs); return; }
        if (!g_tab[i].used && free_slot < 0) free_slot = i;
    }
    if (free_slot >= 0) { wcsncpy(g_tab[free_slot].path, path, WD_PATH - 1); g_tab[free_slot].path[WD_PATH - 1] = 0; g_tab[free_slot].tick = now; g_tab[free_slot].used = 1; }
    LeaveCriticalSection(&g_tab_cs);
}

static DWORD WINAPI stabilizer(LPVOID arg) {
    (void)arg;
    wd_lower_priority_thread();
    while (!g_stop) {
        int i;
        WaitForSingleObject(g_stop_event, 400);
        for (i = 0; i < TABLE_MAX && !g_stop; i++) {
            wchar_t path[WD_PATH];
            int ready = 0;
            EnterCriticalSection(&g_tab_cs);
            if (g_tab[i].used && GetTickCount() - g_tab[i].tick >= DEBOUNCE_MS) { wcscpy(path, g_tab[i].path); g_tab[i].used = 0; ready = 1; }
            LeaveCriticalSection(&g_tab_cs);
            if (ready) {
                WIN32_FILE_ATTRIBUTE_DATA ad;
                if (GetFileAttributesExW(path, GetFileExInfoStandard, &ad) && !(ad.dwFileAttributes & FILE_ATTRIBUTE_DIRECTORY)) {
                    ULONGLONG sz = ((ULONGLONG)ad.nFileSizeHigh << 32) | ad.nFileSizeLow;
                    if (sz > 0 && sz <= (ULONGLONG)g_cfg->max_file_mb * 1024ull * 1024ull && !wd_is_excluded(path, g_cfg)) wd_queue_push(path);
                }
            }
        }
    }
    return 0;
}

static DWORD WINAPI usb_scan(LPVOID arg) {
    wchar_t *root = (wchar_t *)arg;
    if (!g_cfg->full_speed) wd_lower_priority_thread();
    wd_walk(root, g_cfg);
    free(root);
    return 0;
}

static int arm(WATCH *w, const wchar_t *dir) {
    w->h = CreateFileW(dir, FILE_LIST_DIRECTORY, FILE_SHARE_READ | FILE_SHARE_WRITE | FILE_SHARE_DELETE, NULL, OPEN_EXISTING,
                       FILE_FLAG_BACKUP_SEMANTICS | FILE_FLAG_OVERLAPPED, NULL);
    if (w->h == INVALID_HANDLE_VALUE) return 0;
    wcsncpy(w->dir, dir, WD_PATH - 1);
    memset(&w->ov, 0, sizeof w->ov);
    w->ov.hEvent = CreateEventW(NULL, TRUE, FALSE, NULL);
    return ReadDirectoryChangesW(w->h, w->buf, sizeof w->buf, TRUE,
                                 FILE_NOTIFY_CHANGE_FILE_NAME | FILE_NOTIFY_CHANGE_LAST_WRITE | FILE_NOTIFY_CHANGE_SIZE,
                                 NULL, &w->ov, NULL);
}

int wd_monitor_run(const WD_CONFIG *cfg) {
    WATCH *w = (WATCH *)calloc(WD_MAX_LIST, sizeof(WATCH));
    HANDLE ev[WD_MAX_LIST + 1], stab;
    int n = 0, i;
    DWORD known;
    g_cfg = cfg;
    if (!w) return 1;
    InitializeCriticalSection(&g_tab_cs);
    for (i = 0; i < cfg->n_watch && n < WD_MAX_LIST; i++) {
        DWORD a = GetFileAttributesW(cfg->watch[i]);
        if (a == INVALID_FILE_ATTRIBUTES || !(a & FILE_ATTRIBUTE_DIRECTORY)) { wd_print(L"  %ls[ -- ]%ls skipped (not found): %ls\n", C_D, C_X, cfg->watch[i]); continue; }
        if (arm(&w[n], cfg->watch[i])) { wd_print(L"  %ls[ ON ]%ls guarding %ls\n", C_G, C_X, cfg->watch[i]); ev[n] = w[n].ov.hEvent; n++; }
        else wd_print(L"  %ls[WARN]%ls cannot watch %ls (error %lu)\n", C_Y, C_X, cfg->watch[i], GetLastError());
    }
    if (n == 0) { wd_print(L"  %ls[FAIL]%ls no folders to guard. Check <Watch> in watchdogs.xml\n", C_R, C_X); free(w); return 1; }
    ev[n] = g_stop_event;
    stab = CreateThread(NULL, 0, stabilizer, NULL, 0, NULL);
    known = GetLogicalDrives();
    wd_print(L"\n  %lsGuard armed.%ls Press Ctrl+C to stand down.\n\n", C_BO, C_X);

    while (!g_stop) {
        DWORD r = WaitForMultipleObjects((DWORD)(n + 1), ev, FALSE, 3000);
        if (r == WAIT_TIMEOUT) {        /* poll for newly inserted removable drives */
            DWORD now = GetLogicalDrives(), added = now & ~known;
            int b;
            for (b = 0; b < 26 && added; b++) {
                if (added & (1u << b)) {
                    wchar_t root[4] = { (wchar_t)(L'A' + b), L':', L'\\', 0 };
                    if (GetDriveTypeW(root) == DRIVE_REMOVABLE) {
                        wchar_t *copy = (wchar_t *)malloc(8 * sizeof(wchar_t));
                        if (copy) {
                            wcscpy(copy, root);
                            wd_clear_status();
                            wd_print(L"  %ls[ USB ]%ls removable drive %ls inserted, scanning\n", C_M, C_X, root);
                            CloseHandle(CreateThread(NULL, 0, usb_scan, copy, 0, NULL));
                        }
                    }
                }
                added &= ~(1u << b);
            }
            known = now;
            continue;
        }
        if (r < WAIT_OBJECT_0 + (DWORD)n) {
            WATCH *x = &w[r - WAIT_OBJECT_0];
            DWORD bytes = 0;
            if (GetOverlappedResult(x->h, &x->ov, &bytes, FALSE) && bytes > 0) {
                BYTE *p = (BYTE *)x->buf;
                for (;;) {
                    FILE_NOTIFY_INFORMATION *fni = (FILE_NOTIFY_INFORMATION *)p;
                    size_t nl = fni->FileNameLength / sizeof(wchar_t), dl = wcslen(x->dir);
                    if (fni->Action == FILE_ACTION_ADDED || fni->Action == FILE_ACTION_MODIFIED || fni->Action == FILE_ACTION_RENAMED_NEW_NAME) {
                        if (dl + 1 + nl < WD_PATH - 1) {
                            wchar_t full[WD_PATH];
                            wcscpy(full, x->dir);
                            full[dl] = L'\\';
                            wcsncpy(full + dl + 1, fni->FileName, nl);
                            full[dl + 1 + nl] = 0;
                            if (!wd_is_excluded(full, g_cfg)) canary(x->dir, full);
                            touch(full);
                        }
                    }
                    if (!fni->NextEntryOffset) break;
                    p += fni->NextEntryOffset;
                }
            }
            ResetEvent(x->ov.hEvent);
            ReadDirectoryChangesW(x->h, x->buf, sizeof x->buf, TRUE,
                                  FILE_NOTIFY_CHANGE_FILE_NAME | FILE_NOTIFY_CHANGE_LAST_WRITE | FILE_NOTIFY_CHANGE_SIZE, NULL, &x->ov, NULL);
        } else break;       /* stop event or wait failure */
    }
    for (i = 0; i < n; i++) { CancelIo(w[i].h); CloseHandle(w[i].h); CloseHandle(w[i].ov.hEvent); }
    if (stab) { WaitForSingleObject(stab, 2000); CloseHandle(stab); }
    free(w);
    return 0;
}
