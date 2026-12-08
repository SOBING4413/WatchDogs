/* Bounded path queue + background-priority worker threads (shared by sweep and real-time guard). */
#include "watchdogs/queue.h"
#include "watchdogs/scanner.h"
#include "watchdogs/report.h"
#include "watchdogs/quarantine.h"

typedef struct { wchar_t path[WD_PATH]; } ITEM;

static ITEM *g_items;
static int g_cap, g_head, g_tail;
static CRITICAL_SECTION g_cs;
static HANDLE g_sem_items, g_sem_slots;
static volatile LONG g_pending;
static HANDLE g_threads[8];
static int g_nthreads;
static const WD_CONFIG *g_cfg;

int wd_queue_init(int capacity) {
    g_items = (ITEM *)calloc((size_t)capacity, sizeof(ITEM));
    if (!g_items) return 0;
    g_cap = capacity; g_head = g_tail = 0; g_pending = 0;
    InitializeCriticalSection(&g_cs);
    g_sem_items = CreateSemaphoreW(NULL, 0, capacity, NULL);
    g_sem_slots = CreateSemaphoreW(NULL, capacity, capacity, NULL);
    return g_sem_items && g_sem_slots;
}

void wd_queue_push(const wchar_t *path) {
    while (!g_stop) {
        if (WaitForSingleObject(g_sem_slots, 300) == WAIT_OBJECT_0) {
            EnterCriticalSection(&g_cs);
            wcsncpy(g_items[g_tail].path, path, WD_PATH - 1);
            g_items[g_tail].path[WD_PATH - 1] = 0;
            g_tail = (g_tail + 1) % g_cap;
            LeaveCriticalSection(&g_cs);
            InterlockedIncrement(&g_pending);
            InterlockedIncrement(&g_stats.queued);
            ReleaseSemaphore(g_sem_items, 1, NULL);
            return;
        }
    }
}

int wd_queue_pop(wchar_t *out, DWORD timeout_ms) {
    if (WaitForSingleObject(g_sem_items, timeout_ms) != WAIT_OBJECT_0) return 0;
    EnterCriticalSection(&g_cs);
    wcscpy(out, g_items[g_head].path);
    g_head = (g_head + 1) % g_cap;
    LeaveCriticalSection(&g_cs);
    ReleaseSemaphore(g_sem_slots, 1, NULL);
    return 1;
}

void wd_queue_done(void) { InterlockedDecrement(&g_pending); }
LONG wd_queue_pending(void) { return g_pending; }

static DWORD WINAPI worker_proc(LPVOID arg) {
    wchar_t path[WD_PATH];
    WD_RESULT *res = (WD_RESULT *)malloc(sizeof(WD_RESULT));
    (void)arg;
    if (!res) return 1;
    if (!g_cfg->full_speed) wd_lower_priority_thread();
    while (!g_stop) {
        DWORD t0;
        int rc;
        if (!wd_queue_pop(path, 400)) continue;
        t0 = GetTickCount();
        if (!wd_is_excluded(path, g_cfg)) {
            rc = wd_scan_file(path, g_cfg, res);
            if (rc == 0) {
                InterlockedIncrement(&g_stats.scanned);
                InterlockedExchangeAdd64(&g_stats.bytes, (LONG64)res->size);
                if (res->score >= g_cfg->min_score) {
                    wchar_t qpath[WD_PATH];
                    qpath[0] = 0;
                    InterlockedIncrement(&g_stats.flagged);
                    if (res->score >= 70) InterlockedIncrement(&g_stats.hostile); else InterlockedIncrement(&g_stats.suspect);
                    if (g_cfg->quarantine && res->score >= 70) {
                        int q = wd_quarantine_file(path, res, g_cfg, qpath, WD_PATH);
                        if (q == -2) wcscpy(qpath, L"(refused: protected system path)");
                        else if (q != 0) qpath[0] = 0;
                    }
                    wd_report_detection(path, res, qpath, NULL);
                }
            } else {
                InterlockedIncrement(&g_stats.errors);
            }
        }
        wd_queue_done();
        wd_throttle_after(GetTickCount() - t0, g_cfg);
    }
    free(res);
    return 0;
}

void wd_workers_start(const WD_CONFIG *cfg) {
    int i;
    g_cfg = cfg;
    g_nthreads = cfg->workers > 8 ? 8 : (cfg->workers < 1 ? 1 : cfg->workers);
    for (i = 0; i < g_nthreads; i++) g_threads[i] = CreateThread(NULL, 0, worker_proc, NULL, 0, NULL);
}

void wd_workers_stop(void) {
    int i;
    InterlockedExchange(&g_stop, 1);
    SetEvent(g_stop_event);
    for (i = 0; i < g_nthreads; i++) if (g_threads[i]) { WaitForSingleObject(g_threads[i], 5000); CloseHandle(g_threads[i]); g_threads[i] = NULL; }
    g_nthreads = 0;
}
