#include "watchdogs/common.h"
#include <time.h>

#ifndef ENABLE_VIRTUAL_TERMINAL_PROCESSING
#define ENABLE_VIRTUAL_TERMINAL_PROCESSING 0x0004
#endif
#ifndef PROCESS_MODE_BACKGROUND_BEGIN
#define PROCESS_MODE_BACKGROUND_BEGIN 0x00100000
#endif
#ifndef THREAD_MODE_BACKGROUND_BEGIN
#define THREAD_MODE_BACKGROUND_BEGIN 0x00010000
#endif

volatile LONG g_stop = 0;
HANDLE g_stop_event = NULL;
WD_STATS g_stats;
wchar_t g_self_path[WD_PATH];
int g_vt = 0;
const wchar_t *C_R = L"", *C_Y = L"", *C_G = L"", *C_M = L"", *C_CY = L"", *C_D = L"", *C_W = L"", *C_BO = L"", *C_X = L"", *C_GOLD = L"", *C_PINK = L"";

static HANDLE g_out;
static int g_console;
static CRITICAL_SECTION g_print_cs, g_cpu_cs;

void wd_console_init(int want_color) {
    DWORD mode = 0;
    InitializeCriticalSection(&g_print_cs);
    InitializeCriticalSection(&g_cpu_cs);
    g_out = GetStdHandle(STD_OUTPUT_HANDLE);
    g_console = GetConsoleMode(g_out, &mode) ? 1 : 0;
    if (g_console && want_color && SetConsoleMode(g_out, mode | ENABLE_VIRTUAL_TERMINAL_PROCESSING)) g_vt = 1;
    if (g_vt) {
        C_R = L"\x1b[91m"; C_Y = L"\x1b[93m"; C_G = L"\x1b[92m"; C_M = L"\x1b[95m"; C_CY = L"\x1b[96m";
        C_D = L"\x1b[90m"; C_W = L"\x1b[97m"; C_BO = L"\x1b[1m"; C_X = L"\x1b[0m"; C_GOLD = L"\x1b[38;2;255;215;0m"; C_PINK = L"\x1b[38;2;255;40;120m";
    }
    SetConsoleTitleW(L"WATCH DOGS v" L"1.1.0" L" | by sobing4413");
    GetModuleFileNameW(NULL, g_self_path, WD_PATH);
}

void wd_print(const wchar_t *fmt, ...) {
    wchar_t buf[4096];
    va_list ap;
    int n;
    DWORD w;
    va_start(ap, fmt);
    n = _vsnwprintf(buf, 4095, fmt, ap);
    va_end(ap);
    if (n < 0 || n > 4095) n = 4095;
    buf[n] = 0;
    EnterCriticalSection(&g_print_cs);
    if (g_console) {
        WriteConsoleW(g_out, buf, (DWORD)n, &w, NULL);
    } else {
        char u8[16384];
        int m = WideCharToMultiByte(CP_UTF8, 0, buf, n, u8, sizeof u8, NULL, NULL);
        if (m > 0) WriteFile(g_out, u8, (DWORD)m, &w, NULL);
    }
    LeaveCriticalSection(&g_print_cs);
}

void wd_clear_status(void) { if (g_vt) wd_print(L"\r\x1b[2K"); }

void wd_print_gradient(const wchar_t *text, int r1, int g1, int b1, int r2, int g2, int b2) {
    wchar_t out[8192];
    size_t len = wcslen(text), pos = 0, i;
    if (!g_vt) { wd_print(L"%ls\n", text); return; }
    for (i = 0; i < len && pos < 8100; i++) {
        int t = len > 1 ? (int)(i * 1000 / (len - 1)) : 0;
        int r = r1 + (r2 - r1) * t / 1000, g = g1 + (g2 - g1) * t / 1000, b = b1 + (b2 - b1) * t / 1000;
        pos += (size_t)_snwprintf(out + pos, 8192 - pos, L"\x1b[38;2;%d;%d;%dm%lc", r, g, b, text[i]);
    }
    _snwprintf(out + pos, 8192 - pos, L"\x1b[0m\n");
    wd_print(L"%ls", out);
}

int wd_read_line(wchar_t *buf, int n) {
    DWORD got = 0;
    HANDLE in = GetStdHandle(STD_INPUT_HANDLE);
    if (!ReadConsoleW(in, buf, (DWORD)(n - 1), &got, NULL)) return 0;
    buf[got] = 0;
    while (got > 0 && (buf[got - 1] == L'\r' || buf[got - 1] == L'\n' || buf[got - 1] == L' ')) buf[--got] = 0;
    return 1;
}

void wd_lower_priority_process(void) {
    HANDLE h = GetCurrentProcess();
    /* background mode lowers CPU, I/O and memory priority; falls back to idle class */
    if (!SetPriorityClass(h, PROCESS_MODE_BACKGROUND_BEGIN)) SetPriorityClass(h, IDLE_PRIORITY_CLASS);
}

void wd_lower_priority_thread(void) { SetThreadPriority(GetCurrentThread(), THREAD_MODE_BACKGROUND_BEGIN); }

static ULONGLONG ft64(FILETIME f) { return ((ULONGLONG)f.dwHighDateTime << 32) | f.dwLowDateTime; }

static int cpu_busy_pct(void) {
    static ULONGLONG li, lk, lu;
    static DWORD last;
    static int val;
    DWORD now = GetTickCount();
    EnterCriticalSection(&g_cpu_cs);
    if (now - last >= 1000) {
        FILETIME i, k, u;
        if (GetSystemTimes(&i, &k, &u)) {
            ULONGLONG I = ft64(i), K = ft64(k), U = ft64(u);
            if (lk) {
                ULONGLONG di = I - li, dt = (K - lk) + (U - lu);
                val = dt ? (int)(100 - (di * 100 / dt)) : 0;
                if (val < 0) val = 0;
            }
            li = I; lk = K; lu = U;
        }
        last = now;
    }
    LeaveCriticalSection(&g_cpu_cs);
    return val;
}

void wd_throttle_after(DWORD elapsed_ms, const WD_CONFIG *cfg) {
    DWORD waited = 0;
    if (cfg->full_speed) return;
    if (cfg->duty_percent < 100) {
        DWORD wait = (DWORD)((ULONGLONG)elapsed_ms * (100 - cfg->duty_percent) / (cfg->duty_percent ? cfg->duty_percent : 1));
        if (wait > 3000) wait = 3000;
        if (wait) WaitForSingleObject(g_stop_event, wait);
    }
    while (!g_stop && cpu_busy_pct() > cfg->cpu_limit && waited < 30000) {   /* yield to the user's workload */
        WaitForSingleObject(g_stop_event, 500);
        waited += 500;
    }
}

int wd_starts_with_i(const wchar_t *s, const wchar_t *prefix) {
    size_t n = wcslen(prefix);
    return n && _wcsnicmp(s, prefix, n) == 0;
}

void wd_expand(const wchar_t *in, wchar_t *out, size_t n) {
    DWORD r = ExpandEnvironmentStringsW(in, out, (DWORD)n);
    if (!r || r > n) { wcsncpy(out, in, n - 1); out[n - 1] = 0; }
}

wchar_t *wd_read_text_file(const wchar_t *path, size_t max_bytes) {
    HANDLE h = CreateFileW(path, GENERIC_READ, FILE_SHARE_READ | FILE_SHARE_WRITE, NULL, OPEN_EXISTING, FILE_ATTRIBUTE_NORMAL, NULL);
    LARGE_INTEGER sz;
    char *raw;
    wchar_t *w;
    DWORD got = 0;
    int wn, skip = 0;
    if (h == INVALID_HANDLE_VALUE) return NULL;
    if (!GetFileSizeEx(h, &sz) || sz.QuadPart <= 0 || (size_t)sz.QuadPart > max_bytes) { CloseHandle(h); return NULL; }
    raw = (char *)malloc((size_t)sz.QuadPart + 1);
    if (!raw) { CloseHandle(h); return NULL; }
    if (!ReadFile(h, raw, (DWORD)sz.QuadPart, &got, NULL)) { free(raw); CloseHandle(h); return NULL; }
    CloseHandle(h);
    if (got >= 3 && (unsigned char)raw[0] == 0xEF && (unsigned char)raw[1] == 0xBB && (unsigned char)raw[2] == 0xBF) skip = 3;
    wn = MultiByteToWideChar(CP_UTF8, 0, raw + skip, (int)got - skip, NULL, 0);
    w = (wchar_t *)malloc(((size_t)wn + 1) * sizeof(wchar_t));
    if (w) { MultiByteToWideChar(CP_UTF8, 0, raw + skip, (int)got - skip, w, wn); w[wn] = 0; }
    free(raw);
    return w;
}

int wd_mkdir_p(const wchar_t *path) {
    wchar_t tmp[WD_PATH];
    size_t i, len = wcslen(path);
    if (len >= WD_PATH) return 0;
    wcscpy(tmp, path);
    for (i = 3; i < len; i++) {
        if (tmp[i] == L'\\') { tmp[i] = 0; CreateDirectoryW(tmp, NULL); tmp[i] = L'\\'; }
    }
    CreateDirectoryW(tmp, NULL);
    return GetFileAttributesW(tmp) != INVALID_FILE_ATTRIBUTES;
}

void wd_fmt_size(unsigned long long bytes, wchar_t *out, size_t n) {
    const wchar_t *u[] = { L"B", L"KB", L"MB", L"GB", L"TB" };
    double v = (double)bytes;
    int i = 0;
    while (v >= 1024.0 && i < 4) { v /= 1024.0; i++; }
    _snwprintf(out, n, L"%.1f %ls", v, u[i]);
}

int wd_utf8(const wchar_t *in, char *out, int n) {
    int m = WideCharToMultiByte(CP_UTF8, 0, in, -1, out, n, NULL, NULL);
    if (m <= 0) { out[0] = 0; return 0; }
    return m;
}

void wd_exe_dir(wchar_t *out, size_t n) {
    wchar_t *s;
    GetModuleFileNameW(NULL, out, (DWORD)n);
    s = wcsrchr(out, L'\\');
    if (s) *s = 0;
}

int wd_is_excluded(const wchar_t *path, const WD_CONFIG *cfg) {
    int i;
    if (_wcsicmp(path, g_self_path) == 0) return 1;
    if (cfg->quarantine_dir[0] && wd_starts_with_i(path, cfg->quarantine_dir)) return 1;
    if (cfg->report_path[0] && _wcsicmp(path, cfg->report_path) == 0) return 1;
    for (i = 0; i < cfg->n_exclude; i++) if (cfg->exclude[i][0] && wd_starts_with_i(path, cfg->exclude[i])) return 1;
    return 0;
}

void wd_xml_escape(const char *in, char *out, size_t n) {
    size_t o = 0;
    for (; *in && o + 8 < n; in++) {
        switch (*in) {
            case '&': memcpy(out + o, "&amp;", 5); o += 5; break;
            case '<': memcpy(out + o, "&lt;", 4); o += 4; break;
            case '>': memcpy(out + o, "&gt;", 4); o += 4; break;
            case '"': memcpy(out + o, "&quot;", 6); o += 6; break;
            case '\'': memcpy(out + o, "&apos;", 6); o += 6; break;
            default: out[o++] = *in;
        }
    }
    out[o] = 0;
}

void wd_xml_unescape_w(wchar_t *s) {
    wchar_t *o = s;
    while (*s) {
        if (*s == L'&') {
            if (!wcsncmp(s, L"&amp;", 5)) { *o++ = L'&'; s += 5; continue; }
            if (!wcsncmp(s, L"&lt;", 4)) { *o++ = L'<'; s += 4; continue; }
            if (!wcsncmp(s, L"&gt;", 4)) { *o++ = L'>'; s += 4; continue; }
            if (!wcsncmp(s, L"&quot;", 6)) { *o++ = L'"'; s += 6; continue; }
            if (!wcsncmp(s, L"&apos;", 6)) { *o++ = L'\''; s += 6; continue; }
        }
        *o++ = *s++;
    }
    *o = 0;
}

/* attribute value inside the opening tag that starts at `tag` (up to the first '>') */
int wd_xml_attr(const wchar_t *tag, const wchar_t *name, wchar_t *out, int n) {
    const wchar_t *end = wcschr(tag, L'>'), *p = tag;
    wchar_t key[64];
    size_t kl;
    _snwprintf(key, 64, L"%ls=\"", name);
    kl = wcslen(key);
    while ((p = wcsstr(p, key)) != NULL && (!end || p < end)) {
        if (p > tag && (p[-1] == L' ' || p[-1] == L'\t' || p[-1] == L'\n' || p[-1] == L'\r')) {
            const wchar_t *v = p + kl, *q = wcschr(v, L'"');
            size_t len;
            if (!q) return 0;
            len = (size_t)(q - v);
            if ((int)len >= n) len = (size_t)n - 1;
            wcsncpy(out, v, len); out[len] = 0;
            wd_xml_unescape_w(out);
            return 1;
        }
        p++;
    }
    return 0;
}

void wd_phase(const wchar_t *title) {
    wchar_t line[300];
    _snwprintf(line, 300, L"[>] %ls", title);
    line[299] = 0;
    wd_print(L"\n");
    wd_print_gradient(line, 0, 255, 200, 255, 40, 120);
}

int wd_is_elevated(void) {
    HANDLE t = NULL;
    TOKEN_ELEVATION e;
    DWORD sz = 0;
    int r = 0;
    if (OpenProcessToken(GetCurrentProcess(), TOKEN_QUERY, &t)) {
        if (GetTokenInformation(t, TokenElevation, &e, sizeof e, &sz)) r = e.TokenIsElevated ? 1 : 0;
        CloseHandle(t);
    }
    return r;
}

void wd_count_detection(int score) {
    InterlockedIncrement(&g_stats.flagged);
    if (score >= 70) InterlockedIncrement(&g_stats.hostile); else InterlockedIncrement(&g_stats.suspect);
}
