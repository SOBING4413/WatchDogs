#include "watchdogs/walk.h"
#include "watchdogs/queue.h"

static void walk(const wchar_t *dir, const WD_CONFIG *cfg, int depth) {
    wchar_t pat[WD_PATH], full[WD_PATH];
    WIN32_FIND_DATAW fd;
    HANDLE h;
    ULONGLONG max_bytes = (ULONGLONG)cfg->max_file_mb * 1024ull * 1024ull;
    if (g_stop || depth > 120) return;
    if (wcslen(dir) + 3 >= WD_PATH) return;
    _snwprintf(pat, WD_PATH, L"%ls\\*", dir);
    h = FindFirstFileExW(pat, FindExInfoBasic, &fd, FindExSearchNameMatch, NULL, FIND_FIRST_EX_LARGE_FETCH);
    if (h == INVALID_HANDLE_VALUE) { InterlockedIncrement(&g_stats.errors); return; }
    do {
        size_t dl = wcslen(dir), nl = wcslen(fd.cFileName);
        if (fd.cFileName[0] == L'.' && (fd.cFileName[1] == 0 || (fd.cFileName[1] == L'.' && fd.cFileName[2] == 0))) continue;
        if (dl + 1 + nl >= WD_PATH - 1) continue;
        if (fd.dwFileAttributes & FILE_ATTRIBUTE_REPARSE_POINT) continue;     /* junctions / symlinks: never followed */
        _snwprintf(full, WD_PATH, L"%ls%ls%ls", dir, (dl && dir[dl - 1] == L'\\') ? L"" : L"\\", fd.cFileName);
        if (wd_is_excluded(full, cfg)) continue;
        if (fd.dwFileAttributes & FILE_ATTRIBUTE_DIRECTORY) {
            if (_wcsicmp(fd.cFileName, L"System Volume Information") == 0) continue;
            walk(full, cfg, depth + 1);
        } else {
            ULONGLONG sz = ((ULONGLONG)fd.nFileSizeHigh << 32) | fd.nFileSizeLow;
            if (sz == 0 || sz > max_bytes) continue;
            wd_queue_push(full);
        }
    } while (!g_stop && FindNextFileW(h, &fd));
    FindClose(h);
}

void wd_walk(const wchar_t *root, const WD_CONFIG *cfg) {
    wchar_t r[WD_PATH];
    size_t l;
    wcsncpy(r, root, WD_PATH - 1); r[WD_PATH - 1] = 0;
    l = wcslen(r);
    while (l > 3 && r[l - 1] == L'\\') r[--l] = 0;       /* "C:\" keeps its slash, "C:\x\" loses it */
    if (l == 3 && r[1] == L':' && r[2] == L'\\') r[2] = 0;  /* "C:\" -> "C:" so pattern becomes "C:\*" */
    walk(r, cfg, 0);
}
