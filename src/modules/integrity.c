/*
 * FILE INTEGRITY MONITOR - SHA-256 baseline of a folder and later verification.
 * Read-only on the monitored folder. Baselines are stored as XML (default: %LOCALAPPDATA%\WatchDogs\Baselines).
 * A burst of changes is reported as a possible ransomware / tampering event.
 */
#include <time.h>
#include "watchdogs/integrity.h"
#include "watchdogs/hash.h"

typedef struct {
    wchar_t *rel;
    ULONGLONG size, mtime;
    char sha[65];
    int seen;
} ENT;

typedef struct { ENT *a; int n, cap; } LIST;

static void push(LIST *l, const wchar_t *rel, ULONGLONG size, ULONGLONG mtime, const char *sha) {
    if (l->n == l->cap) {
        ENT *t = (ENT *)realloc(l->a, (size_t)(l->cap ? l->cap * 2 : 1024) * sizeof(ENT));
        if (!t) return;
        l->a = t; l->cap = l->cap ? l->cap * 2 : 1024;
    }
    l->a[l->n].rel = _wcsdup(rel);
    l->a[l->n].size = size; l->a[l->n].mtime = mtime; l->a[l->n].seen = 0;
    strncpy(l->a[l->n].sha, sha ? sha : "", 64); l->a[l->n].sha[64] = 0;
    l->n++;
}

static void free_list(LIST *l) {
    int i;
    for (i = 0; i < l->n; i++) free(l->a[i].rel);
    free(l->a);
    l->a = NULL; l->n = l->cap = 0;
}

static int cmp_ent(const void *a, const void *b) { return _wcsicmp(((const ENT *)a)->rel, ((const ENT *)b)->rel); }

/* gather files (size + mtime only); `hash` computes SHA-256 as well */
static void collect(const wchar_t *root, size_t rootlen, const wchar_t *dir, const WD_CONFIG *cfg, int hash, LIST *out, int depth) {
    wchar_t pat[WD_PATH], full[WD_PATH];
    WIN32_FIND_DATAW fd;
    HANDLE h;
    if (g_stop || depth > 100 || wcslen(dir) + 3 >= WD_PATH) return;
    _snwprintf(pat, WD_PATH, L"%ls\\*", dir);
    h = FindFirstFileExW(pat, FindExInfoBasic, &fd, FindExSearchNameMatch, NULL, FIND_FIRST_EX_LARGE_FETCH);
    if (h == INVALID_HANDLE_VALUE) { InterlockedIncrement(&g_stats.errors); return; }
    do {
        if (!wcscmp(fd.cFileName, L".") || !wcscmp(fd.cFileName, L"..")) continue;
        if (wcslen(dir) + 1 + wcslen(fd.cFileName) >= WD_PATH - 1) continue;
        if (fd.dwFileAttributes & FILE_ATTRIBUTE_REPARSE_POINT) continue;
        _snwprintf(full, WD_PATH, L"%ls\\%ls", dir, fd.cFileName);
        if (wd_is_excluded(full, cfg)) continue;
        if (fd.dwFileAttributes & FILE_ATTRIBUTE_DIRECTORY) {
            if (_wcsicmp(fd.cFileName, L"System Volume Information")) collect(root, rootlen, full, cfg, hash, out, depth + 1);
        } else {
            ULONGLONG sz = ((ULONGLONG)fd.nFileSizeHigh << 32) | fd.nFileSizeLow;
            ULONGLONG mt = ((ULONGLONG)fd.ftLastWriteTime.dwHighDateTime << 32) | fd.ftLastWriteTime.dwLowDateTime;
            char sha[65] = "";
            DWORD t0 = GetTickCount();
            if (hash && sz <= (ULONGLONG)cfg->max_file_mb * 1024ull * 1024ull) {
                if (!wd_sha256_file(full, sha)) sha[0] = 0;
                wd_throttle_after(GetTickCount() - t0, cfg);
            }
            push(out, full + rootlen + 1, sz, mt, sha);
            if ((out->n & 255) == 0 && g_vt) wd_print(L"\r\x1b[2K%ls  indexed %d files...%ls", C_D, out->n, C_X);
        }
    } while (!g_stop && FindNextFileW(h, &fd));
    FindClose(h);
}

static void norm_root(const wchar_t *in, wchar_t *out) {
    size_t l;
    wcsncpy(out, in, WD_PATH - 1); out[WD_PATH - 1] = 0;
    l = wcslen(out);
    while (l > 3 && out[l - 1] == L'\\') out[--l] = 0;
    if (l == 3 && out[1] == L':' && out[2] == L'\\') out[2] = 0;
}

static void default_baseline(const wchar_t *root, wchar_t *out) {
    wchar_t dir[WD_PATH], name[128];
    const wchar_t *b = wcsrchr(root, L'\\');
    size_t i;
    wd_expand(L"%LOCALAPPDATA%\\WatchDogs\\Baselines", dir, WD_PATH);
    wd_mkdir_p(dir);
    b = (b && b[1]) ? b + 1 : root;
    for (i = 0; b[i] && i < 100; i++) name[i] = (wcschr(L"\\/:*?\"<>| ", b[i]) ? L'_' : b[i]);
    name[i] = 0;
    if (!name[0] || !wcscmp(name, L"_")) wcscpy(name, L"root");
    _snwprintf(out, WD_PATH, L"%ls\\%ls.xml", dir, name);
}

int wd_integrity_baseline(const WD_CONFIG *cfg, const wchar_t *folder, const wchar_t *out_path) {
    wchar_t root[WD_PATH], outp[WD_PATH];
    LIST l = { 0 };
    FILE *f;
    int i;
    ULONGLONG t0 = GetTickCount64();
    DWORD a;
    norm_root(folder, root);
    a = GetFileAttributesW(root);
    if (a == INVALID_FILE_ATTRIBUTES || !(a & FILE_ATTRIBUTE_DIRECTORY)) { wd_print(L"  %ls[FAIL]%ls not a folder: %ls\n", C_R, C_X, folder); return 1; }
    if (out_path && out_path[0]) wcsncpy(outp, out_path, WD_PATH - 1); else default_baseline(root, outp);
    outp[WD_PATH - 1] = 0;
    wd_phase(L"INTEGRITY // BASELINE - recording SHA-256 of every file (read-only)");
    wd_print(L"  %lsFolder   :%ls %ls\n  %lsBaseline :%ls %ls\n\n", C_CY, C_X, root, C_CY, C_X, outp);
    collect(root, wcslen(root), root, cfg, 1, &l, 0);
    wd_clear_status();
    f = _wfopen(outp, L"wb");
    if (!f) { wd_print(L"  %ls[FAIL]%ls cannot write baseline: %ls\n", C_R, C_X, outp); free_list(&l); return 1; }
    {
        char r8[WD_PATH * 3], re[WD_PATH * 6];
        time_t t = time(NULL);
        wd_utf8(root, r8, sizeof r8); wd_xml_escape(r8, re, sizeof re);
        fprintf(f, "<?xml version=\"1.0\" encoding=\"UTF-8\"?>\n<WatchDogsBaseline version=\"%s\" root=\"%s\" created=\"%lld\" files=\"%d\">\n", WD_VERSION, re, (long long)t, l.n);
        for (i = 0; i < l.n; i++) {
            char p8[WD_PATH * 3], pe[WD_PATH * 6];
            wd_utf8(l.a[i].rel, p8, sizeof p8); wd_xml_escape(p8, pe, sizeof pe);
            fprintf(f, "  <File size=\"%llu\" mtime=\"%llu\" sha256=\"%s\">%s</File>\n", l.a[i].size, l.a[i].mtime, l.a[i].sha, pe);
        }
        fprintf(f, "</WatchDogsBaseline>\n");
    }
    fclose(f);
    wd_print(L"  %ls[ OK ]%ls baseline saved: %d files in %.1f s\n  Verify later with:  watchdogs verify \"%ls\"\n\n", C_G, C_X, l.n, (double)(GetTickCount64() - t0) / 1000.0, root);
    free_list(&l);
    return 0;
}

int wd_integrity_verify(const WD_CONFIG *cfg, const wchar_t *folder, const wchar_t *baseline_path) {
    wchar_t root[WD_PATH], bp[WD_PATH], *doc, *p;
    LIST base = { 0 }, cur = { 0 };
    int i, n_new = 0, n_mod = 0, n_del = 0, n_ok = 0, shown_new = 0, shown_mod = 0, shown_del = 0;
    DWORD a;
    ULONGLONG t0 = GetTickCount64();
    norm_root(folder, root);
    a = GetFileAttributesW(root);
    if (a == INVALID_FILE_ATTRIBUTES || !(a & FILE_ATTRIBUTE_DIRECTORY)) { wd_print(L"  %ls[FAIL]%ls not a folder: %ls\n", C_R, C_X, folder); return 1; }
    if (baseline_path && baseline_path[0]) wcsncpy(bp, baseline_path, WD_PATH - 1); else default_baseline(root, bp);
    bp[WD_PATH - 1] = 0;
    doc = wd_read_text_file(bp, 1024u << 20);
    if (!doc) { wd_print(L"  %ls[FAIL]%ls no baseline found (%ls)\n  Create one first:  watchdogs baseline \"%ls\"\n", C_R, C_X, bp, root); return 1; }
    wd_phase(L"INTEGRITY // VERIFY - comparing the folder with its baseline");
    wd_print(L"  %lsFolder   :%ls %ls\n  %lsBaseline :%ls %ls\n\n", C_CY, C_X, root, C_CY, C_X, bp);
    p = doc;
    while ((p = wcsstr(p, L"<File ")) != NULL) {
        wchar_t sz[32] = L"0", mt[32] = L"0", sha[80] = L"", *gt = wcschr(p, L'>'), *end;
        char sha8[65] = "";
        if (!gt) break;
        end = wcsstr(gt, L"</File>");
        if (!end) break;
        wd_xml_attr(p, L"size", sz, 32); wd_xml_attr(p, L"mtime", mt, 32); wd_xml_attr(p, L"sha256", sha, 80);
        {
            wchar_t rel[WD_PATH];
            size_t len = (size_t)(end - (gt + 1));
            if (len >= WD_PATH) len = WD_PATH - 1;
            wcsncpy(rel, gt + 1, len); rel[len] = 0;
            wd_xml_unescape_w(rel);
            WideCharToMultiByte(CP_UTF8, 0, sha, -1, sha8, 65, NULL, NULL);
            push(&base, rel, _wcstoui64(sz, NULL, 10), _wcstoui64(mt, NULL, 10), sha8);
        }
        p = end;
    }
    free(doc);
    qsort(base.a, (size_t)base.n, sizeof(ENT), cmp_ent);
    collect(root, wcslen(root), root, cfg, 0, &cur, 0);
    wd_clear_status();
    for (i = 0; i < cur.n && !g_stop; i++) {
        ENT key, *b;
        key.rel = cur.a[i].rel;
        b = (ENT *)bsearch(&key, base.a, (size_t)base.n, sizeof(ENT), cmp_ent);
        if (!b) {
            n_new++;
            if (shown_new++ < 100) wd_print(L"  %ls[ NEW ]%ls %ls\n", C_Y, C_X, cur.a[i].rel);
            continue;
        }
        b->seen = 1;
        if (b->size == cur.a[i].size && b->mtime == cur.a[i].mtime) { n_ok++; continue; }
        {
            wchar_t full[WD_PATH];
            char sha[65] = "";
            DWORD t1 = GetTickCount();
            _snwprintf(full, WD_PATH, L"%ls\\%ls", root, cur.a[i].rel);
            if (b->sha[0] && wd_sha256_file(full, sha) && strcmp(sha, b->sha) == 0) { n_ok++; continue; }     /* touched, content identical */
            n_mod++;
            if (shown_mod++ < 100) wd_print(L"  %ls[ MOD ]%ls %ls\n", C_R, C_X, cur.a[i].rel);
            wd_throttle_after(GetTickCount() - t1, cfg);
        }
    }
    for (i = 0; i < base.n; i++) if (!base.a[i].seen) {
        n_del++;
        if (shown_del++ < 100) wd_print(L"  %ls[ DEL ]%ls %ls\n", C_M, C_X, base.a[i].rel);
    }
    wd_print(L"\n  Unchanged %d | %lsmodified %d%ls | %lsnew %d%ls | %lsdeleted %d%ls | %.1f s\n", n_ok, C_R, n_mod, C_X, C_Y, n_new, C_X, C_M, n_del, C_X, (double)(GetTickCount64() - t0) / 1000.0);
    if (n_mod + n_del >= 50 || (base.n > 0 && (n_mod + n_del) * 4 >= base.n && n_mod + n_del >= 10))
        wd_print(L"  %ls[ ALERT ]%ls Mass change detected: possible ransomware activity or tampering. Isolate the machine and keep this report.\n", C_R, C_X);
    else if (n_mod + n_new + n_del == 0) wd_print(L"  %ls[ OK ]%ls folder matches the baseline exactly.\n", C_G, C_X);
    wd_print(L"\n");
    free_list(&base); free_list(&cur);
    return (n_mod + n_new + n_del) ? 2 : 0;
}
