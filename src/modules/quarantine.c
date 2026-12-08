/*
 * Quarantine = REVERSIBLE move into a private folder with an XML metadata record.
 * Hard refusal list protects the operating system: anything under %SystemRoot%, Program Files or
 * ProgramData\Microsoft is never touched, so a false positive can never break boot.
 */
#include "watchdogs/quarantine.h"
#include <time.h>

static int is_protected(const wchar_t *path) {
    const wchar_t *vars[] = { L"SystemRoot", L"windir", L"ProgramFiles", L"ProgramFiles(x86)", L"ProgramW6432" };
    wchar_t b[WD_PATH];
    int i;
    for (i = 0; i < 5; i++) {
        DWORD n = GetEnvironmentVariableW(vars[i], b, WD_PATH - 2);
        if (n && n < WD_PATH - 2) {
            wcscat(b, L"\\");
            if (wd_starts_with_i(path, b)) return 1;
        }
    }
    if (GetEnvironmentVariableW(L"ProgramData", b, WD_PATH - 32)) {
        wcscat(b, L"\\Microsoft\\");
        if (wd_starts_with_i(path, b)) return 1;
    }
    if (wd_starts_with_i(path + (path[1] == L':' ? 2 : 0), L"\\Windows\\")) return 1;     /* any drive's \Windows */
    if (wd_starts_with_i(path + (path[1] == L':' ? 2 : 0), L"\\Boot\\")) return 1;
    if (wd_starts_with_i(path + (path[1] == L':' ? 2 : 0), L"\\EFI\\")) return 1;
    if (_wcsicmp(path, g_self_path) == 0) return 1;
    return 0;
}

int wd_quarantine_file(const wchar_t *path, const WD_RESULT *r, const WD_CONFIG *cfg, wchar_t *dest_out, size_t dest_n) {
    wchar_t dest[WD_PATH], meta[WD_PATH];
    const wchar_t *base = wcsrchr(path, L'\\');
    FILE *f;
    int i;
    if (is_protected(path)) return -2;
    base = base ? base + 1 : path;
    if (!wd_mkdir_p(cfg->quarantine_dir)) return -1;
    _snwprintf(dest, WD_PATH, L"%ls\\%08lX_%ls.wdq", cfg->quarantine_dir, (unsigned long)GetTickCount(), base);
    dest[WD_PATH - 1] = 0;
    _snwprintf(meta, WD_PATH, L"%ls.xml", dest);
    meta[WD_PATH - 1] = 0;
    /* metadata first: if the move fails we simply discard it, if it succeeds the file is always restorable */
    f = _wfopen(meta, L"wb");
    if (!f) return -1;
    {
        char p8[WD_PATH * 3], pe[WD_PATH * 6], te[WD_REASON_LEN * 6];
        time_t t = time(NULL);
        wd_utf8(path, p8, sizeof p8); wd_xml_escape(p8, pe, sizeof pe);
        fprintf(f, "<?xml version=\"1.0\" encoding=\"UTF-8\"?>\n<WatchDogsQuarantine>\n  <OriginalPath>%s</OriginalPath>\n  <Score>%d</Score>\n  <Time>%lld</Time>\n", pe, r->score, (long long)t);
        if (r->sha256[0]) fprintf(f, "  <Sha256>%s</Sha256>\n", r->sha256);
        for (i = 0; i < r->n; i++) { wd_xml_escape(r->r[i].text, te, sizeof te); fprintf(f, "  <Reason>%s</Reason>\n", te); }
        fprintf(f, "</WatchDogsQuarantine>\n");
    }
    fclose(f);
    if (!MoveFileExW(path, dest, MOVEFILE_COPY_ALLOWED | MOVEFILE_WRITE_THROUGH)) { DeleteFileW(meta); return -1; }
    wcsncpy(dest_out, dest, dest_n - 1); dest_out[dest_n - 1] = 0;
    return 0;
}

static void unescape_xml(wchar_t *s) {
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

static int tag_text(const wchar_t *doc, const wchar_t *tag, wchar_t *out, size_t n) {
    wchar_t open[48], close[48];
    const wchar_t *b, *e;
    size_t len;
    _snwprintf(open, 48, L"<%ls>", tag);
    _snwprintf(close, 48, L"</%ls>", tag);
    b = wcsstr(doc, open);
    if (!b) return 0;
    b += wcslen(open);
    e = wcsstr(b, close);
    if (!e) return 0;
    len = (size_t)(e - b);
    if (len >= n) len = n - 1;
    wcsncpy(out, b, len); out[len] = 0;
    unescape_xml(out);
    return 1;
}

int wd_quarantine_list(const WD_CONFIG *cfg) {
    wchar_t pat[WD_PATH];
    WIN32_FIND_DATAW fd;
    HANDLE h;
    int count = 0;
    _snwprintf(pat, WD_PATH, L"%ls\\*.wdq.xml", cfg->quarantine_dir);
    h = FindFirstFileW(pat, &fd);
    if (h == INVALID_HANDLE_VALUE) { wd_print(L"  Quarantine is empty (%ls)\n", cfg->quarantine_dir); return 0; }
    do {
        wchar_t mp[WD_PATH], orig[WD_PATH] = L"?", score[16] = L"?", *doc;
        _snwprintf(mp, WD_PATH, L"%ls\\%ls", cfg->quarantine_dir, fd.cFileName);
        doc = wd_read_text_file(mp, 1 << 20);
        if (doc) { tag_text(doc, L"OriginalPath", orig, WD_PATH); tag_text(doc, L"Score", score, 16); free(doc); }
        fd.cFileName[wcslen(fd.cFileName) - 4] = 0;       /* strip ".xml" -> id */
        wd_print(L"  %ls%ls%ls  score %ls  %ls%ls%ls\n", C_CY, fd.cFileName, C_X, score, C_D, orig, C_X);
        count++;
    } while (FindNextFileW(h, &fd));
    FindClose(h);
    wd_print(L"\n  %d item(s). Restore with:  watchdogs restore <id>\n", count);
    return count;
}

int wd_quarantine_restore(const WD_CONFIG *cfg, const wchar_t *id) {
    wchar_t dest[WD_PATH], meta[WD_PATH], orig[WD_PATH], parent[WD_PATH], *doc, *s;
    _snwprintf(dest, WD_PATH, L"%ls\\%ls", cfg->quarantine_dir, id);
    if (wcslen(id) > 4 && !_wcsicmp(id + wcslen(id) - 4, L".xml")) dest[wcslen(dest) - 4] = 0;
    _snwprintf(meta, WD_PATH, L"%ls.xml", dest);
    doc = wd_read_text_file(meta, 1 << 20);
    if (!doc || !tag_text(doc, L"OriginalPath", orig, WD_PATH)) { free(doc); wd_print(L"  %ls[FAIL]%ls no such quarantine item: %ls\n", C_R, C_X, id); return 1; }
    free(doc);
    if (GetFileAttributesW(orig) != INVALID_FILE_ATTRIBUTES) { wd_print(L"  %ls[FAIL]%ls original path already exists, refusing to overwrite:\n  %ls\n", C_R, C_X, orig); return 1; }
    wcscpy(parent, orig);
    s = wcsrchr(parent, L'\\');
    if (s) { *s = 0; wd_mkdir_p(parent); }
    if (!MoveFileExW(dest, orig, MOVEFILE_COPY_ALLOWED | MOVEFILE_WRITE_THROUGH)) { wd_print(L"  %ls[FAIL]%ls could not restore (error %lu)\n", C_R, C_X, GetLastError()); return 1; }
    DeleteFileW(meta);
    wd_print(L"  %ls[ OK ]%ls restored to %ls\n", C_G, C_X, orig);
    return 0;
}
