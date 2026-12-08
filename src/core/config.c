#include "watchdogs/common.h"

void wd_config_defaults(WD_CONFIG *c) {
    memset(c, 0, sizeof *c);
    c->mass_files = 40; c->mass_secs = 10; c->min_score = 40; c->duty_percent = 40; c->cpu_limit = 60; c->max_file_mb = 256; c->workers = 2; c->use_color = 1;
    wd_expand(L"%LOCALAPPDATA%\\WatchDogs\\Quarantine", c->quarantine_dir, WD_PATH);
    wd_expand(L"%USERPROFILE%\\Downloads", c->watch[0], WD_PATH);
    wd_expand(L"%USERPROFILE%\\Desktop", c->watch[1], WD_PATH);
    wd_expand(L"%USERPROFILE%\\Documents", c->watch[2], WD_PATH);
    wd_expand(L"%TEMP%", c->watch[3], WD_PATH);
    c->n_watch = 4;
}

/* blank out <!-- comments --> so commented-out entries are never parsed */
static void strip_comments(wchar_t *s) {
    wchar_t *p = s;
    while ((p = wcsstr(p, L"<!--")) != NULL) {
        wchar_t *e = wcsstr(p, L"-->");
        if (!e) { while (*p) *p++ = L' '; break; }
        e += 3;
        while (p < e) *p++ = L' ';
    }
}

static int truthy(const wchar_t *v) { return _wcsicmp(v, L"true") == 0 || wcscmp(v, L"1") == 0 || _wcsicmp(v, L"yes") == 0; }

static int clampi(int v, int lo, int hi) { return v < lo ? lo : (v > hi ? hi : v); }

static void get_paths(const wchar_t *doc, const wchar_t *block, wchar_t list[][WD_PATH], int *count) {
    wchar_t open[48], close[48];
    const wchar_t *b, *e, *p;
    _snwprintf(open, 48, L"<%ls>", block);
    _snwprintf(close, 48, L"</%ls>", block);
    b = wcsstr(doc, open);
    if (!b) return;
    e = wcsstr(b, close);
    if (!e) return;
    *count = 0;
    p = b;
    while ((p = wcsstr(p, L"<Path>")) != NULL && p < e && *count < WD_MAX_LIST) {
        const wchar_t *v = p + 6, *q = wcsstr(v, L"</Path>");
        wchar_t raw[WD_PATH];
        size_t len;
        if (!q || q > e) break;
        len = (size_t)(q - v);
        if (len >= WD_PATH) len = WD_PATH - 1;
        wcsncpy(raw, v, len); raw[len] = 0;
        wd_expand(raw, list[*count], WD_PATH);
        if (list[*count][0]) (*count)++;
        p = q;
    }
}

int wd_config_load(WD_CONFIG *c, const wchar_t *path) {
    wchar_t *doc = wd_read_text_file(path, 1 << 20), val[WD_PATH];
    const wchar_t *s;
    if (!doc) return 0;
    strip_comments(doc);
    s = wcsstr(doc, L"<Settings");
    if (s) {
        if (wd_xml_attr(s, L"minScore", val, 32))     c->min_score = clampi(_wtoi(val), 1, 100);
        if (wd_xml_attr(s, L"dutyPercent", val, 32))  c->duty_percent = clampi(_wtoi(val), 2, 100);
        if (wd_xml_attr(s, L"cpuLimit", val, 32))     c->cpu_limit = clampi(_wtoi(val), 10, 100);
        if (wd_xml_attr(s, L"maxFileMB", val, 32))    c->max_file_mb = clampi(_wtoi(val), 1, 4096);
        if (wd_xml_attr(s, L"workers", val, 32))      c->workers = clampi(_wtoi(val), 1, 8);
        if (wd_xml_attr(s, L"quarantine", val, 32))   c->quarantine = truthy(val);
        if (wd_xml_attr(s, L"color", val, 32))        c->use_color = truthy(val);
        if (wd_xml_attr(s, L"massChangeFiles", val, 32))   c->mass_files = clampi(_wtoi(val), 5, 5000);
        if (wd_xml_attr(s, L"massChangeSeconds", val, 32)) c->mass_secs = clampi(_wtoi(val), 2, 600);
    }
    s = wcsstr(doc, L"<QuarantineDir>");
    if (s) {
        const wchar_t *q = wcsstr(s, L"</QuarantineDir>");
        if (q) {
            size_t len = (size_t)(q - (s + 15));
            wchar_t raw[WD_PATH];
            if (len >= WD_PATH) len = WD_PATH - 1;
            wcsncpy(raw, s + 15, len); raw[len] = 0;
            wd_expand(raw, c->quarantine_dir, WD_PATH);
        }
    }
    s = wcsstr(doc, L"<HashList>");
    if (s) {
        const wchar_t *q = wcsstr(s, L"</HashList>");
        if (q) {
            size_t len = (size_t)(q - (s + 10));
            wchar_t raw[WD_PATH], exp[WD_PATH];
            if (len >= WD_PATH) len = WD_PATH - 1;
            wcsncpy(raw, s + 10, len); raw[len] = 0;
            wd_expand(raw, exp, WD_PATH);
            if (exp[1] != L':' && !(exp[0] == L'\\' && exp[1] == L'\\')) {      /* relative: resolve against the config file's folder */
                wchar_t dir[WD_PATH], *sl;
                wcsncpy(dir, path, WD_PATH - 1); dir[WD_PATH - 1] = 0;
                sl = wcsrchr(dir, L'\\');
                if (sl) { *sl = 0; _snwprintf(c->hashlist_path, WD_PATH, L"%ls\\%ls", dir, exp); } else wcsncpy(c->hashlist_path, exp, WD_PATH - 1);
            } else wcsncpy(c->hashlist_path, exp, WD_PATH - 1);
        }
    }
    get_paths(doc, L"Watch", c->watch, &c->n_watch);
    get_paths(doc, L"Exclude", c->exclude, &c->n_exclude);
    free(doc);
    return 1;
}
