#include "watchdogs/report.h"
#include <time.h>

static FILE *g_xml;
static CRITICAL_SECTION g_cs;
static int g_init;

void wd_report_open(const WD_CONFIG *cfg) {
    time_t t = time(NULL);
    char stamp[32], ver[256];
    struct tm *tmv = localtime(&t);
    if (!g_init) { InitializeCriticalSection(&g_cs); g_init = 1; }
    if (!cfg->report_path[0]) return;
    g_xml = _wfopen(cfg->report_path, L"wb");
    if (!g_xml) { wd_print(L"%ls[WARN]%ls cannot write report: %ls\n", C_Y, C_X, cfg->report_path); return; }
    strftime(stamp, sizeof stamp, "%Y-%m-%dT%H:%M:%S", tmv);
    snprintf(ver, sizeof ver, "version=\"%s\" author=\"%s\" contributors=\"%s\" publisher=\"%s\"", WD_VERSION, WD_AUTHOR, WD_CONTRIB, WD_PUBLISHER);
    fprintf(g_xml, "<?xml version=\"1.0\" encoding=\"UTF-8\"?>\n<?xml-stylesheet type=\"text/xsl\" href=\"watchdogs-report.xsl\"?>\n"
                   "<WatchDogsReport %s generated=\"%s\">\n", ver, stamp);
    fflush(g_xml);
}

void wd_report_detection(const wchar_t *path, const WD_RESULT *r, const wchar_t *quar, const wchar_t *src) {
    int i;
    wchar_t sz[32];
    const wchar_t *tag = r->score >= 70 ? L"HOSTILE" : L"SUSPECT";
    wchar_t szs[48] = L"", srcs[200] = L"";
    const wchar_t *col = r->score >= 70 ? C_R : C_Y;
    wd_fmt_size(r->size, sz, 32);
    if (r->size) _snwprintf(szs, 48, L"  %ls(%ls)%ls", C_D, sz, C_X);
    if (src && src[0]) _snwprintf(srcs, 200, L"  %ls[%ls]%ls", C_M, src, C_X);
    wd_clear_status();
    {   /* console block is printed atomically so concurrent workers never interleave */
        wchar_t blk[4096];
        size_t pos = 0;
        int shown = r->n > 8 ? 8 : r->n;
        pos += (size_t)_snwprintf(blk + pos, 4096 - pos, L"%ls%ls[ %-7ls ]%ls %lsscore %3d/100%ls  %ls%ls%ls%ls%ls\n", col, C_BO, tag, C_X, col, r->score, C_X, C_W, path, C_X, szs, srcs);
        for (i = 0; i < shown && pos < 3500; i++)
            pos += (size_t)_snwprintf(blk + pos, 4096 - pos, L"   %ls%ls%ls %hs %ls(+%d)%ls\n", C_D, i == shown - 1 ? L"\x2514\x2500" : L"\x251C\x2500", C_X, r->r[i].text, C_D, r->r[i].pts, C_X);
        if (quar && quar[0] && pos < 3800) pos += (size_t)_snwprintf(blk + pos, 4096 - pos, L"   %ls-> quarantine: %ls%ls\n", C_M, quar, C_X);
        wd_print(L"%ls", blk);
    }
    if (!g_xml) return;
    EnterCriticalSection(&g_cs);
    {
        char p8[WD_PATH * 3], pe[WD_PATH * 6], q8[WD_PATH * 3], qe[WD_PATH * 6], te[WD_REASON_LEN * 6];
        wd_utf8(path, p8, sizeof p8); wd_xml_escape(p8, pe, sizeof pe);
        {
            char s8[600], se[1200];
            s8[0] = 0; se[0] = 0;
            if (src && src[0]) { wd_utf8(src, s8, sizeof s8); wd_xml_escape(s8, se, sizeof se); }
            fprintf(g_xml, "  <Detection verdict=\"%ls\" score=\"%d\" size=\"%llu\" source=\"%s\">\n    <Path>%s</Path>\n", tag, r->score, r->size, se, pe);
        }
        if (r->sha256[0]) fprintf(g_xml, "    <Sha256>%s</Sha256>\n", r->sha256);
        for (i = 0; i < r->n; i++) { wd_xml_escape(r->r[i].text, te, sizeof te); fprintf(g_xml, "    <Reason points=\"%d\">%s</Reason>\n", r->r[i].pts, te); }
        if (quar && quar[0]) { wd_utf8(quar, q8, sizeof q8); wd_xml_escape(q8, qe, sizeof qe); fprintf(g_xml, "    <Quarantine>%s</Quarantine>\n", qe); }
        fprintf(g_xml, "  </Detection>\n");
        fflush(g_xml);
    }
    LeaveCriticalSection(&g_cs);
}

void wd_report_close(double seconds) {
    if (!g_xml) return;
    fprintf(g_xml, "  <Summary scanned=\"%ld\" flagged=\"%ld\" hostile=\"%ld\" suspect=\"%ld\" errors=\"%ld\" bytes=\"%lld\" seconds=\"%.1f\"/>\n</WatchDogsReport>\n",
            (long)g_stats.scanned, (long)g_stats.flagged, (long)g_stats.hostile, (long)g_stats.suspect, (long)g_stats.errors, (long long)g_stats.bytes, seconds);
    fclose(g_xml);
    g_xml = NULL;
}
