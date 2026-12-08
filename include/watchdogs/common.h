/*
 * WATCH DOGS - user-mode threat guard
 * Created by sobing4413 | Contributors: oemar, whydick | Published by 4.20
 *
 * DESIGN RULES (boot safety):
 *   - pure user-mode: no driver, no service, no hook, no registry write
 *   - scanning is strictly READ-ONLY (shared read access, never locks files)
 *   - nothing is ever deleted; quarantine is opt-in, reversible, and refuses system paths
 */
#ifndef WD_COMMON_H
#define WD_COMMON_H

#ifndef UNICODE
#define UNICODE
#endif
#ifndef _UNICODE
#define _UNICODE
#endif
#ifndef _WIN32_WINNT
#define _WIN32_WINNT 0x0601
#endif
#define WIN32_LEAN_AND_MEAN
#include <windows.h>
#include <stdio.h>
#include <stdlib.h>
#include <string.h>
#include <wchar.h>
#include <stdarg.h>

#define WD_NAME       "WATCH DOGS"
#define WD_VERSION    "1.1.0"
#define WD_AUTHOR     "sobing4413"
#define WD_CONTRIB    "oemar, whydick"
#define WD_PUBLISHER  "4.20"

#define WD_PATH         1024
#define WD_MAX_LIST     32
#define WD_MAX_REASONS  24
#define WD_REASON_LEN   200

typedef struct {
    int min_score;        /* report threshold (default 40)        */
    int duty_percent;     /* 2..100 share of time spent working   */
    int cpu_limit;        /* pause while system CPU above this %  */
    int max_file_mb;      /* skip files larger than this          */
    int workers;          /* scan threads                         */
    int quarantine;       /* 0 = report only (default)            */
    int use_color;
    int full_speed;
    wchar_t quarantine_dir[WD_PATH];
    wchar_t report_path[WD_PATH];
    wchar_t config_path[WD_PATH];
    wchar_t hashlist_path[WD_PATH];
    int  mass_files;      /* ransomware canary: distinct files changed ...  */
    int  mass_secs;       /* ... within this many seconds raises an alert   */
    wchar_t watch[WD_MAX_LIST][WD_PATH];   int n_watch;
    wchar_t exclude[WD_MAX_LIST][WD_PATH]; int n_exclude;
} WD_CONFIG;

typedef struct {
    volatile LONG scanned, queued, flagged, hostile, suspect, errors;
    volatile LONG64 bytes;
} WD_STATS;

typedef struct { int pts; char text[WD_REASON_LEN]; } WD_REASON;
typedef struct {
    int score, n;
    unsigned long long size;
    char sha256[65];
    WD_REASON r[WD_MAX_REASONS];
} WD_RESULT;

extern volatile LONG g_stop;
extern HANDLE g_stop_event;
extern WD_STATS g_stats;
extern wchar_t g_self_path[WD_PATH];
extern int g_vt;
extern const wchar_t *C_R, *C_Y, *C_G, *C_M, *C_CY, *C_D, *C_W, *C_BO, *C_X, *C_GOLD, *C_PINK;

/* util.c */
void   wd_console_init(int want_color);
void   wd_print(const wchar_t *fmt, ...);
void   wd_print_gradient(const wchar_t *text, int r1, int g1, int b1, int r2, int g2, int b2);
void   wd_clear_status(void);
int    wd_read_line(wchar_t *buf, int n);
void   wd_lower_priority_process(void);
void   wd_lower_priority_thread(void);
void   wd_throttle_after(DWORD elapsed_ms, const WD_CONFIG *cfg);
int    wd_starts_with_i(const wchar_t *s, const wchar_t *prefix);
void   wd_expand(const wchar_t *in, wchar_t *out, size_t n);
wchar_t *wd_read_text_file(const wchar_t *path, size_t max_bytes);
int    wd_mkdir_p(const wchar_t *path);
void   wd_fmt_size(unsigned long long bytes, wchar_t *out, size_t n);
int    wd_utf8(const wchar_t *in, char *out, int n);
void   wd_exe_dir(wchar_t *out, size_t n);
int    wd_is_excluded(const wchar_t *path, const WD_CONFIG *cfg);
void   wd_xml_escape(const char *in, char *out, size_t n);
void   wd_xml_unescape_w(wchar_t *s);
int    wd_xml_attr(const wchar_t *tag, const wchar_t *name, wchar_t *out, int n);
void   wd_phase(const wchar_t *title);
int    wd_is_elevated(void);
void   wd_count_detection(int score);

/* config.c */
void   wd_config_defaults(WD_CONFIG *c);
int    wd_config_load(WD_CONFIG *c, const wchar_t *path);

#endif
