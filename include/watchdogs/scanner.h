#ifndef WD_SCANNER_H
#define WD_SCANNER_H
#include "watchdogs/common.h"
void wd_scanner_init(void);
/* returns 0 on success, -1 if the file could not be read. READ-ONLY. */
int  wd_scan_file(const wchar_t *path, const WD_CONFIG *cfg, WD_RESULT *out);
/* run the text signatures over an arbitrary buffer (commands, task arguments ...) */
void wd_scan_text(const BYTE *data, size_t n, WD_RESULT *r);
/* build / adjust results from other modules */
void wd_result_add(WD_RESULT *r, int pts, const char *fmt, ...);
void wd_result_finalize(WD_RESULT *r, const wchar_t *path);   /* recompute score, trusted-location discount, sort */
int  wd_is_trusted_path(const wchar_t *path);
#endif
