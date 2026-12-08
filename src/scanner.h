#ifndef WD_SCANNER_H
#define WD_SCANNER_H
#include "common.h"
void wd_scanner_init(void);
/* returns 0 on success, -1 if the file could not be read. READ-ONLY. */
int  wd_scan_file(const wchar_t *path, const WD_CONFIG *cfg, WD_RESULT *out);
#endif
