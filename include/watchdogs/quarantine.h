#ifndef WD_QUARANTINE_H
#define WD_QUARANTINE_H
#include "watchdogs/common.h"
/* 0 ok, -2 protected path (refused), -1 failure */
int wd_quarantine_file(const wchar_t *path, const WD_RESULT *r, const WD_CONFIG *cfg, wchar_t *dest_out, size_t dest_n);
int wd_quarantine_list(const WD_CONFIG *cfg);
int wd_quarantine_restore(const WD_CONFIG *cfg, const wchar_t *id);
#endif
