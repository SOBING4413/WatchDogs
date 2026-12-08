#ifndef WD_INTEGRITY_H
#define WD_INTEGRITY_H
#include "watchdogs/common.h"
/* File Integrity Monitor: SHA-256 baseline of a folder and later verification (new / modified / deleted). */
int wd_integrity_baseline(const WD_CONFIG *cfg, const wchar_t *folder, const wchar_t *out_path);
int wd_integrity_verify(const WD_CONFIG *cfg, const wchar_t *folder, const wchar_t *baseline_path);
#endif
