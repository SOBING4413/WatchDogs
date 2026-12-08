#ifndef WD_REPORT_H
#define WD_REPORT_H
#include "watchdogs/common.h"
void wd_report_open(const WD_CONFIG *cfg);
void wd_report_detection(const wchar_t *path, const WD_RESULT *r, const wchar_t *quarantined, const wchar_t *tag);
void wd_report_close(double seconds);
#endif
