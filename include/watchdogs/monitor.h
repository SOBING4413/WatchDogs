#ifndef WD_MONITOR_H
#define WD_MONITOR_H
#include "watchdogs/common.h"
int wd_monitor_run(const WD_CONFIG *cfg);   /* real-time guard; blocks until g_stop */
#endif
