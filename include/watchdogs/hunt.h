#ifndef WD_HUNT_H
#define WD_HUNT_H
#include "watchdogs/common.h"
/* System Hunt: processes, persistence (Run keys, Startup, Scheduled Tasks, Winlogon), hosts file, Defender tampering. Read-only. */
void wd_hunt_run(const WD_CONFIG *cfg);
#endif
