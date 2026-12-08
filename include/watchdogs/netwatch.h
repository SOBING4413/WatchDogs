#ifndef WD_NETWATCH_H
#define WD_NETWATCH_H
#include "watchdogs/common.h"
/* Network Watch: TCP connections with owning process (read-only snapshot, optional follow mode). */
int wd_netwatch_run(const WD_CONFIG *cfg, int follow);
#endif
