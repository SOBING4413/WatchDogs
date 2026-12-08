#ifndef WD_QUEUE_H
#define WD_QUEUE_H
#include "watchdogs/common.h"
int   wd_queue_init(int capacity);
void  wd_queue_push(const wchar_t *path);              /* blocks while full (honours g_stop) */
int   wd_queue_pop(wchar_t *out, DWORD timeout_ms);    /* 1 = item, 0 = timeout              */
void  wd_queue_done(void);                             /* call after an item is fully handled */
LONG  wd_queue_pending(void);
void  wd_workers_start(const WD_CONFIG *cfg);
void  wd_workers_stop(void);                           /* waits for threads to exit           */
#endif
