#ifndef WD_WALK_H
#define WD_WALK_H
#include "watchdogs/common.h"
void wd_walk(const wchar_t *root, const WD_CONFIG *cfg);   /* enqueue every candidate file under root */
#endif
