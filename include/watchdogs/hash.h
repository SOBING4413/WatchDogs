#ifndef WD_HASH_H
#define WD_HASH_H
#include "watchdogs/common.h"
int         wd_sha256_buffer(const BYTE *data, DWORD len, char out[65]);
int         wd_sha256_file(const wchar_t *path, char out[65]);        /* streaming, read-only */
int         wd_hashlist_load(const wchar_t *path);                    /* lines: <sha256> [name]; '#' comments */
const char *wd_hashlist_lookup(const char *hex64);                    /* NULL if not listed   */
int         wd_hashlist_count(void);
#endif
