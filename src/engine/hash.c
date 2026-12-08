/* SHA-256 (Windows CryptoAPI, user-mode) and the SHA-256 blocklist. */
#include "watchdogs/hash.h"
#include <wincrypt.h>
#include <ctype.h>

static void to_hex(const BYTE *d, char out[65]) {
    int i;
    for (i = 0; i < 32; i++) sprintf(out + i * 2, "%02x", d[i]);
    out[64] = 0;
}

int wd_sha256_buffer(const BYTE *data, DWORD len, char out[65]) {
    HCRYPTPROV p = 0;
    HCRYPTHASH h = 0;
    BYTE d[32];
    DWORD dl = 32;
    int ok = 0;
    if (!CryptAcquireContextW(&p, NULL, NULL, PROV_RSA_AES, CRYPT_VERIFYCONTEXT)) return 0;
    if (CryptCreateHash(p, CALG_SHA_256, 0, 0, &h)) {
        if (CryptHashData(h, data, len, 0) && CryptGetHashParam(h, HP_HASHVAL, d, &dl, 0)) { to_hex(d, out); ok = 1; }
        CryptDestroyHash(h);
    }
    CryptReleaseContext(p, 0);
    return ok;
}

int wd_sha256_file(const wchar_t *path, char out[65]) {
    HANDLE f = CreateFileW(path, GENERIC_READ, FILE_SHARE_READ | FILE_SHARE_WRITE | FILE_SHARE_DELETE, NULL, OPEN_EXISTING, FILE_FLAG_SEQUENTIAL_SCAN, NULL);
    HCRYPTPROV p = 0;
    HCRYPTHASH h = 0;
    BYTE *buf, d[32];
    DWORD got, dl = 32;
    int ok = 0;
    if (f == INVALID_HANDLE_VALUE) return 0;
    buf = (BYTE *)malloc(65536);
    if (!buf) { CloseHandle(f); return 0; }
    if (CryptAcquireContextW(&p, NULL, NULL, PROV_RSA_AES, CRYPT_VERIFYCONTEXT)) {
        if (CryptCreateHash(p, CALG_SHA_256, 0, 0, &h)) {
            ok = 1;
            while (ReadFile(f, buf, 65536, &got, NULL) && got) if (!CryptHashData(h, buf, got, 0)) { ok = 0; break; }
            if (ok && CryptGetHashParam(h, HP_HASHVAL, d, &dl, 0)) to_hex(d, out); else ok = 0;
            CryptDestroyHash(h);
        }
        CryptReleaseContext(p, 0);
    }
    free(buf);
    CloseHandle(f);
    return ok;
}

typedef struct { char hex[65]; char name[64]; } HENT;
static HENT *g_h;
static int g_n, g_cap, g_sorted;

static void hl_add(const char *hex, const char *name) {
    int i;
    if (g_n == g_cap) {
        HENT *t = (HENT *)realloc(g_h, (size_t)(g_cap ? g_cap * 2 : 256) * sizeof(HENT));
        if (!t) return;
        g_h = t; g_cap = g_cap ? g_cap * 2 : 256;
    }
    for (i = 0; i < 64; i++) g_h[g_n].hex[i] = (char)tolower((unsigned char)hex[i]);
    g_h[g_n].hex[64] = 0;
    strncpy(g_h[g_n].name, name && name[0] ? name : "Blocklist", 63);
    g_h[g_n].name[63] = 0;
    g_n++;
    g_sorted = 0;
}

static int cmp(const void *a, const void *b) { return strcmp(((const HENT *)a)->hex, ((const HENT *)b)->hex); }

static void ensure(void) {
    static int init;
    if (!init) { init = 1; hl_add("275a021bbfb6489e54d471899f7db9d1663fc695ec2fe2a2c4538aabf651fd0f", "EICAR-Test-File"); }
    if (!g_sorted && g_n > 1) qsort(g_h, (size_t)g_n, sizeof(HENT), cmp);
    g_sorted = 1;
}

int wd_hashlist_load(const wchar_t *path) {
    wchar_t *w = wd_read_text_file(path, 64u << 20);
    char *u8;
    int len, added = 0;
    char *line, *save;
    if (!w) return 0;
    len = WideCharToMultiByte(CP_UTF8, 0, w, -1, NULL, 0, NULL, NULL);
    u8 = (char *)malloc((size_t)len + 1);
    if (!u8) { free(w); return 0; }
    WideCharToMultiByte(CP_UTF8, 0, w, -1, u8, len, NULL, NULL);
    free(w);
    ensure();
    for (line = strtok_s(u8, "\r\n", &save); line; line = strtok_s(NULL, "\r\n", &save)) {
        int i;
        while (*line == ' ' || *line == '\t') line++;
        if (*line == '#' || strlen(line) < 64) continue;
        for (i = 0; i < 64 && isxdigit((unsigned char)line[i]); i++) {}
        if (i != 64) continue;
        {
            const char *nm = line + 64;
            while (*nm == ' ' || *nm == '\t') nm++;
            hl_add(line, nm);
            added++;
        }
    }
    free(u8);
    ensure();
    return added;
}

const char *wd_hashlist_lookup(const char *hex64) {
    HENT key, *f;
    int i;
    ensure();
    if (!hex64 || strlen(hex64) != 64) return NULL;
    for (i = 0; i < 64; i++) key.hex[i] = (char)tolower((unsigned char)hex64[i]);
    key.hex[64] = 0;
    f = (HENT *)bsearch(&key, g_h, (size_t)g_n, sizeof(HENT), cmp);
    return f ? f->name : NULL;
}

int wd_hashlist_count(void) { ensure(); return g_n; }
