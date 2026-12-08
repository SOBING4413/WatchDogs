/* Detection engine. Strictly read-only: opens files with shared read access and never writes. */
#include "scanner.h"
#include <math.h>
#include <time.h>
#include <ctype.h>
#include <wincrypt.h>

#define MAX_FULL  (16u * 1024u * 1024u)
#define HEAD_PART (8u * 1024u * 1024u)
#define TAIL_PART (2u * 1024u * 1024u)

static wchar_t g_trusted[4][WD_PATH];
static int g_ntrusted;

void wd_scanner_init(void) {
    const wchar_t *vars[] = { L"SystemRoot", L"ProgramFiles", L"ProgramFiles(x86)" };
    int i;
    for (i = 0; i < 3; i++) {
        wchar_t b[WD_PATH];
        DWORD n = GetEnvironmentVariableW(vars[i], b, WD_PATH - 2);
        if (n && n < WD_PATH - 2) { wcscat(b, L"\\"); wcscpy(g_trusted[g_ntrusted++], b); }
    }
}

static void add(WD_RESULT *r, int pts, const char *fmt, ...) {
    char t[WD_REASON_LEN];
    va_list ap;
    int i;
    va_start(ap, fmt);
    vsnprintf(t, sizeof t, fmt, ap);
    va_end(ap);
    for (i = 0; i < r->n; i++) if (!strcmp(r->r[i].text, t)) return;
    if (r->n >= WD_MAX_REASONS) return;
    r->r[r->n].pts = pts;
    strcpy(r->r[r->n].text, t);
    r->n++;
}

static const BYTE *find_mem(const BYTE *h, size_t hn, const BYTE *nd, size_t nn) {
    const BYTE *p = h, *end;
    if (!nn || hn < nn) return NULL;
    end = h + hn - nn + 1;
    while (p < end) {
        p = (const BYTE *)memchr(p, nd[0], (size_t)(end - p));
        if (!p) return NULL;
        if (!memcmp(p, nd, nn)) return p;
        p++;
    }
    return NULL;
}
#define HAS(h, n, s) (find_mem((h), (n), (const BYTE *)(s), strlen(s)) != NULL)

static int count_str(const BYTE *h, size_t n, const char *s) {
    int c = 0;
    size_t l = strlen(s);
    const BYTE *p = h, *e = h + n;
    while (p < e && (p = find_mem(p, (size_t)(e - p), (const BYTE *)s, l)) != NULL) { c++; p += l; }
    return c;
}

static int has_b64_run(const BYTE *d, size_t n, int minrun) {
    int run = 0;
    size_t i;
    for (i = 0; i < n; i++) {
        BYTE c = d[i];
        if (isalnum(c) || c == '+' || c == '/' || c == '=') { if (++run >= minrun) return 1; } else run = 0;
    }
    return 0;
}

static double entropy(const BYTE *b, size_t n) {
    unsigned cnt[256];
    double e = 0;
    size_t i;
    int k;
    if (!n) return 0;
    memset(cnt, 0, sizeof cnt);
    for (i = 0; i < n; i++) cnt[b[i]]++;
    for (k = 0; k < 256; k++) if (cnt[k]) { double p = (double)cnt[k] / (double)n; e -= p * log2(p); }
    return e;
}

static int sha256_hex(const BYTE *data, DWORD len, char out[65]) {
    HCRYPTPROV p = 0;
    HCRYPTHASH h = 0;
    BYTE d[32];
    DWORD dl = 32;
    int i, ok = 0;
    if (!CryptAcquireContextW(&p, NULL, NULL, PROV_RSA_AES, CRYPT_VERIFYCONTEXT)) return 0;
    if (CryptCreateHash(p, CALG_SHA_256, 0, 0, &h)) {
        if (CryptHashData(h, data, len, 0) && CryptGetHashParam(h, HP_HASHVAL, d, &dl, 0)) {
            for (i = 0; i < 32; i++) sprintf(out + i * 2, "%02x", d[i]);
            out[64] = 0;
            ok = 1;
        }
        CryptDestroyHash(h);
    }
    CryptReleaseContext(p, 0);
    return ok;
}

/* ---------------------------------------------------------------- tables */
typedef struct { const char *name; int score; const char *p[3]; } SIG;   /* all non-NULL patterns must match (lowercase) */
static const SIG SIGS[] = {
    { "EICAR test signature", 100, { "x5o!p%@ap", "eicar-standard-antivirus-test-file", NULL } },
    { "Mimikatz / credential dumper", 80, { "sekurlsa::", NULL, NULL } },
    { "Mimikatz author marker", 80, { "gentilkiwi", NULL, NULL } },
    { "Cobalt Strike / Meterpreter marker", 70, { "reflectiveloader", "metsrv", NULL } },
    { "PowerShell encoded command", 50, { "powershell", "-encodedcommand", NULL } },
    { "PowerShell encoded command (short flag)", 50, { "powershell", " -enc ", NULL } },
    { "PowerShell download cradle", 55, { "net.webclient", "downloadstring", NULL } },
    { "PowerShell hidden + bypass", 40, { "-windowstyle hidden", "-executionpolicy bypass", NULL } },
    { "PowerShell fileless assembly load", 55, { "reflection.assembly]::load", "frombase64string", NULL } },
    { "AMSI bypass", 55, { "amsiinitfailed", NULL, NULL } },
    { "Disable Windows Defender", 50, { "set-mppreference", "-disablerealtimemonitoring", NULL } },
    { "Defender exclusion added", 45, { "add-mppreference", "-exclusionpath", NULL } },
    { "Shadow copy deletion (ransomware behavior)", 65, { "vssadmin", "delete shadows", NULL } },
    { "Shadow copy deletion via WMI", 55, { "shadowcopy", "delete", "wmic" } },
    { "Boot recovery disabled", 50, { "bcdedit", "recoveryenabled no", NULL } },
    { "Event log wipe (anti-forensics)", 40, { "wevtutil", " cl ", NULL } },
    { "Ransom note text", 45, { "your files have been encrypted", NULL, NULL } },
    { "Ransom note text", 45, { "decrypt your files", "bitcoin", NULL } },
    { "Reverse shell (bash)", 75, { "bash -i", "/dev/tcp/", NULL } },
    { "Reverse shell (netcat)", 60, { "nc.exe -e", "cmd", NULL } },
    { "PHP webshell (eval+decode)", 60, { "eval(base64_decode(", NULL, NULL } },
    { "PHP webshell (eval+gzinflate)", 60, { "eval(gzinflate(", NULL, NULL } },
    { "PHP webshell (system call from input)", 70, { "system($_", NULL, NULL } },
    { "PHP webshell (shell_exec from input)", 65, { "shell_exec($_", NULL, NULL } },
    { "Cryptominer (stratum)", 55, { "stratum+tcp://", NULL, NULL } },
    { "Cryptominer (xmrig)", 55, { "xmrig", "donate-level", NULL } },
    { "Discord token stealer", 55, { "discord", "leveldb", "local storage" } },
    { "Browser credential stealer", 50, { "login data", "cryptunprotectdata", "chrome" } },
    { "Telegram bot exfiltration", 55, { "api.telegram.org/bot", "senddocument", NULL } },
    { "Process hollowing / injection", 40, { "ntunmapviewofsection", "writeprocessmemory", NULL } },
    { "UAC bypass (fodhelper)", 50, { "ms-settings\\shell\\open\\command", NULL, NULL } },
    { "Persistence via schtasks from unusual path", 35, { "schtasks", "/create", "\\temp\\" } },
    { "LOLBin download (certutil)", 50, { "certutil", "-urlcache", NULL } },
    { "LOLBin download (bitsadmin)", 50, { "bitsadmin", "/transfer", NULL } },
    { "mshta remote payload", 55, { "mshta http", NULL, NULL } },
    { "Keylogger marker", 30, { "keylogger", NULL, NULL } },
    { "RAT marker: AsyncRAT", 60, { "asyncrat", NULL, NULL } },
    { "RAT marker: Quasar", 60, { "quasarrat", NULL, NULL } },
    { "RAT marker: njRAT", 60, { "njrat", NULL, NULL } },
    { "RAT marker: Remcos", 60, { "remcos_mutex", NULL, NULL } },
    { "RAT marker: DarkComet", 60, { "darkcomet", NULL, NULL } },
    { "RAT marker: NanoCore", 60, { "nanocore", NULL, NULL } },
    { "Stealer marker: AgentTesla/Formbook", 60, { "agenttesla", NULL, NULL } },
    { "Ransomware family: WannaCry", 60, { "wanacry!", NULL, NULL } },
    { "Ransomware family: LockBit", 60, { "lockbit", "ransom", NULL } },
};

typedef struct { const char *name; const char *api[8]; int need, score; } APIGRP;
static const APIGRP APIGRPS[] = {
    { "Process injection", { "VirtualAllocEx", "WriteProcessMemory", "CreateRemoteThread", "NtUnmapViewOfSection", "QueueUserAPC", "SetThreadContext", "NtWriteVirtualMemory", "RtlCreateUserThread" }, 3, 30 },
    { "Keylogging / input hooking", { "SetWindowsHookExA", "SetWindowsHookExW", "GetAsyncKeyState", "GetKeyboardState", "GetForegroundWindow", "RegisterRawInputDevices", NULL, NULL }, 3, 25 },
    { "Anti-debug / anti-VM", { "IsDebuggerPresent", "CheckRemoteDebuggerPresent", "NtQueryInformationProcess", "OutputDebugStringA", "VBoxService", "VMwareTools", "SbieDll.dll", NULL }, 3, 12 },
    { "Downloader", { "URLDownloadToFileA", "URLDownloadToFileW", "InternetOpenUrlA", "InternetReadFile", "WinExec", "ShellExecuteA", NULL, NULL }, 3, 15 },
    { "Privilege escalation", { "AdjustTokenPrivileges", "SeDebugPrivilege", "SeLoadDriverPrivilege", "LookupPrivilegeValue", NULL, NULL, NULL, NULL }, 3, 15 },
    { "Mass encryption (ransomware-like)", { "CryptEncrypt", "CryptGenKey", "CryptAcquireContext", "FindFirstFileW", "FindNextFileW", "MoveFileExW", "DeleteFileW", NULL }, 6, 25 },
    { "Service/registry persistence", { "CreateServiceA", "CreateServiceW", "RegSetValueExA", "RegSetValueExW", "SchTasks", "ITaskService", NULL, NULL }, 3, 10 },
};

static const wchar_t *PACKERS[] = { L"upx0", L"upx1", L"upx2", L".upx", L".aspack", L".adata", L".themida", L".vmp0", L".vmp1", L".vmp2",
    L".enigma1", L".enigma2", L".petite", L".mpress1", L".mpress2", L".nsp0", L".nsp1", L".perplex", L"pec1", L"pec2", L".yp", L".boom", L".packed", NULL };
static const wchar_t *MEDIA_EXT[] = { L"jpg", L"jpeg", L"png", L"gif", L"bmp", L"webp", L"ico", L"mp3", L"mp4", L"mkv", L"avi", L"mov", L"wav", L"flac",
    L"ogg", L"webm", L"m4a", L"ttf", L"otf", L"woff", L"woff2", L"psd", L"svg", L"heic", L"iso", L"vhd", L"vhdx", L"vmdk", L"zip", L"rar", L"7z",
    L"gz", L"xz", L"bz2", L"tar", L"cab", L"pak", L"bin", L"dat", L"db", L"sqlite", L"pdf", L"docx", L"xlsx", L"pptx", L"odt", L"epub", L"dmp",
    L"etl", L"pf", L"mui", L"nls", NULL };
static const wchar_t *NON_EXEC_EXT[] = { L"jpg", L"jpeg", L"png", L"gif", L"bmp", L"pdf", L"txt", L"doc", L"docx", L"xls", L"xlsx", L"ppt", L"pptx",
    L"mp3", L"mp4", L"mkv", L"avi", L"wav", L"zip", L"rar", L"csv", L"rtf", L"ico", L"webp", L"odt", NULL };
static const wchar_t *EXEC_EXT[] = { L"exe", L"scr", L"com", L"pif", L"dll", L"sys", L"msi", L"cpl", L"ocx", NULL };
static const wchar_t *SCRIPT_EXT[] = { L"bat", L"cmd", L"vbs", L"vbe", L"js", L"jse", L"wsf", L"wsh", L"ps1", L"psm1", L"hta", L"sh", L"py", L"php", L"jsp", L"aspx", L"asp", L"lnk", NULL };
static const wchar_t *DISGUISE_TAIL[] = { L"exe", L"scr", L"com", L"bat", L"cmd", L"vbs", L"js", L"jse", L"lnk", L"pif", L"hta", L"ps1", NULL };
static const wchar_t *DISGUISE_HEAD[] = { L"pdf", L"doc", L"docx", L"xls", L"xlsx", L"ppt", L"pptx", L"jpg", L"jpeg", L"png", L"gif", L"txt", L"mp3", L"mp4", L"zip", L"rar", NULL };
static const wchar_t *SUSP_DIRS[] = { L"\\temp\\", L"\\appdata\\", L"\\downloads\\", L"\\users\\public\\", L"\\programdata\\", NULL };

static int in_list(const wchar_t *e, const wchar_t *const *list) {
    for (; *list; list++) if (!wcscmp(e, *list)) return 1;
    return 0;
}

/* ---------------------------------------------------------------- analyzers */
static void check_name(const wchar_t *path, WD_RESULT *r, const wchar_t *ext, const wchar_t *ext2, const wchar_t *lowname) {
    wchar_t lowpath[WD_PATH];
    size_t i, len = wcslen(path);
    int k;
    for (i = 0; i < len && i < WD_PATH - 1; i++) lowpath[i] = (wchar_t)towlower(path[i]);
    lowpath[i < WD_PATH ? i : WD_PATH - 1] = 0;
    if (wcschr(path, 0x202E)) add(r, 60, "RTL-override character (U+202E) in filename - extension spoofing");
    if (ext2[0] && in_list(ext, DISGUISE_TAIL) && in_list(ext2, DISGUISE_HEAD)) add(r, 55, "Double extension (masquerading as document/image)");
    {   /* padding spaces before the final dot */
        const wchar_t *dot = wcsrchr(lowname, L'.');
        if (dot && dot - lowname >= 3 && dot[-1] == L' ' && dot[-2] == L' ' && dot[-3] == L' ') add(r, 25, "Padding spaces before extension (hiding real extension)");
    }
    if (in_list(ext, EXEC_EXT) || in_list(ext, SCRIPT_EXT)) {
        for (k = 0; SUSP_DIRS[k]; k++) if (wcsstr(lowpath, SUSP_DIRS[k])) { add(r, 8, "Executable/script in common malware staging location (Temp/AppData/Downloads)"); break; }
    }
}

static void analyze_pe(const BYTE *d, size_t n, WD_RESULT *r) {
    const IMAGE_DOS_HEADER *dos;
    const IMAGE_FILE_HEADER *fh;
    const BYTE *opt;
    const IMAGE_SECTION_HEADER *sec;
    LONG pe;
    WORD magic;
    DWORD imp = 1;
    size_t ddoff, g;
    int i, k, ns;
    if (n < sizeof(IMAGE_DOS_HEADER)) return;
    dos = (const IMAGE_DOS_HEADER *)d;
    pe = dos->e_lfanew;
    if (pe < 0x40 || (size_t)pe + 24 + 128 > n || memcmp(d + pe, "PE\0\0", 4) != 0) { add(r, 15, "Corrupt/invalid PE header (fake MZ stub)"); return; }
    fh = (const IMAGE_FILE_HEADER *)(d + pe + 4);
    opt = d + pe + 24;
    magic = *(const WORD *)opt;
    ddoff = (magic == 0x10B) ? 96 : 112;
    if ((size_t)pe + 24 + ddoff + 16 <= n) imp = *(const DWORD *)(opt + ddoff + 8);
    if (fh->TimeDateStamp > (DWORD)time(NULL) + 86400u) add(r, 8, "Compile timestamp in the future (forged)");
    if (imp == 0 && !(fh->Characteristics & IMAGE_FILE_DLL)) add(r, 15, "No import table (likely packed / shellcode loader)");
    sec = (const IMAGE_SECTION_HEADER *)(opt + fh->SizeOfOptionalHeader);
    ns = fh->NumberOfSections > 96 ? 96 : fh->NumberOfSections;
    for (i = 0; i < ns; i++) {
        const IMAGE_SECTION_HEADER *s = &sec[i];
        char nm[9];
        wchar_t wn[9];
        DWORD ch = s->Characteristics;
        size_t len;
        if ((const BYTE *)(s + 1) > d + n) break;
        memcpy(nm, s->Name, 8); nm[8] = 0;
        for (k = 0; k < 9; k++) wn[k] = (wchar_t)tolower((unsigned char)nm[k]);
        if (in_list(wn, PACKERS)) add(r, 25, "Packer section detected: %s", nm);
        if ((ch & 0x20000000) && (ch & 0x80000000)) add(r, 15, "W+X section (writable and executable): %s", nm);
        if (s->PointerToRawData < n) {
            len = s->SizeOfRawData < 262144 ? s->SizeOfRawData : 262144;
            if (s->PointerToRawData + len > n) len = n - s->PointerToRawData;
            if (len > 2048) {
                double e = entropy(d + s->PointerToRawData, len);
                if (e > 7.2 && (ch & 0x20000000)) add(r, 22, "High-entropy code section %.2f (%s) - encrypted/packed", e, nm);
                else if (e > 7.6) add(r, 8, "Very high entropy section %.2f (%s)", e, nm);
            }
        }
        if (s->SizeOfRawData == 0 && s->Misc.VirtualSize > 0x10000 && (ch & 0x20000000)) add(r, 15, "Code section empty on disk but large in memory: %s (unpacking stub)", nm);
    }
    for (g = 0; g < sizeof(APIGRPS) / sizeof(APIGRPS[0]); g++) {
        int hit = 0;
        char list[160] = "";
        for (k = 0; k < 8 && APIGRPS[g].api[k]; k++) {
            if (HAS(d, n, APIGRPS[g].api[k])) {
                if (hit < 4) { if (list[0]) strcat(list, ", "); strncat(list, APIGRPS[g].api[k], 30); }
                hit++;
            }
        }
        if (hit >= APIGRPS[g].need) add(r, APIGRPS[g].score, "Import %s: %s", APIGRPS[g].name, list);
    }
}

static void analyze_script(const BYTE *low, size_t n, WD_RESULT *r) {
    size_t cap = n < 4000000 ? n : 4000000;
    if (has_b64_run(low, cap, 500)) add(r, 22, "Long base64 blob (hidden payload)");
    if (count_str(low, cap, "fromcharcode(") + count_str(low, cap, "chr(") > 40) add(r, 22, "Excessive chr()/fromCharCode obfuscation");
    if (HAS(low, cap, "eval(unescape(") || HAS(low, cap, "eval(atob(")) add(r, 30, "eval() on decoded string (obfuscated JS)");
    if (HAS(low, cap, "wscript.shell") && (HAS(low, cap, ".run(") || HAS(low, cap, ".exec("))) add(r, 25, "WSH script executes commands");
    if (HAS(low, cap, "adodb.stream") && HAS(low, cap, "savetofile")) add(r, 25, "WSH script writes downloaded data to disk");
}

static int is_trusted(const wchar_t *path) {
    int i;
    for (i = 0; i < g_ntrusted; i++) if (wd_starts_with_i(path, g_trusted[i])) return 1;
    return 0;
}

/* ---------------------------------------------------------------- entry point */
int wd_scan_file(const wchar_t *path, const WD_CONFIG *cfg, WD_RESULT *res) {
    wchar_t lowname[260], ext[16] = L"", ext2[16] = L"";
    const wchar_t *base = wcsrchr(path, L'\\');
    wchar_t pre[WD_PATH + 8];
    HANDLE h;
    LARGE_INTEGER sz;
    BYTE *data, *low;
    DWORD got, tot = 0;
    size_t n, i;
    int exec_magic = 0, is_pe = 0, is_script_ext, k;
    (void)cfg;
    memset(res, 0, sizeof *res);
    base = base ? base + 1 : path;
    for (i = 0; base[i] && i < 259; i++) lowname[i] = (wchar_t)towlower(base[i]);
    lowname[i] = 0;
    {
        wchar_t *dot = wcsrchr(lowname, L'.');
        if (dot) {
            wchar_t head[260];
            wchar_t *d2;
            size_t hl = (size_t)(dot - lowname);
            wcsncpy(ext, dot + 1, 15); ext[15] = 0;
            wcsncpy(head, lowname, hl); head[hl] = 0;
            while (hl > 0 && head[hl - 1] == L' ') head[--hl] = 0;
            d2 = wcsrchr(head, L'.');
            if (d2) { wcsncpy(ext2, d2 + 1, 15); ext2[15] = 0; }
        }
    }
    check_name(path, res, ext, ext2, lowname);

    /* open read-only with full sharing so we never block the user's own programs */
    if (wcslen(path) > 240 && path[1] == L':') { _snwprintf(pre, WD_PATH + 8, L"\\\\?\\%ls", path); pre[WD_PATH + 7] = 0; }
    else wcsncpy(pre, path, WD_PATH + 7);
    h = CreateFileW(pre, GENERIC_READ, FILE_SHARE_READ | FILE_SHARE_WRITE | FILE_SHARE_DELETE, NULL, OPEN_EXISTING, FILE_FLAG_SEQUENTIAL_SCAN, NULL);
    if (h == INVALID_HANDLE_VALUE) return -1;
    if (!GetFileSizeEx(h, &sz) || sz.QuadPart <= 0) { CloseHandle(h); return -1; }
    res->size = (unsigned long long)sz.QuadPart;

    {   /* cheap pre-check: media/archive/doc files without executable magic are not read any further */
        BYTE hd[4];
        DWORD hg = 0;
        int hint = 0;
        if (ReadFile(h, hd, 4, &hg, NULL) && hg >= 2) hint = (hd[0] == 'M' && hd[1] == 'Z') || (hg >= 4 && !memcmp(hd, "\x7f" "ELF", 4));
        SetFilePointer(h, 0, NULL, FILE_BEGIN);
        if (!hint && in_list(ext, MEDIA_EXT)) { CloseHandle(h); goto finish; }
    }

    if (res->size <= MAX_FULL) n = (size_t)res->size; else n = HEAD_PART + TAIL_PART;
    data = (BYTE *)malloc(n + 1);
    if (!data) { CloseHandle(h); return -1; }
    if (res->size <= MAX_FULL) {
        while (tot < n && ReadFile(h, data + tot, (DWORD)(n - tot), &got, NULL) && got) tot += got;
    } else {
        LARGE_INTEGER pos;
        while (tot < HEAD_PART && ReadFile(h, data + tot, HEAD_PART - tot, &got, NULL) && got) tot += got;
        pos.QuadPart = (LONGLONG)(res->size - TAIL_PART);
        if (SetFilePointerEx(h, pos, NULL, FILE_BEGIN)) {
            DWORD t2 = 0;
            while (t2 < TAIL_PART && ReadFile(h, data + tot + t2, TAIL_PART - t2, &got, NULL) && got) t2 += got;
            tot += t2;
        }
    }
    CloseHandle(h);
    n = tot;
    if (n == 0) { free(data); return -1; }

    if (n >= 2 && data[0] == 'M' && data[1] == 'Z') { exec_magic = 1; is_pe = 1; }
    else if (n >= 4 && !memcmp(data, "\x7f" "ELF", 4)) exec_magic = 1;
    is_script_ext = in_list(ext, SCRIPT_EXT) || (n >= 2 && data[0] == '#' && data[1] == '!');

    if (exec_magic && in_list(ext, NON_EXEC_EXT)) add(res, 70, "%s executable masquerading with extension .%ls", is_pe ? "PE" : "ELF", ext);

    if (res->size <= MAX_FULL && !sha256_hex(data, (DWORD)n, res->sha256)) res->sha256[0] = 0;
    if (!strcmp(res->sha256, "275a021bbfb6489e54d471899f7db9d1663fc695ec2fe2a2c4538aabf651fd0f")) add(res, 100, "Hash match on blocklist: EICAR-Test-File");

    low = (BYTE *)malloc(n + 1);
    if (low) {
        for (i = 0; i < n; i++) low[i] = (BYTE)tolower(data[i]);
        for (k = 0; k < (int)(sizeof(SIGS) / sizeof(SIGS[0])); k++) {
            int p, ok = 1;
            for (p = 0; p < 3 && SIGS[k].p[p]; p++) if (!HAS(low, n, SIGS[k].p[p])) { ok = 0; break; }
            if (ok) add(res, SIGS[k].score, "Signature: %s", SIGS[k].name);
        }
        if (is_script_ext) analyze_script(low, n, res);
        if (!wcscmp(lowname, L"autorun.inf") && (HAS(low, n, "open=") || HAS(low, n, "shellexecute="))) add(res, 35, "autorun.inf with execute command (removable-media worm)");
        free(low);
    }
    if (is_pe) analyze_pe(data, n, res);
    free(data);

finish:
    {   /* total, trusted-location discount, sort */
        int total = 0, a, b;
        for (a = 0; a < res->n; a++) total += res->r[a].pts;
        if (total && total < 100 && is_trusted(path)) total = total > 15 ? total - 15 : 0;
        res->score = total > 100 ? 100 : total;
        for (a = 1; a < res->n; a++) {
            WD_REASON t = res->r[a];
            for (b = a - 1; b >= 0 && res->r[b].pts < t.pts; b--) res->r[b + 1] = res->r[b];
            res->r[b + 1] = t;
        }
    }
    return 0;
}
