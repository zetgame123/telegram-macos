#ifdef __linux__
#define _GNU_SOURCE
#endif

#include "DeveloperSocket.h"
#include <ctype.h>
#include <math.h>
#include <stddef.h>
#include <stdio.h>
#include <stdlib.h>
#include <string.h>

#ifdef _WIN32

#define WIN32_LEAN_AND_MEAN
#include <winsock2.h>
#include <ws2tcpip.h>
#include <afunix.h>
#include <windows.h>
#include <aclapi.h>
#include <bcrypt.h>

#ifndef SIO_AF_UNIX_GETPEERPID
#define SIO_AF_UNIX_GETPEERPID _WSAIOR(IOC_VENDOR, 256)
#endif

#ifndef IO_REPARSE_TAG_AF_UNIX
#define IO_REPARSE_TAG_AF_UNIX (0x80000023L)
#endif

#define LOOM_SOCKET_SLOTS 256

static INIT_ONCE g_wsa_once = INIT_ONCE_STATIC_INIT;
static SRWLOCK g_sock_lock = SRWLOCK_INIT;
static SOCKET g_socks[LOOM_SOCKET_SLOTS];

static BOOL CALLBACK init_wsa_once(PINIT_ONCE once, PVOID param, PVOID *context) {
    (void)once;
    (void)param;
    (void)context;
    for (int i = 0; i < LOOM_SOCKET_SLOTS; i++) {
        g_socks[i] = INVALID_SOCKET;
    }
    WSADATA wsa;
    return WSAStartup(MAKEWORD(2, 2), &wsa) == 0 ? TRUE : FALSE;
}

static bool ensure_wsa(void) {
    return InitOnceExecuteOnce(&g_wsa_once, init_wsa_once, NULL, NULL) != FALSE;
}

static int sock_alloc(SOCKET s) {
    if (s == INVALID_SOCKET) return -1;
    AcquireSRWLockExclusive(&g_sock_lock);
    int slot = -1;
    for (int i = 0; i < LOOM_SOCKET_SLOTS; i++) {
        if (g_socks[i] == INVALID_SOCKET) {
            g_socks[i] = s;
            slot = i;
            break;
        }
    }
    ReleaseSRWLockExclusive(&g_sock_lock);
    return slot;
}

static SOCKET sock_get(int fd) {
    if (fd < 0 || fd >= LOOM_SOCKET_SLOTS) return INVALID_SOCKET;
    AcquireSRWLockShared(&g_sock_lock);
    SOCKET s = g_socks[fd];
    ReleaseSRWLockShared(&g_sock_lock);
    return s;
}

static SOCKET sock_take(int fd) {
    if (fd < 0 || fd >= LOOM_SOCKET_SLOTS) return INVALID_SOCKET;
    AcquireSRWLockExclusive(&g_sock_lock);
    SOCKET s = g_socks[fd];
    g_socks[fd] = INVALID_SOCKET;
    ReleaseSRWLockExclusive(&g_sock_lock);
    return s;
}

static double monotonic_seconds(void) {
    static LARGE_INTEGER freq = {0};
    if (freq.QuadPart == 0) QueryPerformanceFrequency(&freq);
    LARGE_INTEGER now;
    if (!QueryPerformanceCounter(&now) || freq.QuadPart == 0) return 0;
    return (double)now.QuadPart / (double)freq.QuadPart;
}

static bool normalize_win_path_utf8(const char *path, char *out, size_t out_size) {
    if (!path || !out || out_size == 0) return false;
    const char *src = path;
    if (src[0] == '/' && isalpha((unsigned char)src[1]) && src[2] == ':') {
        src += 1;
    }
    size_t len = strlen(src);
    if (len == 0 || len >= out_size) return false;
    for (size_t i = 0; i < len; i++) {
        out[i] = (src[i] == '/') ? '\\' : src[i];
    }
    out[len] = '\0';
    return true;
}

static wchar_t *utf8_to_wide_path(const char *path) {
    if (!path) return NULL;
    const char *src = path;
    if (src[0] == '/' && isalpha((unsigned char)src[1]) && src[2] == ':') {
        src += 1;
    }
    size_t len = strlen(src);
    if (len == 0) return NULL;
    char *norm = (char *)malloc(len + 1);
    if (!norm) return NULL;
    for (size_t i = 0; i < len; i++) {
        norm[i] = (src[i] == '/') ? '\\' : src[i];
    }
    norm[len] = '\0';
    int needed = MultiByteToWideChar(CP_UTF8, MB_ERR_INVALID_CHARS, norm, -1, NULL, 0);
    if (needed <= 0) {
        free(norm);
        return NULL;
    }
    wchar_t *wide = (wchar_t *)malloc((size_t)needed * sizeof(wchar_t));
    if (!wide) {
        free(norm);
        return NULL;
    }
    if (MultiByteToWideChar(CP_UTF8, MB_ERR_INVALID_CHARS, norm, -1, wide, needed) <= 0) {
        free(wide);
        free(norm);
        return NULL;
    }
    free(norm);
    return wide;
}

static char *wide_to_utf8(const wchar_t *wide) {
    if (!wide) return NULL;
    int needed = WideCharToMultiByte(CP_UTF8, WC_ERR_INVALID_CHARS, wide, -1, NULL, 0, NULL, NULL);
    if (needed <= 0) return NULL;
    char *utf8 = (char *)malloc((size_t)needed);
    if (!utf8) return NULL;
    if (WideCharToMultiByte(CP_UTF8, WC_ERR_INVALID_CHARS, wide, -1, utf8, needed, NULL, NULL) <= 0) {
        free(utf8);
        return NULL;
    }
    return utf8;
}

static bool current_user_sid(PSID *out_sid, void **out_buffer) {
    *out_sid = NULL;
    *out_buffer = NULL;
    HANDLE token = NULL;
    if (!OpenProcessToken(GetCurrentProcess(), TOKEN_QUERY, &token)) return false;
    DWORD needed = 0;
    GetTokenInformation(token, TokenUser, NULL, 0, &needed);
    if (needed == 0) {
        CloseHandle(token);
        return false;
    }
    TOKEN_USER *user = (TOKEN_USER *)malloc(needed);
    if (!user) {
        CloseHandle(token);
        return false;
    }
    if (!GetTokenInformation(token, TokenUser, user, needed, &needed)) {
        free(user);
        CloseHandle(token);
        return false;
    }
    CloseHandle(token);
    *out_sid = user->User.Sid;
    *out_buffer = user;
    return true;
}

static bool apply_owner_only_dacl(const wchar_t *wpath) {
    PSID sid = NULL;
    void *sid_buf = NULL;
    if (!current_user_sid(&sid, &sid_buf)) return false;

    EXPLICIT_ACCESS_W ea;
    memset(&ea, 0, sizeof(ea));
    ea.grfAccessPermissions = FILE_ALL_ACCESS;
    ea.grfAccessMode = SET_ACCESS;
    ea.grfInheritance = NO_INHERITANCE;
    BuildTrusteeWithSidW(&ea.Trustee, sid);

    PACL acl = NULL;
    DWORD err = SetEntriesInAclW(1, &ea, NULL, &acl);
    if (err != ERROR_SUCCESS) {
        free(sid_buf);
        return false;
    }
    err = SetNamedSecurityInfoW(
        (LPWSTR)wpath,
        SE_FILE_OBJECT,
        DACL_SECURITY_INFORMATION | PROTECTED_DACL_SECURITY_INFORMATION,
        NULL,
        NULL,
        acl,
        NULL
    );
    LocalFree(acl);
    free(sid_buf);
    return err == ERROR_SUCCESS;
}

static bool owned_by_current_user(const wchar_t *wpath) {
    PSID my_sid = NULL;
    void *my_buf = NULL;
    if (!current_user_sid(&my_sid, &my_buf)) return false;

    PSID owner_sid = NULL;
    PSECURITY_DESCRIPTOR sd = NULL;
    DWORD err = GetNamedSecurityInfoW(
        wpath,
        SE_FILE_OBJECT,
        OWNER_SECURITY_INFORMATION,
        &owner_sid,
        NULL,
        NULL,
        NULL,
        &sd
    );
    bool match = (err == ERROR_SUCCESS && owner_sid != NULL && EqualSid(my_sid, owner_sid) != FALSE);
    if (sd) LocalFree(sd);
    free(my_buf);
    return match;
}

static bool connect_socket_win(SOCKET s, const struct sockaddr *address, int length) {
    u_long nonblock = 1;
    if (ioctlsocket(s, FIONBIO, &nonblock) != 0) return false;
    if (connect(s, address, length) == 0) return true;
    int err = WSAGetLastError();
    if (err != WSAEWOULDBLOCK && err != WSAEINPROGRESS) return false;
    double deadline = monotonic_seconds() + 5.0;
    WSAPOLLFD item;
    item.fd = s;
    item.events = POLLOUT;
    item.revents = 0;
    for (;;) {
        double remaining = deadline - monotonic_seconds();
        if (remaining <= 0) break;
        int wait_ms = (int)ceil(remaining * 1000.0);
        int status = WSAPoll(&item, 1, wait_ms > 0 ? wait_ms : 1);
        if (status < 0) return false;
        if (status == 0) break;
        int so_err = 0;
        int size = (int)sizeof(so_err);
        if (getsockopt(s, SOL_SOCKET, SO_ERROR, (char *)&so_err, &size) != 0) return false;
        if (so_err == 0) return true;
        return false;
    }
    return false;
}

int loom_developer_socket_open(const char *path, bool listening) {
    if (!ensure_wsa()) return -1;
    struct sockaddr_un address;
    memset(&address, 0, sizeof(address));
    if (!normalize_win_path_utf8(path, address.sun_path, sizeof(address.sun_path))) {
        return -1;
    }
    address.sun_family = AF_UNIX;
    int address_length = (int)(offsetof(struct sockaddr_un, sun_path) + strlen(address.sun_path) + 1);
    SOCKET s = socket(AF_UNIX, SOCK_STREAM, 0);
    if (s == INVALID_SOCKET) return -1;
    const struct sockaddr *endpoint = (const struct sockaddr *)&address;
    bool ok = listening
        ? (bind(s, endpoint, address_length) == 0)
        : connect_socket_win(s, endpoint, address_length);
    if (!ok) {
        closesocket(s);
        return -1;
    }
    int fd = sock_alloc(s);
    if (fd < 0) {
        closesocket(s);
        return -1;
    }
    return fd;
}

bool loom_developer_socket_listen(int descriptor) {
    SOCKET s = sock_get(descriptor);
    return s != INVALID_SOCKET && listen(s, 8) == 0;
}

bool loom_developer_socket_configure(int descriptor) {
    SOCKET s = sock_get(descriptor);
    if (s == INVALID_SOCKET) return false;
    u_long nonblock = 1;
    return ioctlsocket(s, FIONBIO, &nonblock) == 0;
}

bool loom_developer_socket_same_user(int descriptor) {
    SOCKET s = sock_get(descriptor);
    if (s == INVALID_SOCKET) return false;
    ULONG peer_pid = 0;
    DWORD returned = 0;
    if (WSAIoctl(s, SIO_AF_UNIX_GETPEERPID, NULL, 0, &peer_pid, sizeof(peer_pid), &returned, NULL, NULL) != 0) {
        return false;
    }
    if (peer_pid == GetCurrentProcessId()) return true;
    HANDLE proc = OpenProcess(PROCESS_QUERY_LIMITED_INFORMATION, FALSE, peer_pid);
    if (!proc) return false;
    HANDLE peer_token = NULL;
    bool ok = false;
    if (OpenProcessToken(proc, TOKEN_QUERY, &peer_token)) {
        DWORD needed = 0;
        GetTokenInformation(peer_token, TokenUser, NULL, 0, &needed);
        if (needed > 0) {
            TOKEN_USER *peer_user = (TOKEN_USER *)malloc(needed);
            if (peer_user) {
                if (GetTokenInformation(peer_token, TokenUser, peer_user, needed, &needed)) {
                    PSID my_sid = NULL;
                    void *my_buf = NULL;
                    if (current_user_sid(&my_sid, &my_buf)) {
                        ok = EqualSid(my_sid, peer_user->User.Sid) != FALSE;
                        free(my_buf);
                    }
                }
                free(peer_user);
            }
        }
        CloseHandle(peer_token);
    }
    CloseHandle(proc);
    return ok;
}

int loom_developer_socket_accept(int descriptor) {
    SOCKET s = sock_get(descriptor);
    if (s == INVALID_SOCKET) return -1;
    SOCKET client = accept(s, NULL, NULL);
    if (client == INVALID_SOCKET) return -1;
    int fd = sock_alloc(client);
    if (fd < 0) {
        closesocket(client);
        return -1;
    }
    return fd;
}

int loom_developer_socket_poll(int descriptor, bool for_write, int timeout_ms) {
    SOCKET s = sock_get(descriptor);
    if (s == INVALID_SOCKET) return -1;
    WSAPOLLFD item;
    item.fd = s;
    item.events = for_write ? POLLOUT : POLLIN;
    item.revents = 0;
    int status = WSAPoll(&item, 1, timeout_ms);
    if (status > 0) return 1;
    if (status == 0) return 0;
    return -1;
}

intptr_t loom_developer_socket_read(int descriptor, uint8_t *bytes, size_t count, bool *would_block) {
    if (would_block) *would_block = false;
    SOCKET s = sock_get(descriptor);
    if (s == INVALID_SOCKET) return -1;
    int chunk = count > (size_t)INT_MAX ? INT_MAX : (int)count;
    int n = recv(s, (char *)bytes, chunk, 0);
    if (n < 0) {
        int err = WSAGetLastError();
        if (err == WSAEWOULDBLOCK || err == WSAEINTR) {
            if (would_block) *would_block = true;
        }
        return -1;
    }
    return (intptr_t)n;
}

intptr_t loom_developer_socket_write(int descriptor, const uint8_t *bytes, size_t count, bool is_socket, bool *would_block) {
    (void)is_socket;
    if (would_block) *would_block = false;
    SOCKET s = sock_get(descriptor);
    if (s == INVALID_SOCKET) return -1;
    int chunk = count > (size_t)INT_MAX ? INT_MAX : (int)count;
    int n = send(s, (const char *)bytes, chunk, 0);
    if (n < 0) {
        int err = WSAGetLastError();
        if (err == WSAEWOULDBLOCK || err == WSAEINTR) {
            if (would_block) *would_block = true;
        }
        return -1;
    }
    return (intptr_t)n;
}

void loom_developer_socket_shutdown(int descriptor) {
    SOCKET s = sock_get(descriptor);
    if (s != INVALID_SOCKET) {
        shutdown(s, SD_BOTH);
    }
}

void loom_developer_socket_close(int descriptor) {
    SOCKET s = sock_take(descriptor);
    if (s != INVALID_SOCKET) {
        closesocket(s);
    }
}

static bool inspect_win_socket(const wchar_t *wpath, BY_HANDLE_FILE_INFORMATION *out_info) {
    HANDLE h = CreateFileW(
        wpath,
        FILE_READ_ATTRIBUTES,
        FILE_SHARE_READ | FILE_SHARE_WRITE | FILE_SHARE_DELETE,
        NULL,
        OPEN_EXISTING,
        FILE_FLAG_OPEN_REPARSE_POINT | FILE_FLAG_BACKUP_SEMANTICS,
        NULL
    );
    if (h == INVALID_HANDLE_VALUE) return false;
    FILE_ATTRIBUTE_TAG_INFO tag_info;
    memset(&tag_info, 0, sizeof(tag_info));
    bool ok = GetFileInformationByHandleEx(h, FileAttributeTagInfo, &tag_info, sizeof(tag_info)) != FALSE
        && (tag_info.FileAttributes & FILE_ATTRIBUTE_REPARSE_POINT) != 0
        && tag_info.ReparseTag == IO_REPARSE_TAG_AF_UNIX;
    if (ok && out_info) {
        ok = GetFileInformationByHandle(h, out_info) != FALSE;
    }
    CloseHandle(h);
    return ok;
}

bool loom_developer_socket_is_socket(const char *path) {
    wchar_t *wpath = utf8_to_wide_path(path);
    if (!wpath) return false;
    bool ok = inspect_win_socket(wpath, NULL) && owned_by_current_user(wpath);
    free(wpath);
    return ok;
}

bool loom_developer_socket_identity(const char *path, char *out, size_t out_size) {
    if (!out || out_size == 0) return false;
    wchar_t *wpath = utf8_to_wide_path(path);
    if (!wpath) return false;
    BY_HANDLE_FILE_INFORMATION info;
    bool ok = inspect_win_socket(wpath, &info);
    free(wpath);
    if (!ok) return false;
    uint64_t idx = ((uint64_t)info.nFileIndexHigh << 32) | (uint64_t)info.nFileIndexLow;
    int written = snprintf(out, out_size, "%lu:%llu", (unsigned long)info.dwVolumeSerialNumber, (unsigned long long)idx);
    return written > 0 && (size_t)written < out_size;
}

bool loom_developer_socket_unlink(const char *path, const char *expected_identity) {
    if (!expected_identity) return false;
    wchar_t *wpath = utf8_to_wide_path(path);
    if (!wpath) return false;
    BY_HANDLE_FILE_INFORMATION info;
    bool ok = inspect_win_socket(wpath, &info) && owned_by_current_user(wpath);
    if (ok) {
        char actual[64];
        uint64_t idx = ((uint64_t)info.nFileIndexHigh << 32) | (uint64_t)info.nFileIndexLow;
        int written = snprintf(actual, sizeof(actual), "%lu:%llu", (unsigned long)info.dwVolumeSerialNumber, (unsigned long long)idx);
        ok = (written > 0 && (size_t)written < sizeof(actual) && strcmp(actual, expected_identity) == 0);
    }
    if (ok) {
        ok = DeleteFileW(wpath) != FALSE;
    }
    free(wpath);
    return ok;
}

bool loom_developer_socket_restrict_permissions(const char *path) {
    wchar_t *wpath = utf8_to_wide_path(path);
    if (!wpath) return false;
    bool ok = apply_owner_only_dacl(wpath);
    free(wpath);
    return ok;
}

bool loom_developer_random_bytes(uint8_t *bytes, size_t count) {
    if (count == 0) return true;
    if (!bytes) return false;
    size_t done = 0;
    while (done < count) {
        ULONG chunk = (count - done) > 0x7fffffffUL ? 0x7fffffffUL : (ULONG)(count - done);
        if (BCryptGenRandom(NULL, bytes + done, chunk, BCRYPT_USE_SYSTEM_PREFERRED_RNG) != 0) {
            return false;
        }
        done += chunk;
    }
    return true;
}

bool loom_directory_list_names(int descriptor, size_t limit, LoomDirectoryEntryList *out) {
    (void)descriptor;
    (void)limit;
    if (out) {
        out->items = NULL;
        out->count = 0;
    }
    return false;
}

intptr_t loom_win_dir_open(const char *path) {
    wchar_t *wpath = utf8_to_wide_path(path);
    if (!wpath) return -1;
    size_t len = wcslen(wpath);
    while (len > 3 && wpath[len - 1] == L'\\') {
        wpath[--len] = L'\0';
    }
    if (len < 2 || !iswalpha(wpath[0]) || wpath[1] != L':') {
        free(wpath);
        return -1;
    }
    if (len > 2 && wpath[2] != L'\\') {
        free(wpath);
        return -1;
    }
    // Walk every component from drive root and reject symlinks/junctions
    HANDLE last = INVALID_HANDLE_VALUE;
    size_t pos = (len >= 3) ? 3 : 2;
    for (;;) {
        size_t next = pos;
        while (wpath[next] != L'\0' && wpath[next] != L'\\') next++;
        size_t comp_len = next - pos;
        if (comp_len > 0) {
            if ((comp_len == 1 && wpath[pos] == L'.') ||
                (comp_len == 2 && wpath[pos] == L'.' && wpath[pos + 1] == L'.')) {
                if (last != INVALID_HANDLE_VALUE) CloseHandle(last);
                free(wpath);
                return -1;
            }
            for (size_t k = pos; k < next; k++) {
                if (wpath[k] == L':') {
                    if (last != INVALID_HANDLE_VALUE) CloseHandle(last);
                    free(wpath);
                    return -1;
                }
            }
        }
        wchar_t saved = wpath[next];
        if (next == 2) {
            // Bare "C:" -> open "C:\"
            wchar_t root_buf[4] = { wpath[0], L':', L'\\', L'\0' };
            HANDLE h = CreateFileW(
                root_buf,
                FILE_LIST_DIRECTORY | FILE_READ_ATTRIBUTES,
                FILE_SHARE_READ | FILE_SHARE_WRITE | FILE_SHARE_DELETE,
                NULL,
                OPEN_EXISTING,
                FILE_FLAG_BACKUP_SEMANTICS | FILE_FLAG_OPEN_REPARSE_POINT,
                NULL
            );
            if (last != INVALID_HANDLE_VALUE) CloseHandle(last);
            free(wpath);
            if (h == INVALID_HANDLE_VALUE) return -1;
            return (intptr_t)h;
        }
        wpath[next] = L'\0';
        HANDLE h = CreateFileW(
            wpath,
            FILE_LIST_DIRECTORY | FILE_READ_ATTRIBUTES,
            FILE_SHARE_READ | FILE_SHARE_WRITE | FILE_SHARE_DELETE,
            NULL,
            OPEN_EXISTING,
            FILE_FLAG_BACKUP_SEMANTICS | FILE_FLAG_OPEN_REPARSE_POINT,
            NULL
        );
        wpath[next] = saved;
        if (last != INVALID_HANDLE_VALUE) CloseHandle(last);
        if (h == INVALID_HANDLE_VALUE) {
            free(wpath);
            return -1;
        }
        BY_HANDLE_FILE_INFORMATION info;
        bool ok = GetFileInformationByHandle(h, &info) != FALSE
            && (info.dwFileAttributes & FILE_ATTRIBUTE_DIRECTORY) != 0
            && (info.dwFileAttributes & FILE_ATTRIBUTE_REPARSE_POINT) == 0;
        if (!ok) {
            CloseHandle(h);
            free(wpath);
            return -1;
        }
        last = h;
        if (saved == L'\0') break;
        pos = next + 1;
        if (wpath[pos] == L'\0') break;
    }
    free(wpath);
    return (last == INVALID_HANDLE_VALUE) ? -1 : (intptr_t)last;
}

void loom_win_handle_close(intptr_t handle) {
    if (handle != -1 && handle != 0) {
        CloseHandle((HANDLE)handle);
    }
}

bool loom_win_private_folder(const char *path) {
    wchar_t *wpath = utf8_to_wide_path(path);
    if (!wpath) return false;
    bool ok = owned_by_current_user(wpath) && apply_owner_only_dacl(wpath);
    free(wpath);
    return ok;
}

bool loom_win_dir_identity(intptr_t dir_handle, char *out, size_t out_size) {
    if (dir_handle == -1 || dir_handle == 0 || !out || out_size == 0) return false;
    BY_HANDLE_FILE_INFORMATION info;
    if (!GetFileInformationByHandle((HANDLE)dir_handle, &info)) return false;
    uint64_t idx = ((uint64_t)info.nFileIndexHigh << 32) | (uint64_t)info.nFileIndexLow;
    ULARGE_INTEGER ct;
    ct.LowPart = info.ftCreationTime.dwLowDateTime;
    ct.HighPart = info.ftCreationTime.dwHighDateTime;
    int written = snprintf(
        out, out_size, "%lu:%llu:%llu",
        (unsigned long)info.dwVolumeSerialNumber,
        (unsigned long long)idx,
        (unsigned long long)ct.QuadPart
    );
    return written > 0 && (size_t)written < out_size;
}

bool loom_win_stat_path(const char *path, LoomWinFileInfo *out, bool *not_found) {
    if (not_found) *not_found = false;
    if (!out) return false;
    memset(out, 0, sizeof(*out));
    wchar_t *wpath = utf8_to_wide_path(path);
    if (!wpath) return false;
    HANDLE h = CreateFileW(
        wpath,
        FILE_READ_ATTRIBUTES,
        FILE_SHARE_READ | FILE_SHARE_WRITE | FILE_SHARE_DELETE,
        NULL,
        OPEN_EXISTING,
        FILE_FLAG_BACKUP_SEMANTICS | FILE_FLAG_OPEN_REPARSE_POINT,
        NULL
    );
    if (h == INVALID_HANDLE_VALUE) {
        DWORD err = GetLastError();
        if (not_found && (err == ERROR_FILE_NOT_FOUND || err == ERROR_PATH_NOT_FOUND)) {
            *not_found = true;
        }
        free(wpath);
        return false;
    }
    BY_HANDLE_FILE_INFORMATION info;
    bool ok = GetFileInformationByHandle(h, &info) != FALSE;
    CloseHandle(h);
    free(wpath);
    if (!ok) return false;

    out->device = (uint64_t)info.dwVolumeSerialNumber;
    out->inode = ((uint64_t)info.nFileIndexHigh << 32) | (uint64_t)info.nFileIndexLow;
    out->size = ((uint64_t)info.nFileSizeHigh << 32) | (uint64_t)info.nFileSizeLow;
    ULARGE_INTEGER wt;
    wt.LowPart = info.ftLastWriteTime.dwLowDateTime;
    wt.HighPart = info.ftLastWriteTime.dwHighDateTime;
    out->seconds = (int64_t)(wt.QuadPart / 10000000ULL);
    out->nanoseconds = (int64_t)((wt.QuadPart % 10000000ULL) * 100ULL);
    out->is_reparse = (info.dwFileAttributes & FILE_ATTRIBUTE_REPARSE_POINT) != 0;
    out->is_dir = !out->is_reparse && (info.dwFileAttributes & FILE_ATTRIBUTE_DIRECTORY) != 0;
    out->is_reg = !out->is_reparse && (info.dwFileAttributes & FILE_ATTRIBUTE_DIRECTORY) == 0;
    out->nlink = (uint32_t)info.nNumberOfLinks;
    return true;
}

bool loom_win_mkdir(const char *path) {
    wchar_t *wpath = utf8_to_wide_path(path);
    if (!wpath) return false;
    bool ok = CreateDirectoryW(wpath, NULL) != FALSE || GetLastError() == ERROR_ALREADY_EXISTS;
    free(wpath);
    return ok;
}

intptr_t loom_win_read_file(const char *path, uint8_t *buffer, size_t limit, bool *too_large) {
    if (too_large) *too_large = false;
    wchar_t *wpath = utf8_to_wide_path(path);
    if (!wpath) return -1;
    HANDLE h = CreateFileW(
        wpath,
        GENERIC_READ,
        FILE_SHARE_READ | FILE_SHARE_WRITE | FILE_SHARE_DELETE,
        NULL,
        OPEN_EXISTING,
        FILE_FLAG_OPEN_REPARSE_POINT,
        NULL
    );
    free(wpath);
    if (h == INVALID_HANDLE_VALUE) return -1;
    BY_HANDLE_FILE_INFORMATION info;
    if (!GetFileInformationByHandle(h, &info)) {
        CloseHandle(h);
        return -1;
    }
    if ((info.dwFileAttributes & (FILE_ATTRIBUTE_DIRECTORY | FILE_ATTRIBUTE_REPARSE_POINT)) != 0 ||
        info.nNumberOfLinks != 1) {
        CloseHandle(h);
        return -1;
    }
    uint64_t file_size = ((uint64_t)info.nFileSizeHigh << 32) | (uint64_t)info.nFileSizeLow;
    if (file_size > (uint64_t)limit) {
        if (too_large) *too_large = true;
        CloseHandle(h);
        return -1;
    }
    size_t total = 0;
    while (total < limit) {
        DWORD to_read = (limit - total) > 32768 ? 32768 : (DWORD)(limit - total);
        DWORD got = 0;
        if (!ReadFile(h, buffer + total, to_read, &got, NULL)) {
            CloseHandle(h);
            return -1;
        }
        if (got == 0) {
            CloseHandle(h);
            return (intptr_t)total;
        }
        total += got;
    }
    // Check for any extra byte beyond limit
    uint8_t extra = 0;
    DWORD got = 0;
    if (!ReadFile(h, &extra, 1, &got, NULL) || got > 0) {
        if (got > 0 && too_large) *too_large = true;
        CloseHandle(h);
        return -1;
    }
    CloseHandle(h);
    return (intptr_t)total;
}

bool loom_win_write_temp(const char *temp_path, const uint8_t *bytes, size_t count) {
    wchar_t *wpath = utf8_to_wide_path(temp_path);
    if (!wpath) return false;
    HANDLE h = CreateFileW(
        wpath,
        GENERIC_WRITE,
        0,
        NULL,
        CREATE_NEW,
        FILE_ATTRIBUTE_NORMAL | FILE_FLAG_OPEN_REPARSE_POINT,
        NULL
    );
    free(wpath);
    if (h == INVALID_HANDLE_VALUE) return false;
    size_t done = 0;
    while (done < count) {
        DWORD chunk = (count - done) > 32768 ? 32768 : (DWORD)(count - done);
        DWORD written = 0;
        if (!WriteFile(h, bytes + done, chunk, &written, NULL) || written == 0) {
            CloseHandle(h);
            return false;
        }
        done += written;
    }
    CloseHandle(h);
    return true;
}

bool loom_win_replace_file(const char *temp_path, const char *dest_path) {
    wchar_t *wtemp = utf8_to_wide_path(temp_path);
    wchar_t *wdest = utf8_to_wide_path(dest_path);
    if (!wtemp || !wdest) {
        free(wtemp);
        free(wdest);
        return false;
    }
    bool ok = MoveFileExW(wtemp, wdest, MOVEFILE_REPLACE_EXISTING) != FALSE;
    free(wtemp);
    free(wdest);
    return ok;
}

bool loom_win_delete_file(const char *path) {
    wchar_t *wpath = utf8_to_wide_path(path);
    if (!wpath) return false;
    bool ok = DeleteFileW(wpath) != FALSE;
    free(wpath);
    return ok;
}

bool loom_win_list_names(const char *dir_path, size_t limit, LoomDirectoryEntryList *out) {
    if (!out) return false;
    out->items = NULL;
    out->count = 0;
    wchar_t *wdir = utf8_to_wide_path(dir_path);
    if (!wdir) return false;
    size_t len = wcslen(wdir);
    wchar_t *pattern = (wchar_t *)malloc((len + 3) * sizeof(wchar_t));
    if (!pattern) {
        free(wdir);
        return false;
    }
    memcpy(pattern, wdir, len * sizeof(wchar_t));
    if (len > 0 && wdir[len - 1] != L'\\') {
        pattern[len++] = L'\\';
    }
    pattern[len++] = L'*';
    pattern[len] = L'\0';
    free(wdir);

    WIN32_FIND_DATAW data;
    HANDLE find = FindFirstFileW(pattern, &data);
    free(pattern);
    if (find == INVALID_HANDLE_VALUE) {
        return GetLastError() == ERROR_FILE_NOT_FOUND;
    }
    size_t capacity = 0;
    bool ok = true;
    do {
        if (wcscmp(data.cFileName, L".") == 0 || wcscmp(data.cFileName, L"..") == 0) continue;
        if (out->count >= limit) {
            ok = false;
            break;
        }
        if (out->count == capacity) {
            size_t next = capacity == 0 ? 16 : capacity * 2;
            char **grown = (char **)realloc(out->items, next * sizeof(char *));
            if (!grown) {
                ok = false;
                break;
            }
            out->items = grown;
            capacity = next;
        }
        char *copy = wide_to_utf8(data.cFileName);
        if (!copy) {
            ok = false;
            break;
        }
        out->items[out->count++] = copy;
    } while (FindNextFileW(find, &data));
    DWORD last_err = GetLastError();
    FindClose(find);
    if (!ok || last_err != ERROR_NO_MORE_FILES) {
        loom_directory_free_names(out);
        return false;
    }
    return true;
}

intptr_t loom_win_lock_open(const char *lock_path, bool non_blocking) {
    wchar_t *wpath = utf8_to_wide_path(lock_path);
    if (!wpath) return -1;
    HANDLE h = CreateFileW(
        wpath,
        GENERIC_READ | GENERIC_WRITE,
        FILE_SHARE_READ | FILE_SHARE_WRITE,
        NULL,
        OPEN_ALWAYS,
        FILE_ATTRIBUTE_NORMAL | FILE_FLAG_OPEN_REPARSE_POINT,
        NULL
    );
    free(wpath);
    if (h == INVALID_HANDLE_VALUE) return -1;
    BY_HANDLE_FILE_INFORMATION info;
    if (!GetFileInformationByHandle(h, &info) ||
        (info.dwFileAttributes & (FILE_ATTRIBUTE_DIRECTORY | FILE_ATTRIBUTE_REPARSE_POINT)) != 0) {
        CloseHandle(h);
        return -1;
    }
    OVERLAPPED ov;
    memset(&ov, 0, sizeof(ov));
    DWORD flags = LOCKFILE_EXCLUSIVE_LOCK | (non_blocking ? LOCKFILE_FAIL_IMMEDIATELY : 0);
    if (!LockFileEx(h, flags, 0, 1, 0, &ov)) {
        CloseHandle(h);
        return -1;
    }
    return (intptr_t)h;
}

void loom_win_lock_close(intptr_t handle) {
    if (handle != -1 && handle != 0) {
        OVERLAPPED ov;
        memset(&ov, 0, sizeof(ov));
        UnlockFileEx((HANDLE)handle, 0, 1, 0, &ov);
        CloseHandle((HANDLE)handle);
    }
}

bool loom_win_hard_link(const char *existing_path, const char *new_path) {
    wchar_t *wexisting = utf8_to_wide_path(existing_path);
    wchar_t *wnew = utf8_to_wide_path(new_path);
    if (!wexisting || !wnew) {
        free(wexisting);
        free(wnew);
        return false;
    }
    bool ok = CreateHardLinkW(wnew, wexisting, NULL) != FALSE;
    free(wexisting);
    free(wnew);
    return ok;
}

#else

#include <dirent.h>
#include <errno.h>
#include <fcntl.h>
#include <poll.h>
#include <sys/socket.h>
#include <sys/stat.h>
#include <sys/un.h>
#include <time.h>
#include <unistd.h>
#ifdef __linux__
#include <sys/random.h>
#endif

static double monotonic_seconds(void) {
    struct timespec now;
    if (clock_gettime(CLOCK_MONOTONIC, &now) != 0) return 0;
    return (double)now.tv_sec + (double)now.tv_nsec * 1e-9;
}

static bool connect_socket(int fd, const struct sockaddr *address, socklen_t length) {
    if (fcntl(fd, F_SETFL, O_NONBLOCK) < 0) return false;
    if (connect(fd, address, length) == 0) return true;
    if (errno != EINPROGRESS) return false;
    double deadline = monotonic_seconds() + 5.0;
    struct pollfd item = { .fd = fd, .events = POLLOUT, .revents = 0 };
    for (;;) {
        double remaining = deadline - monotonic_seconds();
        if (remaining <= 0) break;
        int wait_ms = (int)ceil(remaining * 1000.0);
        int status = poll(&item, 1, wait_ms > 0 ? wait_ms : 1);
        if (status < 0 && errno == EINTR) continue;
        if (status < 0) return false;
        if (status == 0) break;
        int error = 0;
        socklen_t size = sizeof(error);
        if (getsockopt(fd, SOL_SOCKET, SO_ERROR, &error, &size) != 0) return false;
        if (error == 0) return true;
        errno = error;
        return false;
    }
    errno = ETIMEDOUT;
    return false;
}

int loom_developer_socket_open(const char *path, bool listening) {
    struct sockaddr_un address;
    memset(&address, 0, sizeof(address));
    if (!path || path[0] != '/' || strlen(path) >= sizeof(address.sun_path)) {
        errno = ENAMETOOLONG;
        return -1;
    }
    size_t length = strlen(path) + 1;
    memcpy(address.sun_path, path, length);
    address.sun_family = AF_UNIX;
    socklen_t address_length = (socklen_t)(offsetof(struct sockaddr_un, sun_path) + length);
#ifdef __APPLE__
    address.sun_len = (uint8_t)address_length;
#endif
    int fd = socket(AF_UNIX, SOCK_STREAM, 0);
    if (fd < 0) return -1;
    if (fcntl(fd, F_SETFD, FD_CLOEXEC) < 0) {
        int saved = errno;
        close(fd);
        errno = saved;
        return -1;
    }
    const struct sockaddr *endpoint = (const struct sockaddr *)&address;
    bool ok = listening
        ? bind(fd, endpoint, address_length) == 0
        : connect_socket(fd, endpoint, address_length);
    if (!ok) {
        int saved = errno;
        close(fd);
        errno = saved;
        return -1;
    }
    return fd;
}

bool loom_developer_socket_listen(int descriptor) {
    return descriptor >= 0 && listen(descriptor, 8) == 0;
}

bool loom_developer_socket_configure(int descriptor) {
    if (descriptor < 0) return false;
#ifdef __APPLE__
    int one = 1;
    if (setsockopt(descriptor, SOL_SOCKET, SO_NOSIGPIPE, &one, sizeof(one)) != 0) return false;
#endif
    return fcntl(descriptor, F_SETFL, O_NONBLOCK) == 0 && fcntl(descriptor, F_SETFD, FD_CLOEXEC) == 0;
}

bool loom_developer_socket_same_user(int descriptor) {
    if (descriptor < 0) return false;
#ifdef __APPLE__
    uid_t uid = 0;
    gid_t gid = 0;
    return getpeereid(descriptor, &uid, &gid) == 0 && uid == geteuid();
#elif defined(__linux__)
    struct ucred cred;
    socklen_t size = sizeof(cred);
    return getsockopt(descriptor, SOL_SOCKET, SO_PEERCRED, &cred, &size) == 0
        && size == sizeof(cred)
        && cred.uid == geteuid();
#else
    return false;
#endif
}

int loom_developer_socket_accept(int descriptor) {
    if (descriptor < 0) return -1;
    return accept(descriptor, NULL, NULL);
}

int loom_developer_socket_poll(int descriptor, bool for_write, int timeout_ms) {
    if (descriptor < 0) return -1;
    struct pollfd item = { .fd = descriptor, .events = for_write ? POLLOUT : POLLIN, .revents = 0 };
    for (;;) {
        int status = poll(&item, 1, timeout_ms);
        if (status < 0 && errno == EINTR) continue;
        if (status > 0) return 1;
        return status;
    }
}

intptr_t loom_developer_socket_read(int descriptor, uint8_t *bytes, size_t count, bool *would_block) {
    if (would_block) *would_block = false;
    ssize_t n = read(descriptor, bytes, count);
    if (n < 0 && (errno == EINTR || errno == EAGAIN)) {
        if (would_block) *would_block = true;
    }
    return (intptr_t)n;
}

intptr_t loom_developer_socket_write(int descriptor, const uint8_t *bytes, size_t count, bool is_socket, bool *would_block) {
    if (would_block) *would_block = false;
    ssize_t n;
#ifdef __linux__
    if (is_socket) {
        n = send(descriptor, bytes, count, MSG_NOSIGNAL);
    } else {
        n = write(descriptor, bytes, count);
    }
#else
    (void)is_socket;
    n = write(descriptor, bytes, count);
#endif
    if (n < 0 && (errno == EINTR || errno == EAGAIN)) {
        if (would_block) *would_block = true;
    }
    return (intptr_t)n;
}

void loom_developer_socket_shutdown(int descriptor) {
    if (descriptor >= 0) {
        (void)shutdown(descriptor, SHUT_RDWR);
    }
}

void loom_developer_socket_close(int descriptor) {
    if (descriptor >= 0) {
        close(descriptor);
    }
}

bool loom_developer_socket_is_socket(const char *path) {
    struct stat info;
    return path && lstat(path, &info) == 0 && (info.st_mode & S_IFMT) == S_IFSOCK
        && info.st_uid == geteuid() && (info.st_mode & 0777) == 0600;
}

bool loom_developer_socket_identity(const char *path, char *out, size_t out_size) {
    if (!path || !out || out_size == 0) return false;
    struct stat info;
    if (lstat(path, &info) != 0 || (info.st_mode & S_IFMT) != S_IFSOCK) return false;
    int written = snprintf(out, out_size, "%llu:%llu", (unsigned long long)info.st_dev, (unsigned long long)info.st_ino);
    return written > 0 && (size_t)written < out_size;
}

bool loom_developer_socket_unlink(const char *path, const char *expected_identity) {
    if (!path || !expected_identity) return false;
    struct stat info;
    if (lstat(path, &info) != 0 || (info.st_mode & S_IFMT) != S_IFSOCK || info.st_uid != geteuid()) {
        return false;
    }
    char actual[64];
    int written = snprintf(actual, sizeof(actual), "%llu:%llu", (unsigned long long)info.st_dev, (unsigned long long)info.st_ino);
    if (written <= 0 || (size_t)written >= sizeof(actual) || strcmp(actual, expected_identity) != 0) {
        return false;
    }
    return unlink(path) == 0;
}

bool loom_developer_socket_restrict_permissions(const char *path) {
    return path && chmod(path, 0600) == 0;
}

bool loom_developer_random_bytes(uint8_t *bytes, size_t count) {
    if (count == 0) return true;
    if (!bytes) return false;
#ifdef __APPLE__
    arc4random_buf(bytes, count);
    return true;
#elif defined(__linux__)
    size_t done = 0;
    while (done < count) {
        ssize_t n = getrandom(bytes + done, count - done, 0);
        if (n > 0) {
            done += (size_t)n;
            continue;
        }
        if (n < 0 && errno == EINTR) continue;
        if (n < 0 && errno == ENOSYS) break;
        return false;
    }
    if (done == count) return true;
    int fd = open("/dev/urandom", O_RDONLY | O_CLOEXEC);
    if (fd < 0) return false;
    while (done < count) {
        ssize_t n = read(fd, bytes + done, count - done);
        if (n > 0) {
            done += (size_t)n;
            continue;
        }
        if (n < 0 && errno == EINTR) continue;
        close(fd);
        return false;
    }
    close(fd);
    return true;
#else
    return false;
#endif
}

bool loom_directory_list_names(int descriptor, size_t limit, LoomDirectoryEntryList *out) {
    if (!out) return false;
    out->items = NULL;
    out->count = 0;
    int fd = openat(descriptor, ".", O_DIRECTORY | O_RDONLY | O_CLOEXEC);
    if (fd < 0) return false;
    DIR *directory = fdopendir(fd);
    if (!directory) {
        close(fd);
        return false;
    }
    size_t capacity = 0;
    errno = 0;
    struct dirent *entry;
    while ((entry = readdir(directory))) {
        if (strcmp(entry->d_name, ".") == 0 || strcmp(entry->d_name, "..") == 0) continue;
        if (out->count >= limit) {
            closedir(directory);
            loom_directory_free_names(out);
            return false;
        }
        if (out->count == capacity) {
            size_t next = capacity == 0 ? 16 : capacity * 2;
            char **grown = realloc(out->items, next * sizeof(char *));
            if (!grown) {
                closedir(directory);
                loom_directory_free_names(out);
                return false;
            }
            out->items = grown;
            capacity = next;
        }
        char *copy = strdup(entry->d_name);
        if (!copy) {
            closedir(directory);
            loom_directory_free_names(out);
            return false;
        }
        out->items[out->count++] = copy;
        errno = 0;
    }
    bool complete = errno == 0;
    closedir(directory);
    if (!complete) {
        loom_directory_free_names(out);
        return false;
    }
    return true;
}

#endif

const char *loom_directory_entry_at(const LoomDirectoryEntryList *list, size_t index) {
    if (!list || index >= list->count) return NULL;
    return list->items[index];
}

void loom_directory_free_names(LoomDirectoryEntryList *list) {
    if (!list) return;
    for (size_t i = 0; i < list->count; i++) {
        free(list->items[i]);
    }
    free(list->items);
    list->items = NULL;
    list->count = 0;
}
