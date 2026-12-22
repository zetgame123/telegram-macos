#ifndef LOOM_DEVELOPER_SOCKET_H
#define LOOM_DEVELOPER_SOCKET_H

#include <stdbool.h>
#include <stddef.h>
#include <stdint.h>

int loom_developer_socket_open(const char *path, bool listening);
bool loom_developer_socket_listen(int descriptor);
bool loom_developer_socket_configure(int descriptor);
bool loom_developer_socket_same_user(int descriptor);
int loom_developer_socket_accept(int descriptor);
int loom_developer_socket_poll(int descriptor, bool for_write, int timeout_ms);
intptr_t loom_developer_socket_read(int descriptor, uint8_t *bytes, size_t count, bool *would_block);
intptr_t loom_developer_socket_write(int descriptor, const uint8_t *bytes, size_t count, bool is_socket, bool *would_block);
void loom_developer_socket_shutdown(int descriptor);
void loom_developer_socket_close(int descriptor);
bool loom_developer_socket_is_socket(const char *path);
bool loom_developer_socket_identity(const char *path, char *out, size_t out_size);
bool loom_developer_socket_unlink(const char *path, const char *expected_identity);
bool loom_developer_socket_restrict_permissions(const char *path);
bool loom_developer_random_bytes(uint8_t *bytes, size_t count);

typedef struct {
    char **items;
    size_t count;
} LoomDirectoryEntryList;

bool loom_directory_list_names(int descriptor, size_t limit, LoomDirectoryEntryList *out);
const char *loom_directory_entry_at(const LoomDirectoryEntryList *list, size_t index);
void loom_directory_free_names(LoomDirectoryEntryList *list);

#ifdef _WIN32
typedef struct {
    uint64_t device;
    uint64_t inode;
    uint64_t size;
    int64_t seconds;
    int64_t nanoseconds;
    bool is_dir;
    bool is_reg;
    bool is_reparse;
    uint32_t nlink;
} LoomWinFileInfo;

intptr_t loom_win_dir_open(const char *path);
void loom_win_handle_close(intptr_t handle);
bool loom_win_private_folder(const char *path);
bool loom_win_dir_identity(intptr_t dir_handle, char *out, size_t out_size);
bool loom_win_stat_path(const char *path, LoomWinFileInfo *out, bool *not_found);
bool loom_win_mkdir(const char *path);
intptr_t loom_win_read_file(const char *path, uint8_t *buffer, size_t limit, bool *too_large);
bool loom_win_write_temp(const char *temp_path, const uint8_t *bytes, size_t count);
bool loom_win_replace_file(const char *temp_path, const char *dest_path);
bool loom_win_delete_file(const char *path);
bool loom_win_list_names(const char *dir_path, size_t limit, LoomDirectoryEntryList *out);
intptr_t loom_win_lock_open(const char *lock_path, bool non_blocking);
void loom_win_lock_close(intptr_t handle);
bool loom_win_hard_link(const char *existing_path, const char *new_path);
#endif

#endif
