#pragma once

#include "still-proto/core/core.h"
#include <stdbool.h>
#include <stddef.h>

still_status_code_t file_util_dir_exists(const char *path, bool *o_is_dir);

still_status_code_t file_util_dir_create(const char *path, int perm,
                                         bool recursive);

still_status_code_t file_util_dir_list_dirs(const char *path, char ***o_dirs,
                                            size_t *o_n_dirs);

bool file_util_dir_is_owned_by_user(const char *path);

char *file_util_app_data_dir_get_path(void);
