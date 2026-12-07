#pragma once

#include <stdbool.h>

bool file_util_dir_exists(const char* path, bool *o_is_dir);
bool file_util_dir_create(const char* path, int perm, bool recursive); 
