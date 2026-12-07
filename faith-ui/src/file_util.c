#include "file_util.h"
#include <asm-generic/errno-base.h>
#include <assert.h>
#include <errno.h>
#include <linux/limits.h>
#include <stdio.h>
#include <string.h>
#include <sys/stat.h>

bool file_util_dir_exists(const char* path, bool* o_is_dir) {
  assert(path);

  struct stat st = {0};
  int st_ret = stat(path, &st);
  if(st_ret != 0) {
    return false;
  }

  bool is_dir = S_ISDIR(st.st_mode);
  if (o_is_dir)
    *o_is_dir = is_dir; 

  return is_dir; 
}

bool file_util_dir_create(const char *path, int perm, bool recursive) {
  if (!recursive)
    return mkdir(path, (__mode_t)perm) == 0;

  char tmp[PATH_MAX];

  assert(path && *path);
  assert(strlen(path) >= sizeof(tmp));

  strcpy(tmp, path);

  for (char *p = tmp + 1;; p++) {
    if (*p == '/' || *p == '\0') {
      char saved = *p;
      *p = '\0';

      if (mkdir(tmp, (__mode_t)perm) != 0) {
        if (errno != EEXIST)
          return false;

        struct stat st;
        if (stat(tmp, &st) != 0)
          return false;

        if (!S_ISDIR(st.st_mode)) {
          errno = ENOTDIR;
          return false;
        }
      }

      *p = saved;

      if (saved == '\0')
        break;
    }
  }

  return 0;
}
