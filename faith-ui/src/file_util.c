#define _SUBSYS_NAME "FILE_UTIL"

#include "file_util.h"
#include "log.h"
#include <asm-generic/errno-base.h>
#include <assert.h>
#include <dirent.h>
#include <errno.h>
#include <fcntl.h>
#include <linux/limits.h>
#include <stdio.h>
#include <stdlib.h>
#include <string.h>
#include <sys/stat.h>

faith_status_code_t file_util_dir_exists(const char *path, bool *o_is_dir) {
  assert(path);

  struct stat st = {0};
  int         st_ret = stat(path, &st);
  if (st_ret != 0) {
    return FAITH_ERR_IO;
  }

  bool is_dir = S_ISDIR(st.st_mode);
  if (o_is_dir)
    *o_is_dir = is_dir;

  return is_dir ? FAITH_OK : FAITH_ERR_IO;
}

faith_status_code_t file_util_dir_create(const char *path, int perm,
                                         bool recursive) {
  if (!recursive)
    return mkdir(path, (__mode_t)perm) == 0 ? FAITH_OK : FAITH_ERR_IO;

  char tmp[PATH_MAX];

  assert(path && *path);
  assert(strlen(path) < sizeof(tmp));

  strcpy(tmp, path);

  for (char *p = tmp + 1;; p++) {
    if (*p == '/' || *p == '\0') {
      char saved = *p;
      *p = '\0';

      if (mkdir(tmp, (__mode_t)perm) != 0) {
        if (errno != EEXIST)
          return FAITH_ERR_IO;

        struct stat st;
        if (stat(tmp, &st) != 0)
          return FAITH_ERR_IO;

        if (!S_ISDIR(st.st_mode)) {
          errno = ENOTDIR;
          return FAITH_ERR_IO;
        }
      }

      *p = saved;

      if (saved == '\0')
        break;
    }
  }

  return FAITH_OK;
}

faith_status_code_t file_util_dir_list_dirs(const char *path, char ***o_dirs,
                                            size_t *o_n_dirs) {
  *o_dirs = NULL;
  *o_n_dirs = 0;

  DIR *dir = opendir(path);
  if (!dir)
    return FAITH_ERR_IO;

  char **list = NULL;
  size_t len = 0;
  size_t cap = 0;

  for (;;) {
    errno = 0;
    struct dirent *entry = readdir(dir);

    if (!entry) {
      if (errno != 0)
        goto fail;
      break;
    }

    if (strcmp(entry->d_name, ".") == 0 || strcmp(entry->d_name, "..") == 0)
      continue;

    struct stat st;
    if (fstatat(dirfd(dir), entry->d_name, &st, AT_SYMLINK_NOFOLLOW) == -1)
      goto fail;

    if (!S_ISDIR(st.st_mode))
      continue;

    if (len == cap) {
      cap = cap ? cap * 2 : 8;

      char **tmp = realloc(list, cap * sizeof(*list));
      if (!tmp)
        goto fail;

      list = tmp;
    }

    list[len] = strdup(entry->d_name);
    if (!list[len])
      goto fail;

    ++len;
  }

  closedir(dir);

  *o_dirs = list;
  *o_n_dirs = len;
  return FAITH_OK;

fail: {
  int saved_errno = errno;

  for (size_t i = 0; i < len; ++i)
    free(list[i]);

  free(list);
  closedir(dir);

  errno = saved_errno;
  return FAITH_ERR_IO;
}
}

bool file_util_dir_is_owned_by_user(const char *path) {
  struct stat st;

  if (stat(path, &st) == -1)
    return false;

  return S_ISDIR(st.st_mode) && st.st_uid == getuid();
}

char *file_util_app_data_dir_get_path(void) {
  char        path[PATH_MAX];
  char       *data_home = getenv("XDG_DATA_HOME");
  const char *home = getenv("HOME");

  const char *app_name = "faith";

  // Use XDG_DATA_HOME if set, otherwise fallback to ~/.local/share
  if (!data_home && home) {
    snprintf(path, sizeof(path), "%s/.local/share", home);
    data_home = path;
  }
  if (!data_home) {
    FH_ERROR("failed to set data directory path");
    return NULL;
  }

  char data_dir[PATH_MAX];
  int  n = snprintf(data_dir, sizeof(data_dir), "%s/%s/", data_home, app_name);
  if (n < 0 || (size_t)n >= sizeof(data_dir)) {
    FH_ERROR("size of faith data directory path is greater than "
             "the maximum allowed path size.");
    return NULL;
  }

  return strdup(data_dir);
}
