#include "profiles.h"
#include "src/file_util.h"
#include <stdio.h>
#include <string.h>

char               *profiles_get_or_create_root_dir_path(void) {
  char *data_dir = file_util_app_data_dir_get_path();
  char  profiles_dir[PATH_MAX];
  int n = snprintf(profiles_dir, sizeof(profiles_dir), "%sprofiles", data_dir);
  if (n < 0 || (size_t)n >= sizeof(profiles_dir)) {
    fprintf(stderr, "error: size of profiles directory path is greater than "
                    "the maximum allowed path size.\n");
    return NULL;
  }

  bool is_dir = false;
  bool exists = file_util_dir_exists(profiles_dir, &is_dir) == FAITH_OK;
  if (exists && !is_dir) {
    fprintf(stderr,
            "error: profiles root directory at '%s' exists but is not a directory.",
            profiles_dir);
    return NULL;
  }

  if (!exists && file_util_dir_create(profiles_dir, 0700, true) != FAITH_OK) {
    fprintf(stderr, "error: failed to create profiles root directory '%s': %s",
            profiles_dir, strerror(errno));
    return NULL;
  }

  return strdup(profiles_dir);
}

faith_status_code_t profiles_discover(const char *root_path,
                                      char      ***o_profiles,
                                      size_t* o_n_profiles) {
  assert(root_path);

  bool is_dir = false;
  bool exists = file_util_dir_exists(root_path, &is_dir) == FAITH_OK;

  if (exists && !is_dir) {
    fprintf(stderr, "error: profiles root path exists but is not a directory!\n");
    return FAITH_ERR_INVALID;
  }

  if (!exists) {
    fprintf(stderr,
            "info: profiles root directory (%s) does not exist. Creating "
            "recursively...\n",
            root_path);

    if (file_util_dir_create(root_path, 0700, true) != FAITH_OK) {
      fprintf(stderr, "error: failed to create profiles root directory at '%s': %s\n",
              root_path, strerror(errno));
      return FAITH_ERR_INVALID;
    }
    fprintf(stderr,
            "info: successfully created new profiles root directory '%s'",
            root_path);
  }

  fprintf(stderr, "info: using present profiles root directory '%s'\n",
          root_path);

  if (file_util_dir_list_dirs(root_path, o_profiles, o_n_profiles) != FAITH_OK) {
    fprintf(stderr,
            "error: failed to list directories in profiles root directory: %s",
            strerror(errno));
    return FAITH_ERR_INVALID;
  }

  return FAITH_OK;
}
