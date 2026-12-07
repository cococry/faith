#include "profiles.h"
#include "src/file_util.h"
#include <stdio.h>
#include <string.h>

faith_status_code_t profiles_discover(const char *root_path,
                                      char      **o_profiles) {
  assert(root_path && o_profiles);

  bool is_dir;
  bool exists = file_util_dir_exists(root_path, &is_dir);
  if (!is_dir) {
    fprintf(stderr, "error: profiles root path exists but is not a directory!");
    return FAITH_ERR_INVALID;
  }

  if (!exists) {
    fprintf(stderr,
            "info: profiles root directory (%s) does not exist. Creating "
            "recursively...\n",
            root_path);

    if (!file_util_dir_create(root_path, 0700, true)) {
      fprintf(stderr, "error: failed to create profiles root directory: %s\n",
              strerror(errno));
      return FAITH_ERR_INVALID;
    }
    fprintf(stderr,
            "info: successfully created new profiles root directory (%s)",
            root_path);
  }
  return FAITH_OK;
}
