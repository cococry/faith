#include "faith-proto/core/core.h"
#include <ctype.h>
#define _SUBSYS_NAME "PROFILES"

#include "log.h"
#include "profiles.h"
#include "file_util.h"
#include <stdio.h>
#include <string.h>

int _compare_alphabetic(const void *a, const void *b)
{
    return strcmp(*(const char *const *)a,
                  *(const char *const *)b);
}

char *profiles_get_or_create_root_dir_path(void) {
  char *data_dir = file_util_app_data_dir_get_path();
  char  profiles_dir[PATH_MAX];
  int n = snprintf(profiles_dir, sizeof(profiles_dir), "%sprofiles", data_dir);
  if (n < 0 || (size_t)n >= sizeof(profiles_dir)) {
    FH_ERROR("size of profiles directory path is greater than "
             "the maximum allowed path size.");
    return NULL;
  }

  bool is_dir = false;
  bool exists = file_util_dir_exists(profiles_dir, &is_dir) == FAITH_OK;
  if (exists && !is_dir) {
    FH_ERROR("profiles root directory at '%s' exists but is not a directory.",
             profiles_dir);
    return NULL;
  }

  if (exists && !file_util_dir_is_owned_by_user(profiles_dir)) {
    FH_ERROR("profiles root directory at '%s' exists but is not owned by the "
             "current user.",
             profiles_dir);
    return NULL;
  } else if (!exists &&
             file_util_dir_create(profiles_dir, 0700, true) != FAITH_OK) {
    FH_ERROR("failed to create profiles root directory '%s': %s", profiles_dir,
             strerror(errno));
    return NULL;
  }

  assert(file_util_dir_exists(profiles_dir, &is_dir) == FAITH_OK &&
         file_util_dir_is_owned_by_user(profiles_dir));
  assert(is_dir);

  return strdup(profiles_dir);
}

faith_status_code_t profiles_discover(const char        *root_path,
                                      struct profile_t **o_profiles,
                                      size_t            *o_n_profiles) {
  *o_n_profiles = 0;
  *o_profiles = NULL;

  assert(root_path);

  bool is_dir = false;
  bool exists = file_util_dir_exists(root_path, &is_dir) == FAITH_OK;

  if (exists && !is_dir) {
    FH_ERROR("profiles root path exists but is not a directory!");
    return FAITH_ERR_INVALID;
  }

  if (!exists) {
    FH_INFO("profiles root directory (%s) does not exist. Creating "
            "recursively...",
            root_path);

    if (file_util_dir_create(root_path, 0700, true) != FAITH_OK) {
      FH_ERROR("failed to create profiles root directory at '%s': %s",
               root_path, strerror(errno));
      return FAITH_ERR_INVALID;
    }

    FH_INFO("successfully created new profiles root directory '%s'", root_path);
  }

  FH_INFO("using present profiles root directory '%s'", root_path);

  char **dir_names = NULL;
  if (file_util_dir_list_dirs(root_path, &dir_names, o_n_profiles) !=
      FAITH_OK) {
    FH_ERROR("failed to list directories in profiles root directory: %s",
             strerror(errno));
    return FAITH_ERR_INVALID;
  }

  if (*o_n_profiles == 0) {
    *o_profiles = NULL;
    return FAITH_OK;
  }

  qsort(dir_names, *o_n_profiles, sizeof(char *), _compare_alphabetic);

  struct profile_t *profiles = calloc(*o_n_profiles, sizeof(struct profile_t));
  if (!profiles) {
    FH_ERROR("failed to allocate profiles array");
    return FAITH_ERR_NOMEM;
  }

  faith_status_code_t _fh_result = FAITH_OK;

  for (size_t i = 0; i < *o_n_profiles; i++) {
    if (!profiles_alias_valid(dir_names[i]))
      continue;
    if (strstr(dir_names[i], ".username-pending") != NULL)
      continue;

    char profile_path[PATH_MAX];
    int  n = snprintf(profile_path, sizeof(profile_path), "%s/%s", root_path,
                      dir_names[i]);
    if (n < 0 || (size_t)n >= sizeof(profile_path)) {
      FH_ERROR("size of profile directory path for profile '%s' (path: %s) is "
               "greater than "
               "the maximum allowed path size.",
               dir_names[i], profile_path);
      _FH_RETURN_DEFER(FAITH_ERR_IO);
    }

    struct profile_t *profile = &profiles[i];

    /* hand over the path and per directory allocations to the individual
     * profiles */
    profile->path = strdup(profile_path);
    profile->alias = strdup(dir_names[i]);
  }

  *o_profiles = profiles;
defer:
  for (size_t i = 0; i < *o_n_profiles; i++) {
    /* roll back the per profile allocations only if profile creation failed */
    if (_fh_result != FAITH_OK) {
      free(profiles[i].path);
      free(profiles[i].alias);
    }

    free(dir_names[i]);
  }
  /* roll back the profiles allocation only if profile creation failed */
  if (_fh_result != FAITH_OK)
    free(profiles);

  free(dir_names);
  return _fh_result;
}

void profiles_profile_fini(struct profile_t *profile) {
  assert(profile);

  free(profile->alias);
  profile->path = NULL;

  free(profile->path);
  profile->path = NULL;
}

void profiles_fini(struct profile_t **profiles, size_t n_profiles) {
  assert((profiles && *profiles) || (!profiles && !(*profiles)));
  assert((*profiles && n_profiles > 0) || (!(*profiles) && n_profiles == 0));

  struct profile_t *profiles_val = *profiles;

  for (size_t i = 0; i < n_profiles; i++) {
    profiles_profile_fini(&profiles_val[i]);
  }

  free(profiles_val);
  *profiles = NULL;
}

bool profiles_alias_valid(const char *alias) {
  if (strlen(alias) > 20)
    return false;

  for (size_t i = 0; i < strlen(alias); i++) {
    if (!(isalnum(alias[i]) || alias[i] == '_' || alias[i] == '-'))
      return false;
  }
  return true;
}
