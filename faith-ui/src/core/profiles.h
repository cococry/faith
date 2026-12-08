#include <faith-proto/core/core.h>

struct profile_t {
  char *path;
  char *alias;
};

char               *profiles_get_or_create_root_dir_path(void);
faith_status_code_t profiles_discover(const char        *root_path,
                                      struct profile_t **profiles,
                                      size_t            *o_n_profiles);

void profiles_profile_fini(struct profile_t *profile);
void profiles_fini(struct profile_t **profiles, size_t n_profiles);

bool profiles_alias_valid(const char *alias);
