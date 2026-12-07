#include <faith-proto/core/core.h>

char               *profiles_get_or_create_root_dir_path(void);
faith_status_code_t profiles_discover(const char *root_path, char ***o_profiles,
                                      size_t *o_n_profiles);
