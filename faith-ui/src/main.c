#include "core/log.h"
#include "core/profiles.h"
#include <stdlib.h>

typedef struct {
  char *profiles_root_dir;
} global_state_t;

int main(void) {
  char *path = profiles_get_or_create_root_dir_path();

  printf("root path: %s\n", path);
  struct profile_t* profiles = NULL;
  size_t n_profiles = 0;
  if(profiles_discover(path, &profiles, &n_profiles) != FAITH_OK) {
    FH_ERROR("failed to discover profiles");
  }
  printf("discovered %zu profiles:\n", n_profiles);
  for (size_t i = 0; i < n_profiles; i++) {
    printf("=================================\n");
    printf("alias: %s\n", profiles[i].alias);
    printf("path: %s\n", profiles[i].path);
    printf("=================================\n");
  }
  printf("fini.\n");
  profiles_fini(&profiles, n_profiles);

  return EXIT_SUCCESS;
}
