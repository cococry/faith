#include "profiles.h"
#include <stdlib.h>

typedef struct {
  char *profiles_root_dir;
} global_state_t;

int main(void) {
  char *path = profiles_get_or_create_root_dir_path();

  printf("root path: %s\n", path);
  char **profiles = NULL;
  size_t n_profiles = 0;
  profiles_discover(path, &profiles, &n_profiles);
  printf("discovered directories:\n");
  for (size_t i = 0; i < n_profiles; i++) {
    printf("%s\n", profiles[i]);
  }
  free(path);
  free(profiles);

  return EXIT_SUCCESS;
}
