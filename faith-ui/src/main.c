#include <stdlib.h>
#include "profiles.h"

int main(void) {
  const char* path = profiles_get_root_path(); 
  printf("root path: %s\n", path);
  char** profiles = NULL;
  size_t n_profiles = 0;
  profiles_discover(path, &profiles, &n_profiles);
  printf("discovered directories:\n");
  for(size_t i = 0; i < n_profiles; i++) {
    printf("%s\n", profiles[i]);
  }

  return EXIT_SUCCESS;
}
