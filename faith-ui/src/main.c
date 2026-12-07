#include <stdlib.h>
#include "profiles.h"

int main(void) {
  const char* path = profiles_get_root_path(); 
  printf("root path: %s\n", path);
  char** profiles = NULL;
  profiles_discover(path, profiles);

  return EXIT_SUCCESS;
}
