#include "core/app.h"
#include <stdio.h>
#include <stdlib.h>
#include <string.h>

static void _print_help(FILE *stream, const char *program);

static void _print_help(FILE *stream, const char *program) {
  fprintf(stream,
          "Usage: %s [options]\n"
          "  --logfile, -lf  Write logs to the faith state directory in "
          "~/.local/state/faith/logs\n"
          "  --verbose, -vb  Enable informational logs and traces\n"
          "  --quiet,   -q   Suppress all console logs including errors (does "
          "not suppress logfile logs)\n"
          "  --help,    -h   Show this help message\n",
          program);
}

int main(int argc, char **argv) {
  struct application_options_t options = {0};
  bool                         show_help = false;

  for (int i = 1; i < argc; i++) {
    const char *arg = argv[i];

    if (strcmp(arg, "--logfile") == 0 || strcmp(arg, "-lf") == 0) {
      options.logfile = true;
    } else if (strcmp(arg, "--verbose") == 0 || strcmp(arg, "-vb") == 0) {
      options.log_verbose = true;
    } else if (strcmp(arg, "--quiet") == 0 || strcmp(arg, "-q") == 0) {
      options.log_quiet = true;
    } else if (strcmp(arg, "--help") == 0 || strcmp(arg, "-h") == 0) {
      show_help = true;
    } else {
      fprintf(stderr, "Unknown option '%s'\n", arg);
      _print_help(stderr, argv[0]);
      return EXIT_FAILURE;
    }
  }

  if (show_help) {
    _print_help(stdout, argv[0]);
    return EXIT_SUCCESS;
  }

  struct application_state_t *app = NULL;
  if (application_init(&app, &options) != FAITH_OK)
    return EXIT_FAILURE;

  faith_status_code_t rc = application_run(app);
  application_fini(&app);

  return rc == FAITH_OK ? EXIT_SUCCESS : EXIT_FAILURE;
}
