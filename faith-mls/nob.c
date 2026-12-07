#define NOBDEF static inline
#define NOB_IMPLEMENTATION
#define NOB_EXPERIMENTAL_DELETE_OLD
#define NOB_STRIP_PREFIX
#include "../third_party/third_party/nob.h"

#define BUILD_FOLDER   "./build/"
#define OBJECT_FOLDER  BUILD_FOLDER "obj/"
#define OUTPUT_LIBRARY BUILD_FOLDER "libfaith_mls.a"

static const char *modules[] = {
    "mls",      "mls_crypto",  "mls_epoch",    "mls_group",
    "mls_path", "mls_private", "mls_proposal", "mls_session",
    "mls_tree", "mls_welcome", "mls_wire",
};

static bool _nob_build(void);

static bool _nob_build(void) {
  Cmd   cmd = {0};
  Procs procs = {0};
  bool  result = false;

  if (!nob_mkdir_if_not_exists(BUILD_FOLDER) ||
      !nob_mkdir_if_not_exists(OBJECT_FOLDER))
    goto cleanup;

  for (size_t i = 0; i < NOB_ARRAY_LEN(modules); i++) {
    nob_cc(&cmd);
    nob_cc_flags(&cmd);

#ifndef _WIN32
    nob_cmd_append(&cmd, "-fPIC");
#endif

    nob_cmd_append(&cmd, "-Iinclude", "-I../faith-client/include",
                   "-I../faith-proto/include", "-I../third_party", "-c",
                   nob_temp_sprintf("src/%s.c", modules[i]), "-o",
                   nob_temp_sprintf(OBJECT_FOLDER "%s.o", modules[i]));

    if (!nob_cmd_run(&cmd, .async = &procs, .max_procs = 0))
      goto cleanup;
  }

  if (!nob_procs_flush(&procs))
    goto cleanup;

  if (nob_file_exists(OUTPUT_LIBRARY) && !nob_delete_file(OUTPUT_LIBRARY))
    goto cleanup;

  nob_cmd_append(&cmd, "ar", "rcs", OUTPUT_LIBRARY);

  for (size_t i = 0; i < NOB_ARRAY_LEN(modules); i++)
    nob_cmd_append(&cmd, nob_temp_sprintf(OBJECT_FOLDER "%s.o", modules[i]));

  result = nob_cmd_run(&cmd);

  if (result)
    nob_log(INFO, "Built %s", OUTPUT_LIBRARY);

cleanup:
  if (procs.count > 0 && !nob_procs_flush(&procs))
    result = false;

  nob_da_free(procs);
  nob_cmd_free(cmd);

  return result;
}

int main(int argc, char **argv) {
  GO_REBUILD_URSELF_PLUS(argc, argv, "../third_party/third_party/nob.h");
  shift(argv, argc);

  const char *command = argc > 0 ? shift(argv, argc) : "build";

  if (!strcmp(command, "build"))
    return _nob_build() ? 0 : 1;

  if (!strcmp(command, "help")) {
    nob_log(INFO, "Usage: ./nob [build|help]");

    return 0;
  }

  nob_log(ERROR, "Unknown command %s", command);

  return 1;
}
