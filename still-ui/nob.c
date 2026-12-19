#include <stdio.h>

#define NOBDEF static inline
#define NOB_IMPLEMENTATION
#define NOB_EXPERIMENTAL_DELETE_OLD
#define NOB_WARN_DEPRECATED
#define NOB_STRIP_PREFIX
#include "../third_party/third_party/nob.h"

#define command(arg, commands, name, signature, description)                   \
  command_loc(__FILE__, __LINE__, (arg), (commands), (name), (signature),      \
              (description))

#define BUILD_FOLDER  "./build/"
#define OBJECT_FOLDER BUILD_FOLDER "obj/"
#define SHADER_HEADER BUILD_FOLDER "generated/still_ui_shaders.h"

static const char *source_names[] = {
    "main",     "core/profiles", "core/file_util", "core/log",
    "core/app", "ui/window",     "ui/renderer"};

#define STILL_BINRAY BUILD_FOLDER "still-ui"

#define STILL_CLIENT_INCLUDE "../still-client/include"
#define STILL_CLIENT_HEADER  STILL_CLIENT_INCLUDE "/still-client/client.h"
#define STILL_CLIENT_LIBRARY "../still-client/build/libstill_client.a"

#define STILL_MLS_LIBRARY "../still-mls/build/libstill_mls.a"

#define STILL_PROTO_INCLUDE "../still-proto/include"
#define STILL_PROTO_HEADER  STILL_PROTO_INCLUDE "/still-proto/codec/codec.h"
#define STILL_PROTO_LIBRARY "../still-proto/build/libstill_proto.a"

#define RUNARA_REPO    "https://github.com/cococry/runara.git"
#define RUNARA_VERSION "5.4.0"

#define VENDOR_FOLDER  "vendor"
#define RUNARA_FOLDER  VENDOR_FOLDER "/runara-" RUNARA_VERSION
#define RUNARA_INCLUDE RUNARA_FOLDER "/include"

/* runara text and still-client each have their own stb_ds implementation */
#define RUNARA_STBDS_SYMBOL(name) "'-D" #name "=rn_" #name "',"
static const char runara_c_args[] = "-Dc_args=[" RUNARA_STBDS_SYMBOL(
    stbds_arrfreef) RUNARA_STBDS_SYMBOL(stbds_arrgrowf)
    RUNARA_STBDS_SYMBOL(stbds_hash_bytes) RUNARA_STBDS_SYMBOL(stbds_hash_string)
        RUNARA_STBDS_SYMBOL(stbds_hmdel_key) RUNARA_STBDS_SYMBOL(
            stbds_hmfree_func) RUNARA_STBDS_SYMBOL(stbds_hmget_key)
            RUNARA_STBDS_SYMBOL(stbds_hmget_key_ts)
                RUNARA_STBDS_SYMBOL(stbds_hmput_default)
                    RUNARA_STBDS_SYMBOL(stbds_hmput_key)
                        RUNARA_STBDS_SYMBOL(stbds_rand_seed)
                            RUNARA_STBDS_SYMBOL(stbds_shmode_func)
                                RUNARA_STBDS_SYMBOL(stbds_stralloc)
                                    RUNARA_STBDS_SYMBOL(stbds_strreset) "]";
#undef RUNARA_STBDS_SYMBOL

static const char *_nob_source_dir_define(void);
static bool        _nob_build_shaders(void);

static const char *_nob_source_dir_define(void) {
  const char *path = nob_get_current_dir_temp();
  if (!path)
    return NULL;

  const char prefix[] = "-DSTILL_UI_SOURCE_DIR=\"";
  size_t     length = sizeof(prefix) - 1;
  char      *define = nob_temp_alloc(length + 2 * strlen(path) + 2);
  memcpy(define, prefix, length);

  for (const char *p = path; *p; p++) {
    if (*p == '\\' || *p == '"')
      define[length++] = '\\';

    define[length++] = *p;
  }

  define[length++] = '"';
  define[length] = '\0';
  return define;
}

static bool _nob_build_shaders(void) {
  const char *inputs[] = {
      "tools/make_vk_shaders.py",           "src/ui/shaders/rounded-gl.frag",
      "src/ui/shaders/rounded-vk.frag",     "src/ui/shaders/rounded.glsl",
      "src/ui/shaders/sample_texture.glsl",
  };
  int rebuild = nob_needs_rebuild(SHADER_HEADER, inputs, ARRAY_LEN(inputs));
  if (rebuild <= 0)
    return rebuild == 0;

  if (!nob_mkdir_if_not_exists(BUILD_FOLDER "generated"))
    return false;

  Cmd cmd = {0};
  nob_cmd_append(&cmd, "python3", "tools/make_vk_shaders.py",
                 "glslangValidator", SHADER_HEADER);
  bool result = nob_cmd_run(&cmd);
  nob_cmd_free(cmd);
  return result;
}

typedef struct {
  const char *name;
  const char *signature;
  const char *description;
} Command;

typedef struct {
  Command *items;
  size_t   count;
  size_t   capacity;

  bool        picked;
  const char *picked_name;
  const char *picked_at_file;
  int         picked_at_line;
} Commands;

void commands_reset(Commands *commands) {
  commands->count = 0;
  commands->picked = false;
}

void print_available_commands(Commands commands) {
  size_t max_name_width = 0;
  size_t max_sign_width = 0;

  da_foreach(Command, command, &commands) {
    size_t name_width = strlen(command->name);
    size_t sign_width = strlen(command->signature);

    if (name_width > max_name_width)
      max_name_width = name_width;

    if (sign_width > max_sign_width)
      max_sign_width = sign_width;
  }

  nob_log(INFO, "Available commands:");

  da_foreach(Command, command, &commands) {
    nob_log(INFO, "    %-*s %-*s - %s", (int)max_name_width, command->name,
            (int)max_sign_width, command->signature, command->description);
  }
}

bool command_loc(const char *file, int line, const char *arg,
                 Commands *commands, const char *name, const char *signature,
                 const char *description) {
  if (commands->picked) {
    fprintf(
        stderr,
        "%s:%d: ASSERTION FAILED: the branch for command `%s` fell through.\n",
        commands->picked_at_file, commands->picked_at_line,
        commands->picked_name);

    fprintf(stderr,
            "%s:%d: NOTE: the execution proceeded to here, but the command was "
            "already picked.\n",
            file, line);

    abort();
  }

  Command command = {
      .name = name,
      .signature = signature,
      .description = description,
  };

  da_append(commands, command);

  commands->picked_name = name;
  commands->picked_at_line = line;
  commands->picked_at_file = file;
  commands->picked = strcmp(arg, name) == 0;

  return commands->picked;
}

static bool required_files_exist(void) {
  for (size_t i = 0; i < ARRAY_LEN(source_names); i++) {
    char c_file[PATH_MAX];
    snprintf(c_file, sizeof(c_file), "src/%s.c", source_names[i]);

    if (!nob_file_exists(c_file)) {
      nob_log(ERROR, "Source file is missing: %s", c_file);
      return false;
    }
  }

  if (!nob_file_exists(STILL_CLIENT_HEADER)) {
    nob_log(ERROR, "Client header is missing: %s", STILL_CLIENT_HEADER);
    return false;
  }

  if (!nob_file_exists(STILL_CLIENT_LIBRARY)) {
    nob_log(ERROR, "Client library is missing: %s", STILL_CLIENT_LIBRARY);
    return false;
  }

  if (!nob_file_exists(STILL_MLS_LIBRARY)) {
    nob_log(ERROR, "MLS library is missing: %s", STILL_MLS_LIBRARY);
    return false;
  }

  if (!nob_file_exists(STILL_PROTO_HEADER)) {
    nob_log(ERROR, "Protocol header is missing: %s", STILL_PROTO_HEADER);
    return false;
  }

  if (!nob_file_exists(STILL_PROTO_LIBRARY)) {
    nob_log(ERROR, "Protocol library is missing: %s", STILL_PROTO_LIBRARY);
    return false;
  }

  return true;
}

static bool ensure_runara_async(Procs *procs, const char *runara_build,
                                bool release) {
  Cmd  cmd = {0};
  bool result = false;

  if (!nob_file_exists(RUNARA_FOLDER)) {
    if (!nob_mkdir_if_not_exists(VENDOR_FOLDER))
      goto cleanup;

    nob_log(INFO, "Cloning Runara %s", RUNARA_VERSION);

    nob_cmd_append(&cmd, "git", "clone", "--depth", "1", "--branch",
                   RUNARA_VERSION, "--recurse-submodules", RUNARA_REPO,
                   RUNARA_FOLDER);

    if (!nob_cmd_run(&cmd))
      goto cleanup;

    cmd.count = 0;
  }

  if (!nob_file_exists(nob_temp_sprintf("%s/build.ninja", runara_build))) {
    nob_log(INFO, "Configuring Runara");

    nob_cmd_append(&cmd, "meson", "setup", runara_build, RUNARA_FOLDER,
                   "-Dmodules=text", "-Dbackends=all", "-Ddefault_library=shared",
                   runara_c_args);

    if (release)
      nob_cmd_append(&cmd, "-Dbuildtype=release");

    if (!nob_cmd_run(&cmd))
      goto cleanup;

    cmd.count = 0;
  }

  nob_log(INFO, "Building Runara");

  nob_cmd_append(&cmd, "meson", "compile", "-C", runara_build);

  result = nob_cmd_run(&cmd, .async = procs, .max_procs = 0);

cleanup:
  nob_cmd_free(cmd);

  return result;
}

static bool _nob_compile_source_async(Procs *procs, const char *source,
                                      const char *object,
                                      const char *source_dir, bool release) {
  Cmd cmd = {0};

  nob_cc(&cmd);
  nob_cc_flags(&cmd);

  if (release)
    nob_cmd_append(&cmd, "-O3", "-DNDEBUG", "-flto");

#ifndef _WIN32
  nob_cmd_append(&cmd, "-fPIC");
#endif

  nob_cmd_append(&cmd, "-Isrc/", "-I" BUILD_FOLDER "generated",
                 "-I" STILL_PROTO_INCLUDE, "-I" STILL_CLIENT_INCLUDE,
                 "-I" RUNARA_INCLUDE, "-I" VENDOR_FOLDER, "-I../third_party/",
                 source_dir, "-DSTILL_UI_RUNARA_DIR=\"" RUNARA_FOLDER "\"",
                 "-c", source, "-o", object);

  bool result = nob_cmd_run(&cmd, .async = procs, .max_procs = 0);

  nob_cmd_free(cmd);

  return result;
}

static bool _nob_link_objects_async(Procs *procs, char objects[][PATH_MAX],
                                    size_t      object_count,
                                    const char *runara_build, bool release) {
  Cmd cmd = {0};

  nob_cc(&cmd);

  if (release)
    nob_cmd_append(&cmd, "-O3", "-flto");

  nob_cc_output(&cmd, STILL_BINRAY);

  for (size_t i = 0; i < object_count; i++) {
    nob_cmd_append(&cmd, objects[i]);
  }

  nob_cmd_append(&cmd, "-Wl,--start-group", STILL_CLIENT_LIBRARY,
                 STILL_MLS_LIBRARY, "-Wl,--end-group", STILL_PROTO_LIBRARY,
                 nob_temp_sprintf("-L%s", runara_build), "-lrunara",
                 "-lssl", "-lcrypto", "-lsqlite3", "-lglfw", "-lm", "-lpthread");

#ifndef _WIN32
  nob_cmd_append(&cmd, nob_temp_sprintf("-Wl,-rpath,$ORIGIN/%s",
                                        runara_build + strlen(BUILD_FOLDER)));
#endif

  bool result = nob_cmd_run(&cmd, .async = procs, .max_procs = 0);

  nob_cmd_free(cmd);

  return result;
}

static bool build(bool release) {
  Procs procs = {0};
  bool  result = false;

  char        objects[ARRAY_LEN(source_names)][PATH_MAX];
  const char *runara_build =
      release ? BUILD_FOLDER "runara-" RUNARA_VERSION "-text-release"
              : BUILD_FOLDER "runara-" RUNARA_VERSION "-text";

  if (!required_files_exist())
    goto cleanup;

  if (!nob_mkdir_if_not_exists(BUILD_FOLDER))
    goto cleanup;

  if (!nob_mkdir_if_not_exists(OBJECT_FOLDER))
    goto cleanup;

  if (!ensure_runara_async(&procs, runara_build, release))
    goto cleanup;

  if (!_nob_build_shaders())
    goto cleanup;

  const char *source_dir = _nob_source_dir_define();
  if (!source_dir)
    goto cleanup;

  for (size_t i = 0; i < ARRAY_LEN(source_names); i++) {
    char source[PATH_MAX];

    snprintf(source, sizeof(source), "src/%s.c", source_names[i]);

    const char *name = strrchr(source_names[i], '/');
    name = name ? name + 1 : source_names[i];

    snprintf(objects[i], sizeof(objects[i]), OBJECT_FOLDER "%s.o", name);

    if (!_nob_compile_source_async(&procs, source, objects[i], source_dir,
                                   release))
      goto cleanup;
  }

  if (!nob_procs_flush(&procs))
    goto cleanup;

#ifdef _WIN32
  if (!nob_copy_file(nob_temp_sprintf("%s/librunara.dll", runara_build),
                     BUILD_FOLDER "librunara.dll"))
    goto cleanup;
#endif

  if (!_nob_link_objects_async(&procs, objects, ARRAY_LEN(source_names),
                               runara_build, release))
    goto cleanup;

  if (!nob_procs_flush(&procs))
    goto cleanup;

  nob_log(INFO, "Built %s", STILL_BINRAY);

  result = true;

cleanup:
  if (procs.count > 0 && !nob_procs_flush(&procs))
    result = false;

  nob_da_free(procs);

  return result;
}

int main(int argc, char **argv) {
#ifdef _WIN32
  SetConsoleOutputCP(CP_UTF8);
#endif

  GO_REBUILD_URSELF_PLUS(argc, argv, "../third_party/third_party/nob.h");

  const char *program_name = shift(argv, argc);
  (void)program_name;

  const char *command_name = "build";

  if (argc > 0)
    command_name = shift(argv, argc);

  Commands commands = {0};
  commands_reset(&commands);

  if (command(command_name, &commands, "build", "",
              "Build the still UI executable") ||
      command(command_name, &commands, "release", "",
              "Build the optimized Still UI executable")) {
    const bool ok = build(strcmp(command_name, "release") == 0);
    nob_da_free(commands);

    return ok ? 0 : 1;
  }

  if (command(command_name, &commands, "help", "", "Print this help message")) {
    print_available_commands(commands);
    nob_da_free(commands);

    return 0;
  }

  print_available_commands(commands);
  nob_log(ERROR, "Unknown command %s", command_name);

  nob_da_free(commands);

  return 1;
}
