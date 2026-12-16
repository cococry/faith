#define _POSIX_C_SOURCE 200809L
#define _SUBSYS_NAME    "LOG"

#include "log.h"
#include "file_util.h"
#include "leif.h"
#include "runara/runara.h"
#include <assert.h>
#include <errno.h>
#include <limits.h>
#include <stdarg.h>
#include <stdio.h>
#include <stdlib.h>
#include <string.h>
#include <time.h>
#include <unistd.h>

static FILE *_log_file;
static bool  _log_verbose;
static bool  _log_quiet;

static bool _log_open_file(void);
static void _log_message(FILE *stream, log_level_t level, const char *component,
                         const char *subsystem, const char *function,
                         const char *file, int line, const char *format,
                         va_list args);
static void _log_runara(FILE *stream, enum rn_log_level_t level,
                        const char *subsystem, const char *function,
                        const char *file, int line, const char *format,
                        va_list args);
static void _log_leif(FILE *stream, enum lf_log_level_t level,
                      const char *subsystem, const char *function,
                      const char *file, int line, const char *format,
                      va_list args);

static bool _log_open_file(void) {
  const char *state_home = getenv("XDG_STATE_HOME");
  const char *state_suffix = "";
  if (!state_home || !*state_home) {
    state_home = getenv("HOME");
    state_suffix = "/.local/state";
  }

  if (!state_home || !*state_home) {
    FH_ERROR("cannot locate the log directory without XDG_STATE_HOME or HOME");
    return false;
  }

  char log_dir[PATH_MAX];
  int  n = snprintf(log_dir, sizeof(log_dir), "%s%s/faith/logs", state_home,
                    state_suffix);
  if (n < 0 || (size_t)n >= sizeof(log_dir)) {
    FH_ERROR("log directory path is too long");
    return false;
  }

  time_t    now = time(NULL);
  struct tm local;
  char      timestamp[32];
  if (!localtime_r(&now, &local) ||
      !strftime(timestamp, sizeof(timestamp), "%Y-%m-%d-%H%M", &local)) {
    FH_ERROR("cannot format the log file timestamp");
    return false;
  }

  char path[PATH_MAX];
  n = snprintf(path, sizeof(path), "%s/faith-%s-%ld.log", log_dir, timestamp,
               (long)getpid());
  if (n < 0 || (size_t)n >= sizeof(path)) {
    FH_ERROR("log file path is too long");
    return false;
  }

  if (file_util_dir_create(log_dir, 0755, true) != FAITH_OK) {
    FH_ERROR("cannot create log directory '%s': %s", log_dir, strerror(errno));
    return false;
  }

  _log_file = fopen(path, "a");
  if (!_log_file) {
    FH_ERROR("cannot open log file '%s': %s", path, strerror(errno));
    return false;
  }

  return true;
}

static void _log_message(FILE *stream, log_level_t level, const char *component,
                         const char *subsystem, const char *function,
                         const char *file, int line, const char *format,
                         va_list args) {
  static const char *names[FH_LL_COUNT] = {"TRACE", "INFO", "WARNING", "ERROR",
                                           "FATAL"};
  static const char *colors[FH_LL_COUNT] = {
      "\033[1;32m", "\033[1;36m", "\033[1;33m", "\033[1;31m", "\033[1;31m"};
  bool colorize = stream == stdout || stream == stderr;

  int       saved_errno = errno;
  time_t    now = time(NULL);
  struct tm local;
  char      timebuf[9] = "00:00:00";

  if (localtime_r(&now, &local))
    strftime(timebuf, sizeof(timebuf), "%H:%M:%S", &local);

  flockfile(stream);
  fprintf(stream,
          "[faith]: %s%s%s%s: %s%s%s%s: ", colorize ? colors[level] : "",
          colorize ? "\033[1m" : "", names[level], colorize ? "\033[0m" : "",
          colorize ? "\033[1m" : "", colorize ? "\033[1;34m" : "", timebuf,
          colorize ? "\033[0m" : "");
  if (component)
    fprintf(stream, "%s: ", component);

  fprintf(stream, "%s: ", subsystem);

  if (level >= FH_LL_WARN)
    fprintf(stream, "%s (%s:%d): ", function, file, line);

  vfprintf(stream, format, args);
  fputc('\n', stream);
  fflush(stream);
  funlockfile(stream);
  errno = saved_errno;
}

static void _log_runara(FILE *stream, enum rn_log_level_t level,
                        const char *subsystem, const char *function,
                        const char *file, int line, const char *format,
                        va_list args) {
  static const log_level_t levels[RN_LL_COUNT] = {
      [RN_LL_TRACE] = FH_LL_TRACE, [RN_LL_INFO] = FH_LL_INFO,
      [RN_LL_WARN] = FH_LL_WARN,   [RN_LL_ERR] = FH_LL_ERROR,
      [RN_LL_FATAL] = FH_LL_FATAL,
  };
  (void)subsystem;

  if (!_log_verbose && level <= RN_LL_INFO)
    return;

  /* runara still sends fatal logs to the console in quiet mode */
  if (_log_quiet && (stream == stdout || stream == stderr))
    return;

  _log_message(stream, levels[level], NULL, "RUNARA", function, file, line,
               format, args);
}

static void _log_leif(FILE *stream, enum lf_log_level_t level,
                      const char *subsystem, const char *function,
                      const char *file, int line, const char *format,
                      va_list args) {
  static const log_level_t levels[] = {
      [LF_LL_INFO] = FH_LL_INFO,
      [LF_LL_WARN] = FH_LL_WARN,
      [LF_LL_ERROR] = FH_LL_ERROR,
      [LF_LL_FATAL] = FH_LL_FATAL,
  };
  _log_message(stream, levels[level], "LEIF", subsystem, function, file, line,
               format, args);
}

bool log_init(bool logfile, bool verbose, bool quiet) {
  _log_verbose = verbose;
  _log_quiet = quiet;
  return !logfile || _log_open_file();
}

struct rn_log_options_t log_runara_options(void) {
  return (struct rn_log_options_t){
      .verbose = _log_verbose,
      .quiet = _log_quiet,
      .logfile = _log_file != NULL,
      .log_stream = _log_file,
      .log_cb = _log_runara,
  };
}

void log_configure_leif(struct lf_init_options_t *options) {
  options->log_verbose = _log_verbose;
  options->log_quiet = _log_quiet;
  options->logfile = _log_file != NULL;
  options->log_stream = _log_file;
  options->log_cb = _log_leif;
}

void log_close(void) {
  if (_log_file) {
    fclose(_log_file);
    _log_file = NULL;
  }
}

void log_write(log_level_t level, const char *subsystem, const char *function,
               const char *file, int line, const char *format, ...) {
  assert(level >= FH_LL_TRACE && level < FH_LL_COUNT);

  if ((!_log_verbose && level < FH_LL_WARN) || (_log_quiet && !_log_file))
    return;

  va_list args;
  va_start(args, format);

  if (_log_file) {
    va_list copy;
    va_copy(copy, args);
    _log_message(_log_file, level, NULL, subsystem, function, file, line, format,
                 copy);
    va_end(copy);
  }

  if (!_log_quiet) {
    FILE *console = level >= FH_LL_ERROR ? stderr : stdout;
    _log_message(console, level, NULL, subsystem, function, file, line, format,
                 args);
  }

  va_end(args);
}
