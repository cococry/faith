#define _POSIX_C_SOURCE 200809L

#include "log.h"
#include <assert.h>
#include <errno.h>
#include <stdarg.h>
#include <stdio.h>
#include <time.h>

static FILE *_log_file;

static void _log_header(FILE *stream, log_level_t level, const char *timebuf);
static void _log_message(FILE *stream, log_level_t level, const char *timebuf,
                         const char *subsystem, const char *function,
                         const char *file, int line, const char *format,
                         va_list args);

static void _log_header(FILE *stream, log_level_t level, const char *timebuf) {
  static const char *names[FH_LL_COUNT] = {"INFO", "WARNING", "ERROR"};
  static const char *colors[FH_LL_COUNT] = {"\033[1;36m", "\033[1;33m",
                                            "\033[1;31m"};
  bool               colorize = stream == stdout || stream == stderr;

  fprintf(stream,
          "[faith]: %s%s%s%s: %s%s%s%s: ", colorize ? colors[level] : "",
          colorize ? "\033[1m" : "", names[level], colorize ? "\033[0m" : "",
          colorize ? "\033[1m" : "", colorize ? "\033[1;34m" : "", timebuf,
          colorize ? "\033[0m" : "");
}

static void _log_message(FILE *stream, log_level_t level, const char *timebuf,
                         const char *subsystem, const char *function,
                         const char *file, int line, const char *format,
                         va_list args) {
  _log_header(stream, level, timebuf);
  fprintf(stream, "%s: ", subsystem);

  if (level != FH_LL_INFO)
    fprintf(stream, "%s (%s:%d): ", function, file, line);

  vfprintf(stream, format, args);
  fputc('\n', stream);
  fflush(stream);
}

bool log_set_file(const char *path) {
  if (!path) {
    log_close();
    return true;
  }

  FILE *stream = fopen(path, "a");
  if (!stream)
    return false;

  log_close();
  _log_file = stream;
  return true;
}

void log_close(void) {
  if (_log_file) {
    fclose(_log_file);
    _log_file = NULL;
  }
}

void log_write(log_level_t level, const char *subsystem, const char *function,
               const char *file, int line, const char *format, ...) {
  assert(level >= FH_LL_INFO && level < FH_LL_COUNT);

  int       saved_errno = errno;
  time_t    now = time(NULL);
  struct tm local;
  char      timebuf[9] = "00:00:00";

  if (localtime_r(&now, &local))
    strftime(timebuf, sizeof(timebuf), "%H:%M:%S", &local);

  FILE *console = level == FH_LL_ERROR ? stderr : stdout;
  FILE *stream = _log_file ? _log_file : console;

  va_list args;
  va_start(args, format);

  va_list copy;
  va_copy(copy, args);
  _log_message(stream, level, timebuf, subsystem, function, file, line, format,
               copy);
  va_end(copy);

  if (_log_file && level != FH_LL_INFO)
    _log_message(console, level, timebuf, subsystem, function, file, line,
                 format, args);

  va_end(args);
  errno = saved_errno;
}
