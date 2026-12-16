#pragma once

#include <stdbool.h>

#ifndef _SUBSYS_NAME
#define _SUBSYS_NAME "UI"
#endif

struct lf_init_options_t;
struct rn_log_options_t;

typedef enum {
  FH_LL_TRACE,
  FH_LL_INFO,
  FH_LL_WARN,
  FH_LL_ERROR,
  FH_LL_FATAL,
  FH_LL_COUNT,
} log_level_t;

#define FH_INFO(...)                                                           \
  log_write(FH_LL_INFO, _SUBSYS_NAME, __func__, __FILE__, __LINE__, __VA_ARGS__)
#define FH_WARN(...)                                                           \
  log_write(FH_LL_WARN, _SUBSYS_NAME, __func__, __FILE__, __LINE__, __VA_ARGS__)
#define FH_ERROR(...)                                                          \
  log_write(FH_LL_ERROR, _SUBSYS_NAME, __func__, __FILE__, __LINE__,           \
            __VA_ARGS__)

bool                    log_init(bool logfile, bool verbose, bool quiet);
struct rn_log_options_t log_runara_options(void);
void                    log_configure_leif(struct lf_init_options_t *options);
void                    log_close(void);

#if defined(__GNUC__) || defined(__clang__)
__attribute__((format(printf, 6, 7)))
#endif
void log_write(log_level_t level, const char *subsystem, const char *function,
               const char *file, int line, const char *format, ...);
