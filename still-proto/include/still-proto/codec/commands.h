#pragma once

#include <stdint.h>

#include "../core/core.h"
#include "application.h"
#include "auth.h"
#include "core_types.h"

/* Request command/event: conversation ID, then peer auth ID.
 * Response command/event: same fields, followed by decision (0 deny, 1 accept).
 * Response commands append the device signature. */
#define STILL_CONVERSATION_REQUEST_SIZE                                        \
  (STILL_CONVERSATION_ID_SIZE + STILL_AUTH_ID_SIZE)
#define STILL_CONVERSATION_RESPONSE_SIZE (STILL_CONVERSATION_REQUEST_SIZE + 1)
#define STILL_CONVERSATION_SIGNED_RESPONSE_SIZE                                \
  (STILL_CONVERSATION_RESPONSE_SIZE + STILL_ED25519_SIGNATURE_SIZE)

/* Extended requests append disclosure flags. Extended signed responses append
 * the force flag and opt-in flag to the decision before the signature. */
#define STILL_CONVERSATION_REQUEST_FORCE    1
#define STILL_CONVERSATION_REQUEST_DISCLOSE 2
#define STILL_CONVERSATION_REQUEST_MLS      4
#define STILL_CONVERSATION_POLICY_REQUEST_SIZE                                 \
  (STILL_CONVERSATION_REQUEST_SIZE + 1)
#define STILL_CONVERSATION_POLICY_RESPONSE_SIZE                                \
  (STILL_CONVERSATION_RESPONSE_SIZE + 2)
#define STILL_CONVERSATION_SIGNED_POLICY_RESPONSE_SIZE                         \
  (STILL_CONVERSATION_POLICY_RESPONSE_SIZE + STILL_ED25519_SIGNATURE_SIZE)

#define STILL_COMMAND_ID_SIZE 16
#define STILL_COMMAND_TYPES(X)                                                 \
  X(STILL_COMMAND_CREATE_CONVERSATION, 0)                                      \
  X(STILL_COMMAND_GROUP_DELIVER, 1)                                            \
  X(STILL_COMMAND_CONVERSATION_REQUEST, 2)                                     \
  X(STILL_COMMAND_CONVERSATION_RESPONSE, 3)                                    \
  X(STILL_COMMAND_MLS_KEYPACKAGE, 4)                                           \
  X(STILL_COMMAND_MLS_PROPOSAL, 5)                                             \
  X(STILL_COMMAND_MLS_COMMIT, 6)                                               \
  X(STILL_COMMAND_MLS_WELCOME, 7)                                              \
  X(STILL_COMMAND_MLS_APPLICATION, 8)                                          \
  X(STILL_COMMAND_MLS_GROUP_INFO, 9)

typedef enum {
#define X(name, value) name = value,
  STILL_COMMAND_TYPES(X)
#undef X
} still_command_type_t;

#define STILL_COMMAND_RESULTS(X)                                               \
  X(STILL_COMMAND_RESULT_NONE, 0)                                              \
  X(STILL_COMMAND_RESULT_REJECTED, 1)                                          \
  X(STILL_COMMAND_RESULT_ACCEPTED, 2)                                          \
  X(STILL_COMMAND_RESULT_NOT_HANDLED, 3)

typedef enum {
#define X(name, value) name = value,
  STILL_COMMAND_RESULTS(X)
#undef X
} still_command_result_t;

#define STILL_COMMAND_RESULT_ERRS(X)                                           \
  X(STILL_COMMAND_ERR_NONE, 0)                                                 \
  X(STILL_COMMAND_ERR_UNAUTHORIZED, 1)                                         \
  X(STILL_COMMAND_ERR_BAD_COMMAND, 2)                                          \
  X(STILL_COMMAND_ERR_TIMED_OUT, 3)                                            \
  X(STILL_COMMAND_ERR_INTERNAL_ERROR, 4)                                       \
  X(STILL_COMMAND_ERR_USER_NOT_FOUND, 5)

typedef enum {
#define X(name, value) name = value,
  STILL_COMMAND_RESULT_ERRS(X)
#undef X
} still_command_result_err_t;

typedef struct {
  uint8_t bytes[STILL_COMMAND_ID_SIZE];
} still_command_id_t;

#define STILL_ENVL_CTS_COMMAND_BODY_SIZE_FIXED                                 \
  _STILL_BODY_SIZE(STILL_COMMAND_ID_SIZE /* command ID */ +                    \
                   sizeof(uint32_t) /* type */ +                               \
                   sizeof(still_body_size_t) /* payload size */                \
  )

#define STILL_ENVL_STC_COMMAND_RESULT_BODY_SIZE                                \
  _STILL_BODY_SIZE(STILL_COMMAND_ID_SIZE /* command ID */ +                    \
                   sizeof(uint32_t) /* type */ + sizeof(uint32_t) /* error*/ + \
                   sizeof(uint32_t) /* result */                               \
  )

#define STILL_COMMAND_PAYLOAD_SIZE_MAX 16384

#define STILL_ENVL_CTS_COMMAND_BODY_SIZE_MAX                                   \
  _STILL_BODY_SIZE(STILL_ENVL_CTS_COMMAND_BODY_SIZE_FIXED +                    \
                   STILL_COMMAND_PAYLOAD_SIZE_MAX)

#define STILL_CMD_CREATE_CONVERSATION_BODY_SIZE                                \
  _STILL_BODY_SIZE(STILL_AUTH_ID_SIZE)

typedef struct {
  /* The client-generated ID of the command*/
  still_command_id_t cmd_id;

  still_command_type_t type;

  still_body_size_t payload_size;
  uint8_t          *payload;
} still_envl_cts_command_t;

typedef struct {
  /* The ID of the command that is refered to by this result */
  still_command_id_t cmd_id;

  /* The kind of the command */
  still_command_type_t type;
  /* The error reason (err = STILL_COMMAND_ERR_NONE when <result> is
   * STILL_COMMAND_RESULT_ACCEPTED)*/
  still_command_result_err_t err;

  /* The result of the command (accepted or rejected)*/
  still_command_result_t result;
} still_envl_stc_command_result_t;

typedef struct {
  still_auth_id_t conversant_id;
} still_cmd_create_converstation_t;

still_status_code_t still_encode_cmd_create_conversation(
    uint8_t *out_buf, still_body_size_t *out_size, size_t buf_cap_in_bytes,
    const still_cmd_create_converstation_t *in);

still_status_code_t
still_decode_cmd_create_conversation(const uint8_t    *payload,
                                     still_body_size_t payload_size,
                                     still_cmd_create_converstation_t *out);

const char *still_command_type_name(still_command_type_t type);

const char *still_command_result_name(still_command_result_t res);

const char *still_command_result_err_name(still_command_result_err_t err);
