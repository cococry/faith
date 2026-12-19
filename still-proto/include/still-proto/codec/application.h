#pragma once

#include <stdint.h>

#define STILL_CONVERSATION_ID_SIZE 16

typedef struct {
  uint8_t bytes[STILL_CONVERSATION_ID_SIZE];
} still_conversation_id_t;
