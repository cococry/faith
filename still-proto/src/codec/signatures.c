#include "codec/signatures.h"

#include "codec/helpers.h"

/* ======================== */
/* ====== PUBLIC API ====== */
/* ======================== */

still_status_code_t still_gen_sign_buf_hello_handshake(
    uint8_t *out_buf, size_t *out_size, size_t buf_cap_in_bytes,
    const still_signature_hello_handshake_t *in) {

  STILL_ENCODE_PROLOGUE(STILL_SIGNATURE_HELLO_HANDSHAKE_SIZE);

  size_t offset = 0;

  STILL_APPEND_RETURN(out_buf, buf_cap_in_bytes, offset, in->auth_id.bytes,
                      sizeof(in->auth_id.bytes));

  STILL_APPEND_RETURN(out_buf, buf_cap_in_bytes, offset, in->device_id.bytes,
                      sizeof(in->device_id.bytes));

  STILL_APPEND_RETURN(out_buf, buf_cap_in_bytes, offset, in->public_key,
                      sizeof(in->public_key));

  STILL_ENCODE_U64_BE_RETURN(out_buf, buf_cap_in_bytes, offset,
                             in->client_nonce);

  STILL_ENCODE_U64_BE_RETURN(out_buf, buf_cap_in_bytes, offset,
                             in->server_nonce);

  size_t username_size = strnlen(in->username, sizeof(in->username));

  if (!still_username_valid(in->username, username_size))
    return STILL_ERR_INVALID;

  STILL_APPEND_RETURN(out_buf, buf_cap_in_bytes, offset, in->username,
                      username_size);
  *out_size = offset;

  return STILL_OK;
}

still_status_code_t still_gen_sign_buf_device_link_response(
    uint8_t *out_buf, size_t *out_size, size_t buf_cap_in_bytes,
    const still_signature_device_link_response_t *in) {

  STILL_ENCODE_PROLOGUE(STILL_SIGNATURE_DEVICE_LINK_RESPONSE_SIZE);

  size_t offset = 0;

  STILL_APPEND_RETURN(out_buf, buf_cap_in_bytes, offset, in->auth_id.bytes,
                      sizeof(in->auth_id.bytes));

  STILL_APPEND_RETURN(out_buf, buf_cap_in_bytes, offset,
                      in->device_id_new.bytes, sizeof(in->device_id_new.bytes));

  STILL_APPEND_RETURN(out_buf, buf_cap_in_bytes, offset,
                      in->public_key_new_device,
                      sizeof(in->public_key_new_device));

  STILL_APPEND_RETURN(out_buf, buf_cap_in_bytes, offset, in->code,
                      sizeof(in->code));

  STILL_ENCODE_U64_BE_RETURN(out_buf, buf_cap_in_bytes, offset,
                             in->expires_at_ms);

  STILL_APPEND_RETURN(out_buf, buf_cap_in_bytes, offset,
                      in->device_id_responding.bytes,
                      sizeof(in->device_id_responding.bytes));

  STILL_ENCODE_U32_BE_RETURN(out_buf, buf_cap_in_bytes, offset,
                             (uint32_t)in->type);

  return offset == STILL_SIGNATURE_DEVICE_LINK_RESPONSE_SIZE
             ? STILL_OK
             : STILL_ERR_INVALID;
}

void still_gen_sign_buf_conversation_response(
    uint8_t                out[STILL_SIGNATURE_CONVERSATION_RESPONSE_SIZE],
    const uint8_t          response[STILL_CONVERSATION_RESPONSE_SIZE],
    const still_auth_id_t *recipient, const still_device_id_t *device) {
  const size_t domain_size = sizeof(STILL_CONVERSATION_RESPONSE_DOMAIN) - 1;
  memcpy(out, STILL_CONVERSATION_RESPONSE_DOMAIN, domain_size);
  memcpy(out + domain_size, response, STILL_CONVERSATION_RESPONSE_SIZE);
  memcpy(out + domain_size + STILL_CONVERSATION_RESPONSE_SIZE, recipient->bytes,
         STILL_AUTH_ID_SIZE);
  memcpy(out + domain_size + STILL_CONVERSATION_RESPONSE_SIZE +
             STILL_AUTH_ID_SIZE,
         device->bytes, STILL_DEVICE_ID_SIZE);
}

void still_gen_sign_buf_conversation_policy_response(
    uint8_t       out[STILL_SIGNATURE_CONVERSATION_POLICY_RESPONSE_SIZE],
    const uint8_t response[STILL_CONVERSATION_POLICY_RESPONSE_SIZE],
    const still_auth_id_t *recipient, const still_device_id_t *device) {
  const size_t domain_size =
      sizeof(STILL_CONVERSATION_POLICY_RESPONSE_DOMAIN) - 1;
  memcpy(out, STILL_CONVERSATION_POLICY_RESPONSE_DOMAIN, domain_size);
  memcpy(out + domain_size, response, STILL_CONVERSATION_POLICY_RESPONSE_SIZE);
  memcpy(out + domain_size + STILL_CONVERSATION_POLICY_RESPONSE_SIZE,
         recipient->bytes, STILL_AUTH_ID_SIZE);
  memcpy(out + domain_size + STILL_CONVERSATION_POLICY_RESPONSE_SIZE +
             STILL_AUTH_ID_SIZE,
         device->bytes, STILL_DEVICE_ID_SIZE);
}
