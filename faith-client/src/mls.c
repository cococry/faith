#include <faith-client/mls.h>
#include <string.h>

faith_status_code_t faith_mls_credential_identity(faith_client_t *client,
                                                  uint8_t        *out,
                                                  size_t          out_size) {
  if (!client || !out || out_size != FAITH_MLS_CREDENTIAL_IDENTITY_SIZE)
    return FAITH_ERR_INVALID;

  faith_auth_id_t   auth_id;
  faith_device_id_t device_id;
  _FH_CHECK_RETURN(faith_client_identity(client, &auth_id, &device_id));

  memcpy(out, auth_id.bytes, sizeof(auth_id.bytes));
  memcpy(out + sizeof(auth_id.bytes), device_id.bytes, sizeof(device_id.bytes));

  return FAITH_OK;
}
