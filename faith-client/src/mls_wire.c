#include <faith-client/mls.h>
#include <faith-proto/codec/helpers.h>
#include <string.h>

static const uint8_t stub_marker[] = "faith-mls-stub-v1";
static const uint8_t zero[FAITH_ED25519_SIGNATURE_SIZE];

static faith_status_code_t _mls_wire_vector(uint8_t *out, size_t cap,
                                            size_t *offset, const uint8_t *data,
                                            size_t size);
static faith_status_code_t
_mls_wire_change(uint8_t *out, size_t cap, size_t *offset,
                 const faith_mls_stub_change_t *change);
static faith_status_code_t _mls_wire_commit(uint8_t *out, size_t cap,
                                            size_t                 *offset,
                                            faith_client_t         *client,
                                            const faith_mls_stub_t *stub);
static faith_status_code_t _mls_wire_welcome(uint8_t *out, size_t cap,
                                             size_t                 *offset,
                                             const faith_mls_stub_t *stub);
static bool _mls_wire_text_valid(const faith_mls_application_t *application);

static faith_status_code_t _mls_wire_vector(uint8_t *out, size_t cap,
                                            size_t *offset, const uint8_t *data,
                                            size_t size) {
  if (size < 64) {
    uint8_t length = size;
    FAITH_APPEND_RETURN(out, cap, *offset, &length, sizeof(length));
  } else if (size < 16384) {
    FAITH_ENCODE_U16_BE_RETURN(out, cap, *offset, 0x4000 | size);
  } else {
    return FAITH_ERR_OVERFLOW;
  }

  FAITH_APPEND_RETURN(out, cap, *offset, data, size);

  return FAITH_OK;
}

static faith_status_code_t
_mls_wire_change(uint8_t *out, size_t cap, size_t *offset,
                 const faith_mls_stub_change_t *change) {
  if (change->kind == FAITH_MLS_REMOVE) {
    FAITH_ENCODE_U16_BE_RETURN(out, cap, *offset, 3);
    FAITH_ENCODE_U32_BE_RETURN(out, cap, *offset, change->leaf);

    return FAITH_OK;
  }

  const uint8_t header[] = {0, FAITH_MLS_VERSION, 0, 5};

  if (change->kind != FAITH_MLS_ADD || !change->keypackage ||
      change->keypackage_size != FAITH_MLS_KEYPACKAGE_ENVELOPE_SIZE ||
      memcmp(change->keypackage, header, sizeof(header)))
    return FAITH_ERR_INVALID;

  FAITH_ENCODE_U16_BE_RETURN(out, cap, *offset, 1);
  FAITH_APPEND_RETURN(out, cap, *offset, change->keypackage + sizeof(header),
                      change->keypackage_size - sizeof(header));

  return FAITH_OK;
}

static faith_status_code_t _mls_wire_commit(uint8_t *out, size_t cap,
                                            size_t                 *offset,
                                            faith_client_t         *client,
                                            const faith_mls_stub_t *stub) {
  uint8_t  proposals[FAITH_MLS_MESSAGE_WRAPPER_PAYLOAD_SIZE_MAX];
  uint8_t *buffer = proposals;
  size_t   size = 0;

  for (size_t i = 0; i < stub->change_count; i++) {
    const faith_mls_stub_change_t *change = &stub->changes[i];
    uint8_t kind = change->kind == FAITH_MLS_PROPOSAL_REFERENCE ? 2 : 1;
    FAITH_APPEND_RETURN(buffer, sizeof(proposals), size, &kind, sizeof(kind));

    if (kind == 2) {
      _FH_CHECK_RETURN(_mls_wire_vector(buffer, sizeof(proposals), &size,
                                        change->reference,
                                        sizeof(change->reference)));
    } else {
      _FH_CHECK_RETURN(
          _mls_wire_change(buffer, sizeof(proposals), &size, change));
    }
  }

  _FH_CHECK_RETURN(_mls_wire_vector(out, cap, offset, proposals, size));
  const uint8_t path = stub->update_path;
  FAITH_APPEND_RETURN(out, cap, *offset, &path, sizeof(path));

  if (path) {
    uint8_t identity[FAITH_MLS_CREDENTIAL_IDENTITY_SIZE];
    _FH_CHECK_RETURN(
        faith_mls_credential_identity(client, identity, sizeof(identity)));
    _FH_CHECK_RETURN(
        _mls_wire_vector(out, cap, offset, zero, FAITH_MLS_KEY_SIZE));
    _FH_CHECK_RETURN(
        _mls_wire_vector(out, cap, offset, zero, FAITH_MLS_KEY_SIZE));
    FAITH_ENCODE_U16_BE_RETURN(out, cap, *offset, 1);
    _FH_CHECK_RETURN(
        _mls_wire_vector(out, cap, offset, identity, sizeof(identity)));
    const uint8_t capabilities_and_source[] = {2, 0, 1, 2, 0, 1,
                                               0, 0, 2, 0, 1, 3};
    FAITH_APPEND_RETURN(out, cap, *offset, capabilities_and_source,
                        sizeof(capabilities_and_source));
    _FH_CHECK_RETURN(_mls_wire_vector(out, cap, offset, NULL, 0));
    _FH_CHECK_RETURN(_mls_wire_vector(out, cap, offset, NULL, 0));
    _FH_CHECK_RETURN(_mls_wire_vector(out, cap, offset, zero, sizeof(zero)));
    _FH_CHECK_RETURN(_mls_wire_vector(out, cap, offset, NULL, 0));
  }

  return FAITH_OK;
}

static faith_status_code_t _mls_wire_welcome(uint8_t *out, size_t cap,
                                             size_t                 *offset,
                                             const faith_mls_stub_t *stub) {
  if (!stub->welcome_refs || !stub->welcome_count ||
      stub->welcome_count > FAITH_MLS_PROPOSALS_MAX)
    return FAITH_ERR_INVALID;

  const size_t ciphertext_size = 48;
  uint8_t entries[FAITH_MLS_PROPOSALS_MAX * (3 + FAITH_MLS_KEYPACKAGE_REF_SIZE +
                                             FAITH_MLS_KEY_SIZE + 48)];
  size_t  size = 0;

  for (size_t i = 0; i < stub->welcome_count; i++) {
    _FH_CHECK_RETURN(_mls_wire_vector(entries, sizeof(entries), &size,
                                      stub->welcome_refs[i],
                                      FAITH_MLS_KEYPACKAGE_REF_SIZE));
    _FH_CHECK_RETURN(_mls_wire_vector(entries, sizeof(entries), &size, zero,
                                      FAITH_MLS_KEY_SIZE));
    _FH_CHECK_RETURN(_mls_wire_vector(entries, sizeof(entries), &size, zero,
                                      ciphertext_size));
  }

  FAITH_ENCODE_U16_BE_RETURN(out, cap, *offset, FAITH_MLS_CIPHER_SUITE);
  _FH_CHECK_RETURN(_mls_wire_vector(out, cap, offset, entries, size));

  return _mls_wire_vector(out, cap, offset, zero, sizeof(zero));
}

static bool _mls_wire_text_valid(const faith_mls_application_t *application) {
  const uint8_t *text = application->text;
  const size_t   size = application->text_size;

  if (!text || !size)
    return false;

  if (application->kind == FAITH_MLS_APPLICATION_USERNAME)
    return faith_username_valid((const char *)text, size);

  if (application->kind != FAITH_MLS_APPLICATION_CHAT ||
      size > FAITH_GROUP_MAX_TEXT)
    return false;

  for (size_t pos = 0; pos < size;) {
    const uint8_t lead = text[pos++];

    if (lead < 0x80)
      continue;

    if (lead < 0xc2 || lead > 0xf4 || pos == size)
      return false;

    const uint8_t second = text[pos];
    if ((lead == 0xe0 && second < 0xa0) || (lead == 0xed && second > 0x9f) ||
        (lead == 0xf0 && second < 0x90) || (lead == 0xf4 && second > 0x8f))
      return false;

    const size_t count = lead < 0xe0 ? 1 : lead < 0xf0 ? 2 : 3;
    if (count > size - pos)
      return false;

    for (size_t i = 0; i < count; i++)
      if ((text[pos++] & 0xc0) != 0x80)
        return false;
  }

  return true;
}

/* ======================== */
/* ====== PUBLIC API ====== */
/* ======================== */

faith_status_code_t
faith_mls_stub_encode(faith_client_t                *client,
                      const faith_conversation_id_t *conversation,
                      uint64_t epoch, const faith_mls_stub_t *stub,
                      uint8_t *out, size_t cap, faith_body_size_t *out_size) {
  if (!out_size)
    return FAITH_ERR_INVALID;

  *out_size = 0;
  if (!conversation || !stub || !out || epoch > INT64_MAX ||
      stub->change_count > FAITH_MLS_PROPOSALS_MAX ||
      (stub->change_count && !stub->changes))
    return FAITH_ERR_INVALID;

  uint16_t format;
  switch (stub->type) {
  case FAITH_COMMAND_MLS_PROPOSAL:
    if (stub->change_count != 1)
      return FAITH_ERR_INVALID;
    format = 1;
    break;
  case FAITH_COMMAND_MLS_COMMIT:
    format = 1;
    break;
  case FAITH_COMMAND_MLS_APPLICATION:
    if (stub->application != FAITH_MLS_APPLICATION_CHAT &&
        stub->application != FAITH_MLS_APPLICATION_USERNAME)
      return FAITH_ERR_INVALID;
    format = 2;
    break;
  case FAITH_COMMAND_MLS_WELCOME:
    format = 3;
    break;
  case FAITH_COMMAND_MLS_GROUP_INFO:
    format = 4;
    break;
  default:
    return FAITH_ERR_INVALID;
  }

  if (cap > FAITH_MLS_MESSAGE_WRAPPER_PAYLOAD_SIZE_MAX)
    cap = FAITH_MLS_MESSAGE_WRAPPER_PAYLOAD_SIZE_MAX;

  size_t offset = 0;
  FAITH_ENCODE_U16_BE_RETURN(out, cap, offset, FAITH_MLS_VERSION);
  FAITH_ENCODE_U16_BE_RETURN(out, cap, offset, format);

  if (format == 3) {
    _FH_CHECK_RETURN(_mls_wire_welcome(out, cap, &offset, stub));
  } else {
    if (format == 4) {
      FAITH_ENCODE_U16_BE_RETURN(out, cap, offset, FAITH_MLS_VERSION);
      FAITH_ENCODE_U16_BE_RETURN(out, cap, offset, FAITH_MLS_CIPHER_SUITE);
    }

    _FH_CHECK_RETURN(_mls_wire_vector(out, cap, &offset, conversation->bytes,
                                      sizeof(conversation->bytes)));
    FAITH_ENCODE_U64_BE_RETURN(out, cap, offset, epoch);

    if (format == 4) {
      _FH_CHECK_RETURN(
          _mls_wire_vector(out, cap, &offset, zero, FAITH_MLS_KEY_SIZE));
      _FH_CHECK_RETURN(_mls_wire_vector(out, cap, &offset, zero,
                                        epoch ? FAITH_MLS_KEY_SIZE : 0));
      _FH_CHECK_RETURN(_mls_wire_vector(out, cap, &offset, NULL, 0));
      _FH_CHECK_RETURN(_mls_wire_vector(out, cap, &offset, NULL, 0));
      _FH_CHECK_RETURN(
          _mls_wire_vector(out, cap, &offset, zero, FAITH_MLS_KEY_SIZE));
      FAITH_ENCODE_U32_BE_RETURN(out, cap, offset, stub->signer);
      _FH_CHECK_RETURN(_mls_wire_vector(out, cap, &offset, zero, sizeof(zero)));
    } else {
      const uint8_t member[] = {1, 0, 0, 0, 0};
      FAITH_APPEND_RETURN(out, cap, offset, member,
                          format == 1 ? sizeof(member) : 1);
      _FH_CHECK_RETURN(_mls_wire_vector(out, cap, &offset, stub_marker,
                                        sizeof(stub_marker) - 1));

      if (format == 2) {
        uint8_t ciphertext[32] = {stub->application};
        _FH_CHECK_RETURN(_mls_wire_vector(out, cap, &offset, zero, 28));
        _FH_CHECK_RETURN(_mls_wire_vector(out, cap, &offset, ciphertext,
                                          sizeof(ciphertext)));
      } else {
        const uint8_t content =
            stub->type == FAITH_COMMAND_MLS_PROPOSAL ? 2 : 3;
        FAITH_APPEND_RETURN(out, cap, offset, &content, sizeof(content));

        if (content == 2) {
          _FH_CHECK_RETURN(_mls_wire_change(out, cap, &offset, stub->changes));
        } else {
          _FH_CHECK_RETURN(_mls_wire_commit(out, cap, &offset, client, stub));
        }

        _FH_CHECK_RETURN(
            _mls_wire_vector(out, cap, &offset, zero, sizeof(zero)));

        if (content == 3)
          _FH_CHECK_RETURN(
              _mls_wire_vector(out, cap, &offset, zero, FAITH_MLS_KEY_SIZE));

        _FH_CHECK_RETURN(
            _mls_wire_vector(out, cap, &offset, zero, FAITH_MLS_KEY_SIZE));
      }
    }
  }

  faith_mls_message_wrapper_t wrapper = {
      .conversation_id = *conversation, .message = out, .message_size = offset};
  faith_mls_delivery_t delivery;
  _FH_CHECK_RETURN(faith_mls_delivery_decode(&wrapper, stub->type, &delivery));
  *out_size = offset;

  return FAITH_OK;
}

faith_status_code_t
faith_mls_send_stub(faith_client_t                *client,
                    const faith_conversation_id_t *conversation, uint64_t epoch,
                    const faith_mls_stub_t *stub) {
  uint8_t           message[FAITH_MLS_MESSAGE_WRAPPER_PAYLOAD_SIZE_MAX];
  faith_body_size_t size;
  _FH_CHECK_RETURN(faith_mls_stub_encode(client, conversation, epoch, stub,
                                         message, sizeof(message), &size));
  const faith_mls_message_wrapper_t wrapper = {.conversation_id = *conversation,
                                               .message = message,
                                               .message_size = size};

  return faith_mls_send(client, stub->type, &wrapper);
}

faith_status_code_t
faith_mls_stub_application_kind(const faith_mls_message_wrapper_t *wrapper,
                                faith_mls_application_kind_t      *kind) {
  const uint8_t header[] = {0, FAITH_MLS_VERSION, 0, 2,
                            FAITH_CONVERSATION_ID_SIZE};
  const size_t  group_end = sizeof(header) + FAITH_CONVERSATION_ID_SIZE;
  const size_t  fields = group_end + sizeof(uint64_t);
  const size_t  marker_size = sizeof(stub_marker) - 1;
  const size_t  sender_data = fields + 2 + marker_size;
  const size_t  ciphertext = sender_data + 29;

  if (!wrapper || !wrapper->message || !kind ||
      wrapper->message_size != ciphertext + 33)
    return FAITH_ERR_INVALID;

  const uint8_t *data = wrapper->message;
  if (memcmp(data, header, sizeof(header)) ||
      memcmp(data + sizeof(header), wrapper->conversation_id.bytes,
             FAITH_CONVERSATION_ID_SIZE) ||
      data[fields] != 1 || data[fields + 1] != marker_size ||
      memcmp(data + fields + 2, stub_marker, marker_size) ||
      data[sender_data] != 28 || memcmp(data + sender_data + 1, zero, 28) ||
      data[ciphertext] != 32 || memcmp(data + ciphertext + 2, zero, 31))
    return FAITH_ERR_INVALID;

  const uint8_t application = data[ciphertext + 1];
  if (application != FAITH_MLS_APPLICATION_CHAT &&
      application != FAITH_MLS_APPLICATION_USERNAME)
    return FAITH_ERR_INVALID;

  *kind = application;
  return FAITH_OK;
}

faith_status_code_t
faith_mls_application_encode(uint8_t *out, size_t cap, size_t *out_size,
                             const faith_mls_application_t *application) {
  if (!out_size)
    return FAITH_ERR_INVALID;

  *out_size = 0;
  if (!out || !application || !_mls_wire_text_valid(application))
    return FAITH_ERR_INVALID;

  size_t        offset = 0;
  const uint8_t header[] = {1, application->kind};
  FAITH_APPEND_RETURN(out, cap, offset, header, sizeof(header));

  if (application->kind == FAITH_MLS_APPLICATION_CHAT) {
    FAITH_APPEND_RETURN(out, cap, offset, application->message_id,
                        sizeof(application->message_id));
    FAITH_ENCODE_U64_BE_RETURN(out, cap, offset, application->sent_at_ms);
  }

  FAITH_APPEND_RETURN(out, cap, offset, application->text,
                      application->text_size);
  *out_size = offset;

  return FAITH_OK;
}

faith_status_code_t
faith_mls_application_decode(const uint8_t *data, size_t size,
                             faith_mls_application_t *application) {
  if (!data || size < 2 || data[0] != 1 || !application)
    return FAITH_ERR_INVALID;

  size_t                  offset = 2;
  faith_mls_application_t decoded = {.kind = data[1]};

  if (decoded.kind == FAITH_MLS_APPLICATION_CHAT) {
    FAITH_DECODE_RETURN(data, size, offset, decoded.message_id,
                        sizeof(decoded.message_id));
    FAITH_DECODE_U64_BE_RETURN(data, size, offset, decoded.sent_at_ms);
  }

  decoded.text = data + offset;
  decoded.text_size = size - offset;

  if (!_mls_wire_text_valid(&decoded))
    return FAITH_ERR_INVALID;

  *application = decoded;
  return FAITH_OK;
}
