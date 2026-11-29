BEGIN;

ALTER TABLE conversations
  ADD COLUMN mls_creator_device bytea CHECK (octet_length(mls_creator_device) = 16),
  ADD COLUMN mls_initial_commit bytea;

ALTER TABLE conversation_requests
  ADD COLUMN mls_accepting_device bytea CHECK (octet_length(mls_accepting_device) = 16);

CREATE TABLE mls_admissions (
  conversation_id bytea NOT NULL,
  recipient_id bytea NOT NULL,
  device_id bytea NOT NULL CHECK (octet_length(device_id) = 16),
  package_ref bytea NOT NULL UNIQUE CHECK (octet_length(package_ref) = 32),
  expires_at bigint NOT NULL,
  proposal_ref bytea UNIQUE CHECK (octet_length(proposal_ref) = 32),
  committed boolean NOT NULL DEFAULT false,
  welcome bytea,
  PRIMARY KEY (conversation_id, recipient_id),
  FOREIGN KEY (conversation_id, recipient_id)
    REFERENCES conversation_requests(conversation_id, recipient_id) ON DELETE CASCADE
);

COMMIT;
