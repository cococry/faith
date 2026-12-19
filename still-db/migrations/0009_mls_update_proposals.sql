BEGIN;

ALTER TABLE mls_proposals
  DROP CONSTRAINT mls_proposals_check,
  ADD COLUMN updated_leaf bigint CHECK (updated_leaf BETWEEN 0 AND 31),
  ADD CHECK (num_nonnulls(package_ref, removed_leaf, updated_leaf) = 1);

COMMIT;
