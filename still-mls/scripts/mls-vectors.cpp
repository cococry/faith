#include <mls/state.h>
#include <mls_vectors/mls_vectors.h>

#define NOB_STRIP_PREFIX
#include <third_party/nob.h>

extern "C" {
#include "mls_group.h"
#include "mls_session.h"
#include <still-proto/codec/mls.h>
}

#include <algorithm>
#include <array>
#include <cstdlib>
#include <cstring>
#include <ctime>
#include <iostream>
#include <iterator>
#include <openssl/crypto.h>
#include <string>
#include <sys/stat.h>
#include <unistd.h>
#include <vector>

namespace {

void require(bool ok, const char *description) {
  if (!ok) {
    std::cerr << description << '\n';
    std::exit(EXIT_FAILURE);
  }
}

still_mls_tree_t decode_tree(const mls::TreeKEMPublicKey &source) {
  const auto       encoded = mls::tls::marshal(source);
  still_mls_tree_t tree{};
  require(still_mls_tree_decode(encoded.data(), encoded.size(), &tree) ==
              STILL_OK,
          "ratchet tree decode");
  require(tree.leaf_count == source.size.val, "ratchet tree width");
  return tree;
}

void check_encoding(const still_mls_tree_t      &tree,
                    const mls::TreeKEMPublicKey &expected) {
  const auto wire = mls::tls::marshal(expected);
  std::array<uint8_t, ST_MLS_TREE_MAX_WIRE_SIZE> encoded{};
  size_t                                         size = 0;
  require(still_mls_tree_encode(&tree, encoded.data(), encoded.size(), &size) ==
              STILL_OK,
          "ratchet tree encode");
  require(size == wire.size() &&
              !std::memcmp(encoded.data(), wire.data(), size),
          "ratchet tree encoding differs from MLSpp");
}

void check_hash(const still_mls_tree_t &tree, uint32_t node,
                const mls::bytes_ns::bytes &expected) {
  std::array<uint8_t, STILL_MLS_KEY_SIZE> hash{};
  require(still_mls_tree_hash(&tree, node, hash.data()) == STILL_OK,
          "tree hash");
  require(expected.size() == hash.size() &&
              !std::memcmp(hash.data(), expected.data(), hash.size()),
          "tree hash differs from MLSpp");
}

void check_math() {
  for (uint32_t width = 1; width <= ST_MLS_TREE_LEAVES; width *= 2) {
    const auto       test = mls_vectors::TreeMathTestVector(width);
    still_mls_tree_t tree{};
    tree.leaf_count = width;
    require(still_mls_tree_root(&tree) == test.root.val, "tree root");

    for (uint32_t node = 0; node < test.n_nodes.val; node++) {
      if (test.parent[node]) {
        require(still_mls_tree_parent(node) == test.parent[node]->val,
                "tree parent");
        require(still_mls_tree_contains(test.parent[node]->val, node),
                "parent subtree");
      }
      if (test.sibling[node])
        require(!still_mls_tree_contains(test.sibling[node]->val, node),
                "sibling subtree");
    }
  }
}

void check_validation(mls::CipherSuite suite) {
  for (auto scenario : mls_vectors::all_tree_structures) {
    const auto test = mls_vectors::TreeHashTestVector(suite, scenario);
    if (test.tree.size.val > ST_MLS_TREE_LEAVES) {
      const auto       encoded = mls::tls::marshal(test.tree);
      still_mls_tree_t tree{};
      require(still_mls_tree_decode(encoded.data(), encoded.size(), &tree) ==
                  STILL_ERR_OVERFLOW,
              "ratchet trees beyond Still's member limit must be rejected");
      continue;
    }

    const auto tree = decode_tree(test.tree);
    check_encoding(tree, test.tree);
    require(still_mls_tree_validate(&tree) == STILL_OK,
            "parent hash validation");

    for (uint32_t i = 0; i < tree.leaf_count; i++) {
      if (tree.leaves[i].size) {
        const still_mls_span_t group_id{test.group_id.data(),
                                        test.group_id.size()};
        require(still_mls_leaf_verify(&tree.leaves[i], group_id, i) == STILL_OK,
                "leaf signature");
      }
    }

    for (size_t i = 0; i < test.tree_hashes.size(); i++) {
      check_hash(tree, i, test.tree_hashes[i]);
      still_mls_resolution_t resolution{};
      require(still_mls_tree_resolve(&tree, i, &resolution) == STILL_OK &&
                  resolution.count == test.resolutions[i].size(),
              "resolution size");

      for (size_t j = 0; j < resolution.count; j++)
        require(resolution.nodes[j] == test.resolutions[i][j].val,
                "resolution order");
    }
  }
}

still_mls_leaf_t decode_leaf(const mls::LeafNode &source) {
  const auto       encoded = mls::tls::marshal(source);
  still_mls_leaf_t leaf{};
  size_t           size = 0;
  require(still_mls_leaf_decode(encoded.data(), encoded.size(), &size, &leaf) ==
                  STILL_OK &&
              size == encoded.size(),
          "leaf decode");
  return leaf;
}

void check_operations(mls::CipherSuite suite) {
  for (auto scenario : mls_vectors::TreeOperationsTestVector::all_scenarios) {
    const auto test = mls_vectors::TreeOperationsTestVector(suite, scenario);
    auto       tree = decode_tree(test.tree_before);
    check_hash(tree, still_mls_tree_root(&tree), test.tree_hash_before);

    if (std::holds_alternative<mls::Add>(test.proposal.content)) {
      const auto leaf = decode_leaf(
          std::get<mls::Add>(test.proposal.content).key_package.leaf_node);
      uint32_t index = 0;
      require(still_mls_tree_add(&tree, &leaf, &index) == STILL_OK, "add leaf");
    } else if (std::holds_alternative<mls::Update>(test.proposal.content)) {
      const auto leaf =
          decode_leaf(std::get<mls::Update>(test.proposal.content).leaf_node);
      require(still_mls_tree_replace(&tree, test.proposal_sender.val, &leaf) ==
                  STILL_OK,
              "replace leaf");
    } else {
      const auto leaf = std::get<mls::Remove>(test.proposal.content).removed;
      require(still_mls_tree_remove(&tree, leaf.val) == STILL_OK,
              "remove leaf");
    }

    check_encoding(tree, test.tree_after);
    check_hash(tree, still_mls_tree_root(&tree), test.tree_hash_after);
  }
}

still_mls_private_tree_t
private_tree(const still_mls_tree_t                                &tree,
             const mls_vectors::TreeKEMTestVector::LeafPrivateInfo &info) {
  still_mls_private_tree_t local{};
  require(still_mls_private_init(&tree, info.index.val,
                                 info.encryption_priv.data.data(),
                                 &local) == STILL_OK,
          "private leaf key");

  for (const auto &entry : info.path_secrets) {
    std::array<uint8_t, STILL_MLS_KEY_SIZE> node_secret{}, public_key{};
    require(still_mls_derive(entry.path_secret.data(), "node", {},
                             node_secret.data(),
                             node_secret.size()) == STILL_OK &&
                still_mls_hpke_derive(node_secret.data(),
                                      local.keys[entry.node.val],
                                      public_key.data()) == STILL_OK &&
                !std::memcmp(public_key.data(),
                             still_mls_tree_key(&tree, entry.node.val),
                             public_key.size()),
            "private parent key");
    local.known |= uint64_t{1} << entry.node.val;
  }

  return local;
}

void check_update_paths(mls::CipherSuite suite) {
  size_t paths = 0, deliveries = 0;
  for (auto scenario : mls_vectors::treekem_test_tree_structures) {
    const auto test = mls_vectors::TreeKEMTestVector(suite, scenario);
    const auto tree = decode_tree(test.ratchet_tree);
    const still_mls_span_t group_id{test.group_id.data(), test.group_id.size()};

    for (const auto &expected : test.update_paths) {
      paths++;
      const auto sender = expected.sender.val;
      const auto path_bytes = mls::tls::marshal(expected.update_path);
      const auto context_bytes =
          mls::tls::marshal(mls::GroupContext{suite,
                                              test.group_id,
                                              test.epoch,
                                              expected.tree_hash_after,
                                              test.confirmed_transcript_hash,
                                              {}});
      const still_mls_span_t  context{context_bytes.data(),
                                     context_bytes.size()};
      still_mls_update_path_t wire_path{};
      size_t                  pos = 0;
      require(still_mls_path_decode(path_bytes.data(), path_bytes.size(), &pos,
                                    &wire_path) == STILL_OK &&
                  pos == path_bytes.size(),
              "update path decode");

      still_mls_tree_t received{};
      require(still_mls_path_merge(&tree, sender, 0, group_id, &wire_path,
                                   &received) == STILL_OK,
              "update path merge");
      require(still_mls_tree_validate(&received) == STILL_OK,
              "parent hashes after update");
      check_hash(received, still_mls_tree_root(&received),
                 expected.tree_hash_after);

      const auto sender_info = std::find_if(
          test.leaves_private.begin(), test.leaves_private.end(),
          [sender](const auto &leaf) { return leaf.index.val == sender; });
      require(sender_info != test.leaves_private.end(), "sender private state");
      const auto label =
          "update_path" +
          mls::bytes_ns::to_hex(mls::tls::marshal(expected.sender));
      const auto               seed = test.prg.secret(label);
      still_mls_tree_t         generated{};
      still_mls_private_tree_t sender_private{};
      still_mls_path_secrets_t secrets{};
      require(still_mls_path_stage(&tree, sender, group_id,
                                   sender_info->signature_priv.data.data(),
                                   seed.data(), &generated, &sender_private,
                                   &secrets) == STILL_OK,
              "generate signed update path");
      require(!std::memcmp(secrets.commit, expected.commit_secret.data(),
                           sizeof(secrets.commit)),
              "generated commit secret differs from MLSpp");
      check_hash(generated, still_mls_tree_root(&generated),
                 expected.tree_hash_after);
      std::array<uint8_t, STILL_COMMAND_PAYLOAD_SIZE_MAX> generated_wire{};
      size_t                                              size = 0;
      require(still_mls_path_encode(&tree, &generated, sender, 0, context,
                                    &secrets, generated_wire.data(),
                                    generated_wire.size(), &size) == STILL_OK,
              "encrypt update path");

      auto       ref_tree = test.ratchet_tree;
      const auto ref_path = mls::tls::get<mls::UpdatePath>(std::vector<uint8_t>(
          generated_wire.begin(), generated_wire.begin() + size));
      ref_tree.merge(expected.sender, ref_path);
      check_encoding(generated, ref_tree);

      for (const auto &info : test.leaves_private) {
        if (info.index.val == sender)
          continue;

        deliveries++;
        auto                     local = private_tree(tree, info);
        still_mls_private_tree_t joined{};
        std::array<uint8_t, STILL_MLS_KEY_SIZE> commit{};
        require(still_mls_path_open(&tree, &received, sender, 0, context,
                                    &wire_path, &local, &joined,
                                    commit.data()) == STILL_OK &&
                    !std::memcmp(commit.data(), expected.commit_secret.data(),
                                 commit.size()),
                "recipient could not derive the MLSpp commit secret");

        const uint8_t *shared =
            still_mls_path_share(&tree, sender, info.index.val, &secrets);
        require(shared && expected.path_secrets[info.index.val] &&
                    !std::memcmp(shared,
                                 expected.path_secrets[info.index.val]->data(),
                                 commit.size()),
                "sender and recipient path secret differs from MLSpp");
        require(still_mls_private_init(&generated, info.index.val,
                                       info.encryption_priv.data.data(),
                                       &local) == STILL_OK &&
                    still_mls_private_join_path(&generated, sender, shared,
                                                &local) == STILL_OK,
                "joiner could not install shared path");
        for (uint32_t node = 0; node < ST_MLS_TREE_NODES; node++) {
          if (local.known & (uint64_t{1} << node)) {
            require((joined.known & (uint64_t{1} << node)) &&
                        !std::memcmp(joined.keys[node], local.keys[node],
                                     STILL_MLS_KEY_SIZE),
                    "installed private key differs");
          }
        }

        auto ref_private = mls::TreeKEMPrivateKey::solo(suite, info.index,
                                                        info.encryption_priv);
        for (const auto &entry : info.path_secrets)
          ref_private.path_secrets.insert_or_assign(entry.node,
                                                    entry.path_secret);

        ref_private.decap(expected.sender, ref_tree, context_bytes, ref_path,
                          {});
        require(ref_private.update_secret == expected.commit_secret,
                "MLSpp could not open C path");
      }
    }
  }

  std::cout << paths << " MLSpp UpdatePaths and " << deliveries
            << " recipient synchronizations verified in both directions\n";
}

void check_membership_change_path(mls::CipherSuite suite) {
  const auto test = mls_vectors::TreeKEMTestVector(
      suite, mls_vectors::TreeStructure::full_tree_4);
  const auto     original = decode_tree(test.ratchet_tree);
  auto           proposed = original;
  const uint32_t removed = 2;
  require(still_mls_tree_remove(&proposed, removed) == STILL_OK,
          "remove member before path");

  const auto join_key = test.prg.hpke_key("new_member");
  const auto join_signer = test.prg.signature_key("new_signer");
  const auto join_leaf = decode_leaf(
      mls::LeafNode{suite,
                    join_key.public_key,
                    join_signer.public_key,
                    mls::Credential::basic(test.prg.secret("new_id")),
                    mls::Capabilities::create_default(),
                    mls::Lifetime::create_default(),
                    {},
                    join_signer});
  uint32_t added = 0;
  require(still_mls_tree_add(&proposed, &join_leaf, &added) == STILL_OK &&
              added == removed,
          "reuse vacant leaf for new member");
  const auto added_mask = uint32_t{1} << added;

  const auto group_id =
      still_mls_span_t{test.group_id.data(), test.group_id.size()};
  const auto               seed = test.prg.secret("new_update");
  const auto              &signer = test.leaves_private[0];
  still_mls_tree_t         next{};
  still_mls_private_tree_t committer{};
  still_mls_path_secrets_t secrets{};
  require(still_mls_path_stage(&proposed, 0, group_id,
                               signer.signature_priv.data.data(), seed.data(),
                               &next, &committer, &secrets) == STILL_OK,
          "stage path for Add and Remove");
  auto hash = mls::bytes_ns::bytes(STILL_MLS_KEY_SIZE, 0);
  require(still_mls_tree_hash(&next, still_mls_tree_root(&next), hash.data()) ==
              STILL_OK,
          "new root");
  const auto context_wire =
      mls::tls::marshal(mls::GroupContext{suite,
                                          test.group_id,
                                          test.epoch,
                                          hash,
                                          test.confirmed_transcript_hash,
                                          {}});
  const auto context =
      still_mls_span_t{context_wire.data(), context_wire.size()};

  std::array<uint8_t, STILL_COMMAND_PAYLOAD_SIZE_MAX> wire{};
  size_t                                              size = 0, pos = 0;
  require(still_mls_path_encode(&proposed, &next, 0, added_mask, context,
                                &secrets, wire.data(), wire.size(),
                                &size) == STILL_OK,
          "encode mixed path");
  still_mls_update_path_t path{};
  require(still_mls_path_decode(wire.data(), size, &pos, &path) == STILL_OK &&
              pos == size,
          "decode mixed path");
  still_mls_tree_t receiver{};
  require(still_mls_path_merge(&proposed, 0, added_mask, group_id, &path,
                               &receiver) == STILL_OK,
          "merge mixed path");

  for (const auto &info : test.leaves_private) {
    if (info.index.val == 0)
      continue;

    auto local = private_tree(original, info);
    still_mls_private_prune(&original, &proposed, &local);
    still_mls_private_tree_t                synced{};
    std::array<uint8_t, STILL_MLS_KEY_SIZE> commit{};
    const auto                              rc =
        still_mls_path_open(&proposed, &receiver, 0, added_mask, context, &path,
                            &local, &synced, commit.data());
    if (info.index.val == removed) {
      require(rc == STILL_ERR_UNAUTHORIZED,
              "removed member could open the path");
    } else {
      require(rc == STILL_OK &&
                  !std::memcmp(commit.data(), secrets.commit, commit.size()),
              "existing member did not reach the new epoch");
    }
  }

  still_mls_private_tree_t joined{};
  require(still_mls_private_init(&receiver, added, join_key.data.data(),
                                 &joined) == STILL_OK,
          "joiner leaf key");
  auto shared = still_mls_path_share(&proposed, 0, added, &secrets);
  require(shared && still_mls_private_join_path(&receiver, 0, shared,
                                                &joined) == STILL_OK,
          "joiner did not install the path secret from its Welcome");

  const auto local = private_tree(original, test.leaves_private[1]);
  auto       ciphertext = path.nodes[0].ciphertexts;
  require(ciphertext.size, "recipient missing from copath");
  const size_t last = ciphertext.data - wire.data() + ciphertext.size - 1;
  wire[last] ^= 1;
  std::array<uint8_t, STILL_MLS_KEY_SIZE> unused{};
  still_mls_private_tree_t                unchanged{};
  require(still_mls_path_open(&proposed, &receiver, 0, added_mask, context,
                              &path, &local, &unchanged,
                              unused.data()) == STILL_ERR_CRYPTO &&
              !unchanged.known,
          "tampered ciphertext advanced private tree");
}

void check_committed_proposals(mls::CipherSuite suite,
                               const char      *identity_path) {
  const auto test = mls_vectors::TreeKEMTestVector(
      suite, mls_vectors::TreeStructure::full_tree_4);
  const auto original = decode_tree(test.ratchet_tree);
  const auto group_id =
      still_mls_span_t{test.group_id.data(), test.group_id.size()};
  const auto &proposer = test.leaves_private[3];
  const auto  new_key = test.prg.hpke_key("proposed_leaf");

  std::array<still_mls_proposal_t, 3> changes{};
  changes[0].type = ST_MLS_PROPOSAL_ADD;
  changes[1].type = ST_MLS_PROPOSAL_REMOVE;
  changes[1].body.remove = 1;
  changes[2].type = ST_MLS_PROPOSAL_UPDATE;
  changes[2].sender = proposer.index.val;
  require(still_mls_leaf_update(&original, proposer.index.val, group_id,
                                proposer.signature_priv.data.data(),
                                new_key.data.data(),
                                &changes[2].body.update) == STILL_OK,
          "sign Update proposal leaf");

  const auto expected_update =
      test.ratchet_tree.leaf_node(proposer.index)
          ->for_update(suite, test.group_id, proposer.index, new_key.public_key,
                       {}, proposer.signature_priv);
  const auto expected_body =
      mls::tls::marshal(mls::Proposal{mls::Update{expected_update}});
  still_mls_buffer_t encoded{};
  require(still_mls_proposal_encode(&changes[2], &encoded) == STILL_OK &&
              encoded.size == expected_body.size() &&
              !std::memcmp(encoded.data, expected_body.data(), encoded.size),
          "Update proposal differs from MLSpp");

  const auto            now = static_cast<uint64_t>(std::time(nullptr));
  still_client_config_t config{};
  config.host = "127.0.0.1";
  config.identity_path = identity_path;
  config.port = 1;
  auto *client = still_client_create(&config);
  require(client, "create test identity");
  std::array<uint8_t, STILL_MLS_KEYPACKAGE_REF_SIZE> ref{};
  size_t                                             size = 0;
  require(still_mls_keypackage_create(client, now - 1, now + 60, ref.data()) ==
                  STILL_OK &&
              still_mls_keypackage_export(
                  client, ref.data(), changes[0].body.package,
                  sizeof(changes[0].body.package), &size) == STILL_OK &&
              size == STILL_MLS_KEYPACKAGE_ENVELOPE_SIZE,
          "export Still KeyPackage");
  changes[0].package_size = size;
  still_client_destroy(client);
  unlink(identity_path);

  auto expected = test.ratchet_tree;
  expected.update_leaf(proposer.index, expected_update);
  expected.blank_path(mls::LeafIndex{1});
  expected.truncate();
  const auto package = mls::tls::get<mls::KeyPackage>(
      std::vector<uint8_t>(changes[0].body.package + 4,
                           changes[0].body.package + changes[0].package_size));
  require(expected.add_leaf(package.leaf_node).val == 1,
          "reference reused wrong leaf");
  expected.set_hash_all();

  std::array<still_mls_proposal_t, 3> from_wire{};
  for (size_t i = 0; i < changes.size(); i++) {
    encoded.size = 0;
    size_t pos = 0;
    require(still_mls_proposal_encode(&changes[i], &encoded) == STILL_OK &&
                still_mls_proposal_decode(encoded.data, encoded.size, &pos,
                                          changes[i].sender,
                                          &from_wire[i]) == STILL_OK &&
                pos == encoded.size,
            "proposal wire round trip");
  }

  still_mls_tree_t            tree{};
  still_mls_proposal_result_t proposed{};
  require(still_mls_apply_proposals(&original, group_id, 0, from_wire.data(),
                                    from_wire.size(), now, &tree,
                                    &proposed) == STILL_OK &&
              proposed.added_leaf[0] == 1 && proposed.added == (1u << 1) &&
              proposed.removed == (1u << 1) &&
              proposed.updated == (1u << proposer.index.val),
          "apply proposals in RFC order");
  check_encoding(tree, expected);
  check_hash(tree, still_mls_tree_root(&tree), expected.root_hash());

  from_wire[1].body.remove = proposer.index.val;
  require(still_mls_apply_proposals(&original, group_id, 0, from_wire.data(),
                                    from_wire.size(), now, &tree,
                                    &proposed) == STILL_ERR_INVALID,
          "committed Update and Remove targeting the same leaf");
}

void check_crypto_basics(mls::CipherSuite suite) {
  const mls_vectors::CryptoBasicsTestVector vector(suite);
  const auto                               &derive = vector.derive_secret;
  std::array<uint8_t, STILL_MLS_KEY_SIZE>   secret{};
  require(still_mls_derive(derive.secret.data(), derive.label.c_str(), {},
                           secret.data(), secret.size()) == STILL_OK &&
              !std::memcmp(secret.data(), derive.out.data(), secret.size()),
          "RFC 9420 @5.1 DeriveSecret matches MLSpp");

  const auto            &sign = vector.sign_with_label;
  const still_mls_span_t signed_content{sign.content.data(),
                                        sign.content.size()};
  std::array<uint8_t, STILL_ED25519_SIGNATURE_SIZE> signature{};
  require(still_mls_sign(sign.priv.data.data(), sign.label.c_str(),
                         signed_content, signature.data()) == STILL_OK &&
              !std::memcmp(signature.data(), sign.signature.data(),
                           signature.size()) &&
              still_mls_verify(sign.pub.data.data(), sign.label.c_str(),
                               signed_content,
                               sign.signature.data()) == STILL_OK,
          "RFC 9420 @5.1.2 SignWithLabel and VerifyWithLabel match MLSpp");
  require(still_mls_verify(sign.pub.data.data(), "other label", signed_content,
                           sign.signature.data()) == STILL_ERR_NOT_EQUAL,
          "SignWithLabel binds the signature to the label");

  const auto            &enc = vector.encrypt_with_label;
  const still_mls_span_t context{enc.context.data(), enc.context.size()};
  const still_mls_span_t plaintext{enc.plaintext.data(), enc.plaintext.size()};
  const still_mls_span_t ciphertext{enc.ciphertext.data(),
                                    enc.ciphertext.size()};
  std::vector<uint8_t>   opened(plaintext.size);
  require(still_mls_hpke_open(enc.priv.data.data(), enc.kem_output.data(),
                              enc.label.c_str(), context, ciphertext,
                              opened.data(), opened.size()) == STILL_OK &&
              !std::memcmp(opened.data(), plaintext.data, plaintext.size),
          "RFC 9420 @5.1.3 opens the MLSpp EncryptWithLabel vector");
  require(still_mls_hpke_open(enc.priv.data.data(), enc.kem_output.data(),
                              "other label", context, ciphertext, opened.data(),
                              opened.size()) != STILL_OK,
          "EncryptWithLabel binds HPKE to its label");

  std::vector<uint8_t> kem(STILL_MLS_KEY_SIZE);
  std::vector<uint8_t> sealed(ciphertext.size);
  require(still_mls_hpke_seal(enc.pub.data.data(), enc.label.c_str(), context,
                              plaintext, kem.data(), sealed.data(),
                              sealed.size()) == STILL_OK &&
              enc.priv.decrypt(suite, enc.label, enc.context, {kem, sealed}) ==
                  enc.plaintext,
          "MLSpp opens Still EncryptWithLabel");
}

void check_epoch_keys(mls::CipherSuite suite) {
  const auto test = mls_vectors::KeyScheduleTestVector(suite, 8);
  auto       init = test.initial_init_secret;
  uint64_t   epoch_index = 0;

  for (const auto &expected : test.epochs) {
    const still_mls_span_t context{expected.group_context.data(),
                                   expected.group_context.size()};
    if (epoch_index) {
      still_mls_context_t decoded{};
      size_t              pos = 0;
      require(still_mls_context_decode(context.data, context.size, &pos,
                                       &decoded) == STILL_OK &&
                  pos == context.size && decoded.epoch == epoch_index,
              "decode GroupContext");
      still_mls_buffer_t encoded{};
      require(still_mls_context_encode(&decoded, &encoded) == STILL_OK &&
                  encoded.size == context.size &&
                  !std::memcmp(encoded.data, context.data, context.size),
              "GroupContext encoding differs from MLSpp");
    }

    std::array<uint8_t, STILL_MLS_KEY_SIZE> joiner{}, epoch{}, welcome{}, key{};
    require(still_mls_joiner_secret(init.data(), expected.commit_secret.data(),
                                    context, joiner.data()) == STILL_OK &&
                !std::memcmp(joiner.data(), expected.joiner_secret.data(),
                             joiner.size()),
            "joiner secret differs from MLSpp");
    require(still_mls_epoch_secrets(joiner.data(), expected.psk_secret.data(),
                                    context, epoch.data(),
                                    welcome.data()) == STILL_OK &&
                !std::memcmp(welcome.data(), expected.welcome_secret.data(),
                             welcome.size()),
            "welcome secret differs from MLSpp");
    require(still_mls_derive(epoch.data(), "confirm", {}, key.data(),
                             key.size()) == STILL_OK &&
                !std::memcmp(key.data(), expected.confirmation_key.data(),
                             key.size()),
            "confirmation key differs from MLSpp");
    require(still_mls_derive(epoch.data(), "membership", {}, key.data(),
                             key.size()) == STILL_OK &&
                !std::memcmp(key.data(), expected.membership_key.data(),
                             key.size()),
            "membership key differs from MLSpp");
    require(
        still_mls_derive(epoch.data(), "init", {}, key.data(), key.size()) ==
                STILL_OK &&
            !std::memcmp(key.data(), expected.init_secret.data(), key.size()),
        "init key differs from MLSpp");
    still_mls_tree_t tree{};
    tree.leaf_count = 1;
    still_mls_application_state_t app{};
    require(still_mls_secret_tree_init(&app, &tree, epoch.data()) == STILL_OK &&
                app.nodes == 1 &&
                !std::memcmp(app.sender_data,
                             expected.sender_data_secret.data(),
                             sizeof(app.sender_data)) &&
                !std::memcmp(app.secrets[0], expected.encryption_secret.data(),
                             sizeof(app.secrets[0])),
            "epoch sender data and secret tree root differ from MLSpp");
    init = expected.init_secret;
    epoch_index++;
  }
}

void check_public_messages(mls::CipherSuite suite) {
  const auto test = mls_vectors::TranscriptTestVector(suite);
  const auto group_id = test.prg.secret("group_id");
  const auto epoch_index = test.prg.uint64("epoch");
  const auto old_context =
      mls::GroupContext{suite,
                        group_id,
                        epoch_index,
                        test.prg.secret("tree_hash_before"),
                        test.prg.secret("confirmed_transcript_hash_before"),
                        {}};
  const auto             context_wire = mls::tls::marshal(old_context);
  const still_mls_span_t context{context_wire.data(), context_wire.size()};
  const auto             signing_key = test.prg.signature_key("sig_priv");
  const auto             previous = mls::KeyScheduleEpoch(
      suite, test.prg.secret("init_secret"), context_wire);
  const auto proposal = mls::Proposal{mls::Remove{mls::LeafIndex{1}}};

  for (const bool commit : {false, true}) {
    const auto expected =
        commit ? test.authenticated_content
               : mls::AuthenticatedContent::sign(
                     mls::WireFormat::mls_public_message,
                     mls::GroupContent{group_id,
                                       epoch_index,
                                       {mls::MemberSender{mls::LeafIndex{0}}},
                                       {},
                                       proposal},
                     suite, signing_key, old_context);
    const auto protected_message = mls::PublicMessage::protect(
        expected, suite, previous.membership_key, old_context);
    const auto expected_wire =
        mls::tls::marshal(mls::MLSMessage{protected_message});

    still_mls_public_header_t header{
        {group_id.data(), group_id.size()},
        epoch_index,
        0,
        {},
        static_cast<uint8_t>(expected.content.content_type())};
    still_mls_buffer_t frame{};
    require(still_mls_public_header_encode(&header, &frame) == STILL_OK,
            "public message header");
    const auto body =
        commit ? mls::tls::marshal(mls::Commit{}) : mls::tls::marshal(proposal);
    require(body.size() <= sizeof(frame.data) - frame.size,
            "test public message body size");
    std::memcpy(frame.data + frame.size, body.data(), body.size());
    frame.size += body.size();
    const size_t auth_offset = frame.size;

    std::array<uint8_t, STILL_ED25519_SIGNATURE_SIZE> signature{};
    require(still_mls_public_sign({frame.data, frame.size}, context,
                                  signing_key.data.data(),
                                  signature.data()) == STILL_OK &&
                !std::memcmp(signature.data(), expected.auth.signature.data(),
                             signature.size()),
            "C signature differs from MLSpp");

    const uint8_t *tag = nullptr;
    if (commit) {
      tag = expected.auth.confirmation_tag->data();
      std::array<uint8_t, STILL_MLS_KEY_SIZE> confirmed{}, interim{};
      const auto prior = test.interim_transcript_hash_before;
      require(still_mls_confirmed_hash({prior.data(), prior.size()},
                                       {frame.data + 2, frame.size - 2},
                                       signature.data(),
                                       confirmed.data()) == STILL_OK &&
                  !std::memcmp(confirmed.data(),
                               test.confirmed_transcript_hash_after.data(),
                               confirmed.size()),
              "confirmed transcript differs from MLSpp");
      require(still_mls_interim_hash({confirmed.data(), confirmed.size()}, tag,
                                     interim.data()) == STILL_OK &&
                  !std::memcmp(interim.data(),
                               test.interim_transcript_hash_after.data(),
                               interim.size()),
              "interim transcript differs from MLSpp");
    }

    require(still_mls_public_auth_encode(&frame, context,
                                         previous.membership_key.data(),
                                         signature.data(), tag) == STILL_OK &&
                frame.size == expected_wire.size() &&
                !std::memcmp(frame.data, expected_wire.data(), frame.size),
            "authenticated MLSMessage differs from MLSpp");

    still_mls_public_header_t received_header{};
    size_t                    pos = 0;
    require(still_mls_public_header_decode(expected_wire.data(),
                                           expected_wire.size(), &pos,
                                           &received_header) == STILL_OK &&
                pos + body.size() == auth_offset &&
                received_header.epoch == epoch_index &&
                received_header.type == header.type,
            "decode MLSpp public message");
    still_mls_public_auth_t received_auth{};
    require(still_mls_public_auth_verify(
                expected_wire.data(), expected_wire.size(), auth_offset,
                received_header.type, context, previous.membership_key.data(),
                signing_key.public_key.data.data(), &received_auth) == STILL_OK,
            "verify MLSpp public message");

    if (!commit) {
      const auto authenticated = mls::tls::marshal(expected);
      const auto expected_ref = suite.ref(expected);
      std::array<uint8_t, STILL_MLS_KEYPACKAGE_REF_SIZE> actual{};
      require(
          still_mls_proposal_ref({authenticated.data(), authenticated.size()},
                                 actual.data()) == STILL_OK &&
              !std::memcmp(actual.data(), expected_ref.data(), actual.size()),
          "RFC 9420 @5.2 ProposalRef matches MLSpp");
    }

    frame.data[frame.size - 1] ^= 1;
    require(still_mls_public_auth_verify(frame.data, frame.size, auth_offset,
                                         header.type, context,
                                         previous.membership_key.data(),
                                         signing_key.public_key.data.data(),
                                         &received_auth) == STILL_ERR_CRYPTO,
            "reject bad membership tag");
  }
}

still_mls_join_key_t member_key(uint8_t member, uint64_t now) {
  const still_auth_id_t   auth{{member}};
  const still_device_id_t device{{member, 1}};
  still_mls_join_key_t    result{};
  require(still_mls_join_key_generate(&auth, &device, now - 1, now + 120,
                                      &result) == STILL_OK,
          "generate Still test KeyPackage");
  return result;
}

still_mls_proposal_t add_proposal(const still_mls_join_key_t &member,
                                  uint32_t                    sender) {
  still_mls_proposal_t proposal{};
  proposal.type = ST_MLS_PROPOSAL_ADD;
  proposal.sender = sender;
  proposal.package_size = sizeof(member.package);
  std::memcpy(proposal.body.package, member.package, sizeof(member.package));
  return proposal;
}

still_mls_span_t wire_buffer(const still_mls_buffer_t &buffer) {
  return {buffer.data, buffer.size};
}

mls::MLSMessage ref_message(still_mls_span_t wire) {
  return mls::tls::get<mls::MLSMessage>(
      std::vector<uint8_t>(wire.data, wire.data + wire.size));
}

mls::State reference_join(mls::CipherSuite            suite,
                          const still_mls_join_key_t &key,
                          const still_mls_buffer_t   &wire,
                          const mls::KeyPackage      *extended = nullptr) {
  const auto welcome =
      std::get<mls::Welcome>(ref_message(wire_buffer(wire)).message);
  const auto package =
      extended ? *extended
               : mls::tls::get<mls::KeyPackage>(std::vector<uint8_t>(
                     key.package + 4, key.package + sizeof(key.package)));
  const auto init = mls::HPKEPrivateKey::parse(
      suite, std::vector<uint8_t>(key.init, key.init + sizeof(key.init)));
  const auto leaf = mls::HPKEPrivateKey::parse(
      suite, std::vector<uint8_t>(key.leaf, key.leaf + sizeof(key.leaf)));
  const auto signer = mls::SignaturePrivateKey::parse(
      suite,
      std::vector<uint8_t>(key.signing, key.signing + sizeof(key.signing)));

  return mls::State(init, leaf, signer, package, welcome, {}, {});
}

void check_group(const still_mls_group_t &native, const mls::State &reference) {
  require(native.epoch == reference.epoch() && still_mls_group_active(&native),
          "group epoch");
  check_encoding(native.tree, reference.tree());

  const auto         expected = mls::tls::marshal(reference.group_context());
  still_mls_buffer_t context{};
  require(still_mls_group_context(&native, native.epoch, &context) ==
                  STILL_OK &&
              context.size == expected.size() &&
              !std::memcmp(context.data, expected.data(), expected.size()),
          "MLS group context differs");
}

void check_rejected_private_frames(const still_mls_group_t  &owner,
                                   const still_mls_group_t  &recipient,
                                   const still_mls_buffer_t &wire,
                                   still_mls_span_t          content) {
  still_mls_private_content_t opened{};
  for (size_t size = 0; size < wire.size; size++) {
    auto state = recipient.application;
    require(still_mls_private_open(&recipient, &state, {wire.data, size},
                                   &opened) != STILL_OK,
            "RFC 9420 @6.3 rejects a truncated PrivateMessage");
  }

  auto malformed = wire;
  malformed.data[malformed.size++] = 0;
  auto state = recipient.application;
  require(still_mls_private_open(&recipient, &state, wire_buffer(malformed),
                                 &opened) != STILL_OK,
          "RFC 9420 @6.3 rejects trailing bytes");

  for (const size_t index :
       {size_t(1), size_t(3), size_t(5), size_t(28), size_t(29)}) {
    malformed = wire;
    malformed.data[index] ^= 1;
    state = recipient.application;
    require(still_mls_private_open(&recipient, &state, wire_buffer(malformed),
                                   &opened) != STILL_OK,
            "RFC 9420 @6.3 rejects an invalid version, wire format, group, "
            "epoch or content type");
  }

  malformed = wire;
  // encode the 16-byte group ID using a vector length that is wider than needed
  std::memmove(malformed.data + 6, malformed.data + 5, malformed.size - 5);
  malformed.data[4] = 0x40;
  malformed.data[5] = STILL_CONVERSATION_ID_SIZE;
  malformed.size++;
  state = recipient.application;
  require(still_mls_private_open(&recipient, &state, wire_buffer(malformed),
                                 &opened) != STILL_OK,
          "RFC 9420 @2.1.2 rejects non-minimal vector lengths");

  auto other_signer = owner;
  other_signer.signing[0] ^= 1;
  require(still_mls_private_seal(&other_signer, &other_signer.application,
                                 content, &malformed) == STILL_OK,
          "build a private frame with valid AEAD and the wrong signature");
  state = recipient.application;
  require(still_mls_private_open(&recipient, &state, wire_buffer(malformed),
                                 &opened) == STILL_ERR_NOT_EQUAL,
          "RFC 9420 @6.1 rejects an invalid member signature after opening the "
          "ciphertext");
}

void check_private_messages(still_mls_group_t &owner, still_mls_group_t &bob,
                            mls::State &reference) {
  const mls::bytes_ns::bytes        body{0x66, 0x61, 0x69, 0x74, 0x68};
  const still_mls_span_t            content{body.data(), body.size()};
  std::array<still_mls_buffer_t, 3> wire{};
  for (auto &frame : wire)
    require(still_mls_private_seal(&owner, &owner.application, content,
                                   &frame) == STILL_OK,
            "seal native MLS private message");

  check_rejected_private_frames(owner, bob, wire[0], content);

  std::vector<size_t> skipped;
  for (const auto i : {2, 0, 1}) {
    const auto [aad, plaintext] =
        reference.unprotect(ref_message(wire_buffer(wire[i])));
    require(aad.empty() && plaintext == body,
            "MLSpp opens Still ciphertext out of order");
  }

  still_mls_private_content_t opened{};
  require(still_mls_private_open(&owner, &owner.application,
                                 wire_buffer(wire[0]),
                                 &opened) == STILL_ERR_EXPIRED,
          "Still deletes the message key immediately after sealing");

  auto damaged = wire[2];
  damaged.data[damaged.size - 1] ^= 1;
  auto staged = bob.application;
  require(still_mls_private_open(&bob, &staged, wire_buffer(damaged),
                                 &opened) == STILL_ERR_CRYPTO,
          "Still rejects a damaged private ciphertext");
  for (const auto i : {2, 0, 1}) {
    require(still_mls_private_open(&bob, &bob.application, wire_buffer(wire[i]),
                                   &opened) == STILL_OK &&
                opened.sender == owner.local.leaf &&
                opened.size == body.size() &&
                !std::memcmp(opened.data, body.data(), body.size()),
            "Still opens private messages out of order");

    if (i == 2) {
      for (size_t slot = 0; slot < ST_MLS_SKIPPED_KEYS; slot++) {
        const auto &cached = bob.application.skipped[slot];
        if (cached.present && cached.leaf == owner.local.leaf)
          skipped.push_back(slot);
      }

      require(skipped.size() == 2, "out-of-order delivery retained both keys");
    }
  }

  const still_mls_message_key_t cleared{};
  for (const auto slot : skipped) {
    const auto &cached = bob.application.skipped[slot];
    require(!cached.present &&
                !std::memcmp(&cached.keys, &cleared, sizeof(cleared)),
            "RFC 9420 @9.2 erases the bytes of skipped keys after use");
  }

  require(still_mls_private_open(&bob, &bob.application, wire_buffer(wire[0]),
                                 &opened) == STILL_ERR_EXPIRED,
          "Still rejects a replayed private message");

  const auto ref_wire =
      mls::tls::marshal(reference.protect({0x11, 0x22}, body, 79));
  require(still_mls_private_open(&bob, &bob.application,
                                 {ref_wire.data(), ref_wire.size()},
                                 &opened) == STILL_OK &&
              opened.sender != bob.local.leaf && opened.size == body.size() &&
              !std::memcmp(opened.data, body.data(), body.size()),
          "Still opens an MLSpp private message with authenticated data and "
          "padding");
}

void check_private_padding(const still_mls_group_t             &group,
                           const still_mls_application_state_t &state,
                           const mls::AuthenticatedContent     &signed_content,
                           mls::CipherSuite                     suite,
                           const mls::GroupKeySource           &reference_keys,
                           const mls::bytes_ns::bytes &sender_data_secret) {
  const auto &content = signed_content.content;
  const auto  type = content.content_type();
  auto        keys = reference_keys;
  const auto [generation, guard, key] = keys.next(type, mls::LeafIndex{0});
  mls::tls::ostream sender_data, sender_aad, content_aad;
  sender_data << mls::LeafIndex{0} << generation << guard;
  sender_aad << content.group_id << content.epoch << type;
  content_aad << content.group_id << content.epoch << type
              << content.authenticated_data;

  for (const uint8_t padding : {0, 1}) {
    mls::tls::ostream plaintext;
    plaintext << std::get<mls::ApplicationData>(content.content)
              << signed_content.auth << padding;
    const auto ciphertext = suite.hpke().aead.seal(
        key.key, key.nonce, content_aad.bytes(), plaintext.bytes());
    const auto sender_key = mls::KeyScheduleEpoch::sender_data_keys(
        suite, sender_data_secret, ciphertext);
    const auto encrypted_sender =
        suite.hpke().aead.seal(sender_key.key, sender_key.nonce,
                               sender_aad.bytes(), sender_data.bytes());
    mls::tls::ostream message;
    message << mls::ProtocolVersion::mls10
            << mls::WireFormat::mls_private_message << content.group_id
            << content.epoch << type << content.authenticated_data
            << encrypted_sender << ciphertext;

    const auto                  wire = message.bytes();
    auto                        staged = state;
    still_mls_private_content_t opened{};
    require(still_mls_private_open(&group, &staged, {wire.data(), wire.size()},
                                   &opened) ==
                (padding ? STILL_ERR_INVALID : STILL_OK),
            "RFC 9420 @6.3 accepts zero padding and rejects authenticated "
            "nonzero padding");
  }
}

void check_secret_tree(mls::CipherSuite suite) {
  using mls::bytes_ns::bytes;
  const auto                    now = static_cast<uint64_t>(std::time(nullptr));
  const still_conversation_id_t id{{4, 2}};
  const bytes                   group_id(
      std::vector<uint8_t>(id.bytes, id.bytes + sizeof(id.bytes)));
  const bytes                 body{0x11, 0x55, 0x99};
  const std::vector<uint32_t> generations{0, 1, 3, 5};
  size_t                      checked = 0;

  for (uint32_t width = 1; width <= ST_MLS_TREE_LEAVES; width *= 2) {
    const mls_vectors::SecretTreeTestVector vector(suite, width, generations);
    const auto                             &sd = vector.sender_data;
    const still_mls_span_t  sample{sd.ciphertext.data(), sd.ciphertext.size()};
    still_mls_message_key_t sender_keys{};
    require(still_mls_derive(sd.sender_data_secret.data(), "key", sample,
                             sender_keys.key,
                             sizeof(sender_keys.key)) == STILL_OK &&
                still_mls_derive(sd.sender_data_secret.data(), "nonce", sample,
                                 sender_keys.nonce,
                                 sizeof(sender_keys.nonce)) == STILL_OK &&
                !std::memcmp(sender_keys.key, sd.key.data(),
                             sizeof(sender_keys.key)) &&
                !std::memcmp(sender_keys.nonce, sd.nonce.data(),
                             sizeof(sender_keys.nonce)),
            "sender data keys differ from MLSpp");

    std::vector<still_mls_join_key_t> members;
    std::vector<still_mls_proposal_t> additions;
    for (uint32_t leaf = 0; leaf < width; leaf++) {
      members.push_back(member_key(leaf + 1, now));
      if (leaf)
        additions.push_back(add_proposal(members.back(), 0));
    }

    still_mls_group_t group{};
    require(still_mls_group_create(&id, &members[0], &group) == STILL_OK,
            "create group for secret tree vector");
    if (width > 1) {
      still_mls_commit_t commit{};
      require(still_mls_group_commit(&group, additions.data(), additions.size(),
                                     0, now, &commit) == STILL_OK,
              "grow group for secret tree vector");
      group = commit.next;
    }

    const auto                    root = still_mls_tree_root(&group.tree);
    still_mls_application_state_t state{};
    state.nodes = UINT64_C(1) << root;
    std::memcpy(state.secrets[root], vector.encryption_secret.data(),
                STILL_MLS_KEY_SIZE);
    std::memcpy(state.sender_data, sd.sender_data_secret.data(),
                STILL_MLS_KEY_SIZE);
    mls::GroupKeySource reference_keys(suite, mls::LeafCount{width},
                                       vector.encryption_secret);
    const auto confirmed_size = group.epoch ? sizeof(group.confirmed) : 0;
    const mls::GroupContext context{
        suite,
        group_id,
        group.epoch,
        bytes(std::vector<uint8_t>(group.tree_hash,
                                   group.tree_hash + sizeof(group.tree_hash))),
        bytes(std::vector<uint8_t>(group.confirmed,
                                   group.confirmed + confirmed_size)),
        {}};

    for (uint32_t leaf = 0; leaf < width; leaf++) {
      const auto &member = members[leaf];
      const auto  signing = mls::SignaturePrivateKey::parse(
          suite, std::vector<uint8_t>(member.signing,
                                       member.signing + sizeof(member.signing)));
      const auto content =
          mls::GroupContent{group_id,
                            group.epoch,
                            {mls::MemberSender{mls::LeafIndex{leaf}}},
                            {0x79},
                            mls::ApplicationData{body}};
      const auto signed_content =
          mls::AuthenticatedContent::sign(mls::WireFormat::mls_private_message,
                                          content, suite, signing, context);
      if (width == 1) {
        check_private_padding(group, state, signed_content, suite,
                              reference_keys, sd.sender_data_secret);
        auto                          bounds_keys = reference_keys;
        auto                          bounds_state = state;
        const std::array<uint32_t, 4> generations_to_open{95, 96, 128, 129};
        std::array<bytes, generations_to_open.size()> frames;
        size_t                                        frame = 0;
        for (uint32_t generation = 0; generation <= generations_to_open.back();
             generation++) {
          const auto message = mls::PrivateMessage::protect(
              signed_content, suite, bounds_keys, sd.sender_data_secret, 0);
          if (generation == generations_to_open[frame])
            frames[frame++] = mls::tls::marshal(mls::MLSMessage{message});
        }

        still_mls_private_content_t opened{};
        const auto                  open = [&](size_t i) {
          return still_mls_private_open(&group, &bounds_state,
                                                         {frames[i].data(), frames[i].size()},
                                                         &opened);
        };
        require(
            open(3) == STILL_ERR_INVALID && open(2) == STILL_OK,
            "RFC 9420 @15.3 rejects a jump of 129 and accepts a jump of 128");
        require(open(0) == STILL_ERR_EXPIRED && open(1) == STILL_OK,
                "RFC 9420 @15.3 retains only the 32 newest skipped keys");
      }

      // jump past the vector generations so Still retains their unused keys
      mls::PrivateMessage protected_message;
      for (uint32_t generation = 0; generation <= generations.back() + 1;
           generation++)
        protected_message = mls::PrivateMessage::protect(
            signed_content, suite, reference_keys, sd.sender_data_secret, 7);

      const auto wire = mls::tls::marshal(mls::MLSMessage{protected_message});
      still_mls_private_content_t opened{};
      require(still_mls_private_open(&group, &state, {wire.data(), wire.size()},
                                     &opened) == STILL_OK &&
                  opened.sender == leaf && opened.size == body.size() &&
                  !std::memcmp(opened.data, body.data(), body.size()),
              "MLSpp secret tree application frame did not open");

      for (const auto &step : vector.leaves.at(leaf)) {
        const auto key =
            std::find_if(std::begin(state.skipped), std::end(state.skipped),
                         [&](const auto &cached) {
                           return cached.present && cached.leaf == leaf &&
                                  cached.generation == step.generation;
                         });
        require(key != std::end(state.skipped) &&
                    !std::memcmp(key->keys.key, step.application_key.data(),
                                 sizeof(key->keys.key)) &&
                    !std::memcmp(key->keys.nonce, step.application_nonce.data(),
                                 sizeof(key->keys.nonce)),
                "skipped sender key or nonce differs from MLSpp");
        checked++;
      }
    }

    require(!state.nodes,
            "RFC 9420 @9.2 clears consumed nodes from the secret tree");
    for (const auto &secret : state.secrets)
      require(std::all_of(std::begin(secret), std::end(secret),
                          [](uint8_t b) { return b == 0; }),
              "RFC 9420 @9.2 erases the bytes of expanded and consumed tree "
              "secrets");
  }

  std::cout << checked
            << " MLSpp application ratchet keys and nonces matched\n";
}

void check_rejected_welcomes(const still_conversation_id_t &id,
                             const still_auth_id_t         &inviter,
                             const still_mls_join_key_t    &key,
                             const still_mls_buffer_t      &wire) {
  still_mls_group_t output{};
  output.epoch = UINT64_MAX;
  for (size_t size = 0; size < wire.size; size++) {
    require(still_mls_group_join(&id, &inviter, &key, {wire.data, size},
                                 &output) != STILL_OK &&
                output.epoch == UINT64_MAX,
            "RFC 9420 @12.4.3.1 rejects a truncated Welcome without installing "
            "group state");
  }

  auto malformed = wire;
  malformed.data[malformed.size - 1] ^= 1;
  require(still_mls_group_join(&id, &inviter, &key, wire_buffer(malformed),
                               &output) == STILL_ERR_CRYPTO &&
              output.epoch == UINT64_MAX,
          "RFC 9420 @12.4.3.1 rejects tampered Welcome ciphertext");

  auto wrong_id = id;
  wrong_id.bytes[0] ^= 1;
  require(still_mls_group_join(&wrong_id, &inviter, &key, wire_buffer(wire),
                               &output) != STILL_OK,
          "Welcome group context must match the invited group");
  auto wrong_inviter = inviter;
  wrong_inviter.bytes[0] ^= 1;
  require(still_mls_group_join(&id, &wrong_inviter, &key, wire_buffer(wire),
                               &output) == STILL_ERR_UNAUTHORIZED,
          "Welcome signer must match the inviter");
}

void check_rejected_commits(const still_mls_group_t &sender,
                            const still_mls_group_t &recipient, uint64_t now,
                            const still_mls_buffer_t &wire) {
  still_mls_group_t output{};
  output.epoch = UINT64_MAX;
  require(still_mls_group_apply_commit(&sender, wire_buffer(wire), nullptr, 0,
                                       nullptr, now,
                                       &output) == STILL_ERR_ALREADY_EXISTS,
          "RFC 9420 @12.4.2 rejects reprocessing the local member's Commit");

  for (size_t size = 0; size < wire.size; size++) {
    require(still_mls_group_apply_commit(&recipient, {wire.data, size}, nullptr,
                                         0, nullptr, now,
                                         &output) != STILL_OK &&
                output.epoch == UINT64_MAX,
            "RFC 9420 @12.4.2 rejects a truncated Commit without advancing the "
            "epoch");
  }

  // Decode the original authentication fields so we can vary just the
  // confirmation tag.
  still_mls_public_header_t header{};
  size_t                    pos = 0;
  require(still_mls_public_header_decode(wire.data, wire.size, &pos, &header) ==
              STILL_OK,
          "decode Commit header for rejection vectors");
  const size_t header_size = pos;
  require(pos + 2 <= wire.size && wire.data[pos] == 0 &&
              wire.data[pos + 1] == 1,
          "test Commit includes an empty proposal list and an UpdatePath");
  pos += 2;
  still_mls_update_path_t path{};
  require(still_mls_path_decode(wire.data, wire.size, &pos, &path) == STILL_OK,
          "decode Commit UpdatePath for rejection vectors");
  still_mls_buffer_t context{};
  require(still_mls_group_context(&sender, sender.epoch, &context) == STILL_OK,
          "encode Commit GroupContext");
  still_mls_public_auth_t auth{};
  const auto              group_context = wire_buffer(context);
  const auto             *signer =
      still_mls_leaf_signature_key(&sender.tree.leaves[header.sender]);
  require(still_mls_public_auth_verify(wire.data, wire.size, pos, 3,
                                       group_context, sender.membership, signer,
                                       &auth) == STILL_OK,
          "decode Commit authentication for rejection vectors");
  uint8_t tag[STILL_MLS_KEY_SIZE];
  std::memcpy(tag, auth.confirmation, sizeof(tag));
  tag[0] ^= 1;
  auto malformed = wire;
  malformed.size = pos;
  require(still_mls_public_auth_encode(&malformed, group_context,
                                       sender.membership, auth.signature,
                                       tag) == STILL_OK &&
              still_mls_group_apply_commit(&recipient, wire_buffer(malformed),
                                           nullptr, 0, nullptr, now,
                                           &output) == STILL_ERR_CRYPTO &&
              output.epoch == UINT64_MAX,
          "RFC 9420 @12.4.2 rejects a bad confirmation tag under a valid "
          "membership tag");

  const auto body = mls::tls::marshal(mls::Commit{});
  std::memcpy(malformed.data + header_size, body.data(), body.size());
  malformed.size = header_size + body.size();
  uint8_t signature[STILL_ED25519_SIGNATURE_SIZE];
  require(still_mls_public_sign(wire_buffer(malformed), group_context,
                                sender.signing, signature) == STILL_OK &&
              still_mls_public_auth_encode(&malformed, group_context,
                                           sender.membership, signature,
                                           tag) == STILL_OK &&
              still_mls_group_apply_commit(&recipient, wire_buffer(malformed),
                                           nullptr, 0, nullptr, now,
                                           &output) == STILL_ERR_INVALID,
          "RFC 9420 @12.4.1 requires an UpdatePath for an empty Commit");
}

void check_group_transitions(mls::CipherSuite suite) {
  const auto                    now = static_cast<uint64_t>(std::time(nullptr));
  const still_conversation_id_t conversation{{1, 2, 3}};
  const still_auth_id_t         inviter{{1}};
  const auto                    owner_key = member_key(1, now);
  const auto                    bob_key = member_key(2, now);
  const auto                    chris_key = member_key(3, now);
  const auto                    doris_key = member_key(4, now);
  still_mls_group_t             owner{}, bob{}, chris{}, doris{};
  require(still_mls_group_create(&conversation, &owner_key, &owner) == STILL_OK,
          "create group");

  const std::array   initial{add_proposal(bob_key, 0),
                           add_proposal(chris_key, 0)};
  still_mls_commit_t commit{};
  require(still_mls_group_commit(&owner, initial.data(), initial.size(), 0, now,
                                 &commit) == STILL_OK,
          "initial full Commit");
  const auto welcome = wire_buffer(commit.welcome);
  check_rejected_welcomes(conversation, inviter, bob_key, commit.welcome);
  require(still_mls_group_join(&conversation, &inviter, &bob_key, welcome,
                               &bob) == STILL_OK &&
              still_mls_group_join(&conversation, &inviter, &chris_key, welcome,
                                   &chris) == STILL_OK,
          "join encrypted Welcome");
  require(still_mls_group_join(&conversation, &inviter, &doris_key, welcome,
                               &doris) == STILL_ERR_NOT_FOUND,
          "uninvited member joined another member's Welcome");

  owner = commit.next;
  auto ref = reference_join(suite, chris_key, commit.welcome);
  check_group(owner, ref);
  check_group(bob, ref);
  check_group(chris, ref);
  check_private_messages(owner, bob, ref);

  still_mls_proposal_t reused{};
  reused.type = ST_MLS_PROPOSAL_UPDATE;
  reused.sender = bob.local.leaf;
  const still_mls_span_t group_id{conversation.bytes,
                                  sizeof(conversation.bytes)};
  require(still_mls_leaf_update(&bob.tree, bob.local.leaf, group_id,
                                bob.signing, bob_key.leaf,
                                &reused.body.update) == STILL_ERR_INVALID,
          "RFC 9420 @7.3 refuses to generate an Update with a reused "
          "encryption key");
  const auto bob_leaf_index = mls::LeafIndex{bob.local.leaf};
  const auto bob_leaf = ref.tree().leaf_node(bob_leaf_index);
  const auto bob_signer = mls::SignaturePrivateKey::parse(
      suite,
      std::vector<uint8_t>(bob.signing, bob.signing + sizeof(bob.signing)));
  reused.body.update = decode_leaf(
      bob_leaf->for_update(suite, ref.group_context().group_id, bob_leaf_index,
                           bob_leaf->encryption_key, {}, bob_signer));
  still_mls_tree_t            rejected_tree{};
  still_mls_proposal_result_t rejected_changes{};
  require(
      still_mls_apply_proposals(&owner.tree, group_id, owner.local.leaf,
                                &reused, 1, now, &rejected_tree,
                                &rejected_changes) == STILL_ERR_INVALID,
      "RFC 9420 @7.3 rejects an Update that reuses its leaf encryption key");

  still_mls_buffer_t       proposal{};
  still_mls_local_update_t update{};
  still_mls_proposal_t     parsed{};
  require(still_mls_group_update_proposal(&bob, &proposal, &update) ==
                  STILL_OK &&
              still_mls_group_read_proposal(&owner, wire_buffer(proposal), now,
                                            &parsed) == STILL_OK &&
              !std::memcmp(update.reference, parsed.reference,
                           sizeof(update.reference)),
          "validate a referenced Update");
  still_mls_message_wrapper_t proposal_wrapper{
      .conversation_id = conversation,
      .message = proposal.data,
      .message_size = static_cast<still_body_size_t>(proposal.size)};
  still_mls_delivery_t    proposal_delivery{};
  const still_auth_id_t   bob_auth{{2}};
  const still_device_id_t bob_device{{2, 1}};
  require(
      still_mls_delivery_decode(&proposal_wrapper, STILL_COMMAND_MLS_PROPOSAL,
                                &proposal_delivery) == STILL_OK &&
          proposal_delivery.count == 1 &&
          proposal_delivery.changes[0].kind == STILL_MLS_UPDATE &&
          proposal_delivery.sender_leaf == 1 && !proposal_delivery.has_path &&
          !std::memcmp(proposal_delivery.path_auth.bytes, bob_auth.bytes,
                       sizeof(bob_auth.bytes)) &&
          !std::memcmp(proposal_delivery.path_device.bytes, bob_device.bytes,
                       sizeof(bob_device.bytes)),
      "decode authenticated Update proposal delivery");
  require(!ref.handle(ref_message(wire_buffer(proposal))),
          "reference accepted Update proposal");

  const auto seed = mls_vectors::PseudoRandom::Generator(suite, "still commit")
                        .secret("member leaf");
  auto [ref_commit, unused_welcome, ref_next] = ref.commit(seed, {}, {});
  const auto             serialized = mls::tls::marshal(ref_commit);
  const still_mls_span_t ref_wire{serialized.data(), serialized.size()};
  still_mls_group_t      applied{};
  require(still_mls_group_apply_commit(&owner, ref_wire, nullptr, 0, nullptr,
                                       now, &applied) == STILL_ERR_NOT_FOUND,
          "RFC 9420 @12.4.2 rejects an authenticated Commit with an "
          "unavailable proposal reference");
  require(still_mls_group_apply_commit(&owner, ref_wire, &parsed, 1, nullptr,
                                       now, &applied) == STILL_OK,
          "creator accepted another member's reference Commit");
  owner = applied;
  require(still_mls_group_apply_commit(&bob, ref_wire, &parsed, 1, nullptr, now,
                                       &applied) == STILL_ERR_NOT_FOUND,
          "updated member needs its retained Update private key");
  require(still_mls_group_apply_commit(&bob, ref_wire, &parsed, 1, &update, now,
                                       &applied) == STILL_OK,
          "updated member synchronized using its retained Update private key");
  bob = applied;
  ref = std::move(ref_next);
  check_group(owner, ref);
  check_group(bob, ref);

  still_mls_commit_t rotation{};
  require(still_mls_group_commit(&owner, nullptr, 0, 0, now, &rotation) ==
              STILL_OK,
          "create an UpdatePath-only Commit");
  check_rejected_commits(owner, bob, now, rotation.commit);

  std::array<still_mls_proposal_t, 2> remove_add{};
  remove_add[0].type = ST_MLS_PROPOSAL_REMOVE;
  remove_add[0].body.remove = bob.local.leaf;
  remove_add[1] = add_proposal(doris_key, 0);
  require(still_mls_group_commit(&owner, remove_add.data(), remove_add.size(),
                                 0, now, &commit) == STILL_OK,
          "mixed membership Commit");
  still_mls_group_t rotated{};
  require(rotation.next.epoch == owner.epoch + 1 &&
              commit.next.epoch == rotation.next.epoch &&
              still_mls_group_apply_commit(&bob, wire_buffer(rotation.commit),
                                           nullptr, 0, nullptr, now,
                                           &rotated) == STILL_OK &&
              rotated.epoch == rotation.next.epoch,
          "RFC 9420 @14 stages two valid alternatives from the same epoch");
  applied.epoch = UINT64_MAX;
  require(still_mls_group_apply_commit(&rotated, wire_buffer(commit.commit),
                                       nullptr, 0, nullptr, now,
                                       &applied) == STILL_ERR_INVALID &&
              applied.epoch == UINT64_MAX,
          "RFC 9420 @14 rejects a competing Commit after the epoch advances");

  require(still_mls_group_apply_commit(&bob, wire_buffer(commit.commit),
                                       nullptr, 0, nullptr, now,
                                       &applied) == STILL_OK &&
              !still_mls_group_active(&applied),
          "removed client erased its private epoch state");
  auto reference_next = ref.handle(ref_message(wire_buffer(commit.commit)));
  require(reference_next.has_value(), "reference applied native Commit");
  require(still_mls_group_join(&conversation, &inviter, &doris_key,
                               wire_buffer(commit.welcome), &doris) == STILL_OK,
          "new member joined the replacement leaf");
  check_group(commit.next, *reference_next);
  check_group(doris, *reference_next);

  owner = commit.next;
  const uint8_t      message[] = "only the new roster receives this";
  still_mls_buffer_t private_message{};
  require(still_mls_private_seal(&owner, &owner.application,
                                 {message, sizeof(message)},
                                 &private_message) == STILL_OK,
          "seal after a membership change");
  still_mls_private_content_t opened{};
  require(still_mls_private_open(&applied, &applied.application,
                                 wire_buffer(private_message),
                                 &opened) != STILL_OK,
          "removed member cannot open the next epoch");
  require(still_mls_private_open(&doris, &doris.application,
                                 wire_buffer(private_message),
                                 &opened) == STILL_OK &&
              opened.size == sizeof(message) &&
              !std::memcmp(opened.data, message, sizeof(message)),
          "replacement member can open the next epoch");

  const auto fresh_bob = member_key(2, now);
  const auto readmission = add_proposal(fresh_bob, 0);
  require(still_mls_group_commit(&owner, &readmission, 1, 0, now, &commit) ==
                  STILL_OK &&
              still_mls_group_join(&conversation, &inviter, &fresh_bob,
                                   wire_buffer(commit.welcome),
                                   &bob) == STILL_OK,
          "readmit a removed member with a fresh KeyPackage");
  auto reference_rejoined =
      reference_next->handle(ref_message(wire_buffer(commit.commit)));
  require(reference_rejoined.has_value(),
          "MLSpp applies the readmission commit");
  check_group(bob, *reference_rejoined);
  require(still_mls_private_open(&bob, &bob.application,
                                 wire_buffer(private_message),
                                 &opened) != STILL_OK,
          "readmitted member cannot open messages from before readmission");

  owner = commit.next;
  check_private_messages(owner, bob, *reference_rejoined);
}

void check_max_group() {
  const auto                    now = static_cast<uint64_t>(std::time(nullptr));
  const still_conversation_id_t conversation{{4, 5, 6}};
  const still_auth_id_t         inviter{{1}};
  const auto                    owner_key = member_key(1, now);
  still_mls_group_t             owner{}, received{};
  require(still_mls_group_create(&conversation, &owner_key, &owner) == STILL_OK,
          "create max group");

  still_mls_join_key_t                                      last{};
  std::array<still_mls_proposal_t, STILL_MLS_PROPOSALS_MAX> proposals{};
  for (size_t i = 0; i < proposals.size(); i++) {
    last = member_key(i + 2, now);
    proposals[i] = add_proposal(last, 0);
  }

  still_mls_commit_t commit{};
  require(still_mls_group_commit(&owner, proposals.data(), proposals.size(), 0,
                                 now, &commit) == STILL_OK,
          "largest group fits command payload");
  require(still_mls_group_join(&conversation, &inviter, &last,
                               wire_buffer(commit.welcome),
                               &received) == STILL_OK &&
              received.tree.leaf_count == ST_MLS_TREE_LEAVES &&
              !std::memcmp(received.init_secret, commit.next.init_secret,
                           STILL_MLS_KEY_SIZE),
          "last member synchronized in a full group");
}

void check_keypackage_extensions(mls::CipherSuite suite) {
  const auto              now = static_cast<uint64_t>(std::time(nullptr));
  const auto              native_key = member_key(3, now);
  const still_auth_id_t   auth{{3}};
  const still_device_id_t device{{3, 1}};
  const auto              package = std::get<mls::KeyPackage>(
      ref_message({native_key.package, sizeof(native_key.package)}).message);
  const auto signing = mls::SignaturePrivateKey::parse(
      suite,
      std::vector<uint8_t>(native_key.signing,
                           native_key.signing + sizeof(native_key.signing)));
  const auto verify = [&](const mls::bytes_ns::bytes &wire) {
    return still_mls_keypackage_verify(wire.data(), wire.size(), &auth, &device,
                                       now);
  };
  const auto envelope = [](const mls::KeyPackage &kp) {
    return mls::tls::marshal(mls::MLSMessage{kp});
  };
  require(verify(envelope(package)) == STILL_OK,
          "unmodified KeyPackage is valid");

  std::array<mls::KeyPackage, 3> probes{package, package, package};
  probes[0].extensions.add(0x0a0a, mls::bytes_ns::bytes(210, 0xa5));
  probes[1].leaf_node.capabilities.extensions.push_back(0x0a0a);
  probes[1].leaf_node.extensions.add(0x0a0a, {0xa5});
  probes[2].leaf_node.capabilities.cipher_suites.push_back(
      static_cast<mls::CipherSuite::ID>(0x0a0a));
  for (auto &probe : probes) {
    probe.leaf_node.sign(suite, signing, std::nullopt);
    probe.sign(signing);
    require(probe.verify() && verify(envelope(probe)) == STILL_OK,
            "RFC 9420 @13.4 accepts a signed KeyPackage with an unknown value");
  }

  auto combined = probes[1];
  combined.extensions = probes[0].extensions;
  combined.leaf_node.capabilities.cipher_suites =
      probes[2].leaf_node.capabilities.cipher_suites;
  combined.leaf_node.sign(suite, signing, std::nullopt);
  combined.sign(signing);
  const auto extended = envelope(combined);

  auto malformed = combined;
  malformed.extensions.extensions[0].data.at(0) ^= 1;
  require(verify(envelope(malformed)) == STILL_ERR_UNAUTHORIZED,
          "the KeyPackage signature binds the ignored outer extension bytes");
  malformed = combined;
  malformed.leaf_node.extensions.extensions[0].data.at(0) ^= 1;
  malformed.sign(signing);
  require(verify(envelope(malformed)) == STILL_ERR_UNAUTHORIZED,
          "the LeafNode signature binds the ignored leaf extension bytes");

  malformed = combined;
  malformed.extensions.extensions.push_back(malformed.extensions.extensions[0]);
  malformed.sign(signing);
  require(verify(envelope(malformed)) == STILL_ERR_BAD_ENVELOPE,
          "RFC 9420 @13.4 rejects duplicate unknown KeyPackage extensions");
  malformed = combined;
  malformed.leaf_node.extensions.extensions.push_back(
      malformed.leaf_node.extensions.extensions[0]);
  malformed.leaf_node.sign(suite, signing, std::nullopt);
  malformed.sign(signing);
  require(verify(envelope(malformed)) == STILL_ERR_BAD_ENVELOPE,
          "RFC 9420 @13.4 rejects duplicate unknown LeafNode extensions");
  malformed = combined;
  malformed.leaf_node.capabilities.extensions.clear();
  malformed.leaf_node.sign(suite, signing, std::nullopt);
  malformed.sign(signing);
  require(verify(envelope(malformed)) == STILL_ERR_BAD_ENVELOPE,
          "RFC 9420 @7.3 requires the leaf to advertise its non-default "
          "extensions");

  std::array<uint8_t, STILL_MLS_KEYPACKAGE_REF_SIZE> actual_ref{};
  const auto expected_ref = suite.ref(combined);
  require(still_mls_keypackage_reference(extended.data(), extended.size(),
                                         actual_ref.data()) == STILL_OK &&
              !std::memcmp(actual_ref.data(), expected_ref.data(),
                           actual_ref.size()),
          "the full extended KeyPackage contributes to the MLSpp reference");

  const auto                    creator = member_key(1, now);
  const auto                    peer = member_key(2, now);
  const still_conversation_id_t id{{41, 5}};
  const still_auth_id_t         inviter{{1}};
  still_mls_group_t             owner{}, recipient{}, next{};
  still_mls_commit_t            commit{};
  const auto                    first_add = add_proposal(peer, 0);
  require(still_mls_group_create(&id, &creator, &owner) == STILL_OK &&
              still_mls_group_commit(&owner, &first_add, 1, 0, now, &commit) ==
                  STILL_OK &&
              still_mls_group_join(&id, &inviter, &peer,
                                   wire_buffer(commit.welcome),
                                   &recipient) == STILL_OK,
          "set up a native two-member group before the extended Add");
  owner = commit.next;

  const auto add_wire = mls::tls::marshal(mls::Proposal{mls::Add{combined}});
  still_mls_proposal_t add{};
  size_t               offset = 0;
  require(still_mls_proposal_decode(add_wire.data(), add_wire.size(), &offset,
                                    0, &add) == STILL_OK &&
              offset == add_wire.size() &&
              add.package_size == extended.size() &&
              !std::memcmp(add.body.package, extended.data(), extended.size()),
          "an inline Add retains the complete signed MLSpp KeyPackage");
  require(still_mls_group_commit(&owner, &add, 1, 0, now, &commit) == STILL_OK,
          "build a Commit and Welcome with the extended Add");
  const still_mls_message_wrapper_t wrapper{
      id, commit.commit.data,
      static_cast<still_body_size_t>(commit.commit.size)};
  still_mls_delivery_t delivery{};
  require(still_mls_delivery_decode(&wrapper, STILL_COMMAND_MLS_COMMIT,
                                    &delivery) == STILL_OK &&
              delivery.count == 1 &&
              delivery.changes[0].kind == STILL_MLS_ADD &&
              !std::memcmp(delivery.changes[0].ref, expected_ref.data(),
                           expected_ref.size()),
          "the Delivery Service codec resolves the extended Add reference");
  require(still_mls_group_apply_commit(&recipient, wire_buffer(commit.commit),
                                       nullptr, 0, nullptr, now,
                                       &next) == STILL_OK,
          "an existing client applies the extended Add Commit");
  auto joined = reference_join(suite, native_key, commit.welcome, &combined);
  check_group(commit.next, joined);
  check_group(next, joined);
}

void check_group_info_extensions(mls::CipherSuite suite) {
  const auto                    now = static_cast<uint64_t>(std::time(nullptr));
  const auto                    creator = member_key(1, now);
  const auto                    joiner = member_key(2, now);
  const still_conversation_id_t id{{42, 5}};
  const still_auth_id_t         inviter{{1}};
  const auto                    add = add_proposal(joiner, 0);
  still_mls_group_t             owner{};
  still_mls_commit_t            commit{};
  require(still_mls_group_create(&id, &creator, &owner) == STILL_OK &&
              still_mls_group_commit(&owner, &add, 1, 0, now, &commit) ==
                  STILL_OK,
          "create the base Welcome for the GroupInfo tests");
  const auto welcome =
      std::get<mls::Welcome>(ref_message(wire_buffer(commit.welcome)).message);
  const auto package = std::get<mls::KeyPackage>(
      ref_message({joiner.package, sizeof(joiner.package)}).message);
  const auto init = mls::HPKEPrivateKey::parse(
      suite,
      std::vector<uint8_t>(joiner.init, joiner.init + sizeof(joiner.init)));
  const auto signing = mls::SignaturePrivateKey::parse(
      suite, std::vector<uint8_t>(creator.signing,
                                  creator.signing + sizeof(creator.signing)));
  const auto secrets = welcome.decrypt_secrets(0, init);
  const auto original = welcome.decrypt(secrets.joiner_secret, {});
  const auto validate = [&](const mls::GroupInfo &info,
                            still_status_code_t   expected,
                            const char           *description) {
    mls::Welcome changed(suite, secrets.joiner_secret, {}, info);
    changed.encrypt(package, secrets.path_secret
                                 ? std::optional{secrets.path_secret->secret}
                                 : std::nullopt);
    const auto        wire = mls::tls::marshal(mls::MLSMessage{changed});
    still_mls_group_t out{};
    out.epoch = UINT64_MAX;
    require(still_mls_group_join(&id, &inviter, &joiner,
                                 {wire.data(), wire.size()},
                                 &out) == expected &&
                out.epoch ==
                    (expected == STILL_OK ? commit.next.epoch : UINT64_MAX),
            description);
  };

  auto info = original;
  info.extensions.add(0x0a0a, {0xa5});
  info.sign(original.signer, signing);
  validate(info, STILL_OK,
           "RFC 9420 @13.4 ignores an unknown GroupInfo extension");

  info.extensions.extensions.push_back({0x0a0a, {0xef}});
  info.sign(original.signer, signing);
  validate(info, STILL_ERR_INVALID,
           "RFC 9420 @13.4 rejects duplicate unknown GroupInfo extensions");

  info = original;
  info.group_context.extensions.add(0xfa01, {0xa5});
  info.sign(original.signer, signing);
  validate(
      info, STILL_ERR_INVALID,
      "RFC 9420 @13.4 rejects an unknown GroupContext extension in a Welcome");

  info = original;
  info.signature.at(0) ^= 1;
  validate(info, STILL_ERR_NOT_EQUAL,
           "RFC 9420 @12.4.3.1 verifies the GroupInfo signature after opening "
           "the Welcome");

  info = original;
  info.group_context.tree_hash.at(0) ^= 1;
  info.sign(original.signer, signing);
  validate(info, STILL_ERR_CRYPTO,
           "RFC 9420 @12.4.3.1 checks the signed GroupInfo ratchet tree hash");

  info = original;
  info.confirmation_tag.at(0) ^= 1;
  info.sign(original.signer, signing);
  validate(info, STILL_ERR_CRYPTO,
           "RFC 9420 @12.4.3.1 checks the signed GroupInfo confirmation tag");
}

void check_persisted_join_key(mls::CipherSuite suite,
                              const char      *identity_path) {
  const std::string store_path = std::string(identity_path) + ".persist";
  std::array<uint8_t, STILL_ED25519_PRIVATE_KEY_SIZE> identity_private{};
  std::fill(identity_private.begin(), identity_private.end(), 0x5a);
  const still_auth_id_t   auth{{1, 2, 3}};
  const still_device_id_t device{{4, 5, 6}};
  const auto              now = static_cast<uint64_t>(std::time(nullptr));
  still_mls_join_key_t    key{};
  require(still_mls_join_key_generate(&auth, &device, now - 60,
                                      now + 7 * 24 * 60 * 60, &key) == STILL_OK,
          "generate persisted KeyPackage");
  std::array<uint8_t, STILL_MLS_KEYPACKAGE_REF_SIZE> ref{};
  require(still_mls_keypackage_reference(key.package, sizeof(key.package),
                                         ref.data()) == STILL_OK,
          "persisted KeyPackage reference");
  const auto package = std::get<mls::KeyPackage>(
      ref_message({key.package, sizeof(key.package)}).message);
  const auto expected = suite.ref(package);
  require(!std::memcmp(ref.data(), expected.data(), ref.size()),
          "RFC 9420 @5.2 KeyPackageRef matches MLSpp");

  still_mls_sessions_t *sessions = nullptr;
  require(still_mls_sessions_create(&sessions) == STILL_OK &&
              still_mls_sessions_storage(sessions, store_path.c_str(),
                                          identity_private.data()) ==
                  STILL_OK &&
              still_mls_sessions_keypackage_add(sessions, &key) == STILL_OK,
          "store encrypted KeyPackage state");
  still_mls_sessions_destroy(sessions);

  sessions = nullptr;
  still_mls_join_key_t restored{};
  require(
      still_mls_sessions_create(&sessions) == STILL_OK &&
          still_mls_sessions_storage(sessions, store_path.c_str(),
                                      identity_private.data()) == STILL_OK &&
          still_mls_sessions_keypackage_get(sessions, ref.data(), &restored) ==
              STILL_OK &&
          !std::memcmp(&key, &restored, sizeof(key)),
      "restore encrypted KeyPackage state after restart");
  const auto backup = store_path + ".backup";
  require(rename(store_path.c_str(), backup.c_str()) == 0 &&
              mkdir(store_path.c_str(), 0700) == 0,
          "block the next atomic state replacement");
  require(still_mls_sessions_keypackage_discard(sessions, ref.data()) ==
                  STILL_ERR_IO &&
              still_mls_sessions_keypackage_get(sessions, ref.data(),
                                                 &restored) == STILL_OK &&
              !std::memcmp(&key, &restored, sizeof(key)),
          "a failed save rolls back pending KeyPackage consumption");
  require(rmdir(store_path.c_str()) == 0 &&
              rename(backup.c_str(), store_path.c_str()) == 0,
          "unblock atomic state replacement");

  require(still_mls_sessions_keypackage_discard(sessions, ref.data()) ==
              STILL_OK,
          "discard consumed KeyPackage");
  still_mls_sessions_destroy(sessions);

  sessions = nullptr;
  require(
      still_mls_sessions_create(&sessions) == STILL_OK &&
          still_mls_sessions_storage(sessions, store_path.c_str(),
                                      identity_private.data()) == STILL_OK &&
          still_mls_sessions_keypackage_get(sessions, ref.data(), &restored) ==
              STILL_ERR_NOT_FOUND,
      "persist KeyPackage consumption");
  still_mls_sessions_destroy(sessions);
  OPENSSL_cleanse(&key, sizeof(key));
  OPENSSL_cleanse(&restored, sizeof(restored));
}

} // namespace

int main(int argc, char **argv) {
  require(argc == 2, "expected a temporary path for the test identity");
  require(still_client_init_global(0) == STILL_OK, "initialize native client");
  nob_minimal_log_level = NOB_NO_LOGS;
  const mls::CipherSuite suite(
      mls::CipherSuite::ID::X25519_AES128GCM_SHA256_Ed25519);
  check_math();
  check_validation(suite);
  check_operations(suite);
  check_update_paths(suite);
  check_membership_change_path(suite);
  check_committed_proposals(suite, argv[1]);
  check_crypto_basics(suite);
  check_epoch_keys(suite);
  check_public_messages(suite);
  check_secret_tree(suite);
  check_group_transitions(suite);
  check_max_group();
  check_keypackage_extensions(suite);
  check_group_info_extensions(suite);
  check_persisted_join_key(suite, argv[1]);
  std::cout << "Encrypted Welcomes and mixed Commit group transitions verified "
               "in both directions\n";
  std::cout << "MLSpp tree math, validation, operations, epoch keys, and "
               "transcript vectors passed\n";

  return EXIT_SUCCESS;
}
