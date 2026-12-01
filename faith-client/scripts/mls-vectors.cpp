#include <mls/state.h>
#include <mls_vectors/mls_vectors.h>

#define NOB_STRIP_PREFIX
#include <third_party/nob.h>

extern "C" {
#include "../src/mls_group.h"
#include "../src/mls_session.h"
#include <faith-proto/codec/mls.h>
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

faith_mls_tree_t decode_tree(const mls::TreeKEMPublicKey &source) {
  const auto       encoded = mls::tls::marshal(source);
  faith_mls_tree_t tree{};
  require(faith_mls_tree_decode(encoded.data(), encoded.size(), &tree) ==
              FAITH_OK,
          "ratchet tree decode");
  require(tree.leaf_count == source.size.val, "ratchet tree width");
  return tree;
}

void check_encoding(const faith_mls_tree_t      &tree,
                    const mls::TreeKEMPublicKey &expected) {
  const auto wire = mls::tls::marshal(expected);
  std::array<uint8_t, FH_MLS_TREE_MAX_WIRE_SIZE> encoded{};
  size_t                                         size = 0;
  require(faith_mls_tree_encode(&tree, encoded.data(), encoded.size(), &size) ==
              FAITH_OK,
          "ratchet tree encode");
  require(size == wire.size() &&
              !std::memcmp(encoded.data(), wire.data(), size),
          "ratchet tree encoding differs from MLSpp");
}

void check_hash(const faith_mls_tree_t &tree, uint32_t node,
                const mls::bytes_ns::bytes &expected) {
  std::array<uint8_t, FAITH_MLS_KEY_SIZE> hash{};
  require(faith_mls_tree_hash(&tree, node, hash.data()) == FAITH_OK,
          "tree hash");
  require(expected.size() == hash.size() &&
              !std::memcmp(hash.data(), expected.data(), hash.size()),
          "tree hash differs from MLSpp");
}

void check_math() {
  for (uint32_t width = 1; width <= FH_MLS_TREE_LEAVES; width *= 2) {
    const auto       test = mls_vectors::TreeMathTestVector(width);
    faith_mls_tree_t tree{};
    tree.leaf_count = width;
    require(faith_mls_tree_root(&tree) == test.root.val, "tree root");

    for (uint32_t node = 0; node < test.n_nodes.val; node++) {
      if (test.parent[node]) {
        require(faith_mls_tree_parent(node) == test.parent[node]->val,
                "tree parent");
        require(faith_mls_tree_contains(test.parent[node]->val, node),
                "parent subtree");
      }
      if (test.sibling[node])
        require(!faith_mls_tree_contains(test.sibling[node]->val, node),
                "sibling subtree");
    }
  }
}

void check_validation(mls::CipherSuite suite) {
  for (auto scenario : mls_vectors::all_tree_structures) {
    const auto test = mls_vectors::TreeHashTestVector(suite, scenario);
    if (test.tree.size.val > FH_MLS_TREE_LEAVES) {
      const auto       encoded = mls::tls::marshal(test.tree);
      faith_mls_tree_t tree{};
      require(faith_mls_tree_decode(encoded.data(), encoded.size(), &tree) ==
                  FAITH_ERR_OVERFLOW,
              "ratchet trees beyond Faith's member limit must be rejected");
      continue;
    }

    const auto tree = decode_tree(test.tree);
    check_encoding(tree, test.tree);
    require(faith_mls_tree_validate(&tree) == FAITH_OK,
            "parent hash validation");

    for (uint32_t i = 0; i < tree.leaf_count; i++) {
      if (tree.leaves[i].size) {
        const faith_mls_span_t group_id{test.group_id.data(),
                                        test.group_id.size()};
        require(faith_mls_leaf_verify(&tree.leaves[i], group_id, i) == FAITH_OK,
                "leaf signature");
      }
    }

    for (size_t i = 0; i < test.tree_hashes.size(); i++) {
      check_hash(tree, i, test.tree_hashes[i]);
      faith_mls_resolution_t resolution{};
      require(faith_mls_tree_resolve(&tree, i, &resolution) == FAITH_OK &&
                  resolution.count == test.resolutions[i].size(),
              "resolution size");

      for (size_t j = 0; j < resolution.count; j++)
        require(resolution.nodes[j] == test.resolutions[i][j].val,
                "resolution order");
    }
  }
}

faith_mls_leaf_t decode_leaf(const mls::LeafNode &source) {
  const auto       encoded = mls::tls::marshal(source);
  faith_mls_leaf_t leaf{};
  size_t           size = 0;
  require(faith_mls_leaf_decode(encoded.data(), encoded.size(), &size, &leaf) ==
                  FAITH_OK &&
              size == encoded.size(),
          "leaf decode");
  return leaf;
}

void check_operations(mls::CipherSuite suite) {
  for (auto scenario : mls_vectors::TreeOperationsTestVector::all_scenarios) {
    const auto test = mls_vectors::TreeOperationsTestVector(suite, scenario);
    auto       tree = decode_tree(test.tree_before);
    check_hash(tree, faith_mls_tree_root(&tree), test.tree_hash_before);

    if (std::holds_alternative<mls::Add>(test.proposal.content)) {
      const auto leaf = decode_leaf(
          std::get<mls::Add>(test.proposal.content).key_package.leaf_node);
      uint32_t index = 0;
      require(faith_mls_tree_add(&tree, &leaf, &index) == FAITH_OK, "add leaf");
    } else if (std::holds_alternative<mls::Update>(test.proposal.content)) {
      const auto leaf =
          decode_leaf(std::get<mls::Update>(test.proposal.content).leaf_node);
      require(faith_mls_tree_replace(&tree, test.proposal_sender.val, &leaf) ==
                  FAITH_OK,
              "replace leaf");
    } else {
      const auto leaf = std::get<mls::Remove>(test.proposal.content).removed;
      require(faith_mls_tree_remove(&tree, leaf.val) == FAITH_OK,
              "remove leaf");
    }

    check_encoding(tree, test.tree_after);
    check_hash(tree, faith_mls_tree_root(&tree), test.tree_hash_after);
  }
}

faith_mls_private_tree_t
private_tree(const faith_mls_tree_t                                &tree,
             const mls_vectors::TreeKEMTestVector::LeafPrivateInfo &info) {
  faith_mls_private_tree_t local{};
  require(faith_mls_private_init(&tree, info.index.val,
                                 info.encryption_priv.data.data(),
                                 &local) == FAITH_OK,
          "private leaf key");

  for (const auto &entry : info.path_secrets) {
    std::array<uint8_t, FAITH_MLS_KEY_SIZE> node_secret{}, public_key{};
    require(faith_mls_derive(entry.path_secret.data(), "node", {},
                             node_secret.data(),
                             node_secret.size()) == FAITH_OK &&
                faith_mls_hpke_derive(node_secret.data(),
                                      local.keys[entry.node.val],
                                      public_key.data()) == FAITH_OK &&
                !std::memcmp(public_key.data(),
                             faith_mls_tree_key(&tree, entry.node.val),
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
    const faith_mls_span_t group_id{test.group_id.data(), test.group_id.size()};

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
      const faith_mls_span_t  context{context_bytes.data(),
                                     context_bytes.size()};
      faith_mls_update_path_t wire_path{};
      size_t                  pos = 0;
      require(faith_mls_path_decode(path_bytes.data(), path_bytes.size(), &pos,
                                    &wire_path) == FAITH_OK &&
                  pos == path_bytes.size(),
              "update path decode");

      faith_mls_tree_t received{};
      require(faith_mls_path_merge(&tree, sender, 0, group_id, &wire_path,
                                   &received) == FAITH_OK,
              "update path merge");
      require(faith_mls_tree_validate(&received) == FAITH_OK,
              "parent hashes after update");
      check_hash(received, faith_mls_tree_root(&received),
                 expected.tree_hash_after);

      const auto sender_info = std::find_if(
          test.leaves_private.begin(), test.leaves_private.end(),
          [sender](const auto &leaf) { return leaf.index.val == sender; });
      require(sender_info != test.leaves_private.end(), "sender private state");
      const auto label =
          "update_path" +
          mls::bytes_ns::to_hex(mls::tls::marshal(expected.sender));
      const auto               seed = test.prg.secret(label);
      faith_mls_tree_t         generated{};
      faith_mls_private_tree_t sender_private{};
      faith_mls_path_secrets_t secrets{};
      require(faith_mls_path_stage(&tree, sender, group_id,
                                   sender_info->signature_priv.data.data(),
                                   seed.data(), &generated, &sender_private,
                                   &secrets) == FAITH_OK,
              "generate signed update path");
      require(!std::memcmp(secrets.commit, expected.commit_secret.data(),
                           sizeof(secrets.commit)),
              "generated commit secret differs from MLSpp");
      check_hash(generated, faith_mls_tree_root(&generated),
                 expected.tree_hash_after);
      std::array<uint8_t, FAITH_COMMAND_PAYLOAD_SIZE_MAX> generated_wire{};
      size_t                                              size = 0;
      require(faith_mls_path_encode(&tree, &generated, sender, 0, context,
                                    &secrets, generated_wire.data(),
                                    generated_wire.size(), &size) == FAITH_OK,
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
        faith_mls_private_tree_t joined{};
        std::array<uint8_t, FAITH_MLS_KEY_SIZE> commit{};
        require(faith_mls_path_open(&tree, &received, sender, 0, context,
                                    &wire_path, &local, &joined,
                                    commit.data()) == FAITH_OK &&
                    !std::memcmp(commit.data(), expected.commit_secret.data(),
                                 commit.size()),
                "recipient could not derive the MLSpp commit secret");

        const uint8_t *shared =
            faith_mls_path_share(&tree, sender, info.index.val, &secrets);
        require(shared && expected.path_secrets[info.index.val] &&
                    !std::memcmp(shared,
                                 expected.path_secrets[info.index.val]->data(),
                                 commit.size()),
                "sender and recipient path secret differs from MLSpp");
        require(faith_mls_private_init(&generated, info.index.val,
                                       info.encryption_priv.data.data(),
                                       &local) == FAITH_OK &&
                    faith_mls_private_join_path(&generated, sender, shared,
                                                &local) == FAITH_OK,
                "joiner could not install shared path");
        for (uint32_t node = 0; node < FH_MLS_TREE_NODES; node++) {
          if (local.known & (uint64_t{1} << node)) {
            require((joined.known & (uint64_t{1} << node)) &&
                        !std::memcmp(joined.keys[node], local.keys[node],
                                     FAITH_MLS_KEY_SIZE),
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
  require(faith_mls_tree_remove(&proposed, removed) == FAITH_OK,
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
  require(faith_mls_tree_add(&proposed, &join_leaf, &added) == FAITH_OK &&
              added == removed,
          "reuse vacant leaf for new member");
  const auto added_mask = uint32_t{1} << added;

  const auto group_id =
      faith_mls_span_t{test.group_id.data(), test.group_id.size()};
  const auto               seed = test.prg.secret("new_update");
  const auto              &signer = test.leaves_private[0];
  faith_mls_tree_t         next{};
  faith_mls_private_tree_t committer{};
  faith_mls_path_secrets_t secrets{};
  require(faith_mls_path_stage(&proposed, 0, group_id,
                               signer.signature_priv.data.data(), seed.data(),
                               &next, &committer, &secrets) == FAITH_OK,
          "stage path for Add and Remove");
  auto hash = mls::bytes_ns::bytes(FAITH_MLS_KEY_SIZE, 0);
  require(faith_mls_tree_hash(&next, faith_mls_tree_root(&next), hash.data()) ==
              FAITH_OK,
          "new root");
  const auto context_wire =
      mls::tls::marshal(mls::GroupContext{suite,
                                          test.group_id,
                                          test.epoch,
                                          hash,
                                          test.confirmed_transcript_hash,
                                          {}});
  const auto context =
      faith_mls_span_t{context_wire.data(), context_wire.size()};

  std::array<uint8_t, FAITH_COMMAND_PAYLOAD_SIZE_MAX> wire{};
  size_t                                              size = 0, pos = 0;
  require(faith_mls_path_encode(&proposed, &next, 0, added_mask, context,
                                &secrets, wire.data(), wire.size(),
                                &size) == FAITH_OK,
          "encode mixed path");
  faith_mls_update_path_t path{};
  require(faith_mls_path_decode(wire.data(), size, &pos, &path) == FAITH_OK &&
              pos == size,
          "decode mixed path");
  faith_mls_tree_t receiver{};
  require(faith_mls_path_merge(&proposed, 0, added_mask, group_id, &path,
                               &receiver) == FAITH_OK,
          "merge mixed path");

  for (const auto &info : test.leaves_private) {
    if (info.index.val == 0)
      continue;

    auto local = private_tree(original, info);
    faith_mls_private_prune(&original, &proposed, &local);
    faith_mls_private_tree_t                synced{};
    std::array<uint8_t, FAITH_MLS_KEY_SIZE> commit{};
    const auto                              rc =
        faith_mls_path_open(&proposed, &receiver, 0, added_mask, context, &path,
                            &local, &synced, commit.data());
    if (info.index.val == removed) {
      require(rc == FAITH_ERR_UNAUTHORIZED,
              "removed member could open the path");
    } else {
      require(rc == FAITH_OK &&
                  !std::memcmp(commit.data(), secrets.commit, commit.size()),
              "existing member did not reach the new epoch");
    }
  }

  faith_mls_private_tree_t joined{};
  require(faith_mls_private_init(&receiver, added, join_key.data.data(),
                                 &joined) == FAITH_OK,
          "joiner leaf key");
  auto shared = faith_mls_path_share(&proposed, 0, added, &secrets);
  require(shared && faith_mls_private_join_path(&receiver, 0, shared,
                                                &joined) == FAITH_OK,
          "joiner did not install the path secret from its Welcome");

  const auto local = private_tree(original, test.leaves_private[1]);
  auto       ciphertext = path.nodes[0].ciphertexts;
  require(ciphertext.size, "recipient missing from copath");
  const size_t last = ciphertext.data - wire.data() + ciphertext.size - 1;
  wire[last] ^= 1;
  std::array<uint8_t, FAITH_MLS_KEY_SIZE> unused{};
  faith_mls_private_tree_t                unchanged{};
  require(faith_mls_path_open(&proposed, &receiver, 0, added_mask, context,
                              &path, &local, &unchanged,
                              unused.data()) == FAITH_ERR_CRYPTO &&
              !unchanged.known,
          "tampered ciphertext advanced private tree");
}

void check_committed_proposals(mls::CipherSuite suite,
                               const char      *identity_path) {
  const auto test = mls_vectors::TreeKEMTestVector(
      suite, mls_vectors::TreeStructure::full_tree_4);
  const auto original = decode_tree(test.ratchet_tree);
  const auto group_id =
      faith_mls_span_t{test.group_id.data(), test.group_id.size()};
  const auto &proposer = test.leaves_private[3];
  const auto  new_key = test.prg.hpke_key("proposed_leaf");

  std::array<faith_mls_proposal_t, 3> changes{};
  changes[0].type = FH_MLS_PROPOSAL_ADD;
  changes[1].type = FH_MLS_PROPOSAL_REMOVE;
  changes[1].body.remove = 1;
  changes[2].type = FH_MLS_PROPOSAL_UPDATE;
  changes[2].sender = proposer.index.val;
  require(faith_mls_leaf_update(&original, proposer.index.val, group_id,
                                proposer.signature_priv.data.data(),
                                new_key.data.data(),
                                &changes[2].body.update) == FAITH_OK,
          "sign Update proposal leaf");

  const auto expected_update =
      test.ratchet_tree.leaf_node(proposer.index)
          ->for_update(suite, test.group_id, proposer.index, new_key.public_key,
                       {}, proposer.signature_priv);
  const auto expected_body =
      mls::tls::marshal(mls::Proposal{mls::Update{expected_update}});
  faith_mls_buffer_t encoded{};
  require(faith_mls_proposal_encode(&changes[2], &encoded) == FAITH_OK &&
              encoded.size == expected_body.size() &&
              !std::memcmp(encoded.data, expected_body.data(), encoded.size),
          "Update proposal differs from MLSpp");

  const auto            now = static_cast<uint64_t>(std::time(nullptr));
  faith_client_config_t config{};
  config.host = "127.0.0.1";
  config.identity_path = identity_path;
  config.port = 1;
  auto *client = faith_client_create(&config);
  require(client, "create test identity");
  std::array<uint8_t, FAITH_MLS_KEYPACKAGE_REF_SIZE> ref{};
  size_t                                             size = 0;
  require(faith_mls_keypackage_create(client, now - 1, now + 60, ref.data()) ==
                  FAITH_OK &&
              faith_mls_keypackage_export(
                  client, ref.data(), changes[0].body.package,
                  sizeof(changes[0].body.package), &size) == FAITH_OK &&
              size == FAITH_MLS_KEYPACKAGE_ENVELOPE_SIZE,
          "export Faith KeyPackage");
  changes[0].package_size = size;
  faith_client_destroy(client);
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

  std::array<faith_mls_proposal_t, 3> from_wire{};
  for (size_t i = 0; i < changes.size(); i++) {
    encoded.size = 0;
    size_t pos = 0;
    require(faith_mls_proposal_encode(&changes[i], &encoded) == FAITH_OK &&
                faith_mls_proposal_decode(encoded.data, encoded.size, &pos,
                                          changes[i].sender,
                                          &from_wire[i]) == FAITH_OK &&
                pos == encoded.size,
            "proposal wire round trip");
  }

  faith_mls_tree_t            tree{};
  faith_mls_proposal_result_t proposed{};
  require(faith_mls_apply_proposals(&original, group_id, 0, from_wire.data(),
                                    from_wire.size(), now, &tree,
                                    &proposed) == FAITH_OK &&
              proposed.added_leaf[0] == 1 && proposed.added == (1u << 1) &&
              proposed.removed == (1u << 1) &&
              proposed.updated == (1u << proposer.index.val),
          "apply proposals in RFC order");
  check_encoding(tree, expected);
  check_hash(tree, faith_mls_tree_root(&tree), expected.root_hash());

  from_wire[1].body.remove = proposer.index.val;
  require(faith_mls_apply_proposals(&original, group_id, 0, from_wire.data(),
                                    from_wire.size(), now, &tree,
                                    &proposed) == FAITH_ERR_INVALID,
          "committed Update and Remove targeting the same leaf");
}

void check_crypto_basics(mls::CipherSuite suite) {
  const mls_vectors::CryptoBasicsTestVector vector(suite);
  const auto                               &derive = vector.derive_secret;
  std::array<uint8_t, FAITH_MLS_KEY_SIZE>   secret{};
  require(faith_mls_derive(derive.secret.data(), derive.label.c_str(), {},
                           secret.data(), secret.size()) == FAITH_OK &&
              !std::memcmp(secret.data(), derive.out.data(), secret.size()),
          "RFC 9420 @5.1 DeriveSecret matches MLSpp");

  const auto            &sign = vector.sign_with_label;
  const faith_mls_span_t signed_content{sign.content.data(),
                                        sign.content.size()};
  std::array<uint8_t, FAITH_ED25519_SIGNATURE_SIZE> signature{};
  require(faith_mls_sign(sign.priv.data.data(), sign.label.c_str(),
                         signed_content, signature.data()) == FAITH_OK &&
              !std::memcmp(signature.data(), sign.signature.data(),
                           signature.size()) &&
              faith_mls_verify(sign.pub.data.data(), sign.label.c_str(),
                               signed_content,
                               sign.signature.data()) == FAITH_OK,
          "RFC 9420 @5.1.2 SignWithLabel and VerifyWithLabel match MLSpp");
  require(faith_mls_verify(sign.pub.data.data(), "other label", signed_content,
                           sign.signature.data()) == FAITH_ERR_NOT_EQUAL,
          "SignWithLabel binds the signature to the label");

  const auto            &enc = vector.encrypt_with_label;
  const faith_mls_span_t context{enc.context.data(), enc.context.size()};
  const faith_mls_span_t plaintext{enc.plaintext.data(), enc.plaintext.size()};
  const faith_mls_span_t ciphertext{enc.ciphertext.data(),
                                    enc.ciphertext.size()};
  std::vector<uint8_t>   opened(plaintext.size);
  require(faith_mls_hpke_open(enc.priv.data.data(), enc.kem_output.data(),
                              enc.label.c_str(), context, ciphertext,
                              opened.data(), opened.size()) == FAITH_OK &&
              !std::memcmp(opened.data(), plaintext.data, plaintext.size),
          "RFC 9420 @5.1.3 opens the MLSpp EncryptWithLabel vector");
  require(faith_mls_hpke_open(enc.priv.data.data(), enc.kem_output.data(),
                              "other label", context, ciphertext, opened.data(),
                              opened.size()) != FAITH_OK,
          "EncryptWithLabel binds HPKE to its label");

  std::vector<uint8_t> kem(FAITH_MLS_KEY_SIZE);
  std::vector<uint8_t> sealed(ciphertext.size);
  require(faith_mls_hpke_seal(enc.pub.data.data(), enc.label.c_str(), context,
                              plaintext, kem.data(), sealed.data(),
                              sealed.size()) == FAITH_OK &&
              enc.priv.decrypt(suite, enc.label, enc.context, {kem, sealed}) ==
                  enc.plaintext,
          "MLSpp opens Faith EncryptWithLabel");
}

void check_epoch_keys(mls::CipherSuite suite) {
  const auto test = mls_vectors::KeyScheduleTestVector(suite, 8);
  auto       init = test.initial_init_secret;
  uint64_t   epoch_index = 0;

  for (const auto &expected : test.epochs) {
    const faith_mls_span_t context{expected.group_context.data(),
                                   expected.group_context.size()};
    if (epoch_index) {
      faith_mls_context_t decoded{};
      size_t              pos = 0;
      require(faith_mls_context_decode(context.data, context.size, &pos,
                                       &decoded) == FAITH_OK &&
                  pos == context.size && decoded.epoch == epoch_index,
              "decode GroupContext");
      faith_mls_buffer_t encoded{};
      require(faith_mls_context_encode(&decoded, &encoded) == FAITH_OK &&
                  encoded.size == context.size &&
                  !std::memcmp(encoded.data, context.data, context.size),
              "GroupContext encoding differs from MLSpp");
    }

    std::array<uint8_t, FAITH_MLS_KEY_SIZE> joiner{}, epoch{}, welcome{}, key{};
    require(faith_mls_joiner_secret(init.data(), expected.commit_secret.data(),
                                    context, joiner.data()) == FAITH_OK &&
                !std::memcmp(joiner.data(), expected.joiner_secret.data(),
                             joiner.size()),
            "joiner secret differs from MLSpp");
    require(faith_mls_epoch_secrets(joiner.data(), expected.psk_secret.data(),
                                    context, epoch.data(),
                                    welcome.data()) == FAITH_OK &&
                !std::memcmp(welcome.data(), expected.welcome_secret.data(),
                             welcome.size()),
            "welcome secret differs from MLSpp");
    require(faith_mls_derive(epoch.data(), "confirm", {}, key.data(),
                             key.size()) == FAITH_OK &&
                !std::memcmp(key.data(), expected.confirmation_key.data(),
                             key.size()),
            "confirmation key differs from MLSpp");
    require(faith_mls_derive(epoch.data(), "membership", {}, key.data(),
                             key.size()) == FAITH_OK &&
                !std::memcmp(key.data(), expected.membership_key.data(),
                             key.size()),
            "membership key differs from MLSpp");
    require(
        faith_mls_derive(epoch.data(), "init", {}, key.data(), key.size()) ==
                FAITH_OK &&
            !std::memcmp(key.data(), expected.init_secret.data(), key.size()),
        "init key differs from MLSpp");
    faith_mls_tree_t tree{};
    tree.leaf_count = 1;
    faith_mls_application_state_t app{};
    require(faith_mls_secret_tree_init(&app, &tree, epoch.data()) == FAITH_OK &&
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
  const faith_mls_span_t context{context_wire.data(), context_wire.size()};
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

    faith_mls_public_header_t header{
        {group_id.data(), group_id.size()},
        epoch_index,
        0,
        {},
        static_cast<uint8_t>(expected.content.content_type())};
    faith_mls_buffer_t frame{};
    require(faith_mls_public_header_encode(&header, &frame) == FAITH_OK,
            "public message header");
    const auto body =
        commit ? mls::tls::marshal(mls::Commit{}) : mls::tls::marshal(proposal);
    require(body.size() <= sizeof(frame.data) - frame.size,
            "test public message body size");
    std::memcpy(frame.data + frame.size, body.data(), body.size());
    frame.size += body.size();
    const size_t auth_offset = frame.size;

    std::array<uint8_t, FAITH_ED25519_SIGNATURE_SIZE> signature{};
    require(faith_mls_public_sign({frame.data, frame.size}, context,
                                  signing_key.data.data(),
                                  signature.data()) == FAITH_OK &&
                !std::memcmp(signature.data(), expected.auth.signature.data(),
                             signature.size()),
            "C signature differs from MLSpp");

    const uint8_t *tag = nullptr;
    if (commit) {
      tag = expected.auth.confirmation_tag->data();
      std::array<uint8_t, FAITH_MLS_KEY_SIZE> confirmed{}, interim{};
      const auto prior = test.interim_transcript_hash_before;
      require(faith_mls_confirmed_hash({prior.data(), prior.size()},
                                       {frame.data + 2, frame.size - 2},
                                       signature.data(),
                                       confirmed.data()) == FAITH_OK &&
                  !std::memcmp(confirmed.data(),
                               test.confirmed_transcript_hash_after.data(),
                               confirmed.size()),
              "confirmed transcript differs from MLSpp");
      require(faith_mls_interim_hash({confirmed.data(), confirmed.size()}, tag,
                                     interim.data()) == FAITH_OK &&
                  !std::memcmp(interim.data(),
                               test.interim_transcript_hash_after.data(),
                               interim.size()),
              "interim transcript differs from MLSpp");
    }

    require(faith_mls_public_auth_encode(&frame, context,
                                         previous.membership_key.data(),
                                         signature.data(), tag) == FAITH_OK &&
                frame.size == expected_wire.size() &&
                !std::memcmp(frame.data, expected_wire.data(), frame.size),
            "authenticated MLSMessage differs from MLSpp");

    faith_mls_public_header_t received_header{};
    size_t                    pos = 0;
    require(faith_mls_public_header_decode(expected_wire.data(),
                                           expected_wire.size(), &pos,
                                           &received_header) == FAITH_OK &&
                pos + body.size() == auth_offset &&
                received_header.epoch == epoch_index &&
                received_header.type == header.type,
            "decode MLSpp public message");
    faith_mls_public_auth_t received_auth{};
    require(faith_mls_public_auth_verify(
                expected_wire.data(), expected_wire.size(), auth_offset,
                received_header.type, context, previous.membership_key.data(),
                signing_key.public_key.data.data(), &received_auth) == FAITH_OK,
            "verify MLSpp public message");

    if (!commit) {
      const auto authenticated = mls::tls::marshal(expected);
      const auto expected_ref = suite.ref(expected);
      std::array<uint8_t, FAITH_MLS_KEYPACKAGE_REF_SIZE> actual{};
      require(
          faith_mls_proposal_ref({authenticated.data(), authenticated.size()},
                                 actual.data()) == FAITH_OK &&
              !std::memcmp(actual.data(), expected_ref.data(), actual.size()),
          "RFC 9420 @5.2 ProposalRef matches MLSpp");
    }

    frame.data[frame.size - 1] ^= 1;
    require(faith_mls_public_auth_verify(frame.data, frame.size, auth_offset,
                                         header.type, context,
                                         previous.membership_key.data(),
                                         signing_key.public_key.data.data(),
                                         &received_auth) == FAITH_ERR_CRYPTO,
            "reject bad membership tag");
  }
}

} // namespace

int main(int argc, char **argv) {
  require(argc == 2, "expected a temporary path for the test identity");
  require(faith_client_init_global(0) == FAITH_OK, "initialize native client");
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
  std::cout << "Encrypted Welcomes and mixed Commit group transitions verified "
               "in both directions\n";
  std::cout << "MLSpp tree math, validation, operations, epoch keys, and "
               "transcript vectors passed\n";

  return EXIT_SUCCESS;
}
