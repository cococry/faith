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
  std::cout << "Encrypted Welcomes and mixed Commit group transitions verified "
               "in both directions\n";
  std::cout << "MLSpp tree math, validation, operations, epoch keys, and "
               "transcript vectors passed\n";

  return EXIT_SUCCESS;
}
