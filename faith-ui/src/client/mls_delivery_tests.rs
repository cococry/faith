use super::*;
use faith_client::{Event, MlsMessageKind};
use std::os::unix::fs::DirBuilderExt;
use std::path::Path;
use std::time::{Duration, Instant};

type ObservedCiphertext = (MlsCiphertextDirection, Id, Vec<u8>);
static OBSERVED: Mutex<Vec<ObservedCiphertext>> = Mutex::new(Vec::new());

fn observe(direction: MlsCiphertextDirection, conversation: Id, data: &[u8]) {
    log_mls_ciphertext(direction, conversation, data);
    OBSERVED
        .lock()
        .unwrap()
        .push((direction, conversation, data.to_vec()));
}

struct Profile {
    client: Client,
    store: Arc<Store>,
    auth: Id,
}

fn profile(root: &Path, username: &str, claim: bool, mls: bool) -> Profile {
    std::fs::DirBuilder::new()
        .recursive(true)
        .mode(0o700)
        .create(root)
        .unwrap();
    let store = Arc::new(Store::open(root).unwrap());
    let client = Client::new_with_mls_observer(
        Config {
            host: "127.0.0.1".into(),
            port: std::env::var("FAITH_TEST_PORT").unwrap().parse().unwrap(),
            server_name: Some("localhost".into()),
            ca_file: Some(std::env::var_os("FAITH_TEST_CA").unwrap().into()),
            identity_path: root.join("identity.bin"),
            store: Some(store.clone()),
        },
        claim.then_some(username),
        mls,
        Some(observe),
    )
    .unwrap();
    client.set_disclosure_username(Some(username)).unwrap();
    let (auth, _) = client.identity().unwrap();
    store.remember_auth(auth).unwrap();
    client.start().unwrap();
    let profile = Profile {
        client,
        store,
        auth,
    };
    wait(&profile, |event| event.kind == EventKind::Authorized);
    profile
}

#[track_caller]
fn wait(profile: &Profile, mut condition: impl FnMut(&Event) -> bool) -> Event {
    let deadline = Instant::now() + Duration::from_secs(8);
    let mut seen = Vec::new();
    while Instant::now() < deadline {
        while let Some(event) = profile.client.next_event().unwrap() {
            if condition(&event) {
                return event;
            }

            seen.push((event.kind, event.message));
        }

        std::thread::sleep(Duration::from_millis(5));
    }

    panic!(
        "expected event did not arrive for {} ({seen:?})",
        profile.auth
    );
}

fn packet(conversation: Id, members: &[Id], kind: GroupKind, body: &str) -> GroupPacket {
    GroupPacket {
        kind,
        revision: 0,
        conversation,
        message: Id::random().unwrap(),
        members: members.to_vec(),
        text: body.as_bytes().to_vec(),
    }
}

fn send_chat(sender: &Profile, conversation: Id, members: &[Id], body: &str) {
    let mut packet = packet(conversation, members, GroupKind::Message, body);
    packet.revision = sender
        .store
        .conversation(conversation)
        .unwrap()
        .unwrap()
        .revision;
    sender.store.enqueue(&packet, members, None, None).unwrap();
    loop {
        match sender.client.deliver_group(&packet, members) {
            Ok(()) => break,
            Err(error) if error.is_delivery_pending() => {
                wait(sender, |event| {
                    event.kind == EventKind::ConversationWritable && event.ids[0] == conversation
                });
            }
            Err(error) => panic!("chat delivery failed: {error}"),
        }
    }

    let mut echoed = false;
    let mut accepted = false;
    wait(sender, |event| {
        echoed |= is_chat(event, conversation);
        if let Some(result) = event.group_result() {
            assert!(result, "{}", event.message);
            accepted = true;
        }

        echoed && accepted
    });
    assert!(sender.store.pending().unwrap().is_none());
}

fn is_chat(event: &Event, conversation: Id) -> bool {
    event.kind == EventKind::GroupReceived && event.ids[0] == conversation && event.value1 == 3
}

fn last_ciphertext(conversation: Id) -> Vec<u8> {
    OBSERVED
        .lock()
        .unwrap()
        .iter()
        .rev()
        .find(|(direction, id, _)| {
            *direction == MlsCiphertextDirection::Sent && *id == conversation
        })
        .unwrap()
        .2
        .clone()
}

fn history(profile: &Profile, conversation: Id) -> Vec<Message> {
    let chat = profile
        .store
        .chats(profile.auth)
        .unwrap()
        .into_iter()
        .find(|chat| chat.id == conversation)
        .unwrap();
    profile.store.history(&chat).unwrap()
}

fn expect_chat(profile: &Profile, sender: Id, conversation: Id, body: &str) {
    assert!(
        history(profile, conversation)
            .iter()
            .any(|message| message.sender == sender
                && message.body == body
                && message.sent_at_ms.is_some())
    );
}

fn deliver_chat(
    sender: &Profile,
    recipient: &Profile,
    conversation: Id,
    members: &[Id],
    body: &str,
) {
    send_chat(sender, conversation, members, body);
    wait(recipient, |event| is_chat(event, conversation));
    expect_chat(sender, sender.auth, conversation, body);
    expect_chat(recipient, sender.auth, conversation, body);
}

fn respond_to_invite(
    inviter: &Profile,
    invitee: &Profile,
    conversation: Id,
    accept: bool,
    disclose: bool,
) {
    let request = invitee
        .store
        .requests()
        .unwrap()
        .into_iter()
        .find(|request| request.conversation == conversation)
        .unwrap();
    assert_eq!(request.requester, inviter.auth);
    invitee
        .client
        .respond_conversation_with_request_flags(
            conversation,
            inviter.auth,
            accept,
            request.flags,
            disclose,
        )
        .unwrap();
    wait(invitee, |event| {
        event.kind == EventKind::CommandResult
            && event.value0 == RESPONSE_COMMAND
            && event.value1 == COMMAND_ACCEPTED
    });

    if accept {
        invitee
            .store
            .accept_request(conversation, inviter.auth, invitee.auth)
            .unwrap();
    } else {
        invitee.store.remove_request(conversation).unwrap();
    }

    let response = wait(inviter, |event| {
        event.kind == EventKind::ConversationResponse && event.ids[0] == conversation
    });
    assert_eq!(response.value1, u64::from(accept));
}

#[test]
#[ignore = "requires an isolated Faith server using FAITH_TEST_PORT and FAITH_TEST_CA"]
fn private_delivery_through_rust_store() {
    let run = Id::random().unwrap().to_string().replace('0', "x");
    let root = std::env::temp_dir().join(format!("faith-private-delivery-{run}"));
    let owner_root = root.join("owner");
    let peer_root = root.join("peer");
    let owner_name = format!("Alice{}", &run[..14]);
    let peer_name = format!("Bob{}", &run[..14]);
    let owner = profile(&owner_root, &owner_name, true, true);
    let peer = profile(&peer_root, &peer_name, true, true);
    let owner_id = owner.auth;
    let members = [owner.auth, peer.auth];
    let conversation = Id::random().unwrap();

    owner
        .client
        .request_conversation_with_disclosure(conversation, peer.auth, true, false)
        .unwrap();
    let invite = wait(&peer, |event| event.kind == EventKind::ConversationRequest);
    assert_eq!(invite.conversation_requires_username(), Some(true));
    assert!(invite.message.is_empty());
    assert!(peer.store.usernames().unwrap().is_empty());
    respond_to_invite(&owner, &peer, conversation, true, false);

    let chat = packet(
        conversation,
        &members,
        GroupKind::Message,
        "waiting for keys",
    );
    assert!(
        owner
            .client
            .deliver_group(&chat, &members)
            .unwrap_err()
            .is_delivery_pending()
    );
    let creation = packet(conversation, &members, GroupKind::Create, "");
    owner
        .store
        .enqueue(&creation, &members, None, None)
        .unwrap();
    owner.client.deliver_group(&creation, &members).unwrap();
    for (profile, peer_auth, peer_name) in [
        (&owner, peer.auth, &peer_name),
        (&peer, owner.auth, &owner_name),
    ] {
        wait(profile, |event| event.kind == EventKind::GroupReceived);
        wait(profile, |event| {
            event.kind == EventKind::ConversationWritable
        });
        wait(profile, |event| {
            event
                .conversation_usernames()
                .is_some_and(|names| names.contains(&(peer_auth, peer_name.as_str())))
        });
        assert!(
            profile
                .store
                .usernames()
                .unwrap()
                .contains(&(peer_auth, peer_name.clone()))
        );
    }

    deliver_chat(&owner, &peer, conversation, &members, "private first");
    drop(owner);
    send_chat(
        &peer,
        conversation,
        &members,
        "private while peer is offline",
    );
    let offline_wire = last_ciphertext(conversation);
    let owner = profile(&owner_root, &owner_name, false, false);
    assert_eq!(owner.auth, owner_id);
    wait(&owner, |event| is_chat(event, conversation));
    expect_chat(
        &owner,
        peer.auth,
        conversation,
        "private while peer is offline",
    );
    drop(owner);
    let owner = profile(&owner_root, &owner_name, false, false);
    peer.client
        .send_mls(MlsMessageKind::Application, conversation, &offline_wire)
        .unwrap();
    wait(&owner, |event| {
        assert!(
            !is_chat(event, conversation),
            "replay was decrypted after reopening"
        );
        event.kind == EventKind::MlsReceived(MlsMessageKind::Application)
            && event.ids[0] == conversation
            && event.data == offline_wire
    });

    deliver_chat(
        &owner,
        &peer,
        conversation,
        &members,
        "private reply after restart",
    );

    let legacy = Id::random().unwrap();
    owner
        .client
        .request_conversation_with_disclosure(legacy, peer.auth, true, false)
        .unwrap();
    let invite = wait(&peer, |event| event.kind == EventKind::ConversationRequest);
    assert_eq!(invite.message, owner_name);
    respond_to_invite(&owner, &peer, legacy, true, false);
    let creation = packet(legacy, &members, GroupKind::Create, "");
    owner
        .store
        .enqueue(&creation, &members, None, None)
        .unwrap();
    owner.client.deliver_group(&creation, &members).unwrap();
    for profile in [&owner, &peer] {
        wait(profile, |event| {
            event.kind == EventKind::GroupReceived && event.ids[0] == legacy
        });
    }

    deliver_chat(&owner, &peer, legacy, &members, "legacy chat");

    let third_name = format!("Carol{}", &run[..14]);
    let third = profile(&root.join("third"), &third_name, true, true);
    let declined = Id::random().unwrap();
    peer.client
        .request_conversation_with_disclosure(declined, third.auth, false, false)
        .unwrap();
    wait(&third, |event| {
        event.kind == EventKind::ConversationRequest && event.ids[0] == declined
    });
    respond_to_invite(&peer, &third, declined, false, false);
    assert!(third.store.conversation(declined).unwrap().is_none());
    assert!(third.store.requests().unwrap().is_empty());

    let multi = Id::random().unwrap();
    let multi_members = [peer.auth, owner.auth, third.auth];
    for profile in [&owner, &third] {
        peer.client
            .request_conversation_with_disclosure(multi, profile.auth, false, false)
            .unwrap();
        wait(profile, |event| {
            event.kind == EventKind::ConversationRequest && event.ids[0] == multi
        });
    }

    for profile in [&owner, &third] {
        respond_to_invite(&peer, profile, multi, true, false);
    }

    let creation = packet(multi, &multi_members, GroupKind::Create, "");
    peer.store
        .enqueue(&creation, &multi_members, None, None)
        .unwrap();
    peer.client
        .deliver_group(&creation, &multi_members)
        .unwrap();
    for profile in [&owner, &peer, &third] {
        wait(profile, |event| {
            event.kind == EventKind::GroupReceived && event.ids[0] == multi
        });
    }

    wait(&third, |event| {
        event.kind == EventKind::ConversationWritable && event.ids[0] == multi
    });
    let count = OBSERVED.lock().unwrap().len();
    send_chat(&peer, multi, &multi_members, "initial multi-member group");
    for profile in [&owner, &third] {
        wait(profile, |event| is_chat(event, multi));
    }

    for profile in [&owner, &peer, &third] {
        expect_chat(profile, peer.auth, multi, "initial multi-member group");
    }

    assert!(
        OBSERVED.lock().unwrap()[count..]
            .iter()
            .any(|(direction, id, _)| *direction == MlsCiphertextDirection::Sent && *id == multi)
    );

    let optional = Id::random().unwrap();
    let initial_members = [peer.auth, owner.auth];
    peer.client
        .request_conversation_with_disclosure(optional, owner.auth, false, false)
        .unwrap();
    let invite = wait(&owner, |event| {
        event.kind == EventKind::ConversationRequest && event.ids[0] == optional
    });
    assert!(invite.message.is_empty());
    respond_to_invite(&peer, &owner, optional, true, true);

    let creation = packet(optional, &initial_members, GroupKind::Create, "");
    peer.store
        .enqueue(&creation, &initial_members, None, None)
        .unwrap();
    peer.client
        .deliver_group(&creation, &initial_members)
        .unwrap();
    for profile in [&owner, &peer] {
        let disclosure = wait(profile, |event| {
            event.kind == EventKind::ConversationUsernames && event.ids[0] == optional
        });
        assert_eq!(
            disclosure.conversation_usernames(),
            Some(vec![(owner.auth, owner_name.as_str())])
        );
    }

    deliver_chat(
        &peer,
        &owner,
        optional,
        &initial_members,
        "private before admission",
    );

    let optional_members = [peer.auth, owner.auth, third.auth];
    peer.client
        .request_conversation_with_disclosure(optional, third.auth, false, false)
        .unwrap();
    wait(&third, |event| {
        event.kind == EventKind::ConversationRequest && event.ids[0] == optional
    });
    respond_to_invite(&peer, &third, optional, true, false);
    let mut add = packet(optional, &optional_members, GroupKind::Update, "");
    add.revision = 1;
    peer.client.deliver_group(&add, &optional_members).unwrap();
    for profile in [&owner, &peer, &third] {
        wait(profile, |event| {
            event.kind == EventKind::GroupReceived && event.ids[0] == optional
        });
        let chat = profile.store.conversation(optional).unwrap().unwrap();
        assert_eq!(chat.revision, 1);
        assert_eq!(chat.members, optional_members);
    }

    let shared_name = (owner.auth, owner_name.clone());
    if !third.store.usernames().unwrap().contains(&shared_name) {
        wait(&third, |event| {
            event.kind == EventKind::ConversationUsernames && event.ids[0] == optional
        });
    }

    assert_eq!(third.store.usernames().unwrap(), vec![shared_name]);
    assert!(history(&third, optional).is_empty());

    let maximum_body = "🦀".repeat(faith_client::MAX_TEXT / 4);
    send_chat(&peer, optional, &optional_members, &maximum_body);
    for profile in [&owner, &third] {
        wait(profile, |event| is_chat(event, optional));
    }

    for profile in [&owner, &peer, &third] {
        expect_chat(profile, peer.auth, optional, &maximum_body);
    }

    let previous_epoch_wire = last_ciphertext(optional);
    let remaining_members = [peer.auth, owner.auth];
    let mut update = packet(optional, &remaining_members, GroupKind::Update, "");
    update.revision = 2;
    peer.client
        .deliver_group(&update, &optional_members)
        .unwrap();
    for profile in [&owner, &peer, &third] {
        wait(profile, |event| {
            event.kind == EventKind::GroupReceived && event.ids[0] == optional
        });
    }

    assert!(!third.store.conversation(optional).unwrap().unwrap().active);
    let message = packet(
        optional,
        &optional_members,
        GroupKind::Message,
        "removed sender",
    );
    assert!(
        third
            .client
            .deliver_group(&message, &optional_members)
            .is_err()
    );
    peer.client
        .send_mls(MlsMessageKind::Application, optional, &previous_epoch_wire)
        .unwrap();
    wait(&peer, |event| {
        event.mls_result() == Some((MlsMessageKind::Application, false))
    });
    deliver_chat(
        &peer,
        &owner,
        optional,
        &remaining_members,
        "private after removal",
    );

    drop(third);
    drop(owner);
    drop(peer);

    let observed = OBSERVED.lock().unwrap();
    assert!(
        observed
            .iter()
            .any(|(direction, _, _)| { *direction == MlsCiphertextDirection::Received })
    );
    for (direction, id, bytes) in observed.iter() {
        assert_ne!(*id, legacy);
        assert_ne!(*id, declined);
        assert!(bytes.starts_with(&[0x00, 0x01, 0x00, 0x02]));
        if *direction == MlsCiphertextDirection::Received {
            assert!(observed.iter().any(|(sent, sent_id, sent_bytes)| {
                *sent == MlsCiphertextDirection::Sent && id == sent_id && bytes == sent_bytes
            }));
        }
    }

    std::fs::remove_dir_all(root).unwrap();
}
