use super::*;

fn config(root: &std::path::Path) -> Config {
    Config {
        host: "127.0.0.1".into(),
        port: 1,
        server_name: None,
        ca_file: None,
        identity_path: root.join("identity.bin"),
        store: None,
    }
}

#[test]
fn keypackages_are_signed_bound_and_owned_per_package() {
    let root = std::env::temp_dir().join(format!("faith-keypackage-{}", Id::random().unwrap()));
    std::fs::create_dir(&root).unwrap();
    let client = Client::new(config(&root)).unwrap();
    let now = std::time::SystemTime::now()
        .duration_since(std::time::UNIX_EPOCH)
        .unwrap()
        .as_secs();
    let mut refs = [[0; 32]; 2];
    let mut envelopes = [[0; sys::FAITH_MLS_KEYPACKAGE_ENVELOPE_SIZE as usize]; 2];
    let mut packages = [sys::faith_mls_keypackage_t::default(); 2];
    let (auth, device) = client.identity().unwrap();
    let mut expected_auth = sys::faith_auth_id_t { bytes: auth.0 };
    let expected_device = sys::faith_device_id_t { bytes: device.0 };
    for i in 0..2 {
        status(unsafe {
            sys::faith_mls_keypackage_create(
                client.raw.as_ptr(),
                now - 1,
                now + 3600,
                refs[i].as_mut_ptr(),
            )
        })
        .unwrap();
        let mut size = 0;
        status(unsafe {
            sys::faith_mls_keypackage_export(
                client.raw.as_ptr(),
                refs[i].as_ptr(),
                envelopes[i].as_mut_ptr(),
                envelopes[i].len(),
                &mut size,
            )
        })
        .unwrap();
        assert_eq!(size, envelopes[i].len());
        status(unsafe {
            sys::faith_mls_keypackage_decode(envelopes[i].as_ptr(), size, &mut packages[i])
        })
        .unwrap();
        status(unsafe {
            sys::faith_mls_keypackage_verify(
                envelopes[i].as_ptr(),
                size,
                &expected_auth,
                &expected_device,
                now,
            )
        })
        .unwrap();
        assert_eq!(packages[i].auth_id.bytes, auth.0);
        assert_eq!(packages[i].device_id.bytes, device.0);
        assert_ne!(packages[i].init_key, packages[i].encryption_key);
        let mut reference = [0; 32];
        status(unsafe {
            sys::faith_mls_keypackage_reference(envelopes[i].as_ptr(), size, reference.as_mut_ptr())
        })
        .unwrap();
        assert_eq!(reference, refs[i]);
    }
    assert_ne!(refs[0], refs[1]);
    assert_ne!(packages[0].init_key, packages[1].init_key);
    assert_ne!(packages[0].encryption_key, packages[1].encryption_key);
    assert_ne!(packages[0].signature_key, packages[1].signature_key);
    let verify =
        |data: &[u8], auth: &sys::faith_auth_id_t, device: &sys::faith_device_id_t, time| unsafe {
            sys::faith_mls_keypackage_verify(data.as_ptr(), data.len(), auth, device, time)
        };
    for offset in 0..envelopes[0].len() {
        let mut corrupted = envelopes[0];
        corrupted[offset] ^= 1;
        assert_ne!(
            verify(&corrupted, &expected_auth, &expected_device, now),
            sys::FAITH_OK,
            "accepted mutation at {offset}"
        );
    }
    for length in 0..envelopes[0].len() {
        assert_ne!(
            verify(
                &envelopes[0][..length],
                &expected_auth,
                &expected_device,
                now
            ),
            sys::FAITH_OK
        );
    }
    let mut oversized = envelopes[0].to_vec();
    oversized.push(0);
    assert_ne!(
        verify(&oversized, &expected_auth, &expected_device, now),
        sys::FAITH_OK
    );
    assert_eq!(
        verify(&envelopes[0], &expected_auth, &expected_device, now - 2),
        sys::FAITH_ERR_EXPIRED
    );
    assert_eq!(
        verify(&envelopes[0], &expected_auth, &expected_device, now + 3601),
        sys::FAITH_ERR_EXPIRED
    );
    expected_auth.bytes[0] ^= 1;
    assert_eq!(
        verify(&envelopes[0], &expected_auth, &expected_device, now),
        sys::FAITH_ERR_UNAUTHORIZED
    );
    expected_auth.bytes[0] ^= 1;
    let mut wrong_device = expected_device;
    wrong_device.bytes[0] ^= 1;
    assert_eq!(
        verify(&envelopes[0], &expected_auth, &wrong_device, now),
        sys::FAITH_ERR_UNAUTHORIZED
    );
    let mut size = 99;
    assert_eq!(
        unsafe {
            sys::faith_mls_keypackage_export(
                client.raw.as_ptr(),
                refs[0].as_ptr(),
                envelopes[0].as_mut_ptr(),
                1,
                &mut size,
            )
        },
        sys::FAITH_ERR_OVERFLOW
    );
    assert_eq!(size, 0);
    status(unsafe { sys::faith_mls_keypackage_discard(client.raw.as_ptr(), refs[0].as_ptr()) })
        .unwrap();
    assert_eq!(
        unsafe {
            sys::faith_mls_keypackage_export(
                client.raw.as_ptr(),
                refs[0].as_ptr(),
                envelopes[0].as_mut_ptr(),
                envelopes[0].len(),
                &mut size,
            )
        },
        sys::FAITH_ERR_NOT_FOUND
    );
    assert_eq!(
        unsafe { sys::faith_mls_keypackage_submit(client.raw.as_ptr(), refs[0].as_ptr()) },
        sys::FAITH_ERR_NOT_FOUND
    );
    assert_eq!(
        unsafe { sys::faith_mls_keypackage_submit(client.raw.as_ptr(), refs[1].as_ptr()) },
        sys::FAITH_ERR_NOT_CONNECTED
    );
    assert_eq!(std::fs::read_dir(&root).unwrap().count(), 1);
    drop(client);
    let client = Client::new(config(&root)).unwrap();
    assert_eq!(
        unsafe { sys::faith_mls_keypackage_discard(client.raw.as_ptr(), refs[1].as_ptr()) },
        sys::FAITH_ERR_NOT_FOUND
    );
    drop(client);
    std::fs::remove_dir_all(root).unwrap();
}

#[test]
fn pending_keypackages_are_bounded_and_can_be_replaced_after_discard() {
    let root =
        std::env::temp_dir().join(format!("faith-keypackage-limit-{}", Id::random().unwrap()));
    std::fs::create_dir(&root).unwrap();
    let client = Client::new(config(&root)).unwrap();
    let mut reference = [0; 32];
    let now = std::time::SystemTime::now()
        .duration_since(std::time::UNIX_EPOCH)
        .unwrap()
        .as_secs();
    for _ in 0..64 {
        status(unsafe {
            sys::faith_mls_keypackage_create(
                client.raw.as_ptr(),
                now - 1,
                now + 3600,
                reference.as_mut_ptr(),
            )
        })
        .unwrap();
    }
    let mut extra = [0; 32];
    assert_eq!(
        unsafe {
            sys::faith_mls_keypackage_create(
                client.raw.as_ptr(),
                now - 1,
                now + 3600,
                extra.as_mut_ptr(),
            )
        },
        sys::FAITH_ERR_TOO_LARGE
    );
    status(unsafe { sys::faith_mls_keypackage_discard(client.raw.as_ptr(), reference.as_ptr()) })
        .unwrap();
    status(unsafe {
        sys::faith_mls_keypackage_create(
            client.raw.as_ptr(),
            now - 1,
            now + 3600,
            extra.as_mut_ptr(),
        )
    })
    .unwrap();
    assert_eq!(
        unsafe {
            sys::faith_mls_keypackage_create(client.raw.as_ptr(), now, now, extra.as_mut_ptr())
        },
        sys::FAITH_ERR_INVALID
    );
    drop(client);
    std::fs::remove_dir_all(root).unwrap();
}
