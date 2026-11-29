use crate::{
    Client, Error, Event, EventKind, Id, MAX_TEXT, MLS_KEYPACKAGE_REF_SIZE, MlsMessageKind, Result,
    status, sys,
};

const STUB: &[u8] = b"faith-mls-stub-v1";
const APPLICATION_VERSION: u8 = 1;
const CHAT: u8 = 1;
const USERNAME: u8 = 2;

#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub enum MlsApplication<'a> {
    Chat {
        id: Id,
        sent_at_ms: u64,
        text: &'a str,
    },
    Username(&'a str),
}

impl MlsApplication<'_> {
    /// Build the inner application data for an MLS engine to encrypt.
    pub fn encode(&self) -> Result<Vec<u8>> {
        let mut out = vec![APPLICATION_VERSION];
        match *self {
            Self::Chat {
                id,
                sent_at_ms,
                text,
            } => {
                out.push(CHAT);
                out.extend_from_slice(&id.0);
                out.extend_from_slice(&sent_at_ms.to_be_bytes());
                out.extend_from_slice(text.as_bytes());
            }

            Self::Username(username) => {
                out.push(USERNAME);
                out.extend_from_slice(username.as_bytes());
            }
        }

        Self::decode(&out)?;
        Ok(out)
    }

    pub fn decode(input: &[u8]) -> Result<MlsApplication<'_>> {
        let invalid = Error::Invalid("invalid MLS application payload");
        let text = |data| std::str::from_utf8(data).map_err(|_| invalid.clone());

        match input {
            [APPLICATION_VERSION, CHAT, body @ ..] => {
                let (id, body) = body
                    .split_first_chunk::<16>()
                    .ok_or_else(|| invalid.clone())?;
                let (time, body) = body
                    .split_first_chunk::<8>()
                    .ok_or_else(|| invalid.clone())?;
                if body.is_empty() || body.len() > MAX_TEXT {
                    return Err(invalid);
                }

                Ok(MlsApplication::Chat {
                    id: Id(*id),
                    sent_at_ms: u64::from_be_bytes(*time),
                    text: text(body)?,
                })
            }

            [APPLICATION_VERSION, USERNAME, body @ ..]
                if !body.is_empty()
                    && body.len() <= sys::FAITH_USERNAME_MAX as usize
                    && body.iter().all(|c| {
                        c.is_ascii_alphabetic() || (b'1'..=b'9').contains(c) || *c == b'_'
                    }) =>
            {
                Ok(MlsApplication::Username(text(body)?))
            }

            _ => Err(invalid),
        }
    }
}

#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub enum MlsApplicationStub {
    Chat,
    Username,
}

#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub enum MlsProposalKind {
    Add,
    Remove,
}

#[derive(Clone, Copy, Debug)]
pub enum MlsStubChange<'a> {
    Add(&'a [u8]),
    Remove(u32),
    Reference(&'a [u8; MLS_KEYPACKAGE_REF_SIZE]),
}

pub enum MlsStub<'a> {
    Proposal(MlsStubChange<'a>),
    Commit {
        changes: &'a [MlsStubChange<'a>],
        update_path: bool,
    },
    Welcome(&'a [[u8; MLS_KEYPACKAGE_REF_SIZE]]),
    Application(MlsApplicationStub),
    GroupInfo {
        signer: u32,
    },
}

fn vector(out: &mut Vec<u8>, value: &[u8]) -> Result<()> {
    if value.len() < 64 {
        out.push(value.len() as u8);
    } else if value.len() < 16384 {
        out.extend_from_slice(&(0x4000 | value.len() as u16).to_be_bytes());
    } else {
        return Err(Error::Invalid("MLS stub vector too large"));
    }

    out.extend_from_slice(value);
    Ok(())
}

fn change(out: &mut Vec<u8>, item: MlsStubChange<'_>) -> Result<()> {
    match item {
        MlsStubChange::Add(package) => {
            if package.len() != sys::FAITH_MLS_KEYPACKAGE_ENVELOPE_SIZE as usize
                || !package.starts_with(&[0, 1, 0, 5])
            {
                return Err(Error::Invalid("expected a Faith MLS KeyPackage message"));
            }

            out.extend_from_slice(&[0, 1]);
            out.extend_from_slice(&package[4..]);
        }

        MlsStubChange::Remove(leaf) => {
            out.extend_from_slice(&[0, 3]);
            out.extend_from_slice(&leaf.to_be_bytes());
        }

        MlsStubChange::Reference(_) => {
            return Err(Error::Invalid("proposal references require a Commit"));
        }
    }

    Ok(())
}

fn public_message(out: &mut Vec<u8>, conversation: Id, epoch: u64, content: u8) -> Result<()> {
    out.extend_from_slice(&[0, 1, 0, 1]);
    vector(out, &conversation.0)?;
    out.extend_from_slice(&epoch.to_be_bytes());
    out.extend_from_slice(&[1, 0, 0, 0, 0]);
    vector(out, STUB)?;
    out.push(content);
    Ok(())
}

fn application_stub(conversation: Id, epoch: u64, kind: MlsApplicationStub) -> Result<Vec<u8>> {
    let mut out = vec![0, 1, 0, 2];
    vector(&mut out, &conversation.0)?;
    out.extend_from_slice(&epoch.to_be_bytes());
    out.push(1);
    vector(&mut out, STUB)?;
    vector(&mut out, &[0; 28])?;
    let mut ciphertext = [0; 32];
    ciphertext[0] = match kind {
        MlsApplicationStub::Chat => CHAT,
        MlsApplicationStub::Username => USERNAME,
    };
    vector(&mut out, &ciphertext)?;
    Ok(out)
}

impl Client {
    /// Send a wire fixture with placeholder authentication and ciphertext fields.
    pub fn send_mls_stub(&self, conversation: Id, epoch: u64, stub: MlsStub<'_>) -> Result<()> {
        let mut out = Vec::new();
        let kind = match stub {
            MlsStub::Proposal(item) => {
                public_message(&mut out, conversation, epoch, 2)?;
                change(&mut out, item)?;
                vector(&mut out, &[0; 64])?;
                vector(&mut out, &[0; 32])?;
                MlsMessageKind::Proposal
            }

            MlsStub::Commit {
                changes,
                update_path,
            } => {
                if changes.len() > sys::FAITH_MLS_PROPOSALS_MAX as usize {
                    return Err(Error::Invalid("too many MLS stub proposals"));
                }

                public_message(&mut out, conversation, epoch, 3)?;
                let mut proposals = Vec::new();
                for &item in changes {
                    if let MlsStubChange::Reference(reference) = item {
                        proposals.push(2);
                        vector(&mut proposals, reference)?;
                    } else {
                        proposals.push(1);
                        change(&mut proposals, item)?;
                    }
                }

                vector(&mut out, &proposals)?;
                out.push(u8::from(update_path));
                if update_path {
                    let (auth, device) = self.identity()?;
                    let mut credential = [0; 32];
                    credential[..16].copy_from_slice(&auth.0);
                    credential[16..].copy_from_slice(&device.0);
                    vector(&mut out, &[0; 32])?;
                    vector(&mut out, &[0; 32])?;
                    out.extend_from_slice(&[0, 1]);
                    vector(&mut out, &credential)?;
                    out.extend_from_slice(&[2, 0, 1, 2, 0, 1, 0, 0, 2, 0, 1, 3]);
                    vector(&mut out, &[])?;
                    vector(&mut out, &[])?;
                    vector(&mut out, &[0; 64])?;
                    vector(&mut out, &[])?;
                }

                vector(&mut out, &[0; 64])?;
                vector(&mut out, &[0; 32])?;
                vector(&mut out, &[0; 32])?;
                MlsMessageKind::Commit
            }

            MlsStub::Welcome(references) => {
                if references.len() > sys::FAITH_MLS_PROPOSALS_MAX as usize {
                    return Err(Error::Invalid("too many MLS stub Welcome entries"));
                }

                out.extend_from_slice(&[0, 1, 0, 3, 0, 1]);
                let mut entries = Vec::new();
                for reference in references {
                    vector(&mut entries, reference)?;
                    vector(&mut entries, &[0; 32])?;
                    vector(&mut entries, &[0; 48])?;
                }

                vector(&mut out, &entries)?;
                vector(&mut out, &[0; 64])?;
                MlsMessageKind::Welcome
            }

            MlsStub::Application(kind) => {
                out = application_stub(conversation, epoch, kind)?;
                MlsMessageKind::Application
            }

            MlsStub::GroupInfo { signer } => {
                out.extend_from_slice(&[0, 1, 0, 4, 0, 1, 0, 1]);
                vector(&mut out, &conversation.0)?;
                out.extend_from_slice(&epoch.to_be_bytes());
                vector(&mut out, &[0; 32])?;
                vector(&mut out, if epoch == 0 { &[] } else { &[0; 32] })?;
                vector(&mut out, &[])?;
                vector(&mut out, &[])?;
                vector(&mut out, &[0; 32])?;
                out.extend_from_slice(&signer.to_be_bytes());
                vector(&mut out, &[0; 64])?;
                MlsMessageKind::GroupInfo
            }
        };

        self.send_mls(kind, conversation, &out)
    }
}

impl Event {
    pub fn mls_keypackage_reference(&self) -> Result<[u8; MLS_KEYPACKAGE_REF_SIZE]> {
        if self.kind != EventKind::MlsReceived(MlsMessageKind::KeyPackage) {
            return Err(Error::Invalid("expected an MLS KeyPackage event"));
        }

        let mut reference = [0; MLS_KEYPACKAGE_REF_SIZE];
        status(unsafe {
            sys::faith_mls_keypackage_reference(
                self.data.as_ptr(),
                self.data.len(),
                reference.as_mut_ptr(),
            )
        })?;
        Ok(reference)
    }

    pub fn mls_proposal_reference(&self) -> Result<[u8; MLS_KEYPACKAGE_REF_SIZE]> {
        Ok(self.decode_mls_proposal()?.proposal_ref)
    }

    pub fn mls_proposal_kind(&self) -> Option<MlsProposalKind> {
        match self.decode_mls_proposal().ok()?.changes[0].kind {
            sys::FAITH_MLS_ADD => Some(MlsProposalKind::Add),
            sys::FAITH_MLS_REMOVE => Some(MlsProposalKind::Remove),
            _ => None,
        }
    }

    fn decode_mls_proposal(&self) -> Result<sys::faith_mls_delivery_t> {
        if self.kind != EventKind::MlsReceived(MlsMessageKind::Proposal) {
            return Err(Error::Invalid("expected an MLS Proposal event"));
        }

        let wrapper = sys::faith_mls_message_wrapper_t {
            conversation_id: sys::faith_conversation_id_t {
                bytes: self.ids[0].0,
            },
            message: self.data.as_ptr(),
            message_size: self
                .data
                .len()
                .try_into()
                .map_err(|_| Error::Invalid("MLS proposal too large"))?,
        };
        let mut delivery = sys::faith_mls_delivery_t::default();
        status(unsafe {
            sys::faith_mls_delivery_decode(
                &wrapper,
                MlsMessageKind::Proposal.command(),
                &mut delivery,
            )
        })?;
        Ok(delivery)
    }

    pub fn mls_application_stub(&self) -> Option<MlsApplicationStub> {
        if self.kind != EventKind::MlsReceived(MlsMessageKind::Application) {
            return None;
        }

        let header = self.data.get(..29)?;
        if !header.starts_with(&[0, 1, 0, 2, 16]) || header[5..21] != self.ids[0].0 {
            return None;
        }

        let fields = self.data.get(29..)?;
        let fields = fields
            .strip_prefix(&[1, STUB.len() as u8])?
            .strip_prefix(STUB)?;
        let fields = fields.strip_prefix(&[28])?.strip_prefix(&[0; 28])?;
        let (&kind, padding) = fields.strip_prefix(&[32])?.split_first()?;
        if padding != [0; 31] {
            return None;
        }

        match kind {
            CHAT => Some(MlsApplicationStub::Chat),
            USERNAME => Some(MlsApplicationStub::Username),
            _ => None,
        }
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn application_data_encodes_chat_and_username() {
        for payload in [
            MlsApplication::Chat {
                id: Id([7; 16]),
                sent_at_ms: 1234,
                text: "example message",
            },
            MlsApplication::Username("Example_9"),
        ] {
            assert_eq!(
                MlsApplication::decode(&payload.encode().unwrap()).unwrap(),
                payload
            );
        }

        assert!(MlsApplication::Username("Invalid0").encode().is_err());
        assert!(MlsApplication::decode(&[APPLICATION_VERSION, CHAT, 1]).is_err());
    }

    #[test]
    fn application_stub_requires_the_exact_placeholder() {
        let conversation = Id([4; 16]);
        let mut event = Event {
            kind: EventKind::MlsReceived(MlsMessageKind::Application),
            value0: 0,
            value1: 0,
            ids: [conversation, Id::default(), Id::default()],
            message: String::new(),
            data: application_stub(conversation, 1, MlsApplicationStub::Username).unwrap(),
        };
        assert_eq!(
            event.mls_application_stub(),
            Some(MlsApplicationStub::Username)
        );

        *event.data.last_mut().unwrap() = 1;
        assert_eq!(event.mls_application_stub(), None);
    }
}
