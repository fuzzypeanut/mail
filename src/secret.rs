//! Mailbox credentials sealed with AES-256-GCM under the operator-provisioned workload key.
//! The associated data binds a sealed value to its organization, actor and account.

use ring::{aead::{AES_256_GCM, Aad, LessSafeKey, NONCE_LEN, Nonce, UnboundKey}, rand::{SecureRandom, SystemRandom}};
use uuid::Uuid;

pub struct Sealer { key: LessSafeKey, random: SystemRandom }

/// A credential opened only for the lifetime of a connection.
pub struct Credential(String);
impl Credential {
    pub fn expose(&self) -> &str { &self.0 }
}
impl From<&str> for Credential {
    fn from(value: &str) -> Self { Credential(value.to_owned()) }
}
impl Drop for Credential {
    fn drop(&mut self) {
        // Best-effort scrubbing of the plaintext buffer.
        unsafe { self.0.as_bytes_mut().iter_mut().for_each(|b| std::ptr::write_volatile(b, 0)) }
    }
}

fn aad(organization: &str, actor: Uuid, account: Uuid) -> Vec<u8> {
    format!("fp-mail-credential/v1\0{organization}\0{actor}\0{account}").into_bytes()
}

impl Sealer {
    pub fn new(key: &[u8]) -> anyhow::Result<Self> {
        anyhow::ensure!(key.len() == 32, "the credential key must be 32 bytes");
        let key = LessSafeKey::new(UnboundKey::new(&AES_256_GCM, key).map_err(|_| anyhow::anyhow!("invalid key"))?);
        Ok(Sealer { key, random: SystemRandom::new() })
    }

    pub fn seal(&self, secret: &str, organization: &str, actor: Uuid, account: Uuid) -> anyhow::Result<Vec<u8>> {
        let mut nonce = [0u8; NONCE_LEN];
        self.random.fill(&mut nonce).map_err(|_| anyhow::anyhow!("random unavailable"))?;
        let mut sealed = secret.as_bytes().to_vec();
        self.key.seal_in_place_append_tag(Nonce::assume_unique_for_key(nonce), Aad::from(aad(organization, actor, account)), &mut sealed)
            .map_err(|_| anyhow::anyhow!("sealing failed"))?;
        let mut output = Vec::with_capacity(1 + NONCE_LEN + sealed.len());
        output.push(1);
        output.extend_from_slice(&nonce);
        output.extend_from_slice(&sealed);
        Ok(output)
    }

    pub fn open(&self, sealed: &[u8], organization: &str, actor: Uuid, account: Uuid) -> Option<Credential> {
        if sealed.len() < 1 + NONCE_LEN + 16 || sealed[0] != 1 { return None }
        let nonce = Nonce::try_assume_unique_for_key(&sealed[1..1 + NONCE_LEN]).ok()?;
        let mut buffer = sealed[1 + NONCE_LEN..].to_vec();
        let plain = self.key.open_in_place(nonce, Aad::from(aad(organization, actor, account)), &mut buffer).ok()?;
        let value = String::from_utf8(plain.to_vec()).ok();
        buffer.iter_mut().for_each(|b| *b = 0);
        value.map(Credential)
    }
}

#[cfg(test)]
mod tests {
    use super::*;
    #[test]
    fn binds_context() {
        let sealer = Sealer::new(&[7; 32]).unwrap();
        let (actor, account) = (Uuid::new_v4(), Uuid::new_v4());
        let sealed = sealer.seal("hunter2", "org", actor, account).unwrap();
        assert!(!sealed.windows(7).any(|w| w == b"hunter2"));
        assert_eq!(sealer.open(&sealed, "org", actor, account).unwrap().expose(), "hunter2");
        assert!(sealer.open(&sealed, "other", actor, account).is_none());
        assert!(sealer.open(&sealed, "org", Uuid::new_v4(), account).is_none());
        let mut tampered = sealed.clone();
        *tampered.last_mut().unwrap() ^= 1;
        assert!(sealer.open(&tampered, "org", actor, account).is_none());
    }
}
