use std::path::Path;

use aes_gcm::aead::Generate;
use aes_gcm::aead::consts::U12;
use aes_gcm::{Aes256Gcm, Key, Nonce, aead::KeyInit};
use serde::{Deserialize, Serialize};

fn main() {
    fn save_vault(
        secret: &[Secret],
        key: &[u8; 32],
        path: &Path,
    ) -> Result<(), Box<dyn std::error::Error>> {
    }

    let key = Key::<Aes256Gcm>::generate();

    let cipher = Aes256Gcm::new(&key);

    let nonce = Nonce::<U12>::generate();
}

#[derive(Serialize, Deserialize)]
enum Source {
    Manual,
    Detected,
}

#[derive(Serialize, Deserialize)]
struct Secret {
    key: String,
    value: String,
    profile: String,
    project: String,
    environment: String,
    source: Source,
}
