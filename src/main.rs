use aes_gcm::aead::Generate;
use aes_gcm::aead::consts::U12;
use aes_gcm::{Aes256Gcm, Key, Nonce, aead::KeyInit};

fn main() {
    let key = Key::<Aes256Gcm>::generate();

    let cipher = Aes256Gcm::new(&key);

    let nonce = Nonce::<U12>::generate();
}
