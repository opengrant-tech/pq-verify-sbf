use fips204::ml_dsa_44;
use fips204::traits::{SerDes, Signer, Verifier};
use std::fs;

fn main() {
    let (pk, sk) = ml_dsa_44::try_keygen().unwrap();
    let msg = vec![0x42u8; 200];
    let sig = sk.try_sign(&msg, &[]).unwrap();
    let pk_b = pk.into_bytes();
    let sig_b = sig;
    let mut blob: Vec<u8> = Vec::new();
    blob.extend_from_slice(&pk_b);
    blob.extend_from_slice(&sig_b);
    blob.extend_from_slice(&msg);
    fs::write("/root/pq-verify-cu/blob.bin", &blob).unwrap();
    println!("pk {} sig {} blob {}", pk_b.len(), sig_b.len(), blob.len());
    let pk2 = ml_dsa_44::PublicKey::try_from_bytes(pk_b).unwrap();
    assert!(pk2.verify(&msg, &sig_b, &[]));
    println!("verify ok");
}
