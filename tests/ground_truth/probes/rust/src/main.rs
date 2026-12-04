// Runtime probe for the Rust ground-truth case. Runs INSIDE the container under test
// (a distroless/static image: no shell, no package database). It exercises crypto for
// real (rustls TLS handshake over loopback, ECDSA, AES-GCM, SHA-256, all from the
// statically linked `ring`), then reads /proc/self/maps. Prints one JSON line.
use ring::{aead, digest, rand::SystemRandom, signature};
use ring::signature::KeyPair;
use rustls::pki_types::{CertificateDer, PrivateKeyDer, ServerName};
use rustls::{ClientConfig, ClientConnection, RootCertStore, ServerConfig, ServerConnection, Stream};
use serde_json::{json, Value};
use std::io::{Read, Write};
use std::net::{TcpListener, TcpStream};
use std::sync::Arc;
use std::thread;

const CERT_PEM: &[u8] = include_bytes!("../test_cert.pem");
const KEY_PEM: &[u8] = include_bytes!("../test_key.pem");

fn hex(b: &[u8]) -> String {
    b.iter().map(|x| format!("{x:02x}")).collect()
}

fn mapped_crypto() -> Vec<String> {
    let data = std::fs::read_to_string("/proc/self/maps").unwrap_or_default();
    let mut seen = std::collections::BTreeSet::new();
    for line in data.lines() {
        if let Some(p) = line.split_whitespace().nth(5) {
            let base = p.rsplit('/').next().unwrap_or("");
            if p.starts_with('/') && base.starts_with("lib")
                && ["ssl", "crypto", "sodium", "gnutls", "gcrypt", "nettle", "hogweed", "mbedcrypto", "wolfssl"]
                    .iter().any(|k| base[3..].starts_with(k))
                && base.contains(".so")
            {
                seen.insert(std::fs::canonicalize(p).map(|c| c.display().to_string()).unwrap_or(p.to_string()));
            }
        }
    }
    seen.into_iter().collect()
}

fn tls_loopback() -> Value {
    let provider = Arc::new(rustls::crypto::ring::default_provider());
    let certs: Vec<CertificateDer<'static>> = rustls_pemfile::certs(&mut &CERT_PEM[..]).map(|c| c.unwrap()).collect();
    let key: PrivateKeyDer<'static> = rustls_pemfile::private_key(&mut &KEY_PEM[..]).unwrap().unwrap();
    let server_cfg = Arc::new(
        ServerConfig::builder_with_provider(provider.clone())
            .with_safe_default_protocol_versions().unwrap()
            .with_no_client_auth()
            .with_single_cert(certs.clone(), key).unwrap(),
    );
    let mut roots = RootCertStore::empty();
    roots.add(certs[0].clone()).unwrap();
    let client_cfg = Arc::new(
        ClientConfig::builder_with_provider(provider)
            .with_safe_default_protocol_versions().unwrap()
            .with_root_certificates(roots)
            .with_no_client_auth(),
    );
    let ln = TcpListener::bind("127.0.0.1:0").unwrap();
    let addr = ln.local_addr().unwrap();
    let srv = thread::spawn(move || {
        let (mut sock, _) = ln.accept().unwrap();
        let mut conn = ServerConnection::new(server_cfg).unwrap();
        let mut tls = Stream::new(&mut conn, &mut sock);
        let mut buf = [0u8; 16];
        let n = tls.read(&mut buf).unwrap_or(0);
        let _ = tls.write_all(&buf[..n]);
        let _ = tls.flush();
    });
    let mut sock = TcpStream::connect(addr).unwrap();
    let mut conn = ClientConnection::new(client_cfg, ServerName::try_from("localhost").unwrap()).unwrap();
    let mut tls = Stream::new(&mut conn, &mut sock);
    if let Err(e) = tls.write_all(b"ping") {
        return json!({"error": e.to_string()});
    }
    let mut buf = [0u8; 16];
    let n = tls.read(&mut buf).unwrap_or(0);
    let out = json!({
        "echo_ok": &buf[..n] == b"ping",
        "version": format!("{:?}", conn.protocol_version().unwrap()),
        "cipher": format!("{:?}", conn.negotiated_cipher_suite().unwrap().suite()),
    });
    let _ = srv.join();
    out
}

fn rust_crypto() -> Value {
    let d = digest::digest(&digest::SHA256, b"ground-truth");
    let rng = SystemRandom::new();
    let pkcs8 = signature::EcdsaKeyPair::generate_pkcs8(&signature::ECDSA_P256_SHA256_ASN1_SIGNING, &rng).unwrap();
    let kp = signature::EcdsaKeyPair::from_pkcs8(&signature::ECDSA_P256_SHA256_ASN1_SIGNING, pkcs8.as_ref(), &rng).unwrap();
    let sig = kp.sign(&rng, b"ground-truth").unwrap();
    let ecdsa_ok = signature::UnparsedPublicKey::new(&signature::ECDSA_P256_SHA256_ASN1, kp.public_key().as_ref())
        .verify(b"ground-truth", sig.as_ref()).is_ok();
    let key = aead::LessSafeKey::new(aead::UnboundKey::new(&aead::AES_256_GCM, &[0u8; 32]).unwrap());
    let mut buf = b"x".to_vec();
    key.seal_in_place_append_tag(aead::Nonce::assume_unique_for_key([0u8; 12]), aead::Aad::empty(), &mut buf).unwrap();
    let pt = key.open_in_place(aead::Nonce::assume_unique_for_key([0u8; 12]), aead::Aad::empty(), &mut buf).unwrap();
    json!({"sha256": hex(d.as_ref()), "ecdsa_ok": ecdsa_ok, "aes_gcm_ok": pt == b"x"})
}

fn main() {
    let tls = tls_loopback();
    let out = json!({
        "rust": {
            "rustc": env!("PROBE_RUSTC"),
            "rustls": env!("PROBE_RUSTLS"),
            "ring": env!("PROBE_RING"),
            "target": std::env::consts::ARCH.to_string() + "-" + std::env::consts::OS,
            "static_pie_or_static": std::fs::read_link("/proc/self/exe").is_ok(),
        },
        "rust_crypto": rust_crypto(),
        "tls_loopback": tls,
        "mapped": mapped_crypto(),
    });
    println!("{out}");
}
