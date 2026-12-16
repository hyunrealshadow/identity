use identity_application::authentication::password_policy::BreachedPasswordChecker;
use identity_infrastructure::{
    auth::breached_password::PwnedPasswordChecker, crypto::tls::generate_self_signed_tls_cert,
};
use reqwest::{Certificate, Client, redirect::Policy};
use rustls::{
    ServerConfig, ServerConnection, StreamOwned,
    pki_types::{CertificateDer, PrivateKeyDer, pem::PemObject},
};
use sha1::{Digest, Sha1};
use std::{
    io::{Read, Write},
    net::TcpListener,
    sync::Arc,
    thread,
    time::Duration,
};

#[tokio::test]
async fn sends_only_the_range_prefix_and_fails_closed_on_http_errors() {
    let password = "a unique password for transport test";
    let hash: String = Sha1::digest(password.as_bytes())
        .iter()
        .map(|b| format!("{b:02X}"))
        .collect();
    let (cert, key) = generate_self_signed_tls_cert("localhost").unwrap();
    identity_boot::server::ensure_rustls_crypto_provider();
    let tls = Arc::new(
        ServerConfig::builder()
            .with_no_client_auth()
            .with_single_cert(
                vec![CertificateDer::from_pem_slice(cert.as_bytes()).unwrap()],
                PrivateKeyDer::from_pem_slice(key.as_bytes()).unwrap(),
            )
            .unwrap(),
    );
    for status in [200, 503] {
        let listener = TcpListener::bind("127.0.0.1:0").unwrap();
        let address = listener.local_addr().unwrap();
        let expected = hash.clone();
        let tls = tls.clone();
        let server = thread::spawn(move || {
            let (socket, _) = listener.accept().unwrap();
            socket
                .set_read_timeout(Some(Duration::from_secs(3)))
                .unwrap();
            socket
                .set_write_timeout(Some(Duration::from_secs(3)))
                .unwrap();
            let mut socket = StreamOwned::new(ServerConnection::new(tls).unwrap(), socket);
            let mut request = Vec::new();
            while !request.ends_with(b"\r\n\r\n") {
                let mut byte = [0];
                assert_eq!(socket.read(&mut byte).unwrap(), 1);
                request.push(byte[0]);
            }
            let request = String::from_utf8(request).unwrap();
            assert!(request.starts_with(&format!("GET /range/{} HTTP/1.1", &expected[..5])));
            assert!(request.to_lowercase().contains("add-padding: true"));
            assert!(!request.contains(password));
            assert!(!request.contains(&expected[5..]));
            let body = format!("{}:1\r\n", &expected[5..]);
            write!(
                socket,
                "HTTP/1.1 {status} test\r\nContent-Length: {}\r\nConnection: close\r\n\r\n{body}",
                body.len()
            )
            .unwrap();
            socket.conn.send_close_notify();
            socket.flush().unwrap();
        });
        let client = Client::builder()
            .https_only(true)
            .redirect(Policy::none())
            .timeout(Duration::from_secs(3))
            .add_root_certificate(Certificate::from_pem(cert.as_bytes()).unwrap())
            .build()
            .unwrap();
        let checker = PwnedPasswordChecker::with_http_client(
            client,
            format!("https://localhost:{}/range/", address.port())
                .parse()
                .unwrap(),
        )
        .unwrap();
        let result = checker.is_breached(password).await;
        server.join().unwrap();
        if status == 200 {
            assert!(result.unwrap());
        } else {
            assert!(result.is_err());
        }
    }
}
