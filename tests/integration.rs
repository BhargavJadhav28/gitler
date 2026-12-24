//! Behavioral, adversarial protocol, lifecycle, and CLI end-to-end integration tests.

use std::{
    collections::BTreeSet,
    io::{BufRead, BufReader},
    net::{Ipv4Addr, SocketAddr, SocketAddrV4},
    path::{Path, PathBuf},
    process::{Child, Command, Stdio},
    sync::Arc,
    time::{Duration, Instant},
};

use bytes::Bytes;
use gitler::{
    discovery::Peer,
    error::GitlerError,
    protocol::{
        read_message, read_status, write_batch_header, write_manifest_chunks, write_message,
        write_single_file_header, write_u32_be, ManifestEntry, TransferHeader, TransferResponse,
        BATCH_END_SENTINEL, HASH_ALGORITHM, VERSION,
    },
    security::{pinned_client_config, Identity},
    transfer::{
        handle_connection, send_collected_files_with_events, send_files, ApprovalFuture,
        ApprovalHandler, ApprovalRequest, AutoApprove, ConnectionConfig, RejectAll, TransferError,
        TransferStats, SMALL_FILE_THRESHOLD,
    },
    transport::{create_client_endpoint, create_server_endpoint, lan_transport_config},
};
use quinn::crypto::rustls::QuicClientConfig;
use rustls::{
    client::danger::{HandshakeSignatureValid, ServerCertVerified, ServerCertVerifier},
    pki_types::{CertificateDer, ServerName, UnixTime},
    DigitallySignedStruct, SignatureScheme,
};
use tokio::{
    sync::{watch, Notify},
    task::JoinHandle,
    time::timeout,
};

const TEST_TIMEOUT: Duration = Duration::from_secs(15);
const CANCEL_TIMEOUT: Duration = Duration::from_secs(3);

struct TestReceiver {
    address: SocketAddr,
    fingerprint: [u8; 32],
    server: JoinHandle<Result<TransferStats, GitlerError>>,
}

fn spawn_receiver(
    output: PathBuf,
    max_size: u64,
    max_total_size: u64,
    approval: Arc<dyn ApprovalHandler>,
    shutdown: Option<watch::Receiver<bool>>,
) -> Result<TestReceiver, Box<dyn std::error::Error>> {
    let identity = Identity::generate()?;
    let fingerprint = identity.fingerprint;
    let endpoint = create_server_endpoint(
        identity.server_config,
        SocketAddrV4::new(Ipv4Addr::LOCALHOST, 0).into(),
    )?;
    let address = endpoint.local_addr()?;
    let config = ConnectionConfig {
        output,
        max_size,
        max_total_size,
        shutdown,
    };
    let server = tokio::spawn(async move {
        let incoming = endpoint
            .accept()
            .await
            .ok_or(TransferError::EndpointClosed)?;
        handle_connection(incoming, &config, approval, None).await
    });
    Ok(TestReceiver {
        address,
        fingerprint,
        server,
    })
}

fn peer_for(receiver: &TestReceiver) -> Peer {
    Peer {
        id: hex::encode(&receiver.fingerprint[..6]),
        name: "loopback".to_owned(),
        address: receiver.address,
        fingerprint: receiver.fingerprint,
    }
}

async fn connect_raw(
    address: SocketAddr,
    fingerprint: [u8; 32],
) -> Result<(quinn::Endpoint, quinn::Connection), Box<dyn std::error::Error>> {
    let client_config = pinned_client_config(fingerprint)?;
    let endpoint = create_client_endpoint(
        client_config,
        SocketAddrV4::new(Ipv4Addr::LOCALHOST, 0).into(),
    )?;
    let connection = endpoint.connect(address, "gitler.local")?.await?;
    Ok((endpoint, connection))
}

async fn send_control(
    connection: &quinn::Connection,
    header: &TransferHeader,
    manifest: &[ManifestEntry],
) -> Result<TransferResponse, Box<dyn std::error::Error>> {
    let (mut send, mut recv) = connection.open_bi().await?;
    write_message(&mut send, header).await?;
    if !manifest.is_empty() {
        write_manifest_chunks(&mut send, manifest).await?;
    }
    send.finish()?;
    let response: TransferResponse = timeout(TEST_TIMEOUT, read_message(&mut recv)).await??;
    Ok(response)
}

fn v3_header(manifest: &[ManifestEntry]) -> TransferHeader {
    TransferHeader {
        version: VERSION,
        total_files: manifest.len() as u64,
        total_bytes: manifest.iter().map(|entry| entry.size).sum(),
        hash_algorithm: HASH_ALGORITHM.to_owned(),
    }
}

fn collect_all_files(root: &Path) -> std::io::Result<Vec<PathBuf>> {
    let mut files = Vec::new();
    let mut stack = vec![root.to_path_buf()];
    while let Some(dir) = stack.pop() {
        for entry in std::fs::read_dir(&dir)? {
            let entry = entry?;
            let path = entry.path();
            let file_type = entry.file_type()?;
            if file_type.is_dir() {
                stack.push(path);
            } else {
                files.push(path);
            }
        }
    }
    files.sort();
    Ok(files)
}

fn assert_no_part_files(root: &Path) -> std::io::Result<()> {
    let part_files: Vec<PathBuf> = collect_all_files(root)?
        .into_iter()
        .filter(|path| path.extension().and_then(|ext| ext.to_str()) == Some("part"))
        .collect();
    assert!(
        part_files.is_empty(),
        "expected no .part files under {}, found: {part_files:?}",
        root.display()
    );
    Ok(())
}

struct PendingApproval {
    started: Arc<Notify>,
}

impl ApprovalHandler for PendingApproval {
    fn approve<'a>(&'a self, _request: &'a ApprovalRequest) -> ApprovalFuture<'a> {
        let started = Arc::clone(&self.started);
        Box::pin(async move {
            started.notify_one();
            std::future::pending::<Result<bool, TransferError>>().await
        })
    }
}

struct GatedApproval {
    started: Arc<Notify>,
    release: Arc<Notify>,
}

impl ApprovalHandler for GatedApproval {
    fn approve<'a>(&'a self, _request: &'a ApprovalRequest) -> ApprovalFuture<'a> {
        let started = Arc::clone(&self.started);
        let release = Arc::clone(&self.release);
        Box::pin(async move {
            started.notify_one();
            release.notified().await;
            Ok(true)
        })
    }
}

#[derive(Debug)]
struct AcceptAnyCert(Arc<rustls::crypto::CryptoProvider>);

impl ServerCertVerifier for AcceptAnyCert {
    fn verify_server_cert(
        &self,
        _end_entity: &CertificateDer<'_>,
        _intermediates: &[CertificateDer<'_>],
        _server_name: &ServerName<'_>,
        _ocsp_response: &[u8],
        _now: UnixTime,
    ) -> Result<ServerCertVerified, rustls::Error> {
        Ok(ServerCertVerified::assertion())
    }

    fn verify_tls12_signature(
        &self,
        message: &[u8],
        certificate: &CertificateDer<'_>,
        signature: &DigitallySignedStruct,
    ) -> Result<HandshakeSignatureValid, rustls::Error> {
        rustls::crypto::verify_tls12_signature(
            message,
            certificate,
            signature,
            &self.0.signature_verification_algorithms,
        )
    }

    fn verify_tls13_signature(
        &self,
        message: &[u8],
        certificate: &CertificateDer<'_>,
        signature: &DigitallySignedStruct,
    ) -> Result<HandshakeSignatureValid, rustls::Error> {
        rustls::crypto::verify_tls13_signature(
            message,
            certificate,
            signature,
            &self.0.signature_verification_algorithms,
        )
    }

    fn supported_verify_schemes(&self) -> Vec<SignatureScheme> {
        self.0.signature_verification_algorithms.supported_schemes()
    }
}

struct ChildGuard {
    child: Option<Child>,
    _stdout: Option<BufReader<std::process::ChildStdout>>,
}

impl ChildGuard {
    fn wait(mut self) -> std::io::Result<std::process::ExitStatus> {
        let mut child = self
            .child
            .take()
            .ok_or_else(|| std::io::Error::other("child already consumed"))?;
        child.wait()
    }
}

impl Drop for ChildGuard {
    fn drop(&mut self) {
        if let Some(mut child) = self.child.take() {
            let _ = child.kill();
            let _ = child.wait();
        }
    }
}

// =============================================================================
// A. Behavioral E2E Transfers
// =============================================================================

#[tokio::test]
async fn transfer_500_nested_small_files_succeeds_without_part_leaks(
) -> Result<(), Box<dyn std::error::Error>> {
    let src_tmp = tempfile::tempdir()?;
    let out_tmp = tempfile::tempdir()?;
    let root = src_tmp.path().join("many");

    let mut expected_files = Vec::with_capacity(500);
    let mut expected_bytes = 0_u64;
    for i in 0..500usize {
        let dir = root
            .join(format!("group-{:02}", i / 50))
            .join(format!("sub-{:02}", (i / 10) % 5));
        std::fs::create_dir_all(&dir)?;
        let rel = format!(
            "many/group-{:02}/sub-{:02}/file-{i:04}.txt",
            i / 50,
            (i / 10) % 5
        );
        let content = format!("file-index-{i:04}-payload-{}\n", "x".repeat(i % 97));
        expected_bytes += content.len() as u64;
        std::fs::write(dir.join(format!("file-{i:04}.txt")), &content)?;
        expected_files.push((rel, content.into_bytes()));
    }

    let receiver = spawn_receiver(
        out_tmp.path().to_path_buf(),
        u64::MAX,
        u64::MAX,
        Arc::new(AutoApprove),
        None,
    )?;
    let peer = peer_for(&receiver);

    let send_stats = timeout(TEST_TIMEOUT, send_files(&[root], &peer)).await??;
    let recv_stats = timeout(TEST_TIMEOUT, receiver.server).await???;

    assert_eq!(send_stats.files, 500);
    assert_eq!(recv_stats.files, 500);
    assert_eq!(send_stats.total_bytes, expected_bytes);
    assert_eq!(recv_stats.total_bytes, expected_bytes);

    let received = collect_all_files(out_tmp.path())?;
    assert_eq!(received.len(), 500);
    assert_no_part_files(out_tmp.path())?;

    for (rel, content) in expected_files {
        let actual = tokio::fs::read(out_tmp.path().join(&rel)).await?;
        assert_eq!(actual, content, "byte mismatch for {rel}");
    }
    Ok(())
}

#[tokio::test]
async fn transfer_mixed_large_small_and_empty_files_preserves_exact_bytes(
) -> Result<(), Box<dyn std::error::Error>> {
    let src_tmp = tempfile::tempdir()?;
    let out_tmp = tempfile::tempdir()?;
    let root = src_tmp.path().join("mixed");
    std::fs::create_dir_all(root.join("nested"))?;

    let large_payload: Vec<u8> = (0..(1_572_864 + 321_usize))
        .map(|i| (i.wrapping_mul(31) % 251) as u8)
        .collect();
    let boundary_payload: Vec<u8> = (0..SMALL_FILE_THRESHOLD as usize)
        .map(|i| (i % 239) as u8)
        .collect();
    let edge_small_payload: Vec<u8> = (0..(SMALL_FILE_THRESHOLD as usize - 1))
        .map(|i| (i % 199) as u8)
        .collect();
    let tiny_payload = b"hello gitler v3".to_vec();
    let empty_payload = Vec::<u8>::new();

    let fixtures = [
        ("large.bin", &large_payload),
        ("boundary_256k.bin", &boundary_payload),
        ("nested/edge_small.bin", &edge_small_payload),
        ("nested/tiny.txt", &tiny_payload),
        ("empty.bin", &empty_payload),
    ];
    for (rel, data) in fixtures {
        std::fs::write(root.join(rel), data)?;
    }

    let receiver = spawn_receiver(
        out_tmp.path().to_path_buf(),
        u64::MAX,
        u64::MAX,
        Arc::new(AutoApprove),
        None,
    )?;
    let peer = peer_for(&receiver);

    let send_stats = timeout(TEST_TIMEOUT, send_files(&[root], &peer)).await??;
    let recv_stats = timeout(TEST_TIMEOUT, receiver.server).await???;
    let expected_total: u64 = fixtures.iter().map(|(_, data)| data.len() as u64).sum();

    assert_eq!(send_stats.files, fixtures.len());
    assert_eq!(recv_stats.files, fixtures.len());
    assert_eq!(send_stats.total_bytes, expected_total);
    assert_eq!(recv_stats.total_bytes, expected_total);
    assert_no_part_files(out_tmp.path())?;

    for (rel, data) in fixtures {
        let actual = tokio::fs::read(out_tmp.path().join("mixed").join(rel)).await?;
        assert_eq!(actual, *data, "byte mismatch for {rel}");
    }
    Ok(())
}

#[tokio::test]
async fn transfer_never_overwrites_existing_files_and_handles_concurrent_collisions(
) -> Result<(), Box<dyn std::error::Error>> {
    let src_tmp = tempfile::tempdir()?;
    let out_tmp = tempfile::tempdir()?;
    let original_bytes = b"ORIGINAL-DO-NOT-OVERWRITE".to_vec();
    tokio::fs::write(out_tmp.path().join("shared.txt"), &original_bytes).await?;

    let senders_count = 4usize;
    let mut payloads = Vec::with_capacity(senders_count);
    let mut source_paths = Vec::with_capacity(senders_count);
    for i in 0..senders_count {
        let dir = src_tmp.path().join(format!("sender-{i}"));
        std::fs::create_dir_all(&dir)?;
        let path = dir.join("shared.txt");
        let data = format!("payload-from-sender-{i}-{}", "z".repeat(i * 17)).into_bytes();
        std::fs::write(&path, &data)?;
        payloads.push(data);
        source_paths.push(path);
    }

    let identity = Identity::generate()?;
    let fingerprint = identity.fingerprint;
    let endpoint = create_server_endpoint(
        identity.server_config,
        SocketAddrV4::new(Ipv4Addr::LOCALHOST, 0).into(),
    )?;
    let peer = Peer {
        id: hex::encode(&fingerprint[..6]),
        name: "concurrent".to_owned(),
        address: endpoint.local_addr()?,
        fingerprint,
    };

    let output = out_tmp.path().to_path_buf();
    let server = tokio::spawn(async move {
        let mut handlers = tokio::task::JoinSet::new();
        for _ in 0..senders_count {
            let incoming = endpoint
                .accept()
                .await
                .ok_or(TransferError::EndpointClosed)?;
            let config = ConnectionConfig {
                output: output.clone(),
                max_size: u64::MAX,
                max_total_size: u64::MAX,
                shutdown: None,
            };
            handlers.spawn(async move {
                handle_connection(incoming, &config, Arc::new(AutoApprove), None).await
            });
        }
        while let Some(res) = handlers.join_next().await {
            res.map_err(|e| TransferError::TaskJoin(e.to_string()))??;
        }
        Ok::<(), GitlerError>(())
    });

    let mut clients = tokio::task::JoinSet::new();
    for path in source_paths {
        let peer = peer.clone();
        clients.spawn(async move { send_files(&[path], &peer).await });
    }
    while let Some(res) = clients.join_next().await {
        timeout(TEST_TIMEOUT, async { res }).await???;
    }
    timeout(TEST_TIMEOUT, server).await???;

    assert_eq!(
        tokio::fs::read(out_tmp.path().join("shared.txt")).await?,
        original_bytes
    );
    assert_no_part_files(out_tmp.path())?;

    let files = collect_all_files(out_tmp.path())?;
    assert_eq!(files.len(), senders_count + 1);
    let mut actual_set = BTreeSet::new();
    for file in files {
        actual_set.insert(tokio::fs::read(file).await?);
    }
    let mut expected_set = BTreeSet::new();
    expected_set.insert(original_bytes);
    for payload in payloads {
        expected_set.insert(payload);
    }
    assert_eq!(actual_set, expected_set);
    Ok(())
}

// =============================================================================
// B. Adversarial Protocol & Crypto Tests
// =============================================================================

#[tokio::test]
async fn adversarial_wrong_tls_fingerprint_is_rejected() -> Result<(), Box<dyn std::error::Error>> {
    let out_tmp = tempfile::tempdir()?;
    let receiver = spawn_receiver(
        out_tmp.path().to_path_buf(),
        u64::MAX,
        u64::MAX,
        Arc::new(AutoApprove),
        None,
    )?;

    let mut wrong_fp = receiver.fingerprint;
    wrong_fp[0] ^= 0xff;
    let client_config = pinned_client_config(wrong_fp)?;
    let endpoint = create_client_endpoint(
        client_config,
        SocketAddrV4::new(Ipv4Addr::LOCALHOST, 0).into(),
    )?;

    let err = timeout(
        TEST_TIMEOUT,
        endpoint.connect(receiver.address, "gitler.local")?,
    )
    .await?
    .unwrap_err();
    let msg = err.to_string().to_lowercase();
    assert!(
        msg.contains("certificate") || msg.contains("fingerprint") || msg.contains("tls"),
        "expected TLS/certificate error, got: {msg}"
    );
    endpoint.close(0_u32.into(), b"done");
    Ok(())
}

#[tokio::test]
async fn adversarial_wrong_alpn_v2_is_rejected() -> Result<(), Box<dyn std::error::Error>> {
    let out_tmp = tempfile::tempdir()?;
    let receiver = spawn_receiver(
        out_tmp.path().to_path_buf(),
        u64::MAX,
        u64::MAX,
        Arc::new(AutoApprove),
        None,
    )?;

    let provider = Arc::new(rustls::crypto::ring::default_provider());
    let mut tls = rustls::ClientConfig::builder_with_provider(Arc::clone(&provider))
        .with_protocol_versions(&[&rustls::version::TLS13])?
        .dangerous()
        .with_custom_certificate_verifier(Arc::new(AcceptAnyCert(provider)))
        .with_no_client_auth();
    tls.alpn_protocols = vec![b"gitler/2".to_vec()];
    let mut client_config = quinn::ClientConfig::new(Arc::new(QuicClientConfig::try_from(tls)?));
    client_config.transport_config(lan_transport_config());

    let endpoint = create_client_endpoint(
        client_config,
        SocketAddrV4::new(Ipv4Addr::LOCALHOST, 0).into(),
    )?;
    let err = timeout(
        TEST_TIMEOUT,
        endpoint.connect(receiver.address, "gitler.local")?,
    )
    .await?
    .unwrap_err();
    let msg = err.to_string().to_lowercase();
    assert!(
        msg.contains("application protocol")
            || msg.contains("alpn")
            || msg.contains("known protocol")
            || msg.contains("error 120"),
        "expected ALPN handshake failure, got: {msg}"
    );
    endpoint.close(0_u32.into(), b"done");
    Ok(())
}

#[tokio::test]
async fn adversarial_unsupported_version_and_hash_algorithm_rejected(
) -> Result<(), Box<dyn std::error::Error>> {
    // Case 1: unsupported protocol version (2)
    {
        let out_tmp = tempfile::tempdir()?;
        let receiver = spawn_receiver(
            out_tmp.path().to_path_buf(),
            u64::MAX,
            u64::MAX,
            Arc::new(AutoApprove),
            None,
        )?;
        let (endpoint, conn) = connect_raw(receiver.address, receiver.fingerprint).await?;
        let header = TransferHeader {
            version: 2,
            total_files: 1,
            total_bytes: 5,
            hash_algorithm: HASH_ALGORITHM.to_owned(),
        };
        let response = send_control(&conn, &header, &[]).await?;
        assert!(!response.accepted, "receiver must reject version 2");
        let recv_err = timeout(TEST_TIMEOUT, receiver.server).await??.unwrap_err();
        assert!(
            matches!(
                recv_err,
                GitlerError::Transfer(TransferError::UnsupportedVersion {
                    actual: 2,
                    expected: VERSION
                })
            ),
            "unexpected error for version 2: {recv_err:?}"
        );
        endpoint.close(0_u32.into(), b"done");
    }

    // Case 2: unsupported hash algorithm ("sha256")
    {
        let out_tmp = tempfile::tempdir()?;
        let receiver = spawn_receiver(
            out_tmp.path().to_path_buf(),
            u64::MAX,
            u64::MAX,
            Arc::new(AutoApprove),
            None,
        )?;
        let (endpoint, conn) = connect_raw(receiver.address, receiver.fingerprint).await?;
        let header = TransferHeader {
            version: VERSION,
            total_files: 1,
            total_bytes: 5,
            hash_algorithm: "sha256".to_owned(),
        };
        let response = send_control(&conn, &header, &[]).await?;
        assert!(!response.accepted, "receiver must reject sha256");
        let recv_err = timeout(TEST_TIMEOUT, receiver.server).await??.unwrap_err();
        assert!(
            matches!(
                recv_err,
                GitlerError::Transfer(TransferError::UnsupportedHashAlgorithm { .. })
            ),
            "unexpected error for sha256: {recv_err:?}"
        );
        endpoint.close(0_u32.into(), b"done");
    }
    Ok(())
}

#[tokio::test]
async fn adversarial_manifest_mismatch_count_and_total_bytes_rejected(
) -> Result<(), Box<dyn std::error::Error>> {
    // Case 1: header total_files mismatch
    {
        let out_tmp = tempfile::tempdir()?;
        let receiver = spawn_receiver(
            out_tmp.path().to_path_buf(),
            u64::MAX,
            u64::MAX,
            Arc::new(AutoApprove),
            None,
        )?;
        let (endpoint, conn) = connect_raw(receiver.address, receiver.fingerprint).await?;
        let manifest = vec![ManifestEntry {
            path: "a.txt".to_owned(),
            size: 10,
        }];
        let header = TransferHeader {
            version: VERSION,
            total_files: 2,
            total_bytes: 10,
            hash_algorithm: HASH_ALGORITHM.to_owned(),
        };
        let response = send_control(&conn, &header, &manifest).await?;
        assert!(!response.accepted);
        let recv_err = timeout(TEST_TIMEOUT, receiver.server).await??.unwrap_err();
        assert!(
            matches!(
                recv_err,
                GitlerError::Transfer(TransferError::ManifestCountMismatch {
                    header: 2,
                    received: 1
                })
            ),
            "unexpected error: {recv_err:?}"
        );
        endpoint.close(0_u32.into(), b"done");
    }

    // Case 2: header total_bytes mismatch
    {
        let out_tmp = tempfile::tempdir()?;
        let receiver = spawn_receiver(
            out_tmp.path().to_path_buf(),
            u64::MAX,
            u64::MAX,
            Arc::new(AutoApprove),
            None,
        )?;
        let (endpoint, conn) = connect_raw(receiver.address, receiver.fingerprint).await?;
        let manifest = vec![ManifestEntry {
            path: "a.txt".to_owned(),
            size: 10,
        }];
        let header = TransferHeader {
            version: VERSION,
            total_files: 1,
            total_bytes: 99,
            hash_algorithm: HASH_ALGORITHM.to_owned(),
        };
        let response = send_control(&conn, &header, &manifest).await?;
        assert!(!response.accepted);
        let recv_err = timeout(TEST_TIMEOUT, receiver.server).await??.unwrap_err();
        assert!(
            matches!(
                recv_err,
                GitlerError::Transfer(TransferError::ManifestSizeMismatch {
                    header: 99,
                    received: 10
                })
            ),
            "unexpected error: {recv_err:?}"
        );
        endpoint.close(0_u32.into(), b"done");
    }
    Ok(())
}

#[tokio::test]
async fn adversarial_per_file_and_total_size_limits_enforced(
) -> Result<(), Box<dyn std::error::Error>> {
    // Case 1: single file exceeds max_size
    {
        let out_tmp = tempfile::tempdir()?;
        let receiver = spawn_receiver(
            out_tmp.path().to_path_buf(),
            100,
            1_000,
            Arc::new(AutoApprove),
            None,
        )?;
        let (endpoint, conn) = connect_raw(receiver.address, receiver.fingerprint).await?;
        let manifest = vec![ManifestEntry {
            path: "big.bin".to_owned(),
            size: 101,
        }];
        let response = send_control(&conn, &v3_header(&manifest), &manifest).await?;
        assert!(!response.accepted);
        let recv_err = timeout(TEST_TIMEOUT, receiver.server).await??.unwrap_err();
        assert!(
            matches!(
                recv_err,
                GitlerError::Transfer(TransferError::FileTooLarge { .. })
            ),
            "unexpected error: {recv_err:?}"
        );
        assert!(collect_all_files(out_tmp.path())?.is_empty());
        endpoint.close(0_u32.into(), b"done");
    }

    // Case 2: each file under max_size, combined sum exceeds max_total_size
    {
        let out_tmp = tempfile::tempdir()?;
        let receiver = spawn_receiver(
            out_tmp.path().to_path_buf(),
            100,
            150,
            Arc::new(AutoApprove),
            None,
        )?;
        let (endpoint, conn) = connect_raw(receiver.address, receiver.fingerprint).await?;
        let manifest = vec![
            ManifestEntry {
                path: "a.bin".to_owned(),
                size: 80,
            },
            ManifestEntry {
                path: "b.bin".to_owned(),
                size: 80,
            },
        ];
        let response = send_control(&conn, &v3_header(&manifest), &manifest).await?;
        assert!(!response.accepted);
        let recv_err = timeout(TEST_TIMEOUT, receiver.server).await??.unwrap_err();
        assert!(
            matches!(
                recv_err,
                GitlerError::Transfer(TransferError::TotalSizeExceeded {
                    actual: 160,
                    maximum: 150
                })
            ),
            "unexpected error: {recv_err:?}"
        );
        assert!(collect_all_files(out_tmp.path())?.is_empty());
        endpoint.close(0_u32.into(), b"done");
    }
    Ok(())
}

#[tokio::test]
async fn adversarial_path_traversal_and_prefix_collision_rejected(
) -> Result<(), Box<dyn std::error::Error>> {
    let cases: Vec<(&str, Vec<ManifestEntry>)> = vec![
        (
            "parent traversal",
            vec![ManifestEntry {
                path: "../escape.txt".to_owned(),
                size: 4,
            }],
        ),
        (
            "backslash separator",
            vec![ManifestEntry {
                path: "a\\b.txt".to_owned(),
                size: 4,
            }],
        ),
        (
            "windows reserved name",
            vec![ManifestEntry {
                path: "CON.txt".to_owned(),
                size: 4,
            }],
        ),
        (
            "prefix collision",
            vec![
                ManifestEntry {
                    path: "foo".to_owned(),
                    size: 4,
                },
                ManifestEntry {
                    path: "foo/bar".to_owned(),
                    size: 4,
                },
            ],
        ),
    ];

    for (label, manifest) in cases {
        let base_tmp = tempfile::tempdir()?;
        let out_dir = base_tmp.path().join("output");
        std::fs::create_dir_all(&out_dir)?;

        let receiver = spawn_receiver(
            out_dir.clone(),
            u64::MAX,
            u64::MAX,
            Arc::new(AutoApprove),
            None,
        )?;
        let (endpoint, conn) = connect_raw(receiver.address, receiver.fingerprint).await?;
        let response = send_control(&conn, &v3_header(&manifest), &manifest).await?;
        assert!(!response.accepted, "case `{label}` must be rejected");
        let recv_err = timeout(TEST_TIMEOUT, receiver.server).await??.unwrap_err();
        assert!(
            matches!(recv_err, GitlerError::Path(_)),
            "case `{label}` returned unexpected error: {recv_err:?}"
        );
        assert!(
            collect_all_files(&out_dir)?.is_empty(),
            "case `{label}` created file inside output dir"
        );
        assert!(
            !base_tmp.path().join("escape.txt").exists(),
            "case `{label}` escaped output dir"
        );
        endpoint.close(0_u32.into(), b"done");
    }
    Ok(())
}

#[cfg(unix)]
#[tokio::test]
async fn adversarial_symlink_escape_is_blocked() -> Result<(), Box<dyn std::error::Error>> {
    use gitler::path::PathError;

    let base_tmp = tempfile::tempdir()?;
    let out_dir = base_tmp.path().join("output");
    let outside_dir = base_tmp.path().join("outside");
    std::fs::create_dir_all(&out_dir)?;
    std::fs::create_dir_all(&outside_dir)?;
    std::os::unix::fs::symlink(&outside_dir, out_dir.join("sub"))?;

    let receiver = spawn_receiver(
        out_dir.clone(),
        u64::MAX,
        u64::MAX,
        Arc::new(AutoApprove),
        None,
    )?;
    let (endpoint, conn) = connect_raw(receiver.address, receiver.fingerprint).await?;

    let payload = b"pwned";
    let manifest = vec![ManifestEntry {
        path: "sub/pwned.txt".to_owned(),
        size: payload.len() as u64,
    }];
    let response = send_control(&conn, &v3_header(&manifest), &manifest).await?;
    assert!(response.accepted);

    let (mut send, mut recv) = conn.open_bi().await?;
    write_batch_header(&mut send).await?;
    write_u32_be(&mut send, 0).await?;
    send.write_chunk(Bytes::copy_from_slice(payload)).await?;
    let digest = *blake3::hash(payload).as_bytes();
    send.write_chunk(Bytes::copy_from_slice(&digest)).await?;
    write_u32_be(&mut send, BATCH_END_SENTINEL).await?;
    send.finish()?;

    let status = timeout(TEST_TIMEOUT, read_status(&mut recv)).await??;
    assert!(
        status.is_err(),
        "expected STATUS_ERROR for symlink escape, got: {status:?}"
    );
    let recv_err = timeout(TEST_TIMEOUT, receiver.server).await??.unwrap_err();
    assert!(
        matches!(recv_err, GitlerError::Path(PathError::SymlinkEscape { .. })),
        "expected SymlinkEscape error, got: {recv_err:?}"
    );
    assert!(!outside_dir.join("pwned.txt").exists());
    assert_no_part_files(&out_dir)?;
    assert_no_part_files(&outside_dir)?;
    endpoint.close(0_u32.into(), b"done");
    Ok(())
}

#[tokio::test]
async fn adversarial_corrupted_blake3_digest_large_file_cleans_up_part(
) -> Result<(), Box<dyn std::error::Error>> {
    let out_tmp = tempfile::tempdir()?;
    let receiver = spawn_receiver(
        out_tmp.path().to_path_buf(),
        u64::MAX,
        u64::MAX,
        Arc::new(AutoApprove),
        None,
    )?;
    let (endpoint, conn) = connect_raw(receiver.address, receiver.fingerprint).await?;

    let payload = vec![0x5a_u8; 300 * 1024];
    let manifest = vec![ManifestEntry {
        path: "large.bin".to_owned(),
        size: payload.len() as u64,
    }];
    let response = send_control(&conn, &v3_header(&manifest), &manifest).await?;
    assert!(response.accepted);

    let (mut send, mut recv) = conn.open_bi().await?;
    write_single_file_header(&mut send, 0).await?;
    send.write_chunk(Bytes::from(payload.clone())).await?;
    let mut bad_digest = *blake3::hash(&payload).as_bytes();
    bad_digest[0] ^= 0x01;
    send.write_chunk(Bytes::copy_from_slice(&bad_digest))
        .await?;
    send.finish()?;

    let status = timeout(TEST_TIMEOUT, read_status(&mut recv)).await??;
    assert!(
        status.is_err(),
        "expected STATUS_ERROR for corrupted large file digest, got: {status:?}"
    );
    let recv_err = timeout(TEST_TIMEOUT, receiver.server).await??.unwrap_err();
    assert!(
        matches!(
            recv_err,
            GitlerError::Transfer(TransferError::DigestMismatch)
        ),
        "expected DigestMismatch error, got: {recv_err:?}"
    );
    assert!(!out_tmp.path().join("large.bin").exists());
    assert_no_part_files(out_tmp.path())?;
    endpoint.close(0_u32.into(), b"done");
    Ok(())
}

#[tokio::test]
async fn adversarial_corrupted_blake3_digest_batch_file_never_creates_file(
) -> Result<(), Box<dyn std::error::Error>> {
    let out_tmp = tempfile::tempdir()?;
    let receiver = spawn_receiver(
        out_tmp.path().to_path_buf(),
        u64::MAX,
        u64::MAX,
        Arc::new(AutoApprove),
        None,
    )?;
    let (endpoint, conn) = connect_raw(receiver.address, receiver.fingerprint).await?;

    let payload = b"small payload for batch integrity check";
    let manifest = vec![ManifestEntry {
        path: "small.txt".to_owned(),
        size: payload.len() as u64,
    }];
    let response = send_control(&conn, &v3_header(&manifest), &manifest).await?;
    assert!(response.accepted);

    let (mut send, mut recv) = conn.open_bi().await?;
    write_batch_header(&mut send).await?;
    write_u32_be(&mut send, 0).await?;
    send.write_chunk(Bytes::copy_from_slice(payload)).await?;
    let mut bad_digest = *blake3::hash(payload).as_bytes();
    bad_digest[15] ^= 0x80;
    send.write_chunk(Bytes::copy_from_slice(&bad_digest))
        .await?;
    write_u32_be(&mut send, BATCH_END_SENTINEL).await?;
    send.finish()?;

    let status = timeout(TEST_TIMEOUT, read_status(&mut recv)).await??;
    assert!(
        status.is_err(),
        "expected STATUS_ERROR for corrupted batch digest, got: {status:?}"
    );
    let recv_err = timeout(TEST_TIMEOUT, receiver.server).await??.unwrap_err();
    assert!(
        matches!(
            recv_err,
            GitlerError::Transfer(TransferError::DigestMismatch)
        ),
        "expected DigestMismatch error, got: {recv_err:?}"
    );
    assert!(!out_tmp.path().join("small.txt").exists());
    assert_no_part_files(out_tmp.path())?;
    endpoint.close(0_u32.into(), b"done");
    Ok(())
}

#[tokio::test]
async fn adversarial_duplicate_index_out_of_range_and_unknown_stream_kind_rejected(
) -> Result<(), Box<dyn std::error::Error>> {
    // Case 1: duplicate file index on batch stream
    {
        let out_tmp = tempfile::tempdir()?;
        let receiver = spawn_receiver(
            out_tmp.path().to_path_buf(),
            u64::MAX,
            u64::MAX,
            Arc::new(AutoApprove),
            None,
        )?;
        let (endpoint, conn) = connect_raw(receiver.address, receiver.fingerprint).await?;
        let payload = b"dup";
        let digest = *blake3::hash(payload).as_bytes();
        let manifest = vec![
            ManifestEntry {
                path: "a.txt".to_owned(),
                size: payload.len() as u64,
            },
            ManifestEntry {
                path: "b.txt".to_owned(),
                size: payload.len() as u64,
            },
        ];
        assert!(
            send_control(&conn, &v3_header(&manifest), &manifest)
                .await?
                .accepted
        );

        let (mut send, mut recv) = conn.open_bi().await?;
        write_batch_header(&mut send).await?;
        for _ in 0..2 {
            write_u32_be(&mut send, 0).await?;
            send.write_chunk(Bytes::copy_from_slice(payload)).await?;
            send.write_chunk(Bytes::copy_from_slice(&digest)).await?;
        }
        write_u32_be(&mut send, BATCH_END_SENTINEL).await?;
        send.finish()?;

        assert!(timeout(TEST_TIMEOUT, read_status(&mut recv))
            .await??
            .is_err());
        let recv_err = timeout(TEST_TIMEOUT, receiver.server).await??.unwrap_err();
        assert!(
            matches!(
                recv_err,
                GitlerError::Transfer(TransferError::DuplicateFileIndex { index: 0 })
            ),
            "expected DuplicateFileIndex, got: {recv_err:?}"
        );
        assert_no_part_files(out_tmp.path())?;
        endpoint.close(0_u32.into(), b"done");
    }

    // Case 2: out-of-range file index
    {
        let out_tmp = tempfile::tempdir()?;
        let receiver = spawn_receiver(
            out_tmp.path().to_path_buf(),
            u64::MAX,
            u64::MAX,
            Arc::new(AutoApprove),
            None,
        )?;
        let (endpoint, conn) = connect_raw(receiver.address, receiver.fingerprint).await?;
        let manifest = vec![ManifestEntry {
            path: "only.txt".to_owned(),
            size: 4,
        }];
        assert!(
            send_control(&conn, &v3_header(&manifest), &manifest)
                .await?
                .accepted
        );

        let (mut send, mut recv) = conn.open_bi().await?;
        write_single_file_header(&mut send, 99).await?;
        send.finish()?;

        assert!(timeout(TEST_TIMEOUT, read_status(&mut recv))
            .await??
            .is_err());
        let recv_err = timeout(TEST_TIMEOUT, receiver.server).await??.unwrap_err();
        assert!(
            matches!(
                recv_err,
                GitlerError::Transfer(TransferError::OutOfRangeFileIndex {
                    index: 99,
                    total: 1
                })
            ),
            "expected OutOfRangeFileIndex, got: {recv_err:?}"
        );
        assert_no_part_files(out_tmp.path())?;
        endpoint.close(0_u32.into(), b"done");
    }

    // Case 3: unknown stream kind 0x7f
    {
        let out_tmp = tempfile::tempdir()?;
        let receiver = spawn_receiver(
            out_tmp.path().to_path_buf(),
            u64::MAX,
            u64::MAX,
            Arc::new(AutoApprove),
            None,
        )?;
        let (endpoint, conn) = connect_raw(receiver.address, receiver.fingerprint).await?;
        let manifest = vec![ManifestEntry {
            path: "only.txt".to_owned(),
            size: 4,
        }];
        assert!(
            send_control(&conn, &v3_header(&manifest), &manifest)
                .await?
                .accepted
        );

        let (mut send, mut recv) = conn.open_bi().await?;
        send.write_chunk(Bytes::from_static(&[0x7f])).await?;
        send.finish()?;

        assert!(timeout(TEST_TIMEOUT, read_status(&mut recv))
            .await??
            .is_err());
        let recv_err = timeout(TEST_TIMEOUT, receiver.server).await??.unwrap_err();
        assert!(
            matches!(
                recv_err,
                GitlerError::Transfer(TransferError::InvalidStreamKind(0x7f))
            ),
            "expected InvalidStreamKind(0x7f), got: {recv_err:?}"
        );
        assert_no_part_files(out_tmp.path())?;
        endpoint.close(0_u32.into(), b"done");
    }

    // Case 4: oversized file (>= SMALL_FILE_THRESHOLD) on a batch stream
    {
        let out_tmp = tempfile::tempdir()?;
        let receiver = spawn_receiver(
            out_tmp.path().to_path_buf(),
            u64::MAX,
            u64::MAX,
            Arc::new(AutoApprove),
            None,
        )?;
        let (endpoint, conn) = connect_raw(receiver.address, receiver.fingerprint).await?;
        let manifest = vec![ManifestEntry {
            path: "too_big_for_batch.bin".to_owned(),
            size: SMALL_FILE_THRESHOLD,
        }];
        assert!(
            send_control(&conn, &v3_header(&manifest), &manifest)
                .await?
                .accepted
        );

        let (mut send, mut recv) = conn.open_bi().await?;
        write_batch_header(&mut send).await?;
        write_u32_be(&mut send, 0).await?;
        send.finish()?;

        assert!(timeout(TEST_TIMEOUT, read_status(&mut recv))
            .await??
            .is_err());
        let recv_err = timeout(TEST_TIMEOUT, receiver.server).await??.unwrap_err();
        assert!(
            matches!(
                recv_err,
                GitlerError::Transfer(TransferError::BatchFileTooLarge {
                    index: 0,
                    size: SMALL_FILE_THRESHOLD
                })
            ),
            "expected BatchFileTooLarge, got: {recv_err:?}"
        );
        assert!(collect_all_files(out_tmp.path())?.is_empty());
        endpoint.close(0_u32.into(), b"done");
    }
    Ok(())
}

#[tokio::test]
async fn adversarial_truncated_large_file_cleans_up_part() -> Result<(), Box<dyn std::error::Error>>
{
    let out_tmp = tempfile::tempdir()?;
    let receiver = spawn_receiver(
        out_tmp.path().to_path_buf(),
        u64::MAX,
        u64::MAX,
        Arc::new(AutoApprove),
        None,
    )?;
    let (endpoint, conn) = connect_raw(receiver.address, receiver.fingerprint).await?;

    let declared_size = 300 * 1024_u64;
    let manifest = vec![ManifestEntry {
        path: "truncated.bin".to_owned(),
        size: declared_size,
    }];
    assert!(
        send_control(&conn, &v3_header(&manifest), &manifest)
            .await?
            .accepted
    );

    let (mut send, mut recv) = conn.open_bi().await?;
    write_single_file_header(&mut send, 0).await?;
    send.write_chunk(Bytes::from(vec![0x77_u8; (declared_size / 2) as usize]))
        .await?;
    send.finish()?;

    let status = timeout(TEST_TIMEOUT, read_status(&mut recv)).await??;
    assert!(
        status.is_err(),
        "expected STATUS_ERROR for truncated large file, got: {status:?}"
    );
    let recv_err = timeout(TEST_TIMEOUT, receiver.server).await??.unwrap_err();
    assert!(
        matches!(recv_err, GitlerError::Transfer(TransferError::EarlyEof)),
        "expected EarlyEof error, got: {recv_err:?}"
    );
    assert!(!out_tmp.path().join("truncated.bin").exists());
    assert_no_part_files(out_tmp.path())?;
    endpoint.close(0_u32.into(), b"done");
    Ok(())
}

#[tokio::test]
async fn approval_declined_rejects_transfer_without_writing_files(
) -> Result<(), Box<dyn std::error::Error>> {
    let src_tmp = tempfile::tempdir()?;
    let out_tmp = tempfile::tempdir()?;
    let file_path = src_tmp.path().join("secret.txt");
    std::fs::write(&file_path, b"do not save")?;

    let receiver = spawn_receiver(
        out_tmp.path().to_path_buf(),
        u64::MAX,
        u64::MAX,
        Arc::new(RejectAll),
        None,
    )?;
    let peer = peer_for(&receiver);

    let send_err = timeout(TEST_TIMEOUT, send_files(&[file_path], &peer))
        .await?
        .unwrap_err();
    assert!(
        matches!(
            send_err,
            GitlerError::Transfer(TransferError::Rejected { .. })
        ),
        "expected sender rejection error, got: {send_err:?}"
    );
    let recv_err = timeout(TEST_TIMEOUT, receiver.server).await??.unwrap_err();
    assert!(
        matches!(recv_err, GitlerError::Transfer(TransferError::Declined)),
        "expected receiver Declined error, got: {recv_err:?}"
    );
    assert!(collect_all_files(out_tmp.path())?.is_empty());
    Ok(())
}

// =============================================================================
// C. Lifecycle & Cancellation Tests
// =============================================================================

#[tokio::test]
async fn approval_cancels_promptly_when_sender_disconnects(
) -> Result<(), Box<dyn std::error::Error>> {
    let out_tmp = tempfile::tempdir()?;
    let started = Arc::new(Notify::new());
    let receiver = spawn_receiver(
        out_tmp.path().to_path_buf(),
        u64::MAX,
        u64::MAX,
        Arc::new(PendingApproval {
            started: Arc::clone(&started),
        }),
        None,
    )?;
    let (endpoint, conn) = connect_raw(receiver.address, receiver.fingerprint).await?;

    let manifest = vec![ManifestEntry {
        path: "wait.txt".to_owned(),
        size: 5,
    }];
    let (mut send, _recv) = conn.open_bi().await?;
    write_message(&mut send, &v3_header(&manifest)).await?;
    write_manifest_chunks(&mut send, &manifest).await?;
    send.finish()?;

    timeout(CANCEL_TIMEOUT, started.notified()).await?;
    conn.close(0_u32.into(), b"sender disconnected");

    let recv_err = timeout(CANCEL_TIMEOUT, receiver.server)
        .await??
        .unwrap_err();
    assert!(
        matches!(recv_err, GitlerError::Transfer(TransferError::Cancelled)),
        "expected Cancelled after sender disconnect, got: {recv_err:?}"
    );
    assert!(collect_all_files(out_tmp.path())?.is_empty());
    endpoint.close(0_u32.into(), b"done");
    Ok(())
}

#[tokio::test]
async fn approval_cancels_promptly_on_shutdown_signal() -> Result<(), Box<dyn std::error::Error>> {
    let out_tmp = tempfile::tempdir()?;
    let started = Arc::new(Notify::new());
    let (shutdown_tx, shutdown_rx) = watch::channel(false);
    let receiver = spawn_receiver(
        out_tmp.path().to_path_buf(),
        u64::MAX,
        u64::MAX,
        Arc::new(PendingApproval {
            started: Arc::clone(&started),
        }),
        Some(shutdown_rx),
    )?;
    let (endpoint, conn) = connect_raw(receiver.address, receiver.fingerprint).await?;

    let manifest = vec![ManifestEntry {
        path: "wait.txt".to_owned(),
        size: 5,
    }];
    let (mut send, _recv) = conn.open_bi().await?;
    write_message(&mut send, &v3_header(&manifest)).await?;
    write_manifest_chunks(&mut send, &manifest).await?;
    send.finish()?;

    timeout(CANCEL_TIMEOUT, started.notified()).await?;
    shutdown_tx.send(true)?;

    let recv_err = timeout(CANCEL_TIMEOUT, receiver.server)
        .await??
        .unwrap_err();
    assert!(
        matches!(recv_err, GitlerError::Transfer(TransferError::Cancelled)),
        "expected Cancelled on shutdown signal, got: {recv_err:?}"
    );
    assert!(collect_all_files(out_tmp.path())?.is_empty());
    endpoint.close(0_u32.into(), b"done");
    Ok(())
}

#[tokio::test]
async fn sender_cancellation_aborts_cleanly_without_part_leaks(
) -> Result<(), Box<dyn std::error::Error>> {
    // Subcase 1: cancel while waiting for receiver approval.
    {
        let src_tmp = tempfile::tempdir()?;
        let out_tmp = tempfile::tempdir()?;
        let file_path = src_tmp.path().join("pending.bin");
        std::fs::write(&file_path, vec![0xaa_u8; 4096])?;
        let files = gitler::path::collect_files(&[file_path]).await?;

        let started = Arc::new(Notify::new());
        let receiver = spawn_receiver(
            out_tmp.path().to_path_buf(),
            u64::MAX,
            u64::MAX,
            Arc::new(PendingApproval {
                started: Arc::clone(&started),
            }),
            None,
        )?;
        let peer = peer_for(&receiver);

        let (cancel_tx, cancel_rx) = watch::channel(false);
        let sender = tokio::spawn(async move {
            send_collected_files_with_events(files, &peer, None, Some(cancel_rx)).await
        });

        timeout(CANCEL_TIMEOUT, started.notified())
            .await
            .map_err(|_| "subcase 1: timed out waiting for approval start")?;
        cancel_tx.send(true)?;

        let send_err = timeout(CANCEL_TIMEOUT, sender)
            .await
            .map_err(|_| "subcase 1: timed out waiting for sender cancel")??
            .unwrap_err();
        assert!(
            matches!(send_err, GitlerError::Transfer(TransferError::Cancelled)),
            "expected sender Cancelled, got: {send_err:?}"
        );
        let recv_err = timeout(CANCEL_TIMEOUT, receiver.server)
            .await
            .map_err(|_| "subcase 1: timed out waiting for receiver cancel")??
            .unwrap_err();
        assert!(
            matches!(recv_err, GitlerError::Transfer(TransferError::Cancelled)),
            "expected receiver Cancelled, got: {recv_err:?}"
        );
        assert_no_part_files(out_tmp.path())?;
    }

    // Subcase 2: cancel right as an approved large transfer starts.
    {
        let src_tmp = tempfile::tempdir()?;
        let out_tmp = tempfile::tempdir()?;
        let file_path = src_tmp.path().join("bulk.bin");
        std::fs::write(&file_path, vec![0xbb_u8; 16 * 1024 * 1024])?;
        let files = gitler::path::collect_files(&[file_path]).await?;

        let started = Arc::new(Notify::new());
        let release = Arc::new(Notify::new());
        let (shutdown_tx, shutdown_rx) = watch::channel(false);
        let receiver = spawn_receiver(
            out_tmp.path().to_path_buf(),
            u64::MAX,
            u64::MAX,
            Arc::new(GatedApproval {
                started: Arc::clone(&started),
                release: Arc::clone(&release),
            }),
            Some(shutdown_rx),
        )?;
        let peer = peer_for(&receiver);

        let (cancel_tx, cancel_rx) = watch::channel(false);
        let sender = tokio::spawn(async move {
            send_collected_files_with_events(files, &peer, None, Some(cancel_rx)).await
        });

        timeout(CANCEL_TIMEOUT, started.notified())
            .await
            .map_err(|_| "subcase 2: timed out waiting for approval start")?;
        release.notify_one();
        tokio::time::sleep(Duration::from_millis(2)).await;
        cancel_tx.send(true)?;

        let send_res = timeout(CANCEL_TIMEOUT, sender)
            .await
            .map_err(|_| "subcase 2: timed out waiting for sender")??;
        assert!(
            send_res.is_ok()
                || matches!(
                    send_res,
                    Err(GitlerError::Transfer(TransferError::Cancelled))
                ),
            "expected clean completion or Cancelled, got: {send_res:?}"
        );

        // In quinn-proto 0.11.11, `poll_transmit()` can skip sending `CONNECTION_CLOSE` when
        // `connection.close()` is called while `in_flight >= cwnd` and `ack_eliciting` is true.
        // If the receiver has not observed the close within a short window, trigger receiver
        // shutdown and verify `.part` cleanup still leaves no leaked staging files.
        let mut server = receiver.server;
        match timeout(Duration::from_millis(500), &mut server).await {
            Ok(joined) => {
                let _recv_res = joined?;
            }
            Err(_) => {
                let _ = shutdown_tx.send(true);
                let _recv_res = timeout(CANCEL_TIMEOUT, server)
                    .await
                    .map_err(|_| "subcase 2: timed out waiting for receiver after shutdown")??;
            }
        }
        assert_no_part_files(out_tmp.path())?;
    }
    Ok(())
}

// =============================================================================
// D. CLI Binary End-to-End Tests
// =============================================================================

#[test]
fn cli_doctor_json_reports_v3_and_diagnostics() -> Result<(), Box<dyn std::error::Error>> {
    let output = Command::new(env!("CARGO_BIN_EXE_gitler"))
        .args(["doctor", "--json"])
        .output()?;
    assert!(
        output.status.success(),
        "doctor failed: stderr={}",
        String::from_utf8_lossy(&output.stderr)
    );
    let report: serde_json::Value = serde_json::from_slice(&output.stdout)?;
    assert_eq!(
        report.get("version").and_then(|v| v.as_str()),
        Some(env!("CARGO_PKG_VERSION"))
    );
    assert_eq!(
        report.get("protocol").and_then(|v| v.as_str()),
        Some("v3 (gitler/3)")
    );
    assert!(report.get("udp_recv_buffer").is_some());
    assert!(report.get("mdns_ok").and_then(|v| v.as_bool()).is_some());
    Ok(())
}

#[test]
fn cli_send_dry_run_json_and_dot_directory() -> Result<(), Box<dyn std::error::Error>> {
    let tmp = tempfile::tempdir()?;
    let proj_dir = tmp.path().join("myproj");
    std::fs::create_dir_all(proj_dir.join("sub"))?;
    std::fs::write(proj_dir.join("alpha.txt"), b"hello")?;
    std::fs::write(proj_dir.join("sub/beta.bin"), b"world!!")?;

    let started = Instant::now();
    let output = Command::new(env!("CARGO_BIN_EXE_gitler"))
        .current_dir(&proj_dir)
        .args(["send", ".", "--dry-run", "--json"])
        .output()?;
    assert!(
        output.status.success(),
        "send --dry-run failed: stderr={}",
        String::from_utf8_lossy(&output.stderr)
    );
    assert!(
        started.elapsed() < Duration::from_secs(2),
        "dry-run took too long ({:?})",
        started.elapsed()
    );

    let report: serde_json::Value = serde_json::from_slice(&output.stdout)?;
    assert_eq!(report.get("dry_run").and_then(|v| v.as_bool()), Some(true));
    assert_eq!(report.get("files").and_then(|v| v.as_u64()), Some(2));
    assert_eq!(report.get("total_bytes").and_then(|v| v.as_u64()), Some(12));
    let mut paths: Vec<&str> = report["entries"]
        .as_array()
        .ok_or("missing entries array")?
        .iter()
        .filter_map(|e| e.get("path").and_then(|p| p.as_str()))
        .collect();
    paths.sort_unstable();
    assert_eq!(paths, vec!["myproj/alpha.txt", "myproj/sub/beta.bin"]);
    Ok(())
}

#[test]
fn cli_send_missing_path_fails_fast_before_mdns() -> Result<(), Box<dyn std::error::Error>> {
    let tmp = tempfile::tempdir()?;
    let missing = tmp.path().join("definitely-does-not-exist");

    let started = Instant::now();
    let output = Command::new(env!("CARGO_BIN_EXE_gitler"))
        .args(["send"])
        .arg(&missing)
        .args(["--timeout", "10"])
        .output()?;
    let elapsed = started.elapsed();

    assert!(!output.status.success(), "missing path must exit non-zero");
    assert!(
        elapsed < Duration::from_millis(1500),
        "missing path took {elapsed:?}, expected < 1.5s (must fail before mDNS scan)"
    );
    Ok(())
}

fn spawn_cli_receiver(
    output_dir: &Path,
) -> Result<(ChildGuard, u16, String), Box<dyn std::error::Error>> {
    let mut child = Command::new(env!("CARGO_BIN_EXE_gitler"))
        .args([
            "receive",
            "--once",
            "--accept-all",
            "--bind",
            "127.0.0.1",
            "--json",
            "--output",
        ])
        .arg(output_dir)
        .stdout(Stdio::piped())
        .stderr(Stdio::piped())
        .spawn()?;

    let stdout = child
        .stdout
        .take()
        .ok_or("failed to capture receiver stdout")?;
    let mut reader = BufReader::new(stdout);
    let mut ready_line = String::new();
    let read_bytes = reader.read_line(&mut ready_line)?;
    assert!(
        read_bytes > 0,
        "receiver exited before printing ready JSON line"
    );
    let ready: serde_json::Value = serde_json::from_str(&ready_line)?;
    assert_eq!(ready.get("event").and_then(|v| v.as_str()), Some("ready"));
    let port = ready
        .get("port")
        .and_then(|v| v.as_u64())
        .ok_or("missing port in ready event")? as u16;
    let fingerprint = ready
        .get("fingerprint")
        .and_then(|v| v.as_str())
        .ok_or("missing fingerprint in ready event")?
        .to_owned();
    Ok((
        ChildGuard {
            child: Some(child),
            _stdout: Some(reader),
        },
        port,
        fingerprint,
    ))
}

#[test]
fn cli_direct_connect_addr_and_fingerprint_transfers_end_to_end(
) -> Result<(), Box<dyn std::error::Error>> {
    let src_tmp = tempfile::tempdir()?;
    let out_tmp = tempfile::tempdir()?;
    let payload: Vec<u8> = (0..(400 * 1024)).map(|i| (i % 251) as u8).collect();
    let src_file = src_tmp.path().join("direct.bin");
    std::fs::write(&src_file, &payload)?;

    // Subcase 1: matching address and fingerprint succeeds end-to-end.
    let (receiver_guard, port, fingerprint) = spawn_cli_receiver(out_tmp.path())?;
    let addr = format!("127.0.0.1:{port}");
    let send_out = Command::new(env!("CARGO_BIN_EXE_gitler"))
        .args(["send"])
        .arg(&src_file)
        .args(["--addr", &addr, "--fingerprint", &fingerprint, "--json"])
        .output()?;
    assert!(
        send_out.status.success(),
        "cli direct send failed: stdout={} stderr={}",
        String::from_utf8_lossy(&send_out.stdout),
        String::from_utf8_lossy(&send_out.stderr)
    );
    let summary: serde_json::Value = serde_json::from_slice(&send_out.stdout)?;
    assert_eq!(
        summary.get("event").and_then(|v| v.as_str()),
        Some("completed")
    );
    assert_eq!(summary.get("role").and_then(|v| v.as_str()), Some("sender"));
    assert_eq!(summary.get("files").and_then(|v| v.as_u64()), Some(1));
    assert_eq!(
        summary.get("total_bytes").and_then(|v| v.as_u64()),
        Some(payload.len() as u64)
    );
    let recv_status = receiver_guard.wait()?;
    assert!(recv_status.success(), "cli receiver exited with failure");
    assert_eq!(std::fs::read(out_tmp.path().join("direct.bin"))?, payload);
    assert_no_part_files(out_tmp.path())?;

    // Subcase 2: wrong fingerprint fails cleanly without writing a file.
    let out_tmp_bad = tempfile::tempdir()?;
    let (bad_receiver_guard, bad_port, bad_fp) = spawn_cli_receiver(out_tmp_bad.path())?;
    let mut wrong_fp = bad_fp;
    let replacement = if wrong_fp.starts_with('0') { "1" } else { "0" };
    wrong_fp.replace_range(0..1, replacement);
    let bad_addr = format!("127.0.0.1:{bad_port}");
    let bad_send = Command::new(env!("CARGO_BIN_EXE_gitler"))
        .args(["send"])
        .arg(&src_file)
        .args(["--addr", &bad_addr, "--fingerprint", &wrong_fp, "--json"])
        .output()?;
    assert!(
        !bad_send.status.success(),
        "cli direct send with wrong fingerprint must fail"
    );
    assert!(collect_all_files(out_tmp_bad.path())?.is_empty());
    drop(bad_receiver_guard);
    Ok(())
}
