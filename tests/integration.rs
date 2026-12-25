//! Behavioral, adversarial protocol, lifecycle, and CLI end-to-end integration tests.

use std::{
    collections::BTreeSet,
    io::{BufRead, BufReader, Read, Write},
    net::{Ipv4Addr, SocketAddr, SocketAddrV4},
    path::{Path, PathBuf},
    process::{Child, Command, ExitStatus, Stdio},
    sync::{Arc, Mutex},
    time::{Duration, Instant},
};

use bytes::Bytes;
use gitler::{
    discovery::{discover_peers_fast, Peer},
    error::GitlerError,
    protocol::{
        read_manifest_chunks, read_message, read_status, write_batch_header, write_manifest_chunks,
        write_message, write_single_file_header, write_u32_be, ManifestEntry, TransferHeader,
        TransferResponse, BATCH_END_SENTINEL, HASH_ALGORITHM, VERSION,
    },
    security::{pinned_client_config, Identity},
    transfer::{
        handle_connection, receive_files_with_events, send_collected_files_with_events, send_files,
        send_files_with_events, ApprovalFuture, ApprovalHandler, ApprovalRequest, AutoApprove,
        ConnectionConfig, EventSink, ReceiveOptions, RejectAll, TransferError, TransferEvent,
        TransferId, TransferMetrics, TransferStats, APPROVAL_TIMEOUT, SMALL_FILE_THRESHOLD,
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
    sync::{mpsc, watch, Notify},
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
    spawn_receiver_with_events(
        output,
        max_size,
        max_total_size,
        Some(APPROVAL_TIMEOUT),
        approval,
        shutdown,
        None,
    )
}

fn spawn_receiver_with_events(
    output: PathBuf,
    max_size: u64,
    max_total_size: u64,
    approval_timeout: Option<Duration>,
    approval: Arc<dyn ApprovalHandler>,
    shutdown: Option<watch::Receiver<bool>>,
    events: Option<EventSink>,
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
        approval_timeout,
        shutdown,
    };
    let server = tokio::spawn(async move {
        let incoming = endpoint
            .accept()
            .await
            .ok_or(TransferError::EndpointClosed)?;
        handle_connection(incoming, &config, approval, events.as_ref()).await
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
                approval_timeout: Some(APPROVAL_TIMEOUT),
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

// =============================================================================
// E. 0.3.0 Lifecycle, Correlated Events, Timeout, and Lock-Free Telemetry Tests
// =============================================================================

fn drain_events(rx: &mut mpsc::UnboundedReceiver<TransferEvent>) -> Vec<TransferEvent> {
    let mut out = Vec::new();
    while let Ok(event) = rx.try_recv() {
        out.push(event);
    }
    out
}

fn event_kind(event: &TransferEvent) -> &'static str {
    match event {
        TransferEvent::ReceiverReady { .. } => "ReceiverReady",
        TransferEvent::Prepared { .. } => "Prepared",
        TransferEvent::Connecting { .. } => "Connecting",
        TransferEvent::Connected { .. } => "Connected",
        TransferEvent::Negotiating { .. } => "Negotiating",
        TransferEvent::AwaitingApproval { .. } => "AwaitingApproval",
        TransferEvent::Approved { .. } => "Approved",
        TransferEvent::Finalizing { .. } => "Finalizing",
        TransferEvent::FileSaved { .. } => "FileSaved",
        TransferEvent::TransferCompleted { .. } => "TransferCompleted",
        TransferEvent::TransferDeclined { .. } => "TransferDeclined",
        TransferEvent::TransferCancelled { .. } => "TransferCancelled",
        TransferEvent::TransferFailed { .. } => "TransferFailed",
        _ => "Unknown",
    }
}

fn is_terminal(event: &TransferEvent) -> bool {
    matches!(
        event,
        TransferEvent::TransferCompleted { .. }
            | TransferEvent::TransferDeclined { .. }
            | TransferEvent::TransferCancelled { .. }
            | TransferEvent::TransferFailed { .. }
    )
}

fn event_transfer_id(event: &TransferEvent) -> Option<TransferId> {
    match event {
        TransferEvent::ReceiverReady { .. } => None,
        TransferEvent::Prepared { transfer_id, .. }
        | TransferEvent::Connecting { transfer_id, .. }
        | TransferEvent::Connected { transfer_id, .. }
        | TransferEvent::Negotiating { transfer_id, .. }
        | TransferEvent::AwaitingApproval { transfer_id, .. }
        | TransferEvent::Approved { transfer_id, .. }
        | TransferEvent::Finalizing { transfer_id, .. }
        | TransferEvent::FileSaved { transfer_id, .. }
        | TransferEvent::TransferCompleted { transfer_id, .. }
        | TransferEvent::TransferDeclined { transfer_id, .. }
        | TransferEvent::TransferCancelled { transfer_id, .. }
        | TransferEvent::TransferFailed { transfer_id, .. } => Some(*transfer_id),
        _ => None,
    }
}

fn assert_single_terminal(events: &[TransferEvent]) -> TransferId {
    let ids: BTreeSet<TransferId> = events.iter().filter_map(event_transfer_id).collect();
    assert_eq!(ids.len(), 1, "expected exactly 1 transfer_id, got {ids:?}");
    let id = *ids.iter().next().unwrap();
    let terminals: Vec<&str> = events
        .iter()
        .filter(|e| is_terminal(e))
        .map(event_kind)
        .collect();
    assert_eq!(
        terminals.len(),
        1,
        "expected exactly 1 terminal event for transfer {id}, got {terminals:?} (all: {:?})",
        events.iter().map(event_kind).collect::<Vec<_>>()
    );
    assert!(
        events.last().is_some_and(is_terminal),
        "terminal event must be last for transfer {id}"
    );
    id
}

#[tokio::test]
async fn lifecycle_success_emits_ordered_events_and_accurate_metrics(
) -> Result<(), Box<dyn std::error::Error>> {
    let src_tmp = tempfile::tempdir()?;
    let out_tmp = tempfile::tempdir()?;
    let root = src_tmp.path().join("combo");
    std::fs::create_dir_all(&root)?;

    let large_data = vec![0x42_u8; SMALL_FILE_THRESHOLD as usize + 4096];
    let small_a = b"alpha-small".to_vec();
    let small_b = b"beta-small-payload".to_vec();
    std::fs::write(root.join("large.bin"), &large_data)?;
    std::fs::write(root.join("a.txt"), &small_a)?;
    std::fs::write(root.join("b.txt"), &small_b)?;
    let total_bytes = (large_data.len() + small_a.len() + small_b.len()) as u64;

    let (recv_tx, mut recv_rx) = mpsc::unbounded_channel();
    let (send_tx, mut send_rx) = mpsc::unbounded_channel();
    let receiver = spawn_receiver_with_events(
        out_tmp.path().to_path_buf(),
        u64::MAX,
        u64::MAX,
        Some(APPROVAL_TIMEOUT),
        Arc::new(AutoApprove),
        None,
        Some(recv_tx),
    )?;
    let peer = peer_for(&receiver);

    timeout(
        TEST_TIMEOUT,
        send_files_with_events(&[root], &peer, Some(&send_tx)),
    )
    .await??;
    timeout(TEST_TIMEOUT, receiver.server).await???;

    let send_events = drain_events(&mut send_rx);
    let recv_events = drain_events(&mut recv_rx);
    let _send_id = assert_single_terminal(&send_events);
    let _recv_id = assert_single_terminal(&recv_events);

    let send_phases: Vec<&str> = send_events.iter().map(event_kind).collect();
    assert_eq!(
        send_phases,
        vec![
            "Prepared",
            "Connecting",
            "Connected",
            "Negotiating",
            "AwaitingApproval",
            "Approved",
            "Finalizing",
            "TransferCompleted",
        ]
    );

    let recv_phases_no_saves: Vec<&str> = recv_events
        .iter()
        .filter(|e| !matches!(e, TransferEvent::FileSaved { .. }))
        .map(event_kind)
        .collect();
    assert_eq!(
        recv_phases_no_saves,
        vec![
            "Connected",
            "Negotiating",
            "AwaitingApproval",
            "Approved",
            "Finalizing",
            "TransferCompleted",
        ]
    );

    let saved_count = recv_events
        .iter()
        .filter(|e| matches!(e, TransferEvent::FileSaved { .. }))
        .count();
    assert_eq!(saved_count, 3);

    let send_metrics: Arc<TransferMetrics> = send_events
        .iter()
        .find_map(|e| match e {
            TransferEvent::Approved { metrics, .. } => Some(Arc::clone(metrics)),
            _ => None,
        })
        .ok_or("missing sender Approved metrics")?;
    let recv_metrics: Arc<TransferMetrics> = recv_events
        .iter()
        .find_map(|e| match e {
            TransferEvent::Approved { metrics, .. } => Some(Arc::clone(metrics)),
            _ => None,
        })
        .ok_or("missing receiver Approved metrics")?;

    for (label, metrics) in [("sender", send_metrics), ("receiver", recv_metrics)] {
        let snap = metrics.snapshot();
        assert_eq!(snap.bytes_transferred, total_bytes, "{label} bytes");
        assert_eq!(snap.files_committed, 3, "{label} files_committed");
        assert_eq!(snap.active_streams, 0, "{label} active_streams");
        assert!(
            snap.sampled_file_index.is_some_and(|i| i < 3),
            "{label} sampled_file_index: {:?}",
            snap.sampled_file_index
        );
    }

    Ok(())
}

#[tokio::test]
async fn lifecycle_declined_pre_approval_failure_and_disconnect_emit_single_terminal(
) -> Result<(), Box<dyn std::error::Error>> {
    // 1. Declined transfer emits TransferDeclined on both sides with zero files saved.
    {
        let src_tmp = tempfile::tempdir()?;
        let out_tmp = tempfile::tempdir()?;
        let src_file = src_tmp.path().join("secret.txt");
        std::fs::write(&src_file, b"nope")?;
        let (recv_tx, mut recv_rx) = mpsc::unbounded_channel();
        let (send_tx, mut send_rx) = mpsc::unbounded_channel();
        let receiver = spawn_receiver_with_events(
            out_tmp.path().to_path_buf(),
            u64::MAX,
            u64::MAX,
            Some(APPROVAL_TIMEOUT),
            Arc::new(RejectAll),
            None,
            Some(recv_tx),
        )?;
        let peer = peer_for(&receiver);

        let _ = timeout(
            TEST_TIMEOUT,
            send_files_with_events(&[src_file], &peer, Some(&send_tx)),
        )
        .await?
        .unwrap_err();
        let _ = timeout(TEST_TIMEOUT, receiver.server).await??.unwrap_err();

        let send_events = drain_events(&mut send_rx);
        let recv_events = drain_events(&mut recv_rx);
        assert_single_terminal(&send_events);
        assert_single_terminal(&recv_events);
        assert!(matches!(
            send_events.last(),
            Some(TransferEvent::TransferDeclined { outgoing: true, .. })
        ));
        assert!(matches!(
            recv_events.last(),
            Some(TransferEvent::TransferDeclined {
                outgoing: false,
                ..
            })
        ));
        assert!(collect_all_files(out_tmp.path())?.is_empty());
    }

    // 2. Pre-approval rejection (oversized file and path traversal) emits TransferFailed.
    for (label, manifest, max_size) in [
        (
            "oversized",
            vec![ManifestEntry {
                path: "huge.bin".to_owned(),
                size: 101,
            }],
            100_u64,
        ),
        (
            "traversal",
            vec![ManifestEntry {
                path: "../escape.txt".to_owned(),
                size: 4,
            }],
            u64::MAX,
        ),
    ] {
        let out_tmp = tempfile::tempdir()?;
        let (recv_tx, mut recv_rx) = mpsc::unbounded_channel();
        let receiver = spawn_receiver_with_events(
            out_tmp.path().to_path_buf(),
            max_size,
            u64::MAX,
            Some(APPROVAL_TIMEOUT),
            Arc::new(AutoApprove),
            None,
            Some(recv_tx),
        )?;
        let (endpoint, conn) = connect_raw(receiver.address, receiver.fingerprint).await?;
        let response = send_control(&conn, &v3_header(&manifest), &manifest).await?;
        assert!(!response.accepted, "{label}");
        let _ = timeout(TEST_TIMEOUT, receiver.server).await??.unwrap_err();

        let recv_events = drain_events(&mut recv_rx);
        assert_single_terminal(&recv_events);
        assert!(
            matches!(
                recv_events.last(),
                Some(TransferEvent::TransferFailed {
                    outgoing: false,
                    files_committed: 0,
                    ..
                })
            ),
            "{label}: unexpected terminal event {:?}",
            recv_events.last()
        );
        assert!(collect_all_files(out_tmp.path())?.is_empty());
        endpoint.close(0_u32.into(), b"done");
    }

    // 3. Sender disconnect during approval emits TransferCancelled on receiver.
    {
        let out_tmp = tempfile::tempdir()?;
        let started = Arc::new(Notify::new());
        let (recv_tx, mut recv_rx) = mpsc::unbounded_channel();
        let receiver = spawn_receiver_with_events(
            out_tmp.path().to_path_buf(),
            u64::MAX,
            u64::MAX,
            Some(APPROVAL_TIMEOUT),
            Arc::new(PendingApproval {
                started: Arc::clone(&started),
            }),
            None,
            Some(recv_tx),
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
        conn.close(0_u32.into(), b"gone");
        let _ = timeout(CANCEL_TIMEOUT, receiver.server)
            .await??
            .unwrap_err();

        let recv_events = drain_events(&mut recv_rx);
        assert_single_terminal(&recv_events);
        assert!(matches!(
            recv_events.last(),
            Some(TransferEvent::TransferCancelled {
                outgoing: false,
                files_committed: 0,
                ..
            })
        ));
        endpoint.close(0_u32.into(), b"done");
    }

    Ok(())
}

#[tokio::test]
async fn lifecycle_partial_batch_digest_failure_reports_exact_files_committed(
) -> Result<(), Box<dyn std::error::Error>> {
    let out_tmp = tempfile::tempdir()?;
    let (recv_tx, mut recv_rx) = mpsc::unbounded_channel();
    let receiver = spawn_receiver_with_events(
        out_tmp.path().to_path_buf(),
        u64::MAX,
        u64::MAX,
        Some(APPROVAL_TIMEOUT),
        Arc::new(AutoApprove),
        None,
        Some(recv_tx),
    )?;
    let (endpoint, conn) = connect_raw(receiver.address, receiver.fingerprint).await?;

    let good_payload = b"valid-first-file";
    let bad_payload = b"corrupt-second-file";
    let manifest = vec![
        ManifestEntry {
            path: "first.txt".to_owned(),
            size: good_payload.len() as u64,
        },
        ManifestEntry {
            path: "second.txt".to_owned(),
            size: bad_payload.len() as u64,
        },
    ];
    assert!(
        send_control(&conn, &v3_header(&manifest), &manifest)
            .await?
            .accepted
    );

    let (mut send, mut recv) = conn.open_bi().await?;
    write_batch_header(&mut send).await?;

    // File 0: valid digest -> wait until committed on disk so partial-commit state is deterministic
    // (sending file 1 immediately can race `cancel_flag` aborting the queued writer task).
    write_u32_be(&mut send, 0).await?;
    send.write_chunk(Bytes::copy_from_slice(good_payload))
        .await?;
    let good_digest = *blake3::hash(good_payload).as_bytes();
    send.write_chunk(Bytes::copy_from_slice(&good_digest))
        .await?;

    let mut recv_events = Vec::new();
    timeout(TEST_TIMEOUT, async {
        loop {
            match recv_rx.recv().await {
                Some(event) => {
                    let saved_first = matches!(&event, TransferEvent::FileSaved { index: 0, .. });
                    recv_events.push(event);
                    if saved_first {
                        break Ok::<(), Box<dyn std::error::Error>>(());
                    }
                }
                None => {
                    break Err("receiver event channel closed before FileSaved(0)".into());
                }
            }
        }
    })
    .await??;

    // File 1: corrupted digest -> rejected before creating file.
    write_u32_be(&mut send, 1).await?;
    send.write_chunk(Bytes::copy_from_slice(bad_payload))
        .await?;
    let mut bad_digest = *blake3::hash(bad_payload).as_bytes();
    bad_digest[0] ^= 0xff;
    send.write_chunk(Bytes::copy_from_slice(&bad_digest))
        .await?;
    write_u32_be(&mut send, BATCH_END_SENTINEL).await?;
    send.finish()?;

    assert!(timeout(TEST_TIMEOUT, read_status(&mut recv))
        .await??
        .is_err());
    let recv_err = timeout(TEST_TIMEOUT, receiver.server).await??.unwrap_err();
    assert!(matches!(
        recv_err,
        GitlerError::Transfer(TransferError::DigestMismatch)
    ));

    recv_events.extend(drain_events(&mut recv_rx));
    assert_single_terminal(&recv_events);
    assert!(
        matches!(
            recv_events.last(),
            Some(TransferEvent::TransferFailed {
                outgoing: false,
                files_committed: 1,
                ..
            })
        ),
        "expected TransferFailed with files_committed=1, got {:?}",
        recv_events.last()
    );
    let metrics = recv_events
        .iter()
        .find_map(|e| match e {
            TransferEvent::Approved { metrics, .. } => Some(Arc::clone(metrics)),
            _ => None,
        })
        .ok_or("missing Approved metrics")?;
    assert_eq!(metrics.snapshot().active_streams, 0);
    assert_eq!(metrics.snapshot().files_committed, 1);
    assert!(out_tmp.path().join("first.txt").exists());
    assert!(!out_tmp.path().join("second.txt").exists());
    assert_no_part_files(out_tmp.path())?;
    endpoint.close(0_u32.into(), b"done");
    Ok(())
}

struct TimeoutThenApprove {
    attempts: Arc<std::sync::atomic::AtomicUsize>,
    hang_count: usize,
}

impl ApprovalHandler for TimeoutThenApprove {
    fn approve<'a>(&'a self, _request: &'a ApprovalRequest) -> ApprovalFuture<'a> {
        let attempt = self
            .attempts
            .fetch_add(1, std::sync::atomic::Ordering::Relaxed);
        let hang_count = self.hang_count;
        Box::pin(async move {
            if attempt < hang_count {
                std::future::pending::<Result<bool, TransferError>>().await
            } else {
                Ok(true)
            }
        })
    }
}

#[tokio::test]
async fn approval_timeout_rejects_cleanly_and_releases_permits(
) -> Result<(), Box<dyn std::error::Error>> {
    let src_tmp = tempfile::tempdir()?;
    let out_tmp = tempfile::tempdir()?;
    let src_file = src_tmp.path().join("after_timeout.txt");
    std::fs::write(&src_file, b"permit-released")?;

    let (shutdown_tx, shutdown_rx) = watch::channel(false);
    let (recv_tx, mut recv_rx) = mpsc::unbounded_channel();
    let approval = Arc::new(TimeoutThenApprove {
        attempts: Arc::new(std::sync::atomic::AtomicUsize::new(0)),
        hang_count: 8,
    });
    let options = ReceiveOptions {
        output: out_tmp.path().to_path_buf(),
        name: "timeout-test".to_owned(),
        once: false,
        max_size: u64::MAX,
        max_total_size: u64::MAX,
        accept_all: false,
        bind: Ipv4Addr::LOCALHOST,
        port: 0,
        approval_timeout: Some(Duration::from_millis(80)),
    };
    let receiver_task = tokio::spawn(async move {
        receive_files_with_events(options, approval, Some(&recv_tx), Some(shutdown_rx)).await
    });

    // Wait for ReceiverReady to learn port and fingerprint.
    let (port, fingerprint, local_addresses) = timeout(TEST_TIMEOUT, async {
        loop {
            match recv_rx.recv().await {
                Some(TransferEvent::ReceiverReady {
                    port,
                    fingerprint,
                    local_addresses,
                    ..
                }) => {
                    break Ok::<_, Box<dyn std::error::Error + Send + Sync>>((
                        port,
                        fingerprint,
                        local_addresses,
                    ))
                }
                Some(_) => continue,
                None => break Err("receiver event channel closed before ReceiverReady".into()),
            }
        }
    })
    .await?
    .map_err(|e| std::io::Error::other(e.to_string()))?;
    assert_eq!(local_addresses, vec![Ipv4Addr::LOCALHOST]);

    let address: SocketAddr = SocketAddrV4::new(Ipv4Addr::LOCALHOST, port).into();

    // Exhaust all 8 concurrency permits with connections that time out during approval.
    let mut stalled = tokio::task::JoinSet::new();
    for i in 0..8usize {
        stalled.spawn(async move {
            let (ep, conn) = connect_raw(address, fingerprint)
                .await
                .map_err(|e| e.to_string())?;
            let manifest = vec![ManifestEntry {
                path: format!("stalled-{i}.txt"),
                size: 4,
            }];
            let resp = send_control(&conn, &v3_header(&manifest), &manifest)
                .await
                .map_err(|e| e.to_string())?;
            assert!(!resp.accepted);
            assert!(
                resp.message.contains("timed out"),
                "expected timeout reason, got: {}",
                resp.message
            );
            ep.close(0_u32.into(), b"done");
            Ok::<(), String>(())
        });
    }
    while let Some(res) = timeout(TEST_TIMEOUT, stalled.join_next()).await? {
        res??;
    }

    // Wait deterministically for all 8 TransferFailed events (permits drop right after return).
    let mut collected_events = Vec::new();
    let mut failed_seen = 0usize;
    timeout(TEST_TIMEOUT, async {
        while failed_seen < 8 {
            match recv_rx.recv().await {
                Some(event) => {
                    if matches!(event, TransferEvent::TransferFailed { .. }) {
                        failed_seen += 1;
                    }
                    collected_events.push(event);
                }
                None => {
                    return Err::<(), Box<dyn std::error::Error>>(
                        "receiver event channel closed before 8 TransferFailed events".into(),
                    );
                }
            }
        }
        Ok(())
    })
    .await??;
    let peer = Peer {
        id: hex::encode(&fingerprint[..6]),
        name: "timeout-test".to_owned(),
        address,
        fingerprint,
    };
    timeout(TEST_TIMEOUT, send_files(&[src_file], &peer)).await??;
    assert_eq!(
        tokio::fs::read(out_tmp.path().join("after_timeout.txt")).await?,
        b"permit-released"
    );

    shutdown_tx.send(true)?;
    timeout(TEST_TIMEOUT, receiver_task).await???;

    collected_events.extend(drain_events(&mut recv_rx));
    let mut per_id: std::collections::BTreeMap<TransferId, Vec<TransferEvent>> =
        std::collections::BTreeMap::new();
    for event in collected_events {
        if let Some(id) = event_transfer_id(&event) {
            per_id.entry(id).or_default().push(event);
        }
    }
    assert_eq!(per_id.len(), 9);
    let mut timeouts = 0;
    let mut completed = 0;
    for group in per_id.values() {
        assert_single_terminal(group);
        match group.last() {
            Some(TransferEvent::TransferFailed {
                files_committed: 0,
                reason,
                ..
            }) if reason.contains("timed out") => timeouts += 1,
            Some(TransferEvent::TransferCompleted { files: 1, .. }) => completed += 1,
            other => panic!("unexpected terminal event: {other:?}"),
        }
    }
    assert_eq!(timeouts, 8);
    assert_eq!(completed, 1);
    Ok(())
}

#[tokio::test]
async fn concurrent_incoming_transfers_isolate_ids_events_and_metrics(
) -> Result<(), Box<dyn std::error::Error>> {
    let src_tmp = tempfile::tempdir()?;
    let out_tmp = tempfile::tempdir()?;
    let dir_a = src_tmp.path().join("alpha");
    let dir_b = src_tmp.path().join("beta");
    std::fs::create_dir_all(&dir_a)?;
    std::fs::create_dir_all(&dir_b)?;

    let payload_a = vec![0x11_u8; 4096];
    let payload_b1 = vec![0x22_u8; 8192];
    let payload_b2 = vec![0x33_u8; 2048];
    std::fs::write(dir_a.join("only_a.bin"), &payload_a)?;
    std::fs::write(dir_b.join("b_one.bin"), &payload_b1)?;
    std::fs::write(dir_b.join("b_two.bin"), &payload_b2)?;

    let identity = Identity::generate()?;
    let fingerprint = identity.fingerprint;
    let endpoint = create_server_endpoint(
        identity.server_config,
        SocketAddrV4::new(Ipv4Addr::LOCALHOST, 0).into(),
    )?;
    let peer = Peer {
        id: hex::encode(&fingerprint[..6]),
        name: "concurrent-events".to_owned(),
        address: endpoint.local_addr()?,
        fingerprint,
    };

    let both_arrived = Arc::new(tokio::sync::Barrier::new(2));
    struct BarrierApproval(Arc<tokio::sync::Barrier>);
    impl ApprovalHandler for BarrierApproval {
        fn approve<'a>(&'a self, _request: &'a ApprovalRequest) -> ApprovalFuture<'a> {
            let barrier = Arc::clone(&self.0);
            Box::pin(async move {
                barrier.wait().await;
                Ok(true)
            })
        }
    }

    let (recv_tx, mut recv_rx) = mpsc::unbounded_channel();
    let output = out_tmp.path().to_path_buf();
    let approval: Arc<dyn ApprovalHandler> = Arc::new(BarrierApproval(both_arrived));
    let server = tokio::spawn(async move {
        let mut handlers = tokio::task::JoinSet::new();
        for _ in 0..2 {
            let incoming = endpoint
                .accept()
                .await
                .ok_or(TransferError::EndpointClosed)?;
            let config = ConnectionConfig {
                output: output.clone(),
                max_size: u64::MAX,
                max_total_size: u64::MAX,
                approval_timeout: Some(APPROVAL_TIMEOUT),
                shutdown: None,
            };
            let approval = Arc::clone(&approval);
            let tx = recv_tx.clone();
            handlers.spawn(async move {
                handle_connection(incoming, &config, approval, Some(&tx)).await
            });
        }
        while let Some(res) = handlers.join_next().await {
            res.map_err(|e| TransferError::TaskJoin(e.to_string()))??;
        }
        Ok::<(), GitlerError>(())
    });

    let peer_a = peer.clone();
    let peer_b = peer;
    let send_a = tokio::spawn(async move { send_files(&[dir_a], &peer_a).await });
    let send_b = tokio::spawn(async move { send_files(&[dir_b], &peer_b).await });

    timeout(TEST_TIMEOUT, send_a).await???;
    timeout(TEST_TIMEOUT, send_b).await???;
    timeout(TEST_TIMEOUT, server).await???;

    let mut per_id: std::collections::BTreeMap<TransferId, Vec<TransferEvent>> =
        std::collections::BTreeMap::new();
    for event in drain_events(&mut recv_rx) {
        if let Some(id) = event_transfer_id(&event) {
            per_id.entry(id).or_default().push(event);
        }
    }
    assert_eq!(per_id.len(), 2);

    let mut seen_sizes = BTreeSet::new();
    for group in per_id.values() {
        let id = assert_single_terminal(group);
        let (file_count, total_bytes, metrics, manifest) = group
            .iter()
            .find_map(|e| match e {
                TransferEvent::Approved {
                    file_count,
                    total_bytes,
                    metrics,
                    manifest,
                    ..
                } => Some((
                    *file_count,
                    *total_bytes,
                    Arc::clone(metrics),
                    Arc::clone(manifest),
                )),
                _ => None,
            })
            .ok_or("missing Approved event")?;
        seen_sizes.insert((file_count, total_bytes));
        let snap = metrics.snapshot();
        assert_eq!(snap.bytes_transferred, total_bytes, "transfer {id}");
        assert_eq!(snap.files_committed, file_count as u64, "transfer {id}");
        assert_eq!(snap.active_streams, 0, "transfer {id}");
        for event in group {
            if let TransferEvent::FileSaved { index, path, .. } = event {
                assert_eq!(&manifest[*index].path, path, "cross-contaminated FileSaved");
            }
        }
    }
    assert_eq!(seen_sizes, BTreeSet::from([(1, 4096_u64), (2, 10240_u64)]));
    Ok(())
}

#[tokio::test]
async fn large_small_file_batch_suppresses_file_saved_events_when_info_disabled(
) -> Result<(), Box<dyn std::error::Error>> {
    if tracing::enabled!(tracing::Level::INFO) {
        return Ok(());
    }
    let src_tmp = tempfile::tempdir()?;
    let out_tmp = tempfile::tempdir()?;
    let root = src_tmp.path().join("many_small");
    std::fs::create_dir_all(&root)?;
    for i in 0..25usize {
        std::fs::write(root.join(format!("f-{i:02}.txt")), format!("data-{i}"))?;
    }

    let (recv_tx, mut recv_rx) = mpsc::unbounded_channel();
    let receiver = spawn_receiver_with_events(
        out_tmp.path().to_path_buf(),
        u64::MAX,
        u64::MAX,
        Some(APPROVAL_TIMEOUT),
        Arc::new(AutoApprove),
        None,
        Some(recv_tx),
    )?;
    let peer = peer_for(&receiver);

    timeout(TEST_TIMEOUT, send_files(&[root], &peer)).await??;
    timeout(TEST_TIMEOUT, receiver.server).await???;

    let recv_events = drain_events(&mut recv_rx);
    assert_single_terminal(&recv_events);
    let saved_events = recv_events
        .iter()
        .filter(|e| matches!(e, TransferEvent::FileSaved { .. }))
        .count();
    assert_eq!(saved_events, 0);
    Ok(())
}

// =============================================================================
// F. Machine-Mode Purity Matrix, Adversarial CLI Sanitization & 50k Scale Tests
// =============================================================================

const CLI_TIMEOUT: Duration = Duration::from_secs(12);

fn unique_test_name(prefix: &str) -> String {
    let nanos = std::time::SystemTime::now()
        .duration_since(std::time::UNIX_EPOCH)
        .map_or(0, |d| d.subsec_nanos());
    format!("{prefix}-{}-{nanos}", std::process::id())
}

fn clean_cli_command() -> Command {
    let mut cmd = Command::new(env!("CARGO_BIN_EXE_gitler"));
    for key in [
        "NO_COLOR",
        "CLICOLOR",
        "CLICOLOR_FORCE",
        "GITLER_PLAIN",
        "TERM",
    ] {
        cmd.env_remove(key);
    }
    cmd.env("TERM", "xterm-256color");
    cmd.env("LANG", "C.UTF-8");
    cmd
}

struct ChildCapture {
    status: ExitStatus,
    stdout: Vec<u8>,
    stderr: Vec<u8>,
}

fn wait_child_output_with_timeout(
    mut child: Child,
    deadline_after: Duration,
) -> Result<ChildCapture, Box<dyn std::error::Error>> {
    let stdout_pipe = child.stdout.take();
    let stderr_pipe = child.stderr.take();

    let stdout_thread = std::thread::spawn(move || -> std::io::Result<Vec<u8>> {
        let mut buf = Vec::new();
        if let Some(mut pipe) = stdout_pipe {
            pipe.read_to_end(&mut buf)?;
        }
        Ok(buf)
    });
    let stderr_thread = std::thread::spawn(move || -> std::io::Result<Vec<u8>> {
        let mut buf = Vec::new();
        if let Some(mut pipe) = stderr_pipe {
            pipe.read_to_end(&mut buf)?;
        }
        Ok(buf)
    });

    let deadline = Instant::now() + deadline_after;
    let status = loop {
        if let Some(status) = child.try_wait()? {
            break status;
        }
        if Instant::now() >= deadline {
            let _ = child.kill();
            let _ = child.wait();
            let _ = stdout_thread.join();
            let _ = stderr_thread.join();
            return Err(format!("child process timed out after {deadline_after:?}").into());
        }
        std::thread::sleep(Duration::from_millis(20));
    };

    let stdout = stdout_thread
        .join()
        .map_err(|_| "stdout reader thread panicked")??;
    let stderr = stderr_thread
        .join()
        .map_err(|_| "stderr reader thread panicked")??;
    Ok(ChildCapture {
        status,
        stdout,
        stderr,
    })
}

fn discover_peer_by_name_blocking(
    name: &str,
    total_timeout: Duration,
) -> Result<Peer, Box<dyn std::error::Error>> {
    let rt = tokio::runtime::Builder::new_current_thread()
        .enable_all()
        .build()?;
    let deadline = Instant::now() + total_timeout;
    let lower = name.to_ascii_lowercase();
    loop {
        let remaining = deadline.saturating_duration_since(Instant::now());
        if remaining.is_zero() {
            return Err(format!("timed out discovering mDNS peer `{name}`").into());
        }
        let scan = remaining.min(Duration::from_secs(2));
        let peers = rt.block_on(discover_peers_fast(scan, Some(name)))?;
        if let Some(peer) = peers
            .into_iter()
            .find(|p| p.name.to_ascii_lowercase().contains(&lower))
        {
            return Ok(peer);
        }
    }
}

fn is_printable_ascii_or_whitespace(text: &str) -> bool {
    text.chars()
        .all(|ch| (' '..='~').contains(&ch) || ch.is_ascii_whitespace())
}

#[test]
fn cli_json_and_quiet_stdout_purity_matrix() -> Result<(), Box<dyn std::error::Error>> {
    // 1. `gitler doctor --json`: valid JSON, zero ANSI escapes, exact required keys.
    {
        let output = clean_cli_command().args(["doctor", "--json"]).output()?;
        assert!(
            output.status.success(),
            "doctor --json failed: stderr={}",
            String::from_utf8_lossy(&output.stderr)
        );
        assert!(
            !output.stdout.contains(&0x1b),
            "doctor --json leaked ANSI escape bytes: {:?}",
            String::from_utf8_lossy(&output.stdout)
        );
        let report: serde_json::Value = serde_json::from_slice(&output.stdout)?;
        let obj = report
            .as_object()
            .ok_or("doctor --json output must be a JSON object")?;
        for key in [
            "version",
            "protocol",
            "os",
            "arch",
            "hostname",
            "udp_recv_buffer",
            "udp_send_buffer",
            "udp_error",
            "mdns_ok",
            "mdns_error",
            "local_ipv4",
            "firewall_checklist",
        ] {
            assert!(obj.contains_key(key), "doctor --json missing key `{key}`");
        }
        assert_eq!(
            obj.get("version").and_then(|v| v.as_str()),
            Some(env!("CARGO_PKG_VERSION"))
        );
        assert_eq!(
            obj.get("protocol").and_then(|v| v.as_str()),
            Some("v3 (gitler/3)")
        );
        assert!(obj.get("mdns_ok").and_then(|v| v.as_bool()).is_some());
        assert!(obj.get("local_ipv4").and_then(|v| v.as_array()).is_some());
        assert!(obj
            .get("firewall_checklist")
            .and_then(|v| v.as_array())
            .is_some());
    }

    // Prepare fixture directory for dry-run and transfer purity checks.
    let src_tmp = tempfile::tempdir()?;
    let dry_dir = src_tmp.path().join("dry");
    std::fs::create_dir_all(&dry_dir)?;
    let small_data = b"tiny payload".to_vec();
    let large_data = vec![0x3c_u8; SMALL_FILE_THRESHOLD as usize + 512];
    std::fs::write(dry_dir.join("small.txt"), &small_data)?;
    std::fs::write(dry_dir.join("large.bin"), &large_data)?;
    let expected_total = (small_data.len() + large_data.len()) as u64;

    // 2. `gitler send <dir> --dry-run --json`: valid JSON, zero ANSI escapes.
    {
        let output = clean_cli_command()
            .args(["send"])
            .arg(&dry_dir)
            .args(["--dry-run", "--json"])
            .output()?;
        assert!(
            output.status.success(),
            "send --dry-run --json failed: stderr={}",
            String::from_utf8_lossy(&output.stderr)
        );
        assert!(
            !output.stdout.contains(&0x1b),
            "send --dry-run --json leaked ANSI escape bytes"
        );
        let parsed: serde_json::Value = serde_json::from_slice(&output.stdout)?;
        assert_eq!(parsed.get("dry_run").and_then(|v| v.as_bool()), Some(true));
        assert_eq!(parsed.get("files").and_then(|v| v.as_u64()), Some(2));
        assert_eq!(
            parsed.get("total_bytes").and_then(|v| v.as_u64()),
            Some(expected_total)
        );
        assert_eq!(
            parsed
                .get("entries")
                .and_then(|v| v.as_array())
                .map(Vec::len),
            Some(2)
        );
    }

    // 3. `gitler send <dir> --dry-run --quiet`: strictly empty stdout.
    {
        let output = clean_cli_command()
            .args(["send"])
            .arg(&dry_dir)
            .args(["--dry-run", "--quiet"])
            .output()?;
        assert!(
            output.status.success(),
            "send --dry-run --quiet failed: stderr={}",
            String::from_utf8_lossy(&output.stderr)
        );
        assert!(
            output.stdout.is_empty(),
            "send --dry-run --quiet must emit empty stdout, got: {:?}",
            String::from_utf8_lossy(&output.stdout)
        );
    }

    // 4. `receive --once --accept-all --bind 127.0.0.1 --quiet` + `send --quiet`:
    //    strictly empty stdout on BOTH sender and receiver, exact bytes delivered, zero `.part`.
    {
        let out_tmp = tempfile::tempdir()?;
        let rx_name = unique_test_name("quiet-rx");
        let single_file = src_tmp.path().join("quiet_payload.bin");
        let payload: Vec<u8> = (0..(64 * 1024 + 19)).map(|i| (i % 241) as u8).collect();
        std::fs::write(&single_file, &payload)?;

        let recv_child = clean_cli_command()
            .args([
                "receive",
                "--once",
                "--accept-all",
                "--bind",
                "127.0.0.1",
                "--quiet",
                "--name",
                &rx_name,
                "--output",
            ])
            .arg(out_tmp.path())
            .stdin(Stdio::null())
            .stdout(Stdio::piped())
            .stderr(Stdio::piped())
            .spawn()?;

        let peer = match discover_peer_by_name_blocking(&rx_name, Duration::from_secs(8)) {
            Ok(peer) => peer,
            Err(err) => {
                let _ = wait_child_output_with_timeout(recv_child, Duration::from_millis(50));
                return Err(err);
            }
        };
        let addr = peer.address.to_string();
        let fp = hex::encode(peer.fingerprint);

        let send_out = clean_cli_command()
            .args(["send"])
            .arg(&single_file)
            .args(["--addr", &addr, "--fingerprint", &fp, "--quiet"])
            .output()?;
        assert!(
            send_out.status.success(),
            "quiet send failed: stderr={}",
            String::from_utf8_lossy(&send_out.stderr)
        );
        assert!(
            send_out.stdout.is_empty(),
            "quiet send stdout must be empty, got: {:?}",
            String::from_utf8_lossy(&send_out.stdout)
        );

        let recv = wait_child_output_with_timeout(recv_child, CLI_TIMEOUT)?;
        assert!(
            recv.status.success(),
            "quiet receive failed: stderr={}",
            String::from_utf8_lossy(&recv.stderr)
        );
        assert!(
            recv.stdout.is_empty(),
            "quiet receive stdout must be empty, got: {:?}",
            String::from_utf8_lossy(&recv.stdout)
        );
        assert_eq!(
            std::fs::read(out_tmp.path().join("quiet_payload.bin"))?,
            payload
        );
        assert_no_part_files(out_tmp.path())?;
    }

    // 5. `receive --once --bind 127.0.0.1 --json` WITHOUT `--accept-all` when stdin is piped:
    //    must NOT auto-accept, emit valid JSON only on stdout, warn on stderr, reject sender,
    //    and write zero files.
    {
        let out_tmp = tempfile::tempdir()?;
        let src_file = src_tmp.path().join("unapproved.txt");
        std::fs::write(&src_file, b"must not be auto-accepted")?;

        let mut recv_child = clean_cli_command()
            .args([
                "receive",
                "--once",
                "--bind",
                "127.0.0.1",
                "--json",
                "--output",
            ])
            .arg(out_tmp.path())
            .stdin(Stdio::piped())
            .stdout(Stdio::piped())
            .stderr(Stdio::piped())
            .spawn()?;

        let stdout = recv_child
            .stdout
            .take()
            .ok_or("failed to capture receiver stdout")?;
        let mut reader = BufReader::new(stdout);
        let mut ready_line = String::new();
        let read_bytes = reader.read_line(&mut ready_line)?;
        assert!(read_bytes > 0, "receiver exited before emitting ready JSON");
        assert!(
            !ready_line.as_bytes().contains(&0x1b),
            "ready JSON leaked ANSI escape"
        );
        let ready: serde_json::Value = serde_json::from_str(&ready_line)?;
        assert_eq!(ready.get("event").and_then(|v| v.as_str()), Some("ready"));
        assert_eq!(
            ready.get("accept_all").and_then(|v| v.as_bool()),
            Some(false)
        );
        let port = ready
            .get("port")
            .and_then(|v| v.as_u64())
            .ok_or("missing port in ready event")? as u16;
        let fp = ready
            .get("fingerprint")
            .and_then(|v| v.as_str())
            .ok_or("missing fingerprint in ready event")?
            .to_owned();

        let stdout_thread = std::thread::spawn(move || -> std::io::Result<Vec<u8>> {
            let mut rest = Vec::new();
            reader.read_to_end(&mut rest)?;
            Ok(rest)
        });

        let addr = format!("127.0.0.1:{port}");
        let send_out = clean_cli_command()
            .args(["send"])
            .arg(&src_file)
            .args(["--addr", &addr, "--fingerprint", &fp, "--plain"])
            .output()?;
        assert!(
            !send_out.status.success(),
            "sender must be rejected when non-TTY receiver lacks --accept-all"
        );

        let recv = wait_child_output_with_timeout(recv_child, CLI_TIMEOUT)?;
        let rest_stdout = stdout_thread
            .join()
            .map_err(|_| "stdout reader thread panicked")??;
        assert!(
            !recv.status.success(),
            "non-TTY receiver without --accept-all must exit non-zero on rejected transfer"
        );
        assert!(
            !rest_stdout.contains(&0x1b),
            "receiver --json stdout leaked ANSI escapes"
        );
        let rest_text = String::from_utf8(rest_stdout)?;
        for line in rest_text.lines().filter(|l| !l.trim().is_empty()) {
            let _: serde_json::Value = serde_json::from_str(line).map_err(|err| {
                format!("non-JSON prose leaked onto --json stdout line {line:?}: {err}")
            })?;
        }
        let stderr_text = String::from_utf8_lossy(&recv.stderr);
        assert!(
            stderr_text.contains("warning: interactive approval needs a terminal"),
            "expected non-interactive warning on stderr, got: {stderr_text:?}"
        );
        assert!(collect_all_files(out_tmp.path())?.is_empty());
        assert_no_part_files(out_tmp.path())?;
    }

    Ok(())
}

#[test]
fn cli_plain_ascii_and_no_color_modes() -> Result<(), Box<dyn std::error::Error>> {
    struct DoctorCase<'a> {
        label: &'a str,
        args: &'a [&'a str],
        envs: &'a [(&'a str, &'a str)],
        require_ascii: bool,
    }

    let doctor_cases = [
        DoctorCase {
            label: "--plain",
            args: &["doctor", "--plain"],
            envs: &[],
            require_ascii: false,
        },
        DoctorCase {
            label: "--ascii",
            args: &["doctor", "--ascii"],
            envs: &[],
            require_ascii: true,
        },
        DoctorCase {
            label: "NO_COLOR=1",
            args: &["doctor"],
            envs: &[("NO_COLOR", "1")],
            require_ascii: false,
        },
        DoctorCase {
            label: "TERM=dumb",
            args: &["doctor"],
            envs: &[("TERM", "dumb")],
            require_ascii: true,
        },
        DoctorCase {
            label: "GITLER_PLAIN=1",
            args: &["doctor"],
            envs: &[("GITLER_PLAIN", "1")],
            require_ascii: false,
        },
    ];

    for case in doctor_cases {
        let mut cmd = clean_cli_command();
        cmd.args(case.args);
        for (key, val) in case.envs {
            cmd.env(key, val);
        }
        let output = cmd.output()?;
        assert!(
            output.status.success(),
            "doctor ({}) failed: stderr={}",
            case.label,
            String::from_utf8_lossy(&output.stderr)
        );
        assert!(
            !output.stdout.contains(&0x1b),
            "doctor ({}) leaked ANSI escape bytes",
            case.label
        );
        let text = String::from_utf8(output.stdout)?;
        if case.require_ascii {
            assert!(
                is_printable_ascii_or_whitespace(&text),
                "doctor ({}) emitted non-ASCII characters: {text:?}",
                case.label
            );
        }
        assert!(
            !text.to_ascii_lowercase().contains("lan healthy"),
            "doctor ({}) falsely claimed LAN healthy: {text:?}",
            case.label
        );
        assert!(
            !text.contains("<path>"),
            "doctor ({}) emitted stale <path> placeholder: {text:?}",
            case.label
        );
        #[cfg(feature = "tui")]
        if text.contains("Started and stopped") {
            assert!(
                text.contains("LAN peer discovery was not tested."),
                "doctor ({}) omitted honest mDNS caveat: {text:?}",
                case.label
            );
        }
        #[cfg(not(feature = "tui"))]
        if text.to_ascii_lowercase().contains("start/stop ok") {
            assert!(
                text.contains("does not test LAN peer discovery"),
                "doctor ({}) omitted honest mDNS caveat: {text:?}",
                case.label
            );
        }
    }

    // `gitler send <dir> --dry-run --plain --ascii`
    {
        let tmp = tempfile::tempdir()?;
        let dir = tmp.path().join("split");
        std::fs::create_dir_all(&dir)?;
        std::fs::write(
            dir.join("big.bin"),
            vec![0xab_u8; SMALL_FILE_THRESHOLD as usize + 1024],
        )?;
        std::fs::write(dir.join("one.txt"), b"0123456789")?;
        std::fs::write(dir.join("two.txt"), b"hello world")?;

        let output = clean_cli_command()
            .args(["send"])
            .arg(&dir)
            .args(["--dry-run", "--plain", "--ascii"])
            .output()?;
        assert!(
            output.status.success(),
            "send --dry-run --plain --ascii failed: stderr={}",
            String::from_utf8_lossy(&output.stderr)
        );
        assert!(
            !output.stdout.contains(&0x1b),
            "dry-run --plain --ascii leaked ANSI escape bytes"
        );
        let text = String::from_utf8(output.stdout)?;
        assert!(
            is_printable_ascii_or_whitespace(&text),
            "dry-run --plain --ascii emitted non-ASCII: {text:?}"
        );
        assert!(
            text.contains("3 files"),
            "unexpected dry-run text: {text:?}"
        );
        #[cfg(feature = "tui")]
        {
            assert!(
                text.contains("1 streamed (>="),
                "expected accurate streamed count in dry-run card: {text:?}"
            );
            assert!(
                text.contains("2 batched (<"),
                "expected accurate batched count in dry-run card: {text:?}"
            );
        }
    }

    // `gitler peers --watch --plain` and `gitler peers --watch --json` must exit non-zero quickly.
    for args in [
        &["peers", "--watch", "--plain"][..],
        &["peers", "--watch", "--json"][..],
    ] {
        let child = clean_cli_command()
            .args(args)
            .stdin(Stdio::null())
            .stdout(Stdio::piped())
            .stderr(Stdio::piped())
            .spawn()?;
        let capture = wait_child_output_with_timeout(child, Duration::from_secs(5))?;
        assert!(
            !capture.status.success(),
            "expected non-zero exit for `{args:?}`, got {:?}",
            capture.status
        );
    }

    Ok(())
}

#[test]
fn cli_receive_once_declined_and_malformed_preserve_exit_status(
) -> Result<(), Box<dyn std::error::Error>> {
    // Subcase 1: `receive --once --bind 127.0.0.1 --plain` with piped `n\n` refuses auto-accept,
    // writes zero files, leaves zero `.part` files, and exits non-zero.
    {
        let src_tmp = tempfile::tempdir()?;
        let out_tmp = tempfile::tempdir()?;
        let src_file = src_tmp.path().join("nope.txt");
        std::fs::write(&src_file, b"do not write")?;
        let rx_name = unique_test_name("plain-decline");

        let mut recv_child = clean_cli_command()
            .args([
                "receive",
                "--once",
                "--bind",
                "127.0.0.1",
                "--plain",
                "--name",
                &rx_name,
                "--output",
            ])
            .arg(out_tmp.path())
            .stdin(Stdio::piped())
            .stdout(Stdio::piped())
            .stderr(Stdio::piped())
            .spawn()?;
        if let Some(mut stdin) = recv_child.stdin.take() {
            let _ = stdin.write_all(b"n\n");
        }

        let peer = match discover_peer_by_name_blocking(&rx_name, Duration::from_secs(8)) {
            Ok(peer) => peer,
            Err(err) => {
                let _ = wait_child_output_with_timeout(recv_child, Duration::from_millis(50));
                return Err(err);
            }
        };
        let addr = peer.address.to_string();
        let fp = hex::encode(peer.fingerprint);

        let send_out = clean_cli_command()
            .args(["send"])
            .arg(&src_file)
            .args(["--addr", &addr, "--fingerprint", &fp, "--plain"])
            .output()?;
        assert!(
            !send_out.status.success(),
            "sender must fail when plain piped receiver rejects transfer"
        );

        let recv = wait_child_output_with_timeout(recv_child, CLI_TIMEOUT)?;
        assert!(
            !recv.status.success(),
            "receive --once --plain must exit non-zero on rejected transfer"
        );
        assert!(collect_all_files(out_tmp.path())?.is_empty());
        assert_no_part_files(out_tmp.path())?;
    }

    // Subcase 2: `receive --once --accept-all --bind 127.0.0.1 --plain` against raw QUIC peer
    // sending unsupported protocol version 2 exits non-zero cleanly.
    {
        let out_tmp = tempfile::tempdir()?;
        let rx_name = unique_test_name("plain-v2");

        let recv_child = clean_cli_command()
            .args([
                "receive",
                "--once",
                "--accept-all",
                "--bind",
                "127.0.0.1",
                "--plain",
                "--name",
                &rx_name,
                "--output",
            ])
            .arg(out_tmp.path())
            .stdin(Stdio::null())
            .stdout(Stdio::piped())
            .stderr(Stdio::piped())
            .spawn()?;

        let peer = match discover_peer_by_name_blocking(&rx_name, Duration::from_secs(8)) {
            Ok(peer) => peer,
            Err(err) => {
                let _ = wait_child_output_with_timeout(recv_child, Duration::from_millis(50));
                return Err(err);
            }
        };

        let rt = tokio::runtime::Builder::new_current_thread()
            .enable_all()
            .build()?;
        let response = rt.block_on(async {
            let (endpoint, conn) = connect_raw(peer.address, peer.fingerprint).await?;
            let bad_header = TransferHeader {
                version: 2,
                total_files: 1,
                total_bytes: 5,
                hash_algorithm: HASH_ALGORITHM.to_owned(),
            };
            let resp = send_control(&conn, &bad_header, &[]).await?;
            endpoint.close(0_u32.into(), b"done");
            Ok::<TransferResponse, Box<dyn std::error::Error>>(resp)
        })?;
        assert!(
            !response.accepted,
            "receiver must reject protocol version 2"
        );

        let recv = wait_child_output_with_timeout(recv_child, CLI_TIMEOUT)?;
        assert!(
            !recv.status.success(),
            "receive --once --accept-all --plain must exit non-zero on malformed v2 header"
        );
        assert!(collect_all_files(out_tmp.path())?.is_empty());
        assert_no_part_files(out_tmp.path())?;
    }

    Ok(())
}

#[tokio::test]
async fn cli_error_output_sanitizes_adversarial_peer_rejection(
) -> Result<(), Box<dyn std::error::Error>> {
    let src_tmp = tempfile::tempdir()?;
    let src_file = src_tmp.path().join("probe.txt");
    tokio::fs::write(&src_file, b"hello").await?;

    let identity = Identity::generate()?;
    let fp_hex = hex::encode(identity.fingerprint);
    let endpoint = create_server_endpoint(
        identity.server_config,
        SocketAddrV4::new(Ipv4Addr::LOCALHOST, 0).into(),
    )?;
    let addr = endpoint.local_addr()?.to_string();

    let server = tokio::spawn(async move {
        let incoming = endpoint
            .accept()
            .await
            .ok_or_else(|| "endpoint closed before sender connected".to_owned())?;
        let connection = incoming.await.map_err(|e| e.to_string())?;
        let (mut send, mut recv) = connection.accept_bi().await.map_err(|e| e.to_string())?;
        let header: TransferHeader = read_message(&mut recv).await.map_err(|e| e.to_string())?;
        let expected = usize::try_from(header.total_files).ok();
        let _manifest = read_manifest_chunks(&mut recv, expected)
            .await
            .map_err(|e| e.to_string())?;
        let hostile = "\x1b[31mFAKE\x1b]0;pwn\x07\u{202E}evil";
        write_message(&mut send, &TransferResponse::rejected(hostile))
            .await
            .map_err(|e| e.to_string())?;
        send.finish().map_err(|e| e.to_string())?;
        // Wait until the sender reads the rejection and closes the connection so an immediate
        // `CONNECTION_CLOSE` does not race ahead of the control-stream response.
        let _ = timeout(Duration::from_secs(5), connection.closed()).await;
        endpoint.close(0_u32.into(), b"rejected");
        Ok::<(), String>(())
    });

    let output = tokio::task::spawn_blocking(move || {
        clean_cli_command()
            .args(["send"])
            .arg(&src_file)
            .args(["--addr", &addr, "--fingerprint", &fp_hex, "--plain"])
            .output()
    })
    .await??;

    timeout(TEST_TIMEOUT, server)
        .await??
        .map_err(std::io::Error::other)?;

    assert!(
        !output.status.success(),
        "send must exit non-zero on peer rejection"
    );
    let stderr = String::from_utf8_lossy(&output.stderr);
    assert!(
        stderr.contains("FAKEevil"),
        "expected sanitized rejection text on stderr, got: {stderr:?}"
    );
    assert!(!stderr.contains('\x1b'), "ESC leaked to stderr: {stderr:?}");
    assert!(!stderr.contains('\x07'), "BEL leaked to stderr: {stderr:?}");
    assert!(
        !stderr.contains('\u{202E}'),
        "bidi override leaked to stderr: {stderr:?}"
    );
    assert!(
        !stderr.contains("pwn"),
        "OSC payload leaked to stderr: {stderr:?}"
    );
    Ok(())
}

struct CapturingApproval {
    approve: bool,
    captured: Arc<Mutex<Option<Arc<[ManifestEntry]>>>>,
}

impl ApprovalHandler for CapturingApproval {
    fn approve<'a>(&'a self, request: &'a ApprovalRequest) -> ApprovalFuture<'a> {
        let mut slot = self
            .captured
            .lock()
            .unwrap_or_else(|poisoned| poisoned.into_inner());
        *slot = Some(Arc::clone(&request.files));
        let approve = self.approve;
        Box::pin(async move { Ok(approve) })
    }
}

#[tokio::test]
async fn large_manifest_50k_files_approval_memory_and_responsiveness(
) -> Result<(), Box<dyn std::error::Error>> {
    const ENTRY_COUNT: usize = 50_000;
    let manifest: Vec<ManifestEntry> = (0..ENTRY_COUNT)
        .map(|i| ManifestEntry {
            path: format!("d{:02}/f{i:05}.bin", i / 1_000),
            size: 1,
        })
        .collect();

    // Subcase A: Approval shares the exact same `Arc<[ManifestEntry]>` allocation with events.
    {
        let out_tmp = tempfile::tempdir()?;
        let captured = Arc::new(Mutex::new(None));
        let (recv_tx, mut recv_rx) = mpsc::unbounded_channel();
        let receiver = spawn_receiver_with_events(
            out_tmp.path().to_path_buf(),
            u64::MAX,
            u64::MAX,
            Some(APPROVAL_TIMEOUT),
            Arc::new(CapturingApproval {
                approve: true,
                captured: Arc::clone(&captured),
            }),
            None,
            Some(recv_tx),
        )?;

        let started = Instant::now();
        let (endpoint, conn) = connect_raw(receiver.address, receiver.fingerprint).await?;
        let response = send_control(&conn, &v3_header(&manifest), &manifest).await?;
        let elapsed = started.elapsed();
        assert!(response.accepted, "expected 50k manifest approval");
        assert!(
            elapsed < Duration::from_secs(10),
            "50k manifest approval took too long: {elapsed:?}"
        );

        conn.close(0_u32.into(), b"closing after approval check");
        let _recv_res = timeout(TEST_TIMEOUT, receiver.server).await??;
        endpoint.close(0_u32.into(), b"done");

        let approved_manifest = drain_events(&mut recv_rx)
            .into_iter()
            .find_map(|event| match event {
                TransferEvent::Approved {
                    file_count,
                    manifest,
                    ..
                } => {
                    assert_eq!(file_count, ENTRY_COUNT);
                    Some(manifest)
                }
                _ => None,
            })
            .ok_or("missing Approved event for 50k manifest")?;

        let captured_manifest = captured
            .lock()
            .unwrap_or_else(|poisoned| poisoned.into_inner())
            .take()
            .ok_or("ApprovalHandler did not capture 50k manifest")?;
        assert_eq!(captured_manifest.len(), ENTRY_COUNT);
        assert!(
            Arc::ptr_eq(&captured_manifest, &approved_manifest),
            "expected zero-copy shared Arc<[ManifestEntry]> between approval and events"
        );
        assert!(collect_all_files(out_tmp.path())?.is_empty());
        assert_no_part_files(out_tmp.path())?;
    }

    // Subcase B: Rejection handles 50k manifest promptly with zero files written.
    {
        let out_tmp = tempfile::tempdir()?;
        let captured = Arc::new(Mutex::new(None));
        let receiver = spawn_receiver(
            out_tmp.path().to_path_buf(),
            u64::MAX,
            u64::MAX,
            Arc::new(CapturingApproval {
                approve: false,
                captured: Arc::clone(&captured),
            }),
            None,
        )?;

        let started = Instant::now();
        let (endpoint, conn) = connect_raw(receiver.address, receiver.fingerprint).await?;
        let response = send_control(&conn, &v3_header(&manifest), &manifest).await?;
        let elapsed = started.elapsed();
        assert!(!response.accepted, "expected 50k manifest rejection");
        assert!(
            elapsed < Duration::from_secs(10),
            "50k manifest rejection took too long: {elapsed:?}"
        );

        let recv_err = timeout(TEST_TIMEOUT, receiver.server).await??.unwrap_err();
        assert!(
            matches!(recv_err, GitlerError::Transfer(TransferError::Declined)),
            "expected Declined for rejected 50k manifest, got: {recv_err:?}"
        );
        let captured_len = captured
            .lock()
            .unwrap_or_else(|poisoned| poisoned.into_inner())
            .as_ref()
            .map(|slice| slice.len());
        assert_eq!(captured_len, Some(ENTRY_COUNT));
        assert!(collect_all_files(out_tmp.path())?.is_empty());
        assert_no_part_files(out_tmp.path())?;
        endpoint.close(0_u32.into(), b"done");
    }

    Ok(())
}

#[test]
fn cli_plain_ascii_error_output_has_no_ansi_or_unicode_even_with_clicolor_force(
) -> Result<(), Box<dyn std::error::Error>> {
    let missing = tempfile::tempdir()?.path().join("does-not-exist-file.bin");
    let output = clean_cli_command()
        .env("CLICOLOR_FORCE", "1")
        .args(["--plain", "--ascii", "send"])
        .arg(&missing)
        .output()?;

    assert!(
        !output.status.success(),
        "expected non-zero exit for missing input path"
    );
    assert!(
        !output.stderr.contains(&0x1b),
        "ANSI escape leaked onto stderr despite --plain --ascii: {:?}",
        String::from_utf8_lossy(&output.stderr)
    );
    let stderr = String::from_utf8(output.stderr)?;
    assert!(
        is_printable_ascii_or_whitespace(&stderr),
        "non-ASCII leaked onto stderr despite --plain --ascii: {stderr:?}"
    );
    Ok(())
}

#[test]
fn cli_clap_parse_error_sanitizes_ansi_and_bidi_controls() -> Result<(), Box<dyn std::error::Error>>
{
    let hostile_timeout = "\x1b[31mFAKE\u{202E}evil";
    let output = clean_cli_command()
        .args(["peers", "--timeout", hostile_timeout])
        .output()?;

    assert!(
        !output.status.success(),
        "expected non-zero exit for invalid --timeout value"
    );
    assert!(
        !output.stderr.contains(&0x1b),
        "ANSI escape leaked from clap parse error: {:?}",
        String::from_utf8_lossy(&output.stderr)
    );
    let stderr = String::from_utf8_lossy(&output.stderr);
    assert!(
        !stderr.contains('\u{202E}'),
        "bidi override leaked from clap parse error: {stderr:?}"
    );
    Ok(())
}

#[test]
fn cli_peers_huge_timeout_rejected_cleanly_without_panic() -> Result<(), Box<dyn std::error::Error>>
{
    let child = clean_cli_command()
        .args(["peers", "--timeout", "18446744073709551615", "--plain"])
        .stdin(Stdio::null())
        .stdout(Stdio::piped())
        .stderr(Stdio::piped())
        .spawn()?;
    let capture = wait_child_output_with_timeout(child, Duration::from_secs(3))?;
    assert!(
        !capture.status.success(),
        "expected non-zero exit for huge --timeout"
    );
    let stderr = String::from_utf8_lossy(&capture.stderr);
    assert!(
        !stderr.contains("panicked at") && !stderr.contains("RUST_BACKTRACE"),
        "unexpected panic in stderr for huge --timeout: {stderr:?}"
    );
    Ok(())
}

#[test]
fn cli_plain_receiver_prints_full_fingerprint_and_concrete_address(
) -> Result<(), Box<dyn std::error::Error>> {
    let src_tmp = tempfile::tempdir()?;
    let out_tmp = tempfile::tempdir()?;
    let payload = b"plain-direct-connect-roundtrip-bytes".to_vec();
    let src_file = src_tmp.path().join("plain-direct.txt");
    std::fs::write(&src_file, &payload)?;

    let mut recv_child = clean_cli_command()
        .args([
            "receive",
            "--once",
            "--accept-all",
            "--bind",
            "127.0.0.1",
            "--plain",
            "--output",
        ])
        .arg(out_tmp.path())
        .stdin(Stdio::null())
        .stdout(Stdio::piped())
        .stderr(Stdio::piped())
        .spawn()?;

    let stdout = recv_child
        .stdout
        .take()
        .ok_or("failed to capture plain receiver stdout")?;
    let (line_tx, line_rx) = std::sync::mpsc::channel::<String>();
    let stdout_reader = std::thread::spawn(move || -> std::io::Result<String> {
        let mut reader = BufReader::new(stdout);
        let mut all = String::new();
        let mut line = String::new();
        loop {
            line.clear();
            let n = reader.read_line(&mut line)?;
            if n == 0 {
                break;
            }
            all.push_str(&line);
            let _ = line_tx.send(line.clone());
        }
        Ok(all)
    });

    let deadline = Instant::now() + CLI_TIMEOUT;
    let mut addr: Option<String> = None;
    let mut fingerprint: Option<String> = None;
    let mut ready_text = String::new();
    while addr.is_none() || fingerprint.is_none() {
        let remaining = deadline.saturating_duration_since(Instant::now());
        if remaining.is_zero() {
            let _ = recv_child.kill();
            let _ = recv_child.wait();
            return Err(format!(
                "timed out waiting for plain receiver ready info; saw: {ready_text:?}"
            )
            .into());
        }
        match line_rx.recv_timeout(remaining) {
            Ok(line) => {
                ready_text.push_str(&line);
                if let Some(rest) = line.trim().strip_prefix("Address:") {
                    let candidate = rest.trim();
                    if let Some(port_str) = candidate.strip_prefix("127.0.0.1:") {
                        if port_str.parse::<u16>().is_ok() {
                            addr = Some(candidate.to_owned());
                        }
                    }
                }
                if let Some(rest) = line.trim().strip_prefix("Fingerprint:") {
                    let candidate = rest.trim();
                    if candidate.len() == 64 && candidate.bytes().all(|b| b.is_ascii_hexdigit()) {
                        fingerprint = Some(candidate.to_owned());
                    }
                }
            }
            Err(_) => {
                let _ = recv_child.kill();
                let _ = recv_child.wait();
                return Err(format!(
                    "plain receiver exited before printing address & fingerprint; saw: {ready_text:?}"
                )
                .into());
            }
        }
    }

    let addr = addr.ok_or("missing loopback Address line")?;
    let fp = fingerprint.ok_or("missing 64-hex Fingerprint line")?;

    let send_out = clean_cli_command()
        .args(["send"])
        .arg(&src_file)
        .args(["--addr", &addr, "--fingerprint", &fp, "--plain"])
        .output()?;
    assert!(
        send_out.status.success(),
        "send using parsed plain receiver addr+fp failed: stderr={}",
        String::from_utf8_lossy(&send_out.stderr)
    );

    let recv = wait_child_output_with_timeout(recv_child, CLI_TIMEOUT)?;
    let _all_stdout = stdout_reader
        .join()
        .map_err(|_| "stdout reader thread panicked")??;
    assert!(
        recv.status.success(),
        "plain receiver failed: stderr={}",
        String::from_utf8_lossy(&recv.stderr)
    );
    assert_eq!(
        std::fs::read(out_tmp.path().join("plain-direct.txt"))?,
        payload
    );
    assert_no_part_files(out_tmp.path())?;
    Ok(())
}

#[tokio::test]
async fn cancelled_large_file_transfer_commits_no_files_after_terminal_event(
) -> Result<(), Box<dyn std::error::Error>> {
    const LARGE_BYTES: usize = 12 * 1024 * 1024;
    const PARTIAL_SEND_BYTES: usize = 2 * 1024 * 1024;

    let out_tmp = tempfile::tempdir()?;
    let (shutdown_tx, shutdown_rx) = watch::channel(false);
    let (recv_tx, mut recv_rx) = mpsc::unbounded_channel();
    let receiver = spawn_receiver_with_events(
        out_tmp.path().to_path_buf(),
        u64::MAX,
        u64::MAX,
        Some(APPROVAL_TIMEOUT),
        Arc::new(AutoApprove),
        Some(shutdown_rx),
        Some(recv_tx),
    )?;

    let (endpoint, conn) = connect_raw(receiver.address, receiver.fingerprint).await?;
    let manifest = vec![ManifestEntry {
        path: "large-cancel.bin".to_owned(),
        size: LARGE_BYTES as u64,
    }];
    let response = send_control(&conn, &v3_header(&manifest), &manifest).await?;
    assert!(response.accepted, "expected receiver to accept manifest");

    // Wait for Approved so we know transfer reached streaming stage.
    let mut collected_events = Vec::new();
    timeout(TEST_TIMEOUT, async {
        loop {
            match recv_rx.recv().await {
                Some(event) => {
                    let is_approved = matches!(event, TransferEvent::Approved { .. });
                    collected_events.push(event);
                    if is_approved {
                        break Ok::<(), Box<dyn std::error::Error>>(());
                    }
                }
                None => {
                    break Err("event channel closed before Approved".into());
                }
            }
        }
    })
    .await??;

    // Stream partial chunks so the large-file blocking writer creates a `.part` file.
    let (mut send, _recv) = conn.open_bi().await?;
    write_single_file_header(&mut send, 0).await?;
    let chunk = vec![0x5A_u8; 256 * 1024];
    let mut sent = 0usize;
    while sent < PARTIAL_SEND_BYTES {
        send.write_all(&chunk).await?;
        sent += chunk.len();
    }

    // Wait until a `.part` file exists (proving writer task actively opened staging file).
    let part_deadline = Instant::now() + Duration::from_secs(2);
    loop {
        let has_part = collect_all_files(out_tmp.path())?
            .iter()
            .any(|path| path.extension().and_then(|ext| ext.to_str()) == Some("part"));
        if has_part {
            break;
        }
        assert!(
            Instant::now() < part_deadline,
            "timed out waiting for .part staging file to appear before cancel"
        );
        tokio::time::sleep(Duration::from_millis(10)).await;
    }

    shutdown_tx.send(true)?;
    let recv_result = timeout(TEST_TIMEOUT, receiver.server).await??;
    assert!(
        recv_result.is_err(),
        "expected cancelled receiver error, got {recv_result:?}"
    );
    drop(send);
    endpoint.close(0_u32.into(), b"done");

    collected_events.extend(drain_events(&mut recv_rx));
    let terminal_committed = collected_events
        .iter()
        .find_map(|event| match event {
            TransferEvent::TransferCancelled {
                files_committed,
                outgoing: false,
                ..
            }
            | TransferEvent::TransferFailed {
                files_committed,
                outgoing: false,
                ..
            } => Some(*files_committed),
            _ => None,
        })
        .ok_or("missing TransferCancelled/TransferFailed terminal event")?;

    let files_after_terminal = collect_all_files(out_tmp.path())?;
    assert_eq!(
        terminal_committed as usize,
        files_after_terminal.len(),
        "files_committed mismatched disk state immediately after terminal event"
    );
    assert!(
        files_after_terminal.is_empty(),
        "expected zero committed files for cancelled incomplete large file, got: {files_after_terminal:?}"
    );
    assert_no_part_files(out_tmp.path())?;

    // Settle check proving no background writer task commits files after the terminal event.
    tokio::time::sleep(Duration::from_millis(100)).await;
    let files_after_settle = collect_all_files(out_tmp.path())?;
    assert_eq!(
        files_after_settle.len(),
        files_after_terminal.len(),
        "late file appeared after terminal event: {files_after_settle:?}"
    );
    assert_no_part_files(out_tmp.path())?;
    Ok(())
}

#[cfg(unix)]
fn open_dev_full() -> Result<Option<std::fs::File>, Box<dyn std::error::Error>> {
    match std::fs::OpenOptions::new().write(true).open("/dev/full") {
        Ok(file) => Ok(Some(file)),
        Err(err) if err.kind() == std::io::ErrorKind::NotFound => Ok(None),
        Err(err) => Err(err.into()),
    }
}

#[cfg(unix)]
#[test]
fn cli_json_receive_broken_stdout_exits_promptly_without_hanging(
) -> Result<(), Box<dyn std::error::Error>> {
    let Some(dev_full) = open_dev_full()? else {
        return Ok(());
    };
    let out_tmp = tempfile::tempdir()?;

    for variant in [
        vec!["receive", "--json", "--accept-all", "--bind", "127.0.0.1"],
        vec![
            "receive",
            "--once",
            "--json",
            "--accept-all",
            "--bind",
            "127.0.0.1",
        ],
    ] {
        let stdout_file = dev_full.try_clone()?;
        let child = clean_cli_command()
            .args(&variant)
            .arg("--output")
            .arg(out_tmp.path())
            .stdin(Stdio::null())
            .stdout(Stdio::from(stdout_file))
            .stderr(Stdio::piped())
            .spawn()?;

        let capture = wait_child_output_with_timeout(child, Duration::from_secs(5))?;
        assert!(
            !capture.status.success(),
            "expected non-zero exit for `{variant:?}` with /dev/full stdout"
        );
        assert_ne!(
            capture.status.code(),
            Some(101),
            "process panicked (exit 101) for `{variant:?}` with /dev/full stdout"
        );
        let stderr = String::from_utf8_lossy(&capture.stderr);
        assert!(
            !stderr.contains("panicked at"),
            "unexpected panic in stderr for `{variant:?}`: {stderr:?}"
        );
        assert!(
            stderr.contains("failed to write JSON output") || stderr.contains("JSON"),
            "expected JSON write failure message in stderr for `{variant:?}`, got: {stderr:?}"
        );
    }

    Ok(())
}

#[cfg(unix)]
#[test]
fn cli_plain_dry_run_broken_stdout_exits_cleanly_without_panic(
) -> Result<(), Box<dyn std::error::Error>> {
    let Some(dev_full) = open_dev_full()? else {
        return Ok(());
    };

    for args in [
        &["--plain", "send", "--dry-run", "Cargo.toml"][..],
        &["doctor", "--plain"][..],
    ] {
        let stdout_file = dev_full.try_clone()?;
        let child = clean_cli_command()
            .args(args)
            .stdin(Stdio::null())
            .stdout(Stdio::from(stdout_file))
            .stderr(Stdio::piped())
            .spawn()?;

        let capture = wait_child_output_with_timeout(child, Duration::from_secs(5))?;
        assert!(
            !capture.status.success(),
            "expected non-zero exit for `{args:?}` with /dev/full stdout"
        );
        assert_ne!(
            capture.status.code(),
            Some(101),
            "process panicked (exit 101) for `{args:?}` with /dev/full stdout"
        );
        let stderr = String::from_utf8_lossy(&capture.stderr);
        assert!(
            !stderr.contains("panicked at"),
            "unexpected panic in stderr for `{args:?}`: {stderr:?}"
        );
    }

    Ok(())
}
