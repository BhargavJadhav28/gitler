//! Local-network receiver discovery and advertisement via mDNS.

use std::{
    collections::HashMap,
    net::{IpAddr, Ipv4Addr, SocketAddr, SocketAddrV4},
    time::Duration,
};

use mdns_sd::{DaemonEvent, ResolvedService, ServiceDaemon, ServiceEvent, ServiceInfo};
use tokio::{
    task::JoinHandle,
    time::{timeout, Instant},
};
use tracing::warn;

use crate::protocol::VERSION;

/// mDNS service type used to advertise and discover `gitler` receivers.
pub const SERVICE_TYPE: &str = "_gitler._udp.local.";

const SELECTOR_SETTLE_WINDOW: Duration = Duration::from_millis(200);
const SHUTDOWN_TIMEOUT: Duration = Duration::from_millis(500);

/// A verified receiver discovered on the local network.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct Peer {
    /// Short hexadecimal identifier derived from the first 6 bytes of `fingerprint`.
    pub id: String,
    /// Human-readable device name advertised by the receiver.
    pub name: String,
    /// Reachable UDP socket address for the receiver's QUIC listener.
    pub address: SocketAddr,
    /// SHA-256 fingerprint of the receiver's ephemeral TLS certificate.
    pub fingerprint: [u8; 32],
}

/// Errors returned by mDNS discovery or service advertisement.
#[derive(Debug, thiserror::Error)]
pub enum DiscoveryError {
    /// Advertised device name was empty or exceeded the mDNS TXT record limit.
    #[error("device name must be 1 to 250 UTF-8 bytes")]
    InvalidName,

    /// An underlying `mdns-sd` daemon or browse operation failed.
    #[error("mDNS operation failed: {0}")]
    Mdns(String),
}

/// Active mDNS advertisement handle for a running receiver.
pub struct Advertisement {
    daemon: Option<ServiceDaemon>,
    monitor_task: JoinHandle<()>,
}

impl Advertisement {
    /// Publishes this receiver's mDNS service record.
    ///
    /// # Errors
    ///
    /// Returns [`DiscoveryError::InvalidName`] if `name` is empty or exceeds the mDNS TXT record
    /// byte limit (`"name=".len() + name.len() <= 255`), or [`DiscoveryError::Mdns`] if the mDNS
    /// daemon cannot be started, configured, or registered.
    pub fn publish(
        name: &str,
        port: u16,
        fingerprint: [u8; 32],
        bind: Ipv4Addr,
    ) -> Result<Self, DiscoveryError> {
        if name.trim().is_empty() || "name=".len() + name.len() > 255 {
            return Err(DiscoveryError::InvalidName);
        }
        let daemon = ServiceDaemon::new().map_err(mdns_error)?;
        let fingerprint_hex = hex::encode(fingerprint);
        let id = fingerprint_hex[..12].to_owned();
        let properties = HashMap::from([
            ("version".to_owned(), VERSION.to_string()),
            ("id".to_owned(), id.clone()),
            ("name".to_owned(), name.to_owned()),
            ("fingerprint".to_owned(), fingerprint_hex),
        ]);
        let host_name = format!("gitler-{id}.local.");
        let instance_name = instance_name(name, &id);
        let service = if bind.is_unspecified() {
            ServiceInfo::new(
                SERVICE_TYPE,
                &instance_name,
                &host_name,
                (),
                port,
                properties,
            )
            .map_err(mdns_error)?
            .enable_addr_auto()
        } else {
            ServiceInfo::new(
                SERVICE_TYPE,
                &instance_name,
                &host_name,
                IpAddr::V4(bind),
                port,
                properties,
            )
            .map_err(mdns_error)?
        };

        let monitor = daemon.monitor().map_err(mdns_error)?;
        let monitor_task = tokio::spawn(async move {
            while let Ok(event) = monitor.recv_async().await {
                if let DaemonEvent::Error(error) = event {
                    warn!(%error, "mDNS advertisement error");
                }
            }
        });
        if let Err(error) = daemon.register(service) {
            monitor_task.abort();
            spawn_daemon_shutdown(daemon);
            return Err(mdns_error(error));
        }

        Ok(Self {
            daemon: Some(daemon),
            monitor_task,
        })
    }

    /// Stops the background monitor task and shuts down the mDNS daemon on a blocking thread.
    pub async fn shutdown_async(&mut self) {
        self.monitor_task.abort();
        if let Some(daemon) = self.daemon.take() {
            let _ = tokio::task::spawn_blocking(move || shutdown_daemon_blocking(daemon)).await;
        }
    }

    /// Stops the background monitor task and triggers non-blocking daemon shutdown.
    pub fn shutdown(&mut self) {
        self.monitor_task.abort();
        if let Some(daemon) = self.daemon.take() {
            spawn_daemon_shutdown(daemon);
        }
    }
}

impl Drop for Advertisement {
    fn drop(&mut self) {
        self.monitor_task.abort();
        if let Some(daemon) = self.daemon.take() {
            spawn_daemon_shutdown(daemon);
        }
    }
}

/// Browses the local network for compatible `gitler` receivers until `duration` elapses.
///
/// # Errors
///
/// Returns [`DiscoveryError::Mdns`] if starting the browse or receiving daemon errors fails.
pub async fn discover_peers(duration: Duration) -> Result<Vec<Peer>, DiscoveryError> {
    discover_peers_fast(duration, None).await
}

/// Browses for compatible `gitler` receivers with early exit when `selector` is provided.
///
/// - On an exact 12-hex-character `id` match, discovery returns immediately.
/// - On a name substring or ID prefix match, the remaining wait is clamped to a short 200 ms
///   settle window so ambiguous matches are still detected.
///
/// # Errors
///
/// Returns [`DiscoveryError::Mdns`] if starting the browse or receiving daemon errors fails.
pub async fn discover_peers_fast(
    duration: Duration,
    selector: Option<&str>,
) -> Result<Vec<Peer>, DiscoveryError> {
    let daemon = ServiceDaemon::new().map_err(mdns_error)?;
    let mut guard = DaemonGuard(Some(daemon));
    let events = guard.daemon()?.browse(SERVICE_TYPE).map_err(mdns_error)?;
    let monitor = guard.daemon()?.monitor().map_err(mdns_error)?;

    let normalized_selector = selector.map(str::to_lowercase);
    let exact_id_query = normalized_selector
        .as_deref()
        .is_some_and(|q| q.len() == 12 && q.bytes().all(|b| b.is_ascii_hexdigit()));
    let mut settle_clamped = false;
    let mut deadline = Instant::now() + duration;
    let mut peers = HashMap::<[u8; 32], Peer>::new();

    loop {
        let remaining = deadline.saturating_duration_since(Instant::now());
        if remaining.is_zero() {
            break;
        }

        let next = timeout(remaining, async {
            tokio::select! {
                event = events.recv_async() => match event {
                    Ok(ServiceEvent::ServiceResolved(service)) => Ok(parse_peer(&service)),
                    Ok(_) => Ok(None),
                    Err(error) => Err(DiscoveryError::Mdns(error.to_string())),
                },
                event = monitor.recv_async() => match event {
                    Ok(DaemonEvent::Error(error)) => {
                        warn!(%error, "mDNS browse error");
                        Ok(None)
                    }
                    Ok(_) => Ok(None),
                    Err(error) => Err(DiscoveryError::Mdns(error.to_string())),
                },
            }
        })
        .await;

        match next {
            Ok(Ok(Some(peer))) => {
                if let Some(ref query) = normalized_selector {
                    if exact_id_query && peer.id.eq_ignore_ascii_case(query) {
                        peers.insert(peer.fingerprint, peer);
                        break;
                    }
                    if !settle_clamped && peer_matches_selector(&peer, query) {
                        deadline = deadline.min(Instant::now() + SELECTOR_SETTLE_WINDOW);
                        settle_clamped = true;
                    }
                }
                peers.insert(peer.fingerprint, peer);
            }
            Ok(Ok(None)) => {}
            Ok(Err(error)) => return Err(error),
            Err(_) => break,
        }
    }

    if let Some(daemon) = guard.take() {
        spawn_stop_and_shutdown(daemon);
    }

    let mut peers: Vec<_> = peers.into_values().collect();
    peers.sort_by_cached_key(|peer| peer.name.to_lowercase());
    Ok(peers)
}

fn peer_matches_selector(peer: &Peer, lowercase_query: &str) -> bool {
    peer.name.to_lowercase().contains(lowercase_query)
        || peer.id.to_lowercase().starts_with(lowercase_query)
}

/// Returns the local machine hostname, falling back to `"gitler-device"` when unavailable.
pub fn local_device_name() -> String {
    hostname::get()
        .ok()
        .and_then(|name| name.into_string().ok())
        .filter(|name| !name.trim().is_empty())
        .unwrap_or_else(|| "gitler-device".to_owned())
}

fn parse_peer(service: &ResolvedService) -> Option<Peer> {
    if service
        .get_property_val_str("version")?
        .parse::<u16>()
        .ok()?
        != VERSION
    {
        return None;
    }

    let advertised_id = service.get_property_val_str("id")?.trim();
    let fingerprint_hex = service.get_property_val_str("fingerprint")?;
    let mut fingerprint = [0_u8; 32];
    hex::decode_to_slice(fingerprint_hex, &mut fingerprint).ok()?;
    let id = hex::encode(&fingerprint[..6]);
    if !advertised_id.eq_ignore_ascii_case(&id) {
        return None;
    }

    let name = service
        .get_property_val_str("name")
        .map(str::trim)
        .filter(|name| !name.is_empty())
        .unwrap_or(&id)
        .to_owned();

    let mut addresses: Vec<Ipv4Addr> = service
        .get_addresses_v4()
        .into_iter()
        .filter(|address| !address.is_unspecified() && !address.is_multicast())
        .collect();
    addresses.sort_by_key(|address| (ipv4_rank(*address), *address));
    let address = SocketAddr::V4(SocketAddrV4::new(*addresses.first()?, service.get_port()));

    Some(Peer {
        id,
        name,
        address,
        fingerprint,
    })
}

/// Ranks candidate IPv4 addresses for LAN peer connectivity.
///
/// Lower tiers are preferred:
/// - Tier 0: `192.168.0.0/16` and `10.0.0.0/8` (standard LAN)
/// - Tier 1: `172.16.0.0/12` excluding `172.17.0.0/16` (private non-docker ranges)
/// - Tier 2: `172.17.0.0/16` (common Docker/WSL bridge) and other routable IPv4
/// - Tier 3: `169.254.0.0/16` (link-local)
/// - Tier 4: `127.0.0.0/8` (loopback)
pub(crate) fn ipv4_rank(address: Ipv4Addr) -> u8 {
    let [a, b, _, _] = address.octets();
    if address.is_loopback() {
        4
    } else if address.is_link_local() {
        3
    } else if (a == 192 && b == 168) || a == 10 {
        0
    } else if a == 172 && (16..=31).contains(&b) && b != 17 {
        1
    } else {
        2
    }
}

fn instance_name(name: &str, id: &str) -> String {
    let sanitized: String = name
        .chars()
        .filter(|character| character.is_ascii_alphanumeric() || matches!(character, '-' | '_'))
        .take(40)
        .collect();
    let prefix = if sanitized.is_empty() {
        "gitler"
    } else {
        &sanitized
    };
    format!("{prefix}-{id}")
}

fn mdns_error(error: mdns_sd::Error) -> DiscoveryError {
    DiscoveryError::Mdns(error.to_string())
}

fn shutdown_daemon_blocking(daemon: ServiceDaemon) {
    if let Ok(status) = daemon.shutdown() {
        let _ = status.recv_timeout(SHUTDOWN_TIMEOUT);
    }
}

fn spawn_daemon_shutdown(daemon: ServiceDaemon) {
    let _ = std::thread::Builder::new()
        .name("gitler-mdns-shutdown".to_owned())
        .spawn(move || shutdown_daemon_blocking(daemon));
}

fn spawn_stop_and_shutdown(daemon: ServiceDaemon) {
    let _ = std::thread::Builder::new()
        .name("gitler-mdns-shutdown".to_owned())
        .spawn(move || {
            let _ = daemon.stop_browse(SERVICE_TYPE);
            shutdown_daemon_blocking(daemon);
        });
}

struct DaemonGuard(Option<ServiceDaemon>);

impl DaemonGuard {
    fn daemon(&self) -> Result<&ServiceDaemon, DiscoveryError> {
        self.0
            .as_ref()
            .ok_or_else(|| DiscoveryError::Mdns("mDNS daemon already shut down".to_owned()))
    }

    fn take(&mut self) -> Option<ServiceDaemon> {
        self.0.take()
    }
}

impl Drop for DaemonGuard {
    fn drop(&mut self) {
        if let Some(daemon) = self.0.take() {
            spawn_stop_and_shutdown(daemon);
        }
    }
}

#[cfg(test)]
mod tests {
    use std::{collections::HashMap, net::SocketAddr};

    use mdns_sd::{ResolvedService, ServiceInfo};

    use crate::protocol::VERSION;

    use super::{instance_name, parse_peer, peer_matches_selector, Peer, SERVICE_TYPE};

    fn resolved_service(
        properties: HashMap<String, String>,
        addresses: &str,
    ) -> Result<ResolvedService, mdns_sd::Error> {
        Ok(ServiceInfo::new(
            SERVICE_TYPE,
            "peer",
            "peer.local.",
            addresses,
            4242,
            properties,
        )?
        .as_resolved_service())
    }

    fn properties(fingerprint: [u8; 32]) -> HashMap<String, String> {
        HashMap::from([
            ("version".to_owned(), VERSION.to_string()),
            ("id".to_owned(), hex::encode(&fingerprint[..6])),
            ("name".to_owned(), "workstation".to_owned()),
            ("fingerprint".to_owned(), hex::encode(fingerprint)),
        ])
    }

    #[test]
    fn instance_name_should_remove_dns_hostile_characters() {
        assert_eq!(instance_name("My laptop!", "abc123"), "Mylaptop-abc123");
    }

    #[test]
    fn instance_name_should_use_fallback_when_name_is_empty() {
        assert_eq!(instance_name("!!!", "abc123"), "gitler-abc123");
    }

    #[test]
    fn peer_matches_selector_should_match_name_or_id_prefix() {
        let peer = Peer {
            id: "aabbcc112233".to_owned(),
            name: "Studio-Mac".to_owned(),
            address: "192.168.1.20:4242"
                .parse::<SocketAddr>()
                .unwrap_or_else(|_| unreachable!("valid static socket address")),
            fingerprint: [0_u8; 32],
        };
        assert!(peer_matches_selector(&peer, "studio"));
        assert!(peer_matches_selector(&peer, "aabb"));
        assert!(!peer_matches_selector(&peer, "other"));
    }

    #[test]
    fn parse_peer_should_accept_consistent_advertisement() -> Result<(), Box<dyn std::error::Error>>
    {
        let fingerprint = [7_u8; 32];
        let service = resolved_service(properties(fingerprint), "192.168.1.20")?;

        let peer = parse_peer(&service).ok_or("valid peer was rejected")?;

        assert_eq!(peer.id, hex::encode(&fingerprint[..6]));
        assert_eq!(peer.name, "workstation");
        assert_eq!(peer.address, "192.168.1.20:4242".parse::<SocketAddr>()?);
        Ok(())
    }

    #[test]
    fn parse_peer_should_reject_fingerprint_id_mismatch() -> Result<(), Box<dyn std::error::Error>>
    {
        let mut properties = properties([7_u8; 32]);
        properties.insert("id".to_owned(), "different".to_owned());
        let service = resolved_service(properties, "192.168.1.20")?;

        assert!(parse_peer(&service).is_none());
        Ok(())
    }

    #[test]
    fn parse_peer_should_prefer_non_loopback_address() -> Result<(), Box<dyn std::error::Error>> {
        let service = resolved_service(properties([7_u8; 32]), "127.0.0.1,192.168.1.20")?;

        let peer = parse_peer(&service).ok_or("valid peer was rejected")?;

        assert_eq!(peer.address, "192.168.1.20:4242".parse::<SocketAddr>()?);
        Ok(())
    }

    #[test]
    fn parse_peer_should_reject_unsupported_protocol_version(
    ) -> Result<(), Box<dyn std::error::Error>> {
        let mut properties = properties([7_u8; 32]);
        properties.insert("version".to_owned(), VERSION.wrapping_add(1).to_string());
        let service = resolved_service(properties, "192.168.1.20")?;

        assert!(parse_peer(&service).is_none());
        Ok(())
    }

    #[test]
    fn ipv4_rank_should_prefer_lan_over_docker_link_local_and_loopback() {
        use std::net::Ipv4Addr;

        use super::ipv4_rank;

        assert_eq!(ipv4_rank(Ipv4Addr::new(192, 168, 1, 10)), 0);
        assert_eq!(ipv4_rank(Ipv4Addr::new(10, 0, 0, 5)), 0);
        assert_eq!(ipv4_rank(Ipv4Addr::new(172, 20, 0, 1)), 1);
        assert_eq!(ipv4_rank(Ipv4Addr::new(172, 17, 0, 1)), 2);
        assert_eq!(ipv4_rank(Ipv4Addr::new(203, 0, 113, 9)), 2);
        assert_eq!(ipv4_rank(Ipv4Addr::new(169, 254, 1, 2)), 3);
        assert_eq!(ipv4_rank(Ipv4Addr::new(127, 0, 0, 1)), 4);
    }

    #[test]
    fn parse_peer_should_prefer_lan_over_docker_bridge() -> Result<(), Box<dyn std::error::Error>> {
        let service = resolved_service(properties([7_u8; 32]), "172.17.0.1,192.168.1.20")?;

        let peer = parse_peer(&service).ok_or("valid peer was rejected")?;

        assert_eq!(peer.address, "192.168.1.20:4242".parse::<SocketAddr>()?);
        Ok(())
    }

    #[test]
    fn publish_should_reject_empty_or_oversized_name() {
        use std::net::Ipv4Addr;

        use super::{Advertisement, DiscoveryError};

        assert!(matches!(
            Advertisement::publish("", 4242, [1_u8; 32], Ipv4Addr::LOCALHOST),
            Err(DiscoveryError::InvalidName)
        ));
        let too_long = "a".repeat(251); // "name=" (5) + 251 = 256 > 255
        assert!(matches!(
            Advertisement::publish(&too_long, 4242, [1_u8; 32], Ipv4Addr::LOCALHOST),
            Err(DiscoveryError::InvalidName)
        ));
    }
}
