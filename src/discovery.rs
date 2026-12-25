//! Local-network receiver discovery and advertisement via mDNS.

use std::{
    collections::{BTreeSet, HashMap},
    net::{IpAddr, Ipv4Addr, SocketAddr, SocketAddrV4, UdpSocket},
    time::Duration,
};

use mdns_sd::{DaemonEvent, ResolvedService, ServiceDaemon, ServiceEvent, ServiceInfo};
use tokio::{
    sync::mpsc,
    task::JoinHandle,
    time::{timeout, Instant},
};
use tracing::warn;

use crate::protocol::VERSION;

/// mDNS service type used to advertise and discover `gitler` receivers.
pub const SERVICE_TYPE: &str = "_gitler._udp.local.";

const SELECTOR_SETTLE_WINDOW: Duration = Duration::from_millis(200);
const SHUTDOWN_TIMEOUT: Duration = Duration::from_millis(500);
pub(crate) const MAX_BROWSE_DURATION: Duration = Duration::from_secs(86_400);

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
/// Durations larger than 24 hours are clamped to prevent monotonic clock overflow.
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
/// - Durations larger than 24 hours are clamped to prevent monotonic clock overflow.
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
    let mut deadline = deadline_after(Instant::now(), duration);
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
                        deadline =
                            deadline.min(deadline_after(Instant::now(), SELECTOR_SETTLE_WINDOW));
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

fn deadline_after(now: Instant, duration: Duration) -> Instant {
    now.checked_add(duration.min(MAX_BROWSE_DURATION))
        .unwrap_or(now)
}

fn peer_matches_selector(peer: &Peer, lowercase_query: &str) -> bool {
    peer.name.to_lowercase().contains(lowercase_query)
        || peer.id.to_lowercase().starts_with(lowercase_query)
}

/// Events emitted by a streaming [`PeerBrowser`] session.
#[non_exhaustive]
#[derive(Debug, Clone, PartialEq, Eq)]
pub enum DiscoveryEvent {
    /// First time this 32-byte certificate fingerprint became active on the network.
    PeerUp(Peer),
    /// An already-active fingerprint resolved with an updated name or preferred address.
    PeerUpdated(Peer),
    /// The last active mDNS service instance for this fingerprint was removed.
    PeerDown {
        /// SHA-256 fingerprint of the receiver that went offline.
        fingerprint: [u8; 32],
        /// Short hexadecimal identifier derived from the first 6 bytes of `fingerprint`.
        id: String,
    },
    /// A non-fatal mDNS daemon or browse error occurred.
    Error(String),
}

/// Streaming mDNS browser handle that yields [`DiscoveryEvent`] updates.
pub struct PeerBrowser {
    daemon: Option<ServiceDaemon>,
    task: JoinHandle<()>,
    events: mpsc::UnboundedReceiver<DiscoveryEvent>,
}

impl PeerBrowser {
    /// Starts a streaming mDNS browser for compatible `gitler` receivers.
    ///
    /// # Errors
    ///
    /// Returns [`DiscoveryError::Mdns`] if the mDNS daemon cannot be started or subscribed to
    /// [`SERVICE_TYPE`] browse/monitor events.
    ///
    /// # Panics
    ///
    /// Panics if called outside an active Tokio runtime.
    pub fn start() -> Result<Self, DiscoveryError> {
        let daemon = ServiceDaemon::new().map_err(mdns_error)?;
        let mut guard = DaemonGuard(Some(daemon));
        let browse_events = guard.daemon()?.browse(SERVICE_TYPE).map_err(mdns_error)?;
        let monitor = guard.daemon()?.monitor().map_err(mdns_error)?;
        let daemon = guard.take();

        let (tx, rx) = mpsc::unbounded_channel();
        let task = tokio::spawn(async move {
            let mut catalogue = PeerCatalogue::default();
            loop {
                tokio::select! {
                    () = tx.closed() => break,
                    event = browse_events.recv_async() => match event {
                        Ok(ServiceEvent::ServiceResolved(service)) => {
                            if let Some(peer) = parse_peer(&service) {
                                let fullname = service.get_fullname().to_owned();
                                for out in catalogue.on_resolved(fullname, peer).into_iter().flatten() {
                                    if tx.send(out).is_err() {
                                        return;
                                    }
                                }
                            }
                        }
                        Ok(ServiceEvent::ServiceRemoved(_, fullname)) => {
                            if let Some(out) = catalogue.on_removed(&fullname) {
                                if tx.send(out).is_err() {
                                    return;
                                }
                            }
                        }
                        Ok(_) => {}
                        Err(error) => {
                            let _ = tx.send(DiscoveryEvent::Error(error.to_string()));
                            break;
                        }
                    },
                    event = monitor.recv_async() => match event {
                        Ok(DaemonEvent::Error(error)) => {
                            let message = error.to_string();
                            warn!(error = %message, "mDNS browse error");
                            if tx.send(DiscoveryEvent::Error(message)).is_err() {
                                return;
                            }
                        }
                        Ok(_) => {}
                        Err(error) => {
                            let _ = tx.send(DiscoveryEvent::Error(error.to_string()));
                            break;
                        }
                    },
                }
            }
        });

        Ok(Self {
            daemon,
            task,
            events: rx,
        })
    }

    /// Receives the next discovery event from the background mDNS browser.
    ///
    /// Returns `None` after the browser is shut down (once any queued events are drained) or if
    /// its background task terminates.
    pub async fn recv(&mut self) -> Option<DiscoveryEvent> {
        self.events.recv().await
    }

    /// Stops the background browse task and triggers non-blocking daemon shutdown.
    ///
    /// Calling this method more than once is a safe no-op.
    pub fn shutdown(&mut self) {
        self.events.close();
        self.task.abort();
        if let Some(daemon) = self.daemon.take() {
            spawn_stop_and_shutdown(daemon);
        }
    }
}

impl Drop for PeerBrowser {
    fn drop(&mut self) {
        self.shutdown();
    }
}

/// Starts a streaming mDNS browser for compatible `gitler` receivers.
///
/// # Errors
///
/// Returns [`DiscoveryError::Mdns`] if the mDNS daemon cannot be started or subscribed to
/// [`SERVICE_TYPE`] browse/monitor events.
///
/// # Panics
///
/// Panics if called outside an active Tokio runtime.
pub fn browse_peers() -> Result<PeerBrowser, DiscoveryError> {
    PeerBrowser::start()
}

struct FingerprintEntry {
    instances: HashMap<String, Peer>,
    preferred: Peer,
}

/// Pure multi-instance peer state machine tracking active mDNS records by fullname and fingerprint.
#[derive(Default)]
struct PeerCatalogue {
    instances_by_fullname: HashMap<String, [u8; 32]>,
    peers_by_fingerprint: HashMap<[u8; 32], FingerprintEntry>,
}

impl PeerCatalogue {
    fn on_resolved(&mut self, fullname: String, peer: Peer) -> [Option<DiscoveryEvent>; 2] {
        let fingerprint = peer.fingerprint;
        let mut detached_event = None;
        let mut needs_fullname_insert = true;

        if let Some(previous_fingerprint) = self.instances_by_fullname.get(&fullname).copied() {
            if previous_fingerprint == fingerprint {
                needs_fullname_insert = false;
            } else {
                // Reused instance name now belongs to a different fingerprint; detach the old one
                // first so its peer state (or PeerDown) is never lost.
                self.instances_by_fullname.remove(&fullname);
                detached_event = self.remove_from_fingerprint(&fullname, previous_fingerprint);
            }
        }

        if needs_fullname_insert {
            self.instances_by_fullname
                .insert(fullname.clone(), fingerprint);
        }

        let peer_event = match self.peers_by_fingerprint.get_mut(&fingerprint) {
            Some(entry) => {
                entry.instances.insert(fullname, peer);
                select_preferred(&entry.instances).and_then(|new_preferred| {
                    if *new_preferred != entry.preferred {
                        let updated = new_preferred.clone();
                        entry.preferred = updated.clone();
                        Some(DiscoveryEvent::PeerUpdated(updated))
                    } else {
                        None
                    }
                })
            }
            None => {
                let event = DiscoveryEvent::PeerUp(peer.clone());
                let instances = HashMap::from([(fullname, peer.clone())]);
                self.peers_by_fingerprint.insert(
                    fingerprint,
                    FingerprintEntry {
                        instances,
                        preferred: peer,
                    },
                );
                Some(event)
            }
        };

        [detached_event, peer_event]
    }

    fn on_removed(&mut self, fullname: &str) -> Option<DiscoveryEvent> {
        let fingerprint = self.instances_by_fullname.remove(fullname)?;
        self.remove_from_fingerprint(fullname, fingerprint)
    }

    fn remove_from_fingerprint(
        &mut self,
        fullname: &str,
        fingerprint: [u8; 32],
    ) -> Option<DiscoveryEvent> {
        let should_remove_fp = {
            let entry = self.peers_by_fingerprint.get_mut(&fingerprint)?;
            entry.instances.remove(fullname);
            entry.instances.is_empty()
        };

        if should_remove_fp {
            let entry = self.peers_by_fingerprint.remove(&fingerprint)?;
            return Some(DiscoveryEvent::PeerDown {
                fingerprint,
                id: entry.preferred.id,
            });
        }

        let entry = self.peers_by_fingerprint.get_mut(&fingerprint)?;
        let new_preferred = select_preferred(&entry.instances)?;
        if *new_preferred != entry.preferred {
            let updated = new_preferred.clone();
            entry.preferred = updated.clone();
            return Some(DiscoveryEvent::PeerUpdated(updated));
        }
        None
    }
}

fn select_preferred(instances: &HashMap<String, Peer>) -> Option<&Peer> {
    instances
        .iter()
        .min_by_key(|(fullname, peer)| {
            (
                socket_addr_rank(peer.address),
                peer.address,
                fullname.as_str(),
            )
        })
        .map(|(_, peer)| peer)
}

fn socket_addr_rank(address: SocketAddr) -> u8 {
    match address.ip() {
        IpAddr::V4(ip) => ipv4_rank(ip),
        IpAddr::V6(ip) => {
            if ip.is_loopback() {
                4
            } else if ip.is_unicast_link_local() {
                3
            } else {
                2
            }
        }
    }
}

/// Probes route-based local IPv4 address candidates for LAN connectivity.
///
/// Connects ephemeral UDP sockets (without sending packets) to representative destinations,
/// filters out loopback, unspecified, and multicast addresses, deduplicates the results, and sorts
/// them by `(ipv4_rank, address)` so preferred LAN interfaces appear first.
pub fn local_ipv4_candidates() -> Vec<Ipv4Addr> {
    const TARGETS: [&str; 4] = [
        "192.0.2.1:80",
        "10.0.0.1:80",
        "192.168.1.1:80",
        "172.16.0.1:80",
    ];
    let mut found = BTreeSet::new();
    for target in TARGETS {
        if let Ok(socket) = UdpSocket::bind((Ipv4Addr::UNSPECIFIED, 0)) {
            if socket.connect(target).is_ok() {
                if let Ok(addr) = socket.local_addr() {
                    if let IpAddr::V4(ip) = addr.ip() {
                        if !ip.is_loopback() && !ip.is_unspecified() && !ip.is_multicast() {
                            found.insert(ip);
                        }
                    }
                }
            }
        }
    }
    let mut candidates: Vec<Ipv4Addr> = found.into_iter().collect();
    candidates.sort_by_key(|ip| (ipv4_rank(*ip), *ip));
    candidates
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
    use std::{
        collections::{BTreeSet, HashMap},
        net::{Ipv4Addr, SocketAddr},
        time::Duration,
    };

    use mdns_sd::{ResolvedService, ServiceInfo};
    use tokio::time::{timeout, Instant};

    use crate::protocol::VERSION;

    use super::{
        browse_peers, deadline_after, instance_name, ipv4_rank, local_ipv4_candidates, parse_peer,
        peer_matches_selector, Advertisement, DiscoveryError, DiscoveryEvent, Peer, PeerBrowser,
        PeerCatalogue, MAX_BROWSE_DURATION, SERVICE_TYPE,
    };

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
    fn deadline_after_should_clamp_duration_max_without_panicking() {
        let now = Instant::now();
        let deadline = deadline_after(now, Duration::MAX);
        assert!(deadline >= now);
        assert!(deadline.saturating_duration_since(now) <= MAX_BROWSE_DURATION);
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

    fn make_peer(
        fingerprint: [u8; 32],
        name: &str,
        address: &str,
    ) -> Result<Peer, Box<dyn std::error::Error>> {
        Ok(Peer {
            id: hex::encode(&fingerprint[..6]),
            name: name.to_owned(),
            address: address.parse::<SocketAddr>()?,
            fingerprint,
        })
    }

    #[test]
    fn catalogue_multi_instance_should_emit_up_update_and_down_on_last_removal(
    ) -> Result<(), Box<dyn std::error::Error>> {
        let fp = [0xAA_u8; 32];
        let id = hex::encode(&fp[..6]);
        let docker_peer = make_peer(fp, "laptop", "172.17.0.1:4242")?;
        let lan_peer = make_peer(fp, "laptop", "192.168.1.20:4242")?;
        let mut catalogue = PeerCatalogue::default();

        let first = catalogue.on_resolved("inst-a._gitler._udp.local.".to_owned(), docker_peer);
        assert_eq!(
            first,
            [
                None,
                Some(DiscoveryEvent::PeerUp(make_peer(
                    fp,
                    "laptop",
                    "172.17.0.1:4242"
                )?))
            ]
        );

        let second =
            catalogue.on_resolved("inst-b._gitler._udp.local.".to_owned(), lan_peer.clone());
        assert_eq!(second, [None, Some(DiscoveryEvent::PeerUpdated(lan_peer))]);

        // Removing the higher-rank instance falls back to the remaining instance without PeerDown.
        let after_remove_lan = catalogue.on_removed("inst-b._gitler._udp.local.");
        assert_eq!(
            after_remove_lan,
            Some(DiscoveryEvent::PeerUpdated(make_peer(
                fp,
                "laptop",
                "172.17.0.1:4242"
            )?))
        );

        let after_remove_last = catalogue.on_removed("inst-a._gitler._udp.local.");
        assert_eq!(
            after_remove_last,
            Some(DiscoveryEvent::PeerDown {
                fingerprint: fp,
                id
            })
        );
        Ok(())
    }

    #[test]
    fn catalogue_should_ignore_worse_ranked_second_instance_and_non_preferred_removal(
    ) -> Result<(), Box<dyn std::error::Error>> {
        let fp = [0xBB_u8; 32];
        let lan_peer = make_peer(fp, "desktop", "192.168.1.10:4242")?;
        let docker_peer = make_peer(fp, "desktop", "172.17.0.1:4242")?;
        let mut catalogue = PeerCatalogue::default();

        assert_eq!(
            catalogue.on_resolved("inst-a._gitler._udp.local.".to_owned(), lan_peer.clone()),
            [None, Some(DiscoveryEvent::PeerUp(lan_peer))]
        );
        assert_eq!(
            catalogue.on_resolved("inst-b._gitler._udp.local.".to_owned(), docker_peer),
            [None, None]
        );
        assert_eq!(catalogue.on_removed("inst-b._gitler._udp.local."), None);
        Ok(())
    }

    #[test]
    fn catalogue_should_deduplicate_identical_resolution() -> Result<(), Box<dyn std::error::Error>>
    {
        let fp = [0x11_u8; 32];
        let peer = make_peer(fp, "studio", "10.0.0.5:4242")?;
        let mut catalogue = PeerCatalogue::default();

        assert_eq!(
            catalogue.on_resolved("studio._gitler._udp.local.".to_owned(), peer.clone()),
            [None, Some(DiscoveryEvent::PeerUp(peer.clone()))]
        );
        assert_eq!(
            catalogue.on_resolved("studio._gitler._udp.local.".to_owned(), peer),
            [None, None]
        );
        Ok(())
    }

    #[test]
    fn catalogue_should_emit_updated_when_instance_name_changes(
    ) -> Result<(), Box<dyn std::error::Error>> {
        let fp = [0x22_u8; 32];
        let initial = make_peer(fp, "old-name", "192.168.1.50:4242")?;
        let renamed = make_peer(fp, "new-name", "192.168.1.50:4242")?;
        let mut catalogue = PeerCatalogue::default();

        assert_eq!(
            catalogue.on_resolved("node._gitler._udp.local.".to_owned(), initial),
            [
                None,
                Some(DiscoveryEvent::PeerUp(make_peer(
                    fp,
                    "old-name",
                    "192.168.1.50:4242"
                )?))
            ]
        );
        assert_eq!(
            catalogue.on_resolved("node._gitler._udp.local.".to_owned(), renamed.clone()),
            [None, Some(DiscoveryEvent::PeerUpdated(renamed))]
        );
        Ok(())
    }

    #[test]
    fn catalogue_should_emit_down_and_up_when_fullname_reused_for_new_fingerprint(
    ) -> Result<(), Box<dyn std::error::Error>> {
        let old_fp = [0x33_u8; 32];
        let old_id = hex::encode(&old_fp[..6]);
        let new_fp = [0x44_u8; 32];
        let old_peer = make_peer(old_fp, "shared", "192.168.1.30:4242")?;
        let new_peer = make_peer(new_fp, "shared", "192.168.1.31:4242")?;
        let mut catalogue = PeerCatalogue::default();

        catalogue.on_resolved("shared._gitler._udp.local.".to_owned(), old_peer);
        let events =
            catalogue.on_resolved("shared._gitler._udp.local.".to_owned(), new_peer.clone());

        assert_eq!(
            events,
            [
                Some(DiscoveryEvent::PeerDown {
                    fingerprint: old_fp,
                    id: old_id,
                }),
                Some(DiscoveryEvent::PeerUp(new_peer)),
            ]
        );
        Ok(())
    }

    #[test]
    fn catalogue_should_emit_old_peer_update_when_reused_fullname_has_backup_instance(
    ) -> Result<(), Box<dyn std::error::Error>> {
        let old_fp = [0x55_u8; 32];
        let new_fp = [0x66_u8; 32];
        let old_primary = make_peer(old_fp, "node", "192.168.1.10:4242")?;
        let old_backup = make_peer(old_fp, "node", "172.17.0.1:4242")?;
        let new_peer = make_peer(new_fp, "other", "192.168.1.20:4242")?;
        let mut catalogue = PeerCatalogue::default();

        catalogue.on_resolved("primary._gitler._udp.local.".to_owned(), old_primary);
        catalogue.on_resolved("backup._gitler._udp.local.".to_owned(), old_backup.clone());
        let events =
            catalogue.on_resolved("primary._gitler._udp.local.".to_owned(), new_peer.clone());

        assert_eq!(
            events,
            [
                Some(DiscoveryEvent::PeerUpdated(old_backup)),
                Some(DiscoveryEvent::PeerUp(new_peer)),
            ]
        );
        Ok(())
    }

    #[test]
    fn catalogue_should_ignore_removing_unknown_fullname() {
        let mut catalogue = PeerCatalogue::default();
        assert_eq!(catalogue.on_removed("missing._gitler._udp.local."), None);
    }

    #[test]
    fn local_ipv4_candidates_should_be_valid_unique_and_ranked() {
        let candidates = local_ipv4_candidates();
        let unique: BTreeSet<Ipv4Addr> = candidates.iter().copied().collect();

        assert_eq!(candidates.len(), unique.len());
        for ip in &candidates {
            assert!(!ip.is_loopback());
            assert!(!ip.is_unspecified());
            assert!(!ip.is_multicast());
        }
        let mut expected = candidates.clone();
        expected.sort_by_key(|ip| (ipv4_rank(*ip), *ip));
        assert_eq!(candidates, expected);
    }

    #[tokio::test]
    async fn peer_browser_should_shutdown_promptly() -> Result<(), Box<dyn std::error::Error>> {
        let mut browser = PeerBrowser::start()?;
        browser.shutdown();
        let drained = timeout(Duration::from_secs(2), async {
            while browser.recv().await.is_some() {}
        })
        .await;
        assert!(
            drained.is_ok(),
            "browser did not close promptly after shutdown"
        );
        Ok(())
    }

    #[tokio::test]
    async fn peer_browser_should_drop_cleanly_without_hanging(
    ) -> Result<(), Box<dyn std::error::Error>> {
        let browser = browse_peers()?;
        drop(browser);
        Ok(())
    }
}
