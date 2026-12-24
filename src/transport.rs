//! QUIC endpoint construction and LAN transport tuning helpers.
//!
//! Centralizes socket buffer sizing and QUIC transport parameters so both sender and receiver share
//! identical high-throughput configuration.

use std::{io, net::SocketAddr, sync::Arc, time::Duration};

use quinn::{
    ClientConfig, Endpoint, EndpointConfig, MtuDiscoveryConfig, ServerConfig, TokioRuntime,
    TransportConfig, VarInt,
};
use socket2::{Domain, Protocol, Socket, Type};
use tracing::debug;

const MIB: usize = 1024 * 1024;
const UDP_BUFFER_LADDER: [usize; 4] = [8 * MIB, 4 * MIB, 2 * MIB, MIB];
const STREAM_RECEIVE_WINDOW: u32 = 16 * 1024 * 1024;
const CONNECTION_RECEIVE_WINDOW: u32 = 64 * 1024 * 1024;
const SEND_WINDOW: u64 = 32 * 1024 * 1024;
const MAX_CONCURRENT_BIDI_STREAMS: u32 = 64;
const DATAGRAM_BUFFER_SIZE: usize = 4 * MIB;
const INITIAL_MTU: u16 = 1200;
const MTU_UPPER_BOUND: u16 = 4096;

/// Returns the shared QUIC [`TransportConfig`] tuned for high-throughput LAN transfers.
///
/// Configures large flow-control windows, concurrent bidirectional streams, Cubic congestion
/// control (empirically faster than BBR on loopback/LAN for both bulk and small-file transfers),
/// safe PLPMTUD probing up to 4096 bytes, and short idle/keep-alive timers.
pub fn lan_transport_config() -> Arc<TransportConfig> {
    let mut config = TransportConfig::default();
    config.stream_receive_window(VarInt::from_u32(STREAM_RECEIVE_WINDOW));
    config.receive_window(VarInt::from_u32(CONNECTION_RECEIVE_WINDOW));
    config.send_window(SEND_WINDOW);
    config.max_concurrent_bidi_streams(VarInt::from_u32(MAX_CONCURRENT_BIDI_STREAMS));
    config.initial_rtt(Duration::from_millis(10));
    config.initial_mtu(INITIAL_MTU);

    let mut mtu_discovery = MtuDiscoveryConfig::default();
    mtu_discovery.upper_bound(MTU_UPPER_BOUND);
    config.mtu_discovery_config(Some(mtu_discovery));

    config.datagram_receive_buffer_size(Some(DATAGRAM_BUFFER_SIZE));
    config.datagram_send_buffer_size(DATAGRAM_BUFFER_SIZE);
    config.keep_alive_interval(Some(Duration::from_secs(5)));
    if let Ok(idle_timeout) = Duration::from_secs(30).try_into() {
        config.max_idle_timeout(Some(idle_timeout));
    }

    Arc::new(config)
}

fn endpoint_config() -> EndpointConfig {
    let mut config = EndpointConfig::default();
    // Raise EndpointConfig's 1472-byte Ethernet default so PLPMTUD can probe up to MTU_UPPER_BOUND
    // on loopback and jumbo LANs while initial_mtu(1200) keeps 1500B Ethernet safe.
    let _ = config.max_udp_payload_size(MTU_UPPER_BOUND);
    config
}

/// Creates a QUIC server endpoint bound to `bind_addr` with tuned UDP socket buffers.
///
/// # Errors
///
/// Returns an [`io::Error`] if creating, tuning, or binding the UDP socket or initializing the
/// QUIC endpoint fails.
pub fn create_server_endpoint(
    server_config: ServerConfig,
    bind_addr: SocketAddr,
) -> io::Result<Endpoint> {
    let socket = bind_tuned_udp_socket(bind_addr)?;
    Endpoint::new(
        endpoint_config(),
        Some(server_config),
        socket,
        Arc::new(TokioRuntime),
    )
}

/// Creates a QUIC client endpoint bound to `bind_addr` with `client_config` as the default.
///
/// # Errors
///
/// Returns an [`io::Error`] if creating, tuning, or binding the UDP socket or initializing the
/// QUIC endpoint fails.
pub fn create_client_endpoint(
    client_config: ClientConfig,
    bind_addr: SocketAddr,
) -> io::Result<Endpoint> {
    let socket = bind_tuned_udp_socket(bind_addr)?;
    let mut endpoint = Endpoint::new(endpoint_config(), None, socket, Arc::new(TokioRuntime))?;
    endpoint.set_default_client_config(client_config);
    Ok(endpoint)
}

/// Probes the OS-granted UDP receive and send buffer sizes using the transport tuning ladder.
///
/// # Errors
///
/// Returns an [`io::Error`] if creating, binding, or inspecting the temporary UDP socket fails.
pub fn probe_udp_buffers() -> io::Result<(usize, usize)> {
    let socket = Socket::new(Domain::IPV4, Type::DGRAM, Some(Protocol::UDP))?;
    tune_udp_buffers(&socket);
    let recv = socket.recv_buffer_size()?;
    let send = socket.send_buffer_size()?;
    Ok((recv, send))
}

fn bind_tuned_udp_socket(bind_addr: SocketAddr) -> io::Result<std::net::UdpSocket> {
    let socket = Socket::new(Domain::IPV4, Type::DGRAM, Some(Protocol::UDP))?;
    tune_udp_buffers(&socket);
    socket.set_nonblocking(true)?;
    socket.bind(&bind_addr.into())?;
    Ok(socket.into())
}

fn tune_udp_buffers(socket: &Socket) {
    for &requested in &UDP_BUFFER_LADDER {
        if socket.set_recv_buffer_size(requested).is_ok() {
            let granted = socket.recv_buffer_size().ok();
            debug!(requested, ?granted, "configured UDP SO_RCVBUF");
            break;
        }
    }
    for &requested in &UDP_BUFFER_LADDER {
        if socket.set_send_buffer_size(requested).is_ok() {
            let granted = socket.send_buffer_size().ok();
            debug!(requested, ?granted, "configured UDP SO_SNDBUF");
            break;
        }
    }
}

#[cfg(test)]
mod tests {
    use std::net::{Ipv4Addr, SocketAddrV4};

    use super::{bind_tuned_udp_socket, lan_transport_config};

    #[test]
    fn lan_transport_config_should_construct_cleanly() {
        let _config = lan_transport_config();
    }

    #[test]
    fn bind_tuned_udp_socket_should_bind_loopback() -> std::io::Result<()> {
        let socket = bind_tuned_udp_socket(SocketAddrV4::new(Ipv4Addr::LOCALHOST, 0).into())?;
        assert!(socket.local_addr()?.port() > 0);
        Ok(())
    }
}
