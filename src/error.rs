//! Unified error hierarchy for the `gitler` library.

use crate::{
    discovery::DiscoveryError, path::PathError, protocol::ProtocolError, security::SecurityError,
    transfer::TransferError,
};

/// Top-level error returned by `gitler` library operations.
#[derive(Debug, thiserror::Error)]
pub enum GitlerError {
    /// Local mDNS discovery or advertisement failure.
    #[error(transparent)]
    Discovery(#[from] DiscoveryError),

    /// Ephemeral certificate or TLS configuration failure.
    #[error(transparent)]
    Security(#[from] SecurityError),

    /// Wire framing or JSON serialization failure.
    #[error(transparent)]
    Protocol(#[from] ProtocolError),

    /// Input collection, path validation, or destination creation failure.
    #[error(transparent)]
    Path(#[from] PathError),

    /// QUIC connection, approval, streaming, or integrity failure.
    #[error(transparent)]
    Transfer(#[from] TransferError),

    /// Underlying filesystem or socket I/O failure.
    #[error(transparent)]
    Io(#[from] std::io::Error),
}

#[cfg(test)]
mod tests {
    use std::io;

    use crate::{
        discovery::DiscoveryError, path::PathError, protocol::ProtocolError,
        security::SecurityError, transfer::TransferError,
    };

    use super::GitlerError;

    #[test]
    fn from_discovery_error_should_preserve_message() {
        let error: GitlerError = DiscoveryError::Mdns("boom".to_owned()).into();
        assert!(matches!(error, GitlerError::Discovery(_)));
        assert_eq!(error.to_string(), "mDNS operation failed: boom");
    }

    #[test]
    fn from_security_error_should_preserve_message() {
        let error: GitlerError = SecurityError::Quic("bad tls".to_owned()).into();
        assert!(matches!(error, GitlerError::Security(_)));
        assert_eq!(error.to_string(), "failed to configure QUIC TLS: bad tls");
    }

    #[test]
    fn from_protocol_error_should_preserve_message() {
        let error: GitlerError = ProtocolError::MessageTooLarge {
            actual: 20,
            maximum: 10,
        }
        .into();
        assert!(matches!(error, GitlerError::Protocol(_)));
        assert_eq!(
            error.to_string(),
            "protocol message has 20 bytes; maximum is 10"
        );
    }

    #[test]
    fn from_path_error_should_preserve_message() {
        let error: GitlerError = PathError::ReservedWindowsName.into();
        assert!(matches!(error, GitlerError::Path(_)));
        assert_eq!(error.to_string(), "file name is reserved on Windows");
    }

    #[test]
    fn from_transfer_error_should_preserve_message() {
        let error: GitlerError = TransferError::DigestMismatch.into();
        assert!(matches!(error, GitlerError::Transfer(_)));
        assert_eq!(error.to_string(), "BLAKE3 digest mismatch");
    }

    #[test]
    fn from_io_error_should_preserve_message() {
        let error: GitlerError = io::Error::new(io::ErrorKind::NotFound, "missing").into();
        assert!(matches!(error, GitlerError::Io(_)));
        assert_eq!(error.to_string(), "missing");
    }
}
