//! Unix socket peer credential verification (SO_PEERCRED / LOCAL_PEERCRED).
//!
//! After connecting to a Unix domain socket, verifies that the peer process
//! runs under the expected uid. Rejects connections from any other identity
//! before data is exchanged.

use std::io;

/// Expected peer identity for a Unix domain socket connection.
#[derive(Debug, Clone)]
pub struct PeerCredentialPolicy {
    /// The uid the peer process must run as. `None` skips verification.
    pub expected_uid: Option<u32>,
}

impl Default for PeerCredentialPolicy {
    fn default() -> Self {
        Self { expected_uid: None }
    }
}

impl PeerCredentialPolicy {
    /// Returns true when verification is configured.
    pub fn is_enabled(&self) -> bool {
        self.expected_uid.is_some()
    }
}

/// Credentials retrieved from the peer side of a Unix socket.
#[cfg(unix)]
#[derive(Debug, Clone, Copy)]
pub struct PeerCredentials {
    pub uid: u32,
    pub gid: u32,
    pub pid: i32,
}

/// Retrieve the peer credentials from a connected Unix domain socket.
///
/// # Errors
///
/// Returns `io::Error` if `getsockopt` fails (e.g. on a non-Unix platform
/// stub or a socket type that does not support peer credentials).
#[cfg(target_os = "linux")]
pub fn get_peer_credentials(stream: &tokio::net::UnixStream) -> io::Result<PeerCredentials> {
    use std::os::unix::io::AsRawFd;

    let fd = stream.as_raw_fd();
    let mut cred: libc::ucred = unsafe { std::mem::zeroed() };
    let mut len = std::mem::size_of::<libc::ucred>() as libc::socklen_t;

    let ret = unsafe {
        libc::getsockopt(
            fd,
            libc::SOL_SOCKET,
            libc::SO_PEERCRED,
            &mut cred as *mut _ as *mut libc::c_void,
            &mut len,
        )
    };

    if ret != 0 {
        return Err(io::Error::last_os_error());
    }

    Ok(PeerCredentials {
        uid: cred.uid,
        gid: cred.gid,
        pid: cred.pid,
    })
}

#[cfg(target_os = "macos")]
pub fn get_peer_credentials(stream: &tokio::net::UnixStream) -> io::Result<PeerCredentials> {
    use std::os::unix::io::AsRawFd;

    let fd = stream.as_raw_fd();
    let mut cred: libc::xucred = unsafe { std::mem::zeroed() };
    let mut len = std::mem::size_of::<libc::xucred>() as libc::socklen_t;

    // SOL_LOCAL = 0, LOCAL_PEERCRED = 1 on macOS
    let ret = unsafe {
        libc::getsockopt(
            fd,
            0, // SOL_LOCAL
            1, // LOCAL_PEERCRED
            &mut cred as *mut _ as *mut libc::c_void,
            &mut len,
        )
    };

    if ret != 0 {
        return Err(io::Error::last_os_error());
    }

    Ok(PeerCredentials {
        uid: cred.cr_uid,
        gid: cred.cr_groups[0],
        pid: 0, // macOS xucred does not carry pid
    })
}

#[cfg(not(any(target_os = "linux", target_os = "macos")))]
pub fn get_peer_credentials(
    _stream: &tokio::net::UnixStream,
) -> io::Result<PeerCredentials> {
    Err(io::Error::new(
        io::ErrorKind::Unsupported,
        "peer credentials are not supported on this platform",
    ))
}

/// Verify the peer credentials of a Unix socket connection against a policy.
///
/// When the policy has no `expected_uid`, this is a no-op.
/// When the peer uid does not match, the connection is refused with
/// `io::ErrorKind::PermissionDenied`.
#[cfg(unix)]
pub fn verify_peer_credentials(
    stream: &tokio::net::UnixStream,
    policy: &PeerCredentialPolicy,
) -> io::Result<()> {
    let expected_uid = match policy.expected_uid {
        Some(uid) => uid,
        None => return Ok(()),
    };

    let cred = get_peer_credentials(stream)?;

    if cred.uid != expected_uid {
        return Err(io::Error::new(
            io::ErrorKind::PermissionDenied,
            format!(
                "peer credential mismatch: expected uid {}, got uid {} (pid {})",
                expected_uid, cred.uid, cred.pid
            ),
        ));
    }

    tracing::debug!(
        peer_uid = cred.uid,
        peer_gid = cred.gid,
        peer_pid = cred.pid,
        "unix socket peer credential verified"
    );

    Ok(())
}

#[cfg(not(unix))]
pub fn verify_peer_credentials(
    _stream: &tokio::net::UnixStream,
    policy: &PeerCredentialPolicy,
) -> io::Result<()> {
    if policy.is_enabled() {
        return Err(io::Error::new(
            io::ErrorKind::Unsupported,
            "peer credential verification requires a Unix platform",
        ));
    }
    Ok(())
}

#[cfg(all(test, unix))]
mod tests {
    use super::*;
    use tokio::net::UnixListener;

    async fn socket_pair() -> (tokio::net::UnixStream, tokio::net::UnixStream) {
        let dir = tempfile::tempdir().unwrap();
        let sock_path = dir.path().join("test.sock");
        let listener = UnixListener::bind(&sock_path).unwrap();
        let (client, accept) =
            tokio::join!(tokio::net::UnixStream::connect(&sock_path), listener.accept());
        let client = client.unwrap();
        let (server, _addr) = accept.unwrap();
        // Keep dir alive so the socket path stays valid during the test.
        std::mem::forget(dir);
        (client, server)
    }

    #[tokio::test]
    async fn same_uid_accepted() {
        let (client, _server) = socket_pair().await;
        let my_uid = unsafe { libc::getuid() };
        let policy = PeerCredentialPolicy {
            expected_uid: Some(my_uid),
        };
        verify_peer_credentials(&client, &policy).unwrap();
    }

    #[tokio::test]
    async fn wrong_uid_rejected() {
        let (client, _server) = socket_pair().await;
        let fake_uid = if unsafe { libc::getuid() } == 99999 { 99998 } else { 99999 };
        let policy = PeerCredentialPolicy {
            expected_uid: Some(fake_uid),
        };
        let err = verify_peer_credentials(&client, &policy).unwrap_err();
        assert_eq!(err.kind(), io::ErrorKind::PermissionDenied);
        assert!(err.to_string().contains("peer credential mismatch"));
    }

    #[tokio::test]
    async fn no_policy_skips_check() {
        let (client, _server) = socket_pair().await;
        let policy = PeerCredentialPolicy::default();
        verify_peer_credentials(&client, &policy).unwrap();
    }

    #[tokio::test]
    async fn get_peer_credentials_returns_our_uid() {
        let (client, _server) = socket_pair().await;
        let cred = get_peer_credentials(&client).unwrap();
        let my_uid = unsafe { libc::getuid() };
        assert_eq!(cred.uid, my_uid);
        assert!(cred.pid > 0);
    }

    #[tokio::test]
    async fn root_uid_requires_explicit_config() {
        let (client, _server) = socket_pair().await;
        let my_uid = unsafe { libc::getuid() };
        if my_uid == 0 {
            let policy = PeerCredentialPolicy {
                expected_uid: Some(0),
            };
            verify_peer_credentials(&client, &policy).unwrap();

            let policy = PeerCredentialPolicy {
                expected_uid: Some(1000),
            };
            let err = verify_peer_credentials(&client, &policy).unwrap_err();
            assert_eq!(err.kind(), io::ErrorKind::PermissionDenied);
        } else {
            let policy = PeerCredentialPolicy {
                expected_uid: Some(0),
            };
            let err = verify_peer_credentials(&client, &policy).unwrap_err();
            assert_eq!(err.kind(), io::ErrorKind::PermissionDenied);
        }
    }
}
