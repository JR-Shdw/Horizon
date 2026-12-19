// Report the authenticated TLS handshake from the agent's own rustls stack.
// The optional URL path is accepted for compatibility and needs no HTTP request.
use std::net::TcpStream;
use std::sync::Arc;
use std::time::Duration;

use rustls::pki_types::{pem::PemObject, CertificateDer, ServerName};

fn main() -> Result<(), Box<dyn std::error::Error>> {
    let url = std::env::args()
        .nth(1)
        .unwrap_or_else(|| "https://pq.cloudflareresearch.com".into());
    let target = rhorizon_agent::http::parse_url(&url)?;
    if !target.tls {
        return Err("the PQ check requires an HTTPS endpoint".into());
    }

    let mut extra_roots = Vec::new();
    if let Some(path) = std::env::var_os("RH_VAULT_CAFILE") {
        extra_roots = CertificateDer::pem_file_iter(path)?.collect::<Result<_, _>>()?;
        if extra_roots.is_empty() {
            return Err("no certificates in RH_VAULT_CAFILE".into());
        }
    }
    let tls = rhorizon_agent::vault_tls_config(extra_roots)?;
    let server = ServerName::try_from(target.host.clone())?;
    let mut conn = rustls::ClientConnection::new(Arc::new(tls), server)?;
    let mut socket = TcpStream::connect((target.host.as_str(), target.port))?;
    let timeout = Some(Duration::from_secs(20));
    socket.set_read_timeout(timeout)?;
    socket.set_write_timeout(timeout)?;
    conn.complete_io(&mut socket)?;

    let group = conn.negotiated_key_exchange_group().map(|g| g.name());
    let protocol = conn.protocol_version();
    if protocol != Some(rustls::ProtocolVersion::TLSv1_3)
        || group != Some(rustls::NamedGroup::X25519MLKEM768)
    {
        return Err(
            format!("expected TLS 1.3 X25519MLKEM768, negotiated {protocol:?} {group:?}").into(),
        );
    }
    println!("[rust/aws-lc-rs] negotiated TLS 1.3 X25519MLKEM768");
    Ok(())
}
