//! Outbound mail destinations: operator policy, SSRF-safe resolution, pinned sockets and TLS.

use std::{net::{IpAddr, Ipv4Addr, Ipv6Addr, SocketAddr}, sync::Arc, time::Duration};
use rustls::{ClientConfig, RootCertStore, pki_types::{CertificateDer, ServerName, pem::PemObject}};
use serde::{Deserialize, Serialize};
use tokio::{net::TcpStream, time::timeout};
use tokio_rustls::{TlsConnector, client::TlsStream};

pub const CONNECT_TIMEOUT: Duration = Duration::from_secs(10);

#[derive(Clone, Copy, Debug, PartialEq, Eq, Serialize, Deserialize)]
#[serde(rename_all = "lowercase")]
pub enum Security { Tls, Starttls }

impl Security {
    pub fn as_str(self) -> &'static str { match self { Security::Tls => "tls", Security::Starttls => "starttls" } }
    pub fn parse(value: &str) -> Option<Self> {
        match value { "tls" => Some(Security::Tls), "starttls" => Some(Security::Starttls), _ => None }
    }
}

#[derive(Clone, Debug, Serialize, Deserialize, PartialEq, Eq)]
#[serde(deny_unknown_fields)]
pub struct Endpoint { pub host: String, pub port: u16, pub security: Security }

#[derive(Clone, Debug, Deserialize)]
#[serde(deny_unknown_fields, rename_all = "camelCase")]
pub struct Provider {
    pub id: String,
    pub name: String,
    pub imap: Endpoint,
    pub smtp: Endpoint,
    /// PEM certificate authority for an operator-approved private server, inline in the egress document.
    #[serde(default)]
    pub ca: Option<String>,
    #[serde(default)]
    pub allow_private: bool,
    #[serde(default)]
    pub sent_copy: Option<String>,
    /// Optional single domain suffix used to suggest this provider during setup.
    #[serde(default)]
    pub domains: Vec<String>,
}

#[derive(Debug, Deserialize)]
#[serde(deny_unknown_fields, rename_all = "camelCase")]
struct PolicyFile {
    #[serde(default)]
    allow_public_hosts: bool,
    #[serde(default)]
    providers: Vec<Provider>,
}

/// Operator-approved destinations. Loaded once from the workload bundle.
pub struct Policy {
    pub allow_public_hosts: bool,
    pub providers: Vec<Provider>,
    public_tls: Arc<ClientConfig>,
    private_tls: Vec<(String, Arc<ClientConfig>)>,
}

#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum Failure {
    /// The destination is not approved or resolves to a forbidden address.
    Policy,
    Dns,
    Connect,
    Tls,
    Protocol,
    /// The answer is larger than Mail accepts, or malformed. The connection has ended.
    Answer,
    Authentication,
    Timeout,
    /// The platform does not confirm that the member may use Mail (PRD 0098). Says nothing about the server.
    Access,
    /// The server answered that it is not available now (SMTP 421).
    Unavailable,
    /// The account is disabled: no connection is opened for it.
    Disabled,
}

impl Failure {
    pub fn code(self) -> &'static str {
        match self {
            Failure::Policy => "DESTINATION_NOT_APPROVED",
            Failure::Dns => "HOST_NOT_FOUND",
            Failure::Connect => "CONNECTION_FAILED",
            Failure::Tls => "TLS_FAILED",
            Failure::Protocol => "PROTOCOL_ERROR",
            Failure::Answer => "ANSWER_TOO_LARGE",
            Failure::Authentication => "AUTHENTICATION_FAILED",
            Failure::Timeout => "SERVER_TIMEOUT",
            Failure::Access => "ACCESS_DENIED",
            Failure::Unavailable => "SERVER_UNAVAILABLE",
            Failure::Disabled => "ACCOUNT_DISABLED",
        }
    }
}

fn tls_config(extra_ca: Option<&str>) -> anyhow::Result<Arc<ClientConfig>> {
    let mut roots = RootCertStore::empty();
    roots.extend(webpki_roots::TLS_SERVER_ROOTS.iter().cloned());
    if let Some(pem) = extra_ca {
        let mut added = 0;
        for cert in CertificateDer::pem_slice_iter(pem.as_bytes()) { roots.add(cert?)?; added += 1; }
        anyhow::ensure!(added > 0, "provider certificate authority has no certificate");
    }
    let config = ClientConfig::builder_with_protocol_versions(&[&rustls::version::TLS13, &rustls::version::TLS12])
        .with_root_certificates(roots).with_no_client_auth();
    Ok(Arc::new(config))
}

impl Policy {
    pub fn load(bytes: &[u8]) -> anyhow::Result<Self> {
        let file: PolicyFile = serde_json::from_slice(bytes)?;
        let mut private_tls = Vec::new();
        for provider in &file.providers {
            anyhow::ensure!(valid_host(&provider.imap.host) && valid_host(&provider.smtp.host), "invalid provider host");
            anyhow::ensure!(provider.id.len() <= 40 && provider.id.chars().all(|c| c.is_ascii_alphanumeric() || c == '-'), "invalid provider id");
            if provider.ca.is_some() {
                private_tls.push((provider.id.clone(), tls_config(provider.ca.as_deref())?));
            }
        }
        Ok(Policy { allow_public_hosts: file.allow_public_hosts, providers: file.providers, public_tls: tls_config(None)?, private_tls })
    }

    pub fn provider(&self, id: &str) -> Option<&Provider> { self.providers.iter().find(|p| p.id == id) }

    /// The approved provider whose IMAP endpoint is exactly this one: the name, the port and the security. Mail's own
    /// hosted mailboxes are reached only through such a provider (PRD 0093 E-11).
    pub fn serving(&self, imap: &Endpoint) -> Option<&Provider> { self.providers.iter().find(|p| p.imap == *imap) }

    pub fn ca(&self, provider: &str) -> Option<&str> { self.provider(provider).and_then(|p| p.ca.as_deref()) }

    /// Decide whether an endpoint may be used for an account bound to `provider`.
    /// Returns whether private addresses are allowed and the TLS configuration to use.
    pub fn admit(&self, provider: &str, endpoint: &Endpoint) -> Result<(bool, Arc<ClientConfig>), Failure> {
        if !valid_host(&endpoint.host) { return Err(Failure::Policy) }
        if provider == "custom" {
            if !self.allow_public_hosts { return Err(Failure::Policy) }
            return Ok((false, self.public_tls.clone()));
        }
        let approved = self.provider(provider).ok_or(Failure::Policy)?;
        if &approved.imap != endpoint && &approved.smtp != endpoint { return Err(Failure::Policy) }
        let tls = self.private_tls.iter().find(|(id, _)| id == provider).map(|(_, c)| c.clone())
            .unwrap_or_else(|| self.public_tls.clone());
        Ok((approved.allow_private, tls))
    }
}

pub fn valid_host(host: &str) -> bool {
    !host.is_empty() && host.len() <= 253 && host.split('.').all(|label| {
        !label.is_empty() && label.len() <= 63 && !label.starts_with('-') && !label.ends_with('-')
            && label.chars().all(|c| c.is_ascii_alphanumeric() || c == '-')
    })
}

/// Only globally routable unicast destinations are public.
pub fn is_public(ip: IpAddr) -> bool {
    match ip {
        IpAddr::V4(v4) => public_v4(v4),
        IpAddr::V6(v6) => {
            if let Some(v4) = v6.to_ipv4_mapped() { return public_v4(v4) }
            let s = v6.segments();
            // NAT64 well-known prefix embeds an IPv4 destination.
            if s[0] == 0x64 && s[1] == 0xff9b && s[2..6] == [0, 0, 0, 0] {
                return public_v4(Ipv4Addr::new((s[6] >> 8) as u8, s[6] as u8, (s[7] >> 8) as u8, s[7] as u8));
            }
            // Global unicast 2000::/3 only, excluding documentation, 6to4, Teredo and ORCHID ranges.
            (s[0] & 0xe000) == 0x2000 && !(s[0] == 0x2001 && s[1] == 0x0db8) && s[0] != 0x2002
                && !(s[0] == 0x2001 && s[1] == 0) && !(s[0] == 0x2001 && (s[1] & 0xfff0) == 0x0010)
                && !(s[0] == 0x2001 && (s[1] & 0xfff0) == 0x0020) && v6 != Ipv6Addr::UNSPECIFIED
        }
    }
}

fn public_v4(ip: Ipv4Addr) -> bool {
    let [a, b, c, _] = ip.octets();
    !(ip.is_private() || ip.is_loopback() || ip.is_link_local() || ip.is_broadcast() || ip.is_multicast()
        || ip.is_documentation() || ip.is_unspecified() || a == 0 || a >= 240
        || (a == 100 && (64..=127).contains(&b)) || (a == 192 && b == 0 && c == 0)
        || (a == 198 && (b == 18 || b == 19)))
}

/// Resolve and validate every answer before connecting to a pinned address.
pub async fn resolve(endpoint: &Endpoint, allow_private: bool) -> Result<Vec<SocketAddr>, Failure> {
    let answers: Vec<SocketAddr> = timeout(CONNECT_TIMEOUT, tokio::net::lookup_host((endpoint.host.as_str(), endpoint.port)))
        .await.map_err(|_| Failure::Timeout)?.map_err(|_| Failure::Dns)?.take(16).collect();
    if answers.is_empty() { return Err(Failure::Dns) }
    if !allow_private && answers.iter().any(|addr| !is_public(addr.ip())) { return Err(Failure::Policy) }
    Ok(answers)
}

pub async fn connect(endpoint: &Endpoint, allow_private: bool) -> Result<TcpStream, Failure> {
    let answers = resolve(endpoint, allow_private).await?;
    let mut last = Failure::Connect;
    for address in answers {
        match timeout(CONNECT_TIMEOUT, TcpStream::connect(address)).await {
            Ok(Ok(stream)) => {
                // Re-check the peer actually reached to guard against socket-level surprises.
                if !allow_private && stream.peer_addr().map(|p| !is_public(p.ip())).unwrap_or(true) { return Err(Failure::Policy) }
                let _ = stream.set_nodelay(true);
                return Ok(stream);
            }
            Ok(Err(_)) => last = Failure::Connect,
            Err(_) => last = Failure::Timeout,
        }
    }
    Err(last)
}

pub async fn tls(stream: TcpStream, host: &str, config: Arc<ClientConfig>) -> Result<TlsStream<TcpStream>, Failure> {
    let name = ServerName::try_from(host.to_owned()).map_err(|_| Failure::Policy)?;
    timeout(CONNECT_TIMEOUT, TlsConnector::from(config).connect(name, stream)).await
        .map_err(|_| Failure::Timeout)?.map_err(|_| Failure::Tls)
}

#[cfg(test)]
mod tests {
    use super::*;
    #[test]
    fn classifies_addresses() {
        for ip in ["127.0.0.1", "10.1.2.3", "172.16.0.1", "192.168.1.1", "169.254.169.254", "100.64.0.1",
                   "0.0.0.0", "255.255.255.255", "224.0.0.1", "198.18.0.1", "192.0.0.8", "240.0.0.1", "::1", "::",
                   "fe80::1", "fc00::1", "fd12::1", "::ffff:127.0.0.1", "::ffff:10.0.0.1", "64:ff9b::a00:1",
                   "2001:db8::1", "2002:a00:1::1", "ff02::1"] {
            assert!(!is_public(ip.parse().unwrap()), "{ip}");
        }
        for ip in ["8.8.8.8", "1.1.1.1", "2606:4700:4700::1111", "::ffff:8.8.8.8", "64:ff9b::808:808"] {
            assert!(is_public(ip.parse().unwrap()), "{ip}");
        }
    }
    /// PRD 0093 E-11: a hosted mailbox is reached only through the operator's provider at exactly the endpoint the
    /// engine serves it at. Another port, another security or another name is no provider, and so is the member's own choice.
    #[test]
    fn a_provider_serves_only_its_exact_imap_endpoint() {
        let _ = rustls::crypto::ring::default_provider().install_default();
        let policy = Policy::load(br#"{"allowPublicHosts": true, "providers": [
            {"id": "hosted", "name": "Hosted", "imap": {"host": "store.example.test", "port": 10993, "security": "tls"}, "smtp": {"host": "transport.example.test", "port": 2587, "security": "starttls"}}]}"#).unwrap();
        let at = |host: &str, port, security| Endpoint { host: host.to_owned(), port, security };
        assert_eq!(policy.serving(&at("store.example.test", 10993, Security::Tls)).map(|provider| provider.id.as_str()), Some("hosted"));
        for other in [at("store.example.test", 993, Security::Tls), at("store.example.test", 10993, Security::Starttls), at("transport.example.test", 2587, Security::Starttls),
            at("Store.example.test", 10993, Security::Tls), at("store.example.test.", 10993, Security::Tls)] {
            assert!(policy.serving(&other).is_none(), "{other:?}");
        }
        assert!(Policy::load(br#"{"allowPublicHosts": true}"#).unwrap().serving(&at("store.example.test", 10993, Security::Tls)).is_none());
    }
    #[test]
    fn validates_hosts() {
        assert!(valid_host("imap.example.com"));
        for host in ["", "-a.com", "a..com", "a b.com", "a.com\r\n", "user@host", "127.0.0.1:25", "[::1]"] {
            assert!(!valid_host(host), "{host}");
        }
    }
}
