//! SMTP submission over `lettre` connections with policy-checked, pinned sockets.

use std::time::Duration;
use lettre::{Address, transport::smtp::{
    authentication::{Credentials, Mechanism},
    client::{AsyncSmtpConnection, Certificate, CertificateStore, TlsParameters},
    commands::{Data, Mail, Rcpt},
    extension::ClientId,
}};
use tokio::time::{Instant, timeout, timeout_at};
use crate::{net::{self, Endpoint, Failure, Policy, Security}, secret::Credential};

const SMTP_TIMEOUT: Duration = Duration::from_secs(60);
/// Transmitting the body and waiting for its reply.
const BODY_LIMIT: Duration = Duration::from_secs(300);

/// Implicit-TLS socket handed to lettre, which then speaks SMTP over our verified, pinned stream.
#[derive(Debug)]
struct TlsSocket(tokio_rustls::client::TlsStream<tokio::net::TcpStream>);

impl lettre::transport::smtp::client::AsyncTokioStream for TlsSocket {
    fn peer_addr(&self) -> std::io::Result<std::net::SocketAddr> { self.0.get_ref().0.peer_addr() }
}
impl tokio::io::AsyncRead for TlsSocket {
    fn poll_read(mut self: std::pin::Pin<&mut Self>, cx: &mut std::task::Context<'_>, buf: &mut tokio::io::ReadBuf<'_>) -> std::task::Poll<std::io::Result<()>> {
        std::pin::Pin::new(&mut self.0).poll_read(cx, buf)
    }
}
impl tokio::io::AsyncWrite for TlsSocket {
    fn poll_write(mut self: std::pin::Pin<&mut Self>, cx: &mut std::task::Context<'_>, buf: &[u8]) -> std::task::Poll<std::io::Result<usize>> {
        std::pin::Pin::new(&mut self.0).poll_write(cx, buf)
    }
    fn poll_flush(mut self: std::pin::Pin<&mut Self>, cx: &mut std::task::Context<'_>) -> std::task::Poll<std::io::Result<()>> {
        std::pin::Pin::new(&mut self.0).poll_flush(cx)
    }
    fn poll_shutdown(mut self: std::pin::Pin<&mut Self>, cx: &mut std::task::Context<'_>) -> std::task::Poll<std::io::Result<()>> {
        std::pin::Pin::new(&mut self.0).poll_shutdown(cx)
    }
}

pub struct Login<'a> {
    pub provider: &'a str,
    pub endpoint: Endpoint,
    pub username: &'a str,
    pub credential: &'a Credential,
    pub hello: &'a str,
}

/// Outcome of one submission attempt.
#[derive(Debug, PartialEq, Eq)]
pub enum Outcome {
    /// The relay accepted the message after DATA.
    Relayed,
    /// Definitely not accepted; safe to retry later.
    Retry(&'static str),
    /// Definitely not accepted and should not be retried without changes.
    Rejected(&'static str),
    /// The relay may or may not have accepted the message.
    Ambiguous,
}

fn classify(error: &lettre::transport::smtp::Error) -> Failure {
    if error.is_timeout() { Failure::Timeout } else if error.is_tls() { Failure::Tls } else if error.status().is_some_and(|code| u16::from(code) == 421) { Failure::Unavailable } else { Failure::Protocol }
}

pub async fn connect(policy: &Policy, login: &Login<'_>) -> Result<AsyncSmtpConnection, Failure> {
    let (allow_private, tls) = policy.admit(login.provider, &login.endpoint)?;
    let tcp = net::connect(&login.endpoint, allow_private).await?;
    let hello = ClientId::Domain(if net::valid_host(login.hello) { login.hello.to_owned() } else { "localhost".into() });
    let mut connection = match login.endpoint.security {
        Security::Tls => {
            let stream = net::tls(tcp, &login.endpoint.host, tls).await?;
            timeout(SMTP_TIMEOUT, AsyncSmtpConnection::connect_with_transport(Box::new(TlsSocket(stream)), &hello)).await
                .map_err(|_| Failure::Timeout)?.map_err(|e| classify(&e))?
        }
        Security::Starttls => {
            let mut connection = timeout(SMTP_TIMEOUT, AsyncSmtpConnection::connect_with_transport(Box::new(tcp), &hello)).await
                .map_err(|_| Failure::Timeout)?.map_err(|e| classify(&e))?;
            let mut builder = TlsParameters::builder(login.endpoint.host.clone()).certificate_store(CertificateStore::WebpkiRoots);
            if let Some(pem) = policy.ca(login.provider) {
                builder = builder.add_root_certificate(Certificate::from_pem(pem.as_bytes()).map_err(|_| Failure::Tls)?);
            }
            let parameters = builder.build_rustls().map_err(|_| Failure::Tls)?;
            timeout(SMTP_TIMEOUT, connection.starttls(parameters, &hello)).await.map_err(|_| Failure::Timeout)?.map_err(|_| Failure::Tls)?;
            if !connection.is_encrypted() { return Err(Failure::Tls) }
            connection
        }
    };
    let credentials = Credentials::new(login.username.to_owned(), login.credential.expose().to_owned());
    match timeout(SMTP_TIMEOUT, connection.auth(&[Mechanism::Plain, Mechanism::Login], &credentials)).await {
        Err(_) => Err(Failure::Timeout),
        Ok(Err(error)) if error.is_permanent() || error.is_client() => Err(Failure::Authentication),
        Ok(Err(error)) => Err(classify(&error)),
        Ok(Ok(_)) => Ok(connection),
    }
}

pub async fn quit(mut connection: AsyncSmtpConnection) {
    let _ = timeout(Duration::from_secs(5), connection.quit()).await;
}

/// Submit one message. `before_data` runs after every recipient was accepted and before the message
/// body is transmitted; once it returns, a lost connection makes the outcome ambiguous. The steps before the body end at
/// `deadline`.
pub async fn submit<F: Future<Output = bool>>(connection: &mut AsyncSmtpConnection, from: &str, recipients: &[String], raw: &[u8],
    deadline: Instant, before_data: impl FnOnce() -> F) -> Outcome
{
    let rejected = |error: &lettre::transport::smtp::Error, code| if error.is_permanent() { Outcome::Rejected(code) } else { Outcome::Retry(code) };
    let step = || deadline.min(Instant::now() + SMTP_TIMEOUT);
    let Ok(sender) = from.parse::<Address>() else { return Outcome::Rejected("INVALID_SENDER") };
    match timeout_at(step(), connection.command(Mail::new(Some(sender), vec![]))).await {
        Err(_) => return Outcome::Retry("SERVER_TIMEOUT"),
        Ok(Err(error)) => return rejected(&error, "SENDER_REJECTED"),
        Ok(Ok(_)) => {}
    }
    for recipient in recipients {
        let Ok(address) = recipient.parse::<Address>() else { return Outcome::Rejected("INVALID_RECIPIENT") };
        match timeout_at(step(), connection.command(Rcpt::new(address, vec![]))).await {
            Err(_) => return Outcome::Retry("SERVER_TIMEOUT"),
            Ok(Err(error)) => return rejected(&error, "RECIPIENT_REJECTED"),
            Ok(Ok(_)) => {}
        }
    }
    match timeout_at(step(), connection.command(Data)).await {
        Err(_) => return Outcome::Retry("SERVER_TIMEOUT"),
        Ok(Err(error)) => return rejected(&error, "DATA_REJECTED"),
        Ok(Ok(_)) => {}
    }
    if !before_data().await { return Outcome::Retry("STATE_UNAVAILABLE") }
    // In parts, because lettre copies each one to escape it.
    match timeout(BODY_LIMIT, connection.message_iter(raw.chunks(64 * 1024))).await {
        Ok(Ok(_)) => Outcome::Relayed,
        Ok(Err(error)) if error.is_permanent() => Outcome::Rejected("MESSAGE_REJECTED"),
        // A transient reply after the terminator is still an explicit refusal.
        Ok(Err(error)) if error.is_transient() => Outcome::Retry("MESSAGE_DEFERRED"),
        Ok(Err(_)) | Err(_) => Outcome::Ambiguous,
    }
}

#[cfg(test)]
mod tests {
    use super::*;
    use tokio::io::{AsyncBufReadExt, AsyncWriteExt, BufReader};

    /// The failure of a client that says EHLO and signs in at a server with these answers.
    async fn failure(answers: &'static [&'static str]) -> Failure {
        let listener = tokio::net::TcpListener::bind("127.0.0.1:0").await.unwrap();
        let address = listener.local_addr().unwrap();
        tokio::spawn(async move {
            let mut stream = BufReader::new(listener.accept().await.unwrap().0);
            for answer in answers {
                stream.get_mut().write_all(answer.as_bytes()).await.unwrap();
                let _ = stream.read_line(&mut String::new()).await;
            }
        });
        let tcp = tokio::net::TcpStream::connect(address).await.unwrap();
        let mut connection = match AsyncSmtpConnection::connect_with_transport(Box::new(tcp), &ClientId::Domain("localhost".into())).await { Ok(connection) => connection, Err(error) => return classify(&error) };
        classify(&connection.auth(&[Mechanism::Plain], &Credentials::new("a".into(), "b".into())).await.expect_err("the sign-in is refused"))
    }

    #[tokio::test]
    async fn a_server_that_is_not_available_is_told_from_one_that_answers_wrongly() {
        assert_eq!(failure(&["421 4.3.2 Not now\r\n"]).await, Failure::Unavailable);
        assert_eq!(failure(&["220 ready\r\n", "250-hello\r\n250 AUTH PLAIN\r\n", "421 4.4.2 Too slow\r\n"]).await, Failure::Unavailable);
        assert_eq!(failure(&["220 ready\r\n", "250-hello\r\n250 AUTH PLAIN\r\n", "454 4.7.0 Not now\r\n"]).await, Failure::Protocol);
        assert_eq!(failure(&["nonsense\r\n"]).await, Failure::Protocol);
    }
}
