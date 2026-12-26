//! The tunnel connection: `GET /myvpn` on a TLS stream, then PPP.

use std::net::Ipv4Addr;
use std::sync::Arc;
use std::time::{Duration, Instant};

use rustls_platform_verifier::ConfigVerifierExt;
use tokio::io::{AsyncRead, AsyncReadExt, AsyncWrite, AsyncWriteExt};
use tokio::net::TcpStream;
use tokio::sync::mpsc;

use crate::config::TunnelConfig;
use crate::error::{TunnelError, net_err};
use crate::frame::{self, Decoder, Framing};
use crate::ppp::{Negotiated, Ppp};

const NEGOTIATION_TIMEOUT: Duration = Duration::from_secs(30);
const TICK: Duration = Duration::from_secs(1);
const MAX_HEAD: usize = 16 * 1024;

pub trait Stream: AsyncRead + AsyncWrite + Unpin + Send + 'static {}
impl<T: AsyncRead + AsyncWrite + Unpin + Send + 'static> Stream for T {}

pub struct Tunnel {
    stream: Box<dyn Stream>,
    framing: Framing,
    decoder: Decoder,
    ppp: Ppp,
    negotiated: Negotiated,
}

/// Opens the tunnel and negotiates PPP.
pub async fn connect(cfg: &TunnelConfig) -> Result<Tunnel, TunnelError> {
    let host = cfg
        .base
        .host_str()
        .ok_or_else(|| TunnelError::Protocol("server URL has no host".into()))?
        .to_string();
    let port = cfg.base.port_or_known_default().unwrap_or(443);
    let tcp = TcpStream::connect((host.as_str(), port))
        .await
        .map_err(net_err)?;
    let _ = tcp.set_nodelay(true);
    let tls = rustls::ClientConfig::with_platform_verifier().map_err(net_err)?;
    let name = rustls::pki_types::ServerName::try_from(host).map_err(net_err)?;
    let stream = tokio_rustls::TlsConnector::from(Arc::new(tls))
        .connect(name, tcp)
        .await
        .map_err(net_err)?;
    connect_over(stream, cfg).await
}

/// [`connect`] over an already open stream. Used by tests.
pub async fn connect_over(stream: impl Stream, cfg: &TunnelConfig) -> Result<Tunnel, TunnelError> {
    let mut stream: Box<dyn Stream> = Box::new(stream);
    let yes_no = |b: bool| if b { "yes" } else { "no" };
    let req = format!(
        "GET /myvpn?sess={}&hdlc_framing={}&ipv4={}&ipv6={}&Z={}&hostname={} HTTP/1.1\r\n\
         Host: {}\r\n\r\n",
        cfg.session_id,
        yes_no(cfg.framing == Framing::Hdlc),
        yes_no(cfg.ipv4),
        yes_no(cfg.ipv6),
        cfg.ur_z,
        base64(b"better-postech-vpn"),
        cfg.base.host_str().unwrap_or_default(),
    );
    stream.write_all(req.as_bytes()).await.map_err(net_err)?;

    let (head, rest) = read_head(&mut stream).await?;
    let status = parse_status(&head)?;
    match status {
        200 | 201 => {}
        // What the server answers when it does not accept the session.
        504 => return Err(TunnelError::SessionExpired),
        s => return Err(TunnelError::Refused(s)),
    }
    let ipv4_hint = header(&head, "x-vpn-client-ip").and_then(|v| v.parse::<Ipv4Addr>().ok());
    let ifid_hint = header(&head, "x-vpn-client-ipv6")
        .and_then(|v| v.parse::<std::net::Ipv6Addr>().ok())
        .map(|a| {
            let mut id = [0; 8];
            id.copy_from_slice(&a.octets()[8..]);
            id
        });

    let start = Instant::now();
    let mut decoder = Decoder::new(cfg.framing);
    decoder.push(&rest);
    let mut ppp = Ppp::new(
        cfg.ipv4,
        cfg.ipv6,
        cfg.framing == Framing::Hdlc,
        ipv4_hint,
        ifid_hint,
        start,
    );
    let mut buf = vec![0u8; 16 * 1024];
    let negotiated = loop {
        while let Some(f) = decoder.next_frame()? {
            ppp.input(&f, Instant::now())?;
        }
        flush(&mut stream, cfg.framing, &mut ppp).await?;
        if let Some(reason) = ppp.closed() {
            return Err(TunnelError::Closed(reason.clone()));
        }
        if let Some(n) = ppp.negotiated() {
            break n;
        }
        if start.elapsed() >= NEGOTIATION_TIMEOUT {
            return Err(TunnelError::NegotiationTimeout);
        }
        match tokio::time::timeout(TICK, stream.read(&mut buf)).await {
            Ok(Ok(0)) => return Err(TunnelError::Closed(None)),
            Ok(Ok(n)) => decoder.push(&buf[..n]),
            Ok(Err(e)) => return Err(net_err(e)),
            Err(_) => ppp.tick(Instant::now())?,
        }
    };
    Ok(Tunnel {
        stream,
        framing: cfg.framing,
        decoder,
        ppp,
        negotiated,
    })
}

impl Tunnel {
    pub fn negotiated(&self) -> &Negotiated {
        &self.negotiated
    }

    /// Moves IP packets until the server ends the session or `outbound` is
    /// closed, which ends it from this side.
    pub async fn run(
        mut self,
        mut outbound: mpsc::Receiver<Vec<u8>>,
        inbound: mpsc::Sender<Vec<u8>>,
    ) -> Result<(), TunnelError> {
        let (mut rd, mut wr) = tokio::io::split(self.stream);
        let mut buf = vec![0u8; 64 * 1024];
        let mut tick = tokio::time::interval(TICK);
        let mut wire = Vec::new();
        loop {
            tokio::select! {
                r = rd.read(&mut buf) => {
                    let n = r.map_err(net_err)?;
                    if n == 0 {
                        return Err(TunnelError::Closed(None));
                    }
                    self.decoder.push(&buf[..n]);
                    while let Some(f) = self.decoder.next_frame()? {
                        if let Some(ip) = self.ppp.input(&f, Instant::now())? {
                            // A full device queue drops the packet, as a link would.
                            let _ = inbound.try_send(ip);
                        }
                    }
                }
                p = outbound.recv() => match p {
                    Some(ip) => {
                        if let Some(f) = self.ppp.encode_ip(&ip) {
                            frame::encode(self.framing, &f, &mut wire);
                        }
                    }
                    None => {
                        self.ppp.terminate();
                        while let Some(f) = self.ppp.poll_transmit() {
                            frame::encode(self.framing, &f, &mut wire);
                        }
                        let _ = wr.write_all(&wire).await;
                        let _ = wr.shutdown().await;
                        return Ok(());
                    }
                },
                _ = tick.tick() => self.ppp.tick(Instant::now())?,
            }
            while let Some(f) = self.ppp.poll_transmit() {
                frame::encode(self.framing, &f, &mut wire);
            }
            if !wire.is_empty() {
                wr.write_all(&wire).await.map_err(net_err)?;
                wire.clear();
            }
            if let Some(reason) = self.ppp.closed() {
                return Err(TunnelError::Closed(reason.clone()));
            }
        }
    }
}

async fn flush(
    stream: &mut Box<dyn Stream>,
    framing: Framing,
    ppp: &mut Ppp,
) -> Result<(), TunnelError> {
    let mut wire = Vec::new();
    while let Some(f) = ppp.poll_transmit() {
        frame::encode(framing, &f, &mut wire);
    }
    if !wire.is_empty() {
        stream.write_all(&wire).await.map_err(net_err)?;
    }
    Ok(())
}

/// The HTTP response head, and any bytes read past it.
async fn read_head(stream: &mut Box<dyn Stream>) -> Result<(String, Vec<u8>), TunnelError> {
    let mut data = Vec::new();
    let mut buf = [0u8; 4096];
    loop {
        if let Some(i) = data.windows(4).position(|w| w == b"\r\n\r\n") {
            let head = String::from_utf8_lossy(&data[..i]).into_owned();
            return Ok((head, data[i + 4..].to_vec()));
        }
        if data.len() > MAX_HEAD {
            return Err(TunnelError::Protocol("HTTP response head too long".into()));
        }
        let n = tokio::time::timeout(NEGOTIATION_TIMEOUT, stream.read(&mut buf))
            .await
            .map_err(|_| TunnelError::NegotiationTimeout)?
            .map_err(net_err)?;
        if n == 0 {
            return Err(TunnelError::Closed(None));
        }
        data.extend_from_slice(&buf[..n]);
    }
}

fn parse_status(head: &str) -> Result<u16, TunnelError> {
    head.lines()
        .next()
        .and_then(|l| l.split_whitespace().nth(1))
        .and_then(|s| s.parse().ok())
        .ok_or_else(|| TunnelError::Protocol("malformed HTTP response".into()))
}

fn header<'a>(head: &'a str, name: &str) -> Option<&'a str> {
    head.lines().skip(1).find_map(|l| {
        let (k, v) = l.split_once(':')?;
        k.trim().eq_ignore_ascii_case(name).then(|| v.trim())
    })
}

fn base64(data: &[u8]) -> String {
    const T: &[u8; 64] = b"ABCDEFGHIJKLMNOPQRSTUVWXYZabcdefghijklmnopqrstuvwxyz0123456789+/";
    let mut out = String::new();
    for c in data.chunks(3) {
        let n = (c[0] as u32) << 16
            | (*c.get(1).unwrap_or(&0) as u32) << 8
            | *c.get(2).unwrap_or(&0) as u32;
        for i in 0..4 {
            if i <= c.len() {
                out.push(T[(n >> (18 - 6 * i) & 63) as usize] as char);
            } else {
                out.push('=');
            }
        }
    }
    out
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn base64_matches_rfc4648() {
        assert_eq!(base64(b""), "");
        assert_eq!(base64(b"f"), "Zg==");
        assert_eq!(base64(b"fo"), "Zm8=");
        assert_eq!(base64(b"foo"), "Zm9v");
        assert_eq!(base64(b"foobar"), "Zm9vYmFy");
    }

    #[test]
    fn response_head() {
        let head = "HTTP/1.1 201 Created\r\nX-VPN-client-IP: 10.1.2.3\r\nServer: BigIP";
        assert_eq!(parse_status(head).unwrap(), 201);
        assert_eq!(header(head, "x-vpn-client-ip"), Some("10.1.2.3"));
        assert_eq!(header(head, "missing"), None);
    }
}
