//! A whole session against a fake F5 server over an in-memory stream.

use std::net::{IpAddr, Ipv4Addr};

use pvpn_tunnel::frame::{self, Decoder, Framing};
use pvpn_tunnel::{TunnelConfig, TunnelError, session};
use tokio::io::{AsyncReadExt, AsyncWriteExt, DuplexStream};
use tokio::sync::mpsc;

fn config(framing: Framing) -> TunnelConfig {
    TunnelConfig {
        base: url::Url::parse("https://vpn.example/").unwrap(),
        session_id: "sid1".into(),
        ur_z: "/Common/na".into(),
        ipv4: true,
        ipv6: false,
        framing,
        dns: vec![],
        search_domains: vec![],
        split_include: vec![],
        split_exclude: vec![],
        default_route: false,
        idle_timeout: None,
    }
}

fn ctl(proto: u16, code: u8, id: u8, data: &[u8]) -> Vec<u8> {
    let mut f = vec![0xff, 0x03];
    f.extend_from_slice(&proto.to_be_bytes());
    f.extend_from_slice(&[code, id]);
    f.extend_from_slice(&((data.len() + 4) as u16).to_be_bytes());
    f.extend_from_slice(data);
    f
}

/// Acks the client's LCP, assigns 10.9.0.2 by IPCP Nak, and echoes IP packets
/// back. Returns what the client sent last (its Terminate-Request).
async fn fake_server(mut s: DuplexStream, framing: Framing, status: u16) -> Vec<u8> {
    let mut head = Vec::new();
    while !head.ends_with(b"\r\n\r\n") {
        head.push(s.read_u8().await.unwrap());
    }
    let head = String::from_utf8(head).unwrap();
    assert!(
        head.starts_with("GET /myvpn?sess=sid1&hdlc_framing="),
        "{head}"
    );
    assert!(head.contains("&Z=/Common/na&hostname="));
    s.write_all(format!("HTTP/1.1 {status} X\r\nX-VPN-client-IP: 10.9.0.2\r\n\r\n").as_bytes())
        .await
        .unwrap();
    if status != 201 {
        return vec![];
    }
    let send = |f: Vec<u8>| {
        let mut w = Vec::new();
        frame::encode(framing, &f, &mut w);
        w
    };
    s.write_all(&send(ctl(0xc021, 1, 1, &[]))).await.unwrap();
    let mut dec = Decoder::new(framing);
    let mut buf = [0u8; 4096];
    let mut last = Vec::new();
    loop {
        let n = s.read(&mut buf).await.unwrap();
        if n == 0 {
            return last;
        }
        dec.push(&buf[..n]);
        while let Some(f) = dec.next_frame().unwrap() {
            last = f.clone();
            let proto = u16::from_be_bytes([f[2], f[3]]);
            let (code, id, data) = (f[4], f[5], &f[8..]);
            let reply = match (proto, code) {
                (0xc021, 1) => Some(ctl(0xc021, 2, id, data)),
                (0x8021, 1) if data[2..6] == [10, 9, 0, 2] => {
                    s.write_all(&send(ctl(0x8021, 1, 1, &[3, 6, 10, 9, 0, 1])))
                        .await
                        .unwrap();
                    Some(ctl(0x8021, 2, id, data))
                }
                (0x8021, 1) => Some(ctl(0x8021, 3, id, &[3, 6, 10, 9, 0, 2])),
                (0x0021, _) => Some(f.clone()),
                _ => None,
            };
            if let Some(r) = reply {
                s.write_all(&send(r)).await.unwrap();
            }
        }
    }
}

async fn session(framing: Framing) {
    let (client, server) = tokio::io::duplex(64 * 1024);
    let srv = tokio::spawn(fake_server(server, framing, 201));
    let t = session::connect_over(client, &config(framing))
        .await
        .unwrap();
    assert_eq!(t.negotiated().ipv4, Some(Ipv4Addr::new(10, 9, 0, 2)));
    assert!(
        t.negotiated()
            .dns
            .iter()
            .all(|d| matches!(d, IpAddr::V4(_)))
    );

    let (out_tx, out_rx) = mpsc::channel(8);
    let (in_tx, mut in_rx) = mpsc::channel(8);
    let run = tokio::spawn(t.run(out_rx, in_tx));
    let ip = vec![
        0x45, 0, 0, 20, 0, 0, 0, 0, 64, 1, 0, 0, 10, 9, 0, 2, 10, 9, 0, 1,
    ];
    out_tx.send(ip.clone()).await.unwrap();
    assert_eq!(in_rx.recv().await.unwrap(), ip);

    drop(out_tx);
    assert_eq!(run.await.unwrap(), Ok(()));
    let last = srv.await.unwrap();
    assert_eq!(
        (u16::from_be_bytes([last[2], last[3]]), last[4]),
        (0xc021, 5)
    );
}

#[tokio::test]
async fn f5_framing() {
    session(Framing::F5).await;
}

#[tokio::test]
async fn hdlc_framing() {
    session(Framing::Hdlc).await;
}

#[tokio::test]
async fn rejected_session() {
    let (client, server) = tokio::io::duplex(4096);
    tokio::spawn(fake_server(server, Framing::F5, 504));
    let e = session::connect_over(client, &config(Framing::F5))
        .await
        .err();
    assert_eq!(e, Some(TunnelError::SessionExpired));
}
