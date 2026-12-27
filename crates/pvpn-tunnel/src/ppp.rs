//! PPP (RFC 1661) with LCP, IPCP (RFC 1332, 1877) and IPv6CP (RFC 5072).
//!
//! No I/O: frames go in through [`Ppp::input`], frames to send come out of
//! [`Ppp::poll_transmit`], and [`Ppp::tick`] drives retransmits and keepalives.

use std::collections::VecDeque;
use std::net::{IpAddr, Ipv4Addr};
use std::time::{Duration, Instant};

use crate::error::TunnelError;

pub const PROTO_IPV4: u16 = 0x0021;
pub const PROTO_IPV6: u16 = 0x0057;
pub const PROTO_LCP: u16 = 0xc021;
pub const PROTO_IPCP: u16 = 0x8021;
pub const PROTO_IP6CP: u16 = 0x8057;

const CONF_REQ: u8 = 1;
const CONF_ACK: u8 = 2;
const CONF_NAK: u8 = 3;
const CONF_REJ: u8 = 4;
const TERM_REQ: u8 = 5;
const TERM_ACK: u8 = 6;
const CODE_REJ: u8 = 7;
const PROTO_REJ: u8 = 8;
const ECHO_REQ: u8 = 9;
const ECHO_REP: u8 = 10;
const DISCARD_REQ: u8 = 11;

const LCP_MRU: u8 = 1;
const LCP_ACCM: u8 = 2;
const LCP_MAGIC: u8 = 5;
const LCP_PFC: u8 = 7;
const LCP_ACFC: u8 = 8;

const IPCP_ADDR: u8 = 3;
const IPCP_DNS1: u8 = 129;
const IPCP_DNS2: u8 = 131;

const IP6CP_IFID: u8 = 1;

const RESTART: Duration = Duration::from_secs(3);
const MAX_CONFIGURE: u32 = 10;
const ECHO_INTERVAL: Duration = Duration::from_secs(10);
const DEAD_AFTER: Duration = Duration::from_secs(45);

pub const DEFAULT_MRU: u16 = 1400;

/// What the server assigned once PPP is up.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct Negotiated {
    pub ipv4: Option<Ipv4Addr>,
    /// IPv6 interface identifier; the address is `fe80::<ifid>` plus any
    /// prefix the network announces.
    pub ipv6_ifid: Option<[u8; 8]>,
    pub dns: Vec<IpAddr>,
    /// Largest IP packet to send.
    pub mtu: u16,
}

#[derive(Debug)]
struct Layer {
    enabled: bool,
    /// The peer acknowledged our Configure-Request.
    ours_acked: bool,
    /// We acknowledged the peer's Configure-Request.
    peer_acked: bool,
    id: u8,
    sent_at: Option<Instant>,
    tries: u32,
}

impl Layer {
    fn new(enabled: bool) -> Self {
        Layer {
            enabled,
            ours_acked: false,
            peer_acked: false,
            id: 0,
            sent_at: None,
            tries: 0,
        }
    }

    fn open(&self) -> bool {
        self.ours_acked && self.peer_acked
    }

    fn reset(&mut self) {
        self.ours_acked = false;
        self.peer_acked = false;
        self.sent_at = None;
        self.tries = 0;
    }
}

#[derive(Debug, Clone, Copy)]
struct LcpOpts {
    mru: Option<u16>,
    magic: Option<u32>,
    pfc: bool,
    acfc: bool,
    accm: bool,
}

#[derive(Debug)]
pub struct Ppp {
    lcp: Layer,
    ipcp: Layer,
    ip6cp: Layer,
    lcp_opts: LcpOpts,
    peer_mru: u16,
    ipv4: Ipv4Addr,
    dns: [Option<Ipv4Addr>; 2],
    want_dns: [bool; 2],
    ifid: [u8; 8],
    out: VecDeque<Vec<u8>>,
    last_rx: Instant,
    last_echo: Instant,
    echo_id: u8,
    closed: Option<Option<String>>,
}

impl Ppp {
    /// Starts negotiation. `ipv4_hint`/`ifid_hint` are the addresses the
    /// server announced in its HTTP response, if any.
    pub fn new(
        ipv4: bool,
        ipv6: bool,
        hdlc: bool,
        ipv4_hint: Option<Ipv4Addr>,
        ifid_hint: Option<[u8; 8]>,
        now: Instant,
    ) -> Self {
        let mut ifid = ifid_hint.unwrap_or_else(rand::random);
        if ifid == [0; 8] {
            ifid[7] = 1;
        }
        let mut p = Ppp {
            lcp: Layer::new(true),
            ipcp: Layer::new(ipv4),
            ip6cp: Layer::new(ipv6),
            lcp_opts: LcpOpts {
                mru: Some(DEFAULT_MRU),
                magic: Some(rand::random::<u32>() | 1),
                pfc: true,
                acfc: true,
                accm: hdlc,
            },
            peer_mru: 1500,
            ipv4: ipv4_hint.unwrap_or(Ipv4Addr::UNSPECIFIED),
            dns: [None; 2],
            want_dns: [true; 2],
            ifid,
            out: VecDeque::new(),
            last_rx: now,
            last_echo: now,
            echo_id: 0,
            closed: None,
        };
        p.send_conf_req(PROTO_LCP, now);
        p
    }

    pub fn poll_transmit(&mut self) -> Option<Vec<u8>> {
        self.out.pop_front()
    }

    pub fn negotiated(&self) -> Option<Negotiated> {
        let v4 = self.ipcp.enabled && self.ipcp.open();
        let v6 = self.ip6cp.enabled && self.ip6cp.open();
        let up = self.lcp.open()
            && (v4 || !self.ipcp.enabled)
            && (v6 || !self.ip6cp.enabled)
            && (v4 || v6);
        up.then(|| Negotiated {
            ipv4: v4.then_some(self.ipv4),
            ipv6_ifid: v6.then_some(self.ifid),
            dns: self.dns.iter().flatten().map(|a| IpAddr::V4(*a)).collect(),
            mtu: self.peer_mru,
        })
    }

    /// Set once the server ended the session, with its reason.
    pub fn closed(&self) -> Option<&Option<String>> {
        self.closed.as_ref()
    }

    /// Wraps an IP packet for sending, once negotiated.
    pub fn encode_ip(&self, packet: &[u8]) -> Option<Vec<u8>> {
        let proto = match packet.first()? >> 4 {
            4 if self.ipcp.enabled && self.ipcp.open() => PROTO_IPV4,
            6 if self.ip6cp.enabled && self.ip6cp.open() => PROTO_IPV6,
            _ => return None,
        };
        Some(frame(proto, packet))
    }

    /// Ends the session politely.
    pub fn terminate(&mut self) {
        self.lcp.id = self.lcp.id.wrapping_add(1);
        let id = self.lcp.id;
        self.out
            .push_back(frame(PROTO_LCP, &control(TERM_REQ, id, b"")));
    }

    /// Handles one received frame; returns an IP packet for the device.
    pub fn input(&mut self, raw: &[u8], now: Instant) -> Result<Option<Vec<u8>>, TunnelError> {
        self.last_rx = now;
        let Some((proto, payload)) = split_frame(raw) else {
            return Ok(None);
        };
        match proto {
            PROTO_IPV4 | PROTO_IPV6 => {
                let open = if proto == PROTO_IPV4 {
                    self.ipcp.open()
                } else {
                    self.ip6cp.open()
                };
                Ok(open.then(|| payload.to_vec()))
            }
            PROTO_LCP | PROTO_IPCP | PROTO_IP6CP => {
                self.control_input(proto, payload, now)?;
                Ok(None)
            }
            _ => {
                if self.lcp.open() {
                    let mut data = proto.to_be_bytes().to_vec();
                    data.extend_from_slice(payload);
                    self.lcp.id = self.lcp.id.wrapping_add(1);
                    let pkt = control(PROTO_REJ, self.lcp.id, &data);
                    self.out.push_back(frame(PROTO_LCP, &pkt));
                }
                Ok(None)
            }
        }
    }

    /// Retransmits unanswered requests and keeps the link alive.
    pub fn tick(&mut self, now: Instant) -> Result<(), TunnelError> {
        if self.closed.is_some() {
            return Ok(());
        }
        for proto in [PROTO_LCP, PROTO_IPCP, PROTO_IP6CP] {
            let l = self.layer(proto);
            let due = l.enabled
                && !l.ours_acked
                && l.sent_at.is_some_and(|t| now.duration_since(t) >= RESTART);
            if due {
                if l.tries >= MAX_CONFIGURE {
                    return Err(TunnelError::NegotiationTimeout);
                }
                self.send_conf_req(proto, now);
            }
        }
        if self.lcp.open() {
            if now.duration_since(self.last_rx) >= DEAD_AFTER {
                return Err(TunnelError::PeerTimeout);
            }
            if now.duration_since(self.last_rx) >= ECHO_INTERVAL
                && now.duration_since(self.last_echo) >= ECHO_INTERVAL
            {
                self.last_echo = now;
                self.echo_id = self.echo_id.wrapping_add(1);
                let magic = self.lcp_opts.magic.unwrap_or(0).to_be_bytes();
                let pkt = control(ECHO_REQ, self.echo_id, &magic);
                self.out.push_back(frame(PROTO_LCP, &pkt));
            }
        }
        Ok(())
    }

    fn layer(&mut self, proto: u16) -> &mut Layer {
        match proto {
            PROTO_LCP => &mut self.lcp,
            PROTO_IPCP => &mut self.ipcp,
            _ => &mut self.ip6cp,
        }
    }

    fn send_conf_req(&mut self, proto: u16, now: Instant) {
        let opts = self.our_options(proto);
        let l = self.layer(proto);
        l.id = l.id.wrapping_add(1);
        l.sent_at = Some(now);
        l.tries += 1;
        let pkt = control(CONF_REQ, l.id, &opts);
        self.out.push_back(frame(proto, &pkt));
    }

    fn our_options(&self, proto: u16) -> Vec<u8> {
        let mut o = Vec::new();
        match proto {
            PROTO_LCP => {
                let lo = &self.lcp_opts;
                if let Some(mru) = lo.mru {
                    push_opt(&mut o, LCP_MRU, &mru.to_be_bytes());
                }
                if lo.accm {
                    push_opt(&mut o, LCP_ACCM, &0u32.to_be_bytes());
                }
                if let Some(m) = lo.magic {
                    push_opt(&mut o, LCP_MAGIC, &m.to_be_bytes());
                }
                if lo.pfc {
                    push_opt(&mut o, LCP_PFC, &[]);
                }
                if lo.acfc {
                    push_opt(&mut o, LCP_ACFC, &[]);
                }
            }
            PROTO_IPCP => {
                push_opt(&mut o, IPCP_ADDR, &self.ipv4.octets());
                for (i, t) in [IPCP_DNS1, IPCP_DNS2].into_iter().enumerate() {
                    if self.want_dns[i] {
                        let a = self.dns[i].unwrap_or(Ipv4Addr::UNSPECIFIED);
                        push_opt(&mut o, t, &a.octets());
                    }
                }
            }
            _ => push_opt(&mut o, IP6CP_IFID, &self.ifid),
        }
        o
    }

    fn control_input(&mut self, proto: u16, pkt: &[u8], now: Instant) -> Result<(), TunnelError> {
        if pkt.len() < 4 {
            return Ok(());
        }
        let (code, id) = (pkt[0], pkt[1]);
        let len = (u16::from_be_bytes([pkt[2], pkt[3]]) as usize).clamp(4, pkt.len());
        let data = &pkt[4..len];
        if proto != PROTO_LCP && !self.lcp.open() {
            return Ok(());
        }
        if !self.layer(proto).enabled {
            // A layer we do not want: refuse it so the peer stops asking.
            if proto != PROTO_LCP && code == CONF_REQ {
                let mut d = proto.to_be_bytes().to_vec();
                d.extend_from_slice(&pkt[..len]);
                self.lcp.id = self.lcp.id.wrapping_add(1);
                let rej = control(PROTO_REJ, self.lcp.id, &d);
                self.out.push_back(frame(PROTO_LCP, &rej));
            }
            return Ok(());
        }
        match code {
            CONF_REQ => self.peer_conf_req(proto, id, data, now),
            CONF_ACK if id == self.layer(proto).id => {
                self.layer(proto).ours_acked = true;
                self.layer_up(proto, now);
            }
            CONF_NAK | CONF_REJ if id == self.layer(proto).id => {
                self.adjust(proto, code, data)?;
                self.send_conf_req(proto, now);
            }
            TERM_REQ => {
                self.out
                    .push_back(frame(proto, &control(TERM_ACK, id, b"")));
                if proto == PROTO_LCP {
                    let reason = String::from_utf8_lossy(data).trim().to_string();
                    self.closed = Some((!reason.is_empty()).then_some(reason));
                } else {
                    self.layer(proto).reset();
                }
            }
            TERM_ACK => {
                if proto == PROTO_LCP {
                    self.closed.get_or_insert(None);
                }
            }
            PROTO_REJ if proto == PROTO_LCP && data.len() >= 2 => {
                match u16::from_be_bytes([data[0], data[1]]) {
                    PROTO_IPCP => self.ipcp.enabled = false,
                    PROTO_IP6CP => self.ip6cp.enabled = false,
                    _ => {}
                }
                if !self.ipcp.enabled && !self.ip6cp.enabled {
                    return Err(TunnelError::Protocol(
                        "the server refused both IPv4 and IPv6".into(),
                    ));
                }
            }
            ECHO_REQ if proto == PROTO_LCP && self.lcp.open() => {
                let mut d = self.lcp_opts.magic.unwrap_or(0).to_be_bytes().to_vec();
                d.extend_from_slice(data.get(4..).unwrap_or(&[]));
                self.out
                    .push_back(frame(PROTO_LCP, &control(ECHO_REP, id, &d)));
            }
            ECHO_REP | DISCARD_REQ | CODE_REJ | CONF_ACK | CONF_NAK | CONF_REJ => {}
            _ => {
                let l = self.layer(proto);
                l.id = l.id.wrapping_add(1);
                let rej = control(CODE_REJ, l.id, &pkt[..len]);
                self.out.push_back(frame(proto, &rej));
            }
        }
        Ok(())
    }

    fn peer_conf_req(&mut self, proto: u16, id: u8, data: &[u8], now: Instant) {
        // A new request on an open link renegotiates it.
        if proto == PROTO_LCP && self.lcp.open() {
            self.lcp.reset();
            self.ipcp.reset();
            self.ip6cp.reset();
            self.send_conf_req(PROTO_LCP, now);
        }
        let mut rejected = Vec::new();
        let mut peer_mru = None;
        for (t, v) in options(data) {
            let ok = match (proto, t) {
                (PROTO_LCP, LCP_MRU) if v.len() == 2 => {
                    peer_mru = Some(u16::from_be_bytes([v[0], v[1]]));
                    true
                }
                (PROTO_LCP, LCP_ACCM) => v.len() == 4,
                (PROTO_LCP, LCP_MAGIC) => v.len() == 4,
                (PROTO_LCP, LCP_PFC | LCP_ACFC) => v.is_empty(),
                (PROTO_IPCP, IPCP_ADDR) => v.len() == 4,
                (PROTO_IP6CP, IP6CP_IFID) => v.len() == 8,
                _ => false,
            };
            if !ok {
                push_opt(&mut rejected, t, v);
            }
        }
        if !rejected.is_empty() {
            self.out
                .push_back(frame(proto, &control(CONF_REJ, id, &rejected)));
            return;
        }
        if let Some(m) = peer_mru {
            self.peer_mru = m;
        }
        self.out
            .push_back(frame(proto, &control(CONF_ACK, id, data)));
        self.layer(proto).peer_acked = true;
        self.layer_up(proto, now);
    }

    fn adjust(&mut self, proto: u16, code: u8, data: &[u8]) -> Result<(), TunnelError> {
        for (t, v) in options(data) {
            let reject = code == CONF_REJ;
            match (proto, t) {
                (PROTO_LCP, LCP_MRU) => {
                    self.lcp_opts.mru =
                        (!reject && v.len() == 2).then(|| u16::from_be_bytes([v[0], v[1]]));
                }
                (PROTO_LCP, LCP_MAGIC) => {
                    self.lcp_opts.magic = (!reject).then(|| rand::random::<u32>() | 1);
                }
                (PROTO_LCP, LCP_PFC) => self.lcp_opts.pfc = false,
                (PROTO_LCP, LCP_ACFC) => self.lcp_opts.acfc = false,
                (PROTO_LCP, LCP_ACCM) => self.lcp_opts.accm = false,
                (PROTO_IPCP, IPCP_ADDR) => {
                    if reject || v.len() != 4 {
                        return Err(TunnelError::Protocol(
                            "the server did not assign an IPv4 address".into(),
                        ));
                    }
                    self.ipv4 = Ipv4Addr::new(v[0], v[1], v[2], v[3]);
                }
                (PROTO_IPCP, IPCP_DNS1 | IPCP_DNS2) => {
                    let i = usize::from(t == IPCP_DNS2);
                    if reject || v.len() != 4 {
                        self.want_dns[i] = false;
                    } else {
                        self.dns[i] = Some(Ipv4Addr::new(v[0], v[1], v[2], v[3]));
                    }
                }
                (PROTO_IP6CP, IP6CP_IFID) => {
                    if reject {
                        self.ip6cp.enabled = false;
                    } else if v.len() == 8 {
                        self.ifid.copy_from_slice(v);
                    }
                }
                _ => {}
            }
        }
        Ok(())
    }

    /// Starts the network layers once LCP is up.
    fn layer_up(&mut self, proto: u16, now: Instant) {
        if proto == PROTO_LCP && self.lcp.open() {
            for p in [PROTO_IPCP, PROTO_IP6CP] {
                if self.layer(p).enabled && self.layer(p).sent_at.is_none() {
                    self.send_conf_req(p, now);
                }
            }
        }
    }
}

/// A PPP frame with full address, control and protocol fields, which every
/// peer accepts.
fn frame(proto: u16, payload: &[u8]) -> Vec<u8> {
    let mut f = Vec::with_capacity(4 + payload.len());
    f.extend_from_slice(&[0xff, 0x03]);
    f.extend_from_slice(&proto.to_be_bytes());
    f.extend_from_slice(payload);
    f
}

/// Protocol and payload, accepting compressed address/control and protocol
/// fields.
fn split_frame(mut f: &[u8]) -> Option<(u16, &[u8])> {
    if f.starts_with(&[0xff, 0x03]) {
        f = &f[2..];
    }
    let first = *f.first()?;
    if first & 1 == 1 {
        Some((first as u16, &f[1..]))
    } else {
        let p = u16::from_be_bytes([first, *f.get(1)?]);
        Some((p, &f[2..]))
    }
}

fn control(code: u8, id: u8, data: &[u8]) -> Vec<u8> {
    let mut p = vec![code, id];
    p.extend_from_slice(&((data.len() + 4) as u16).to_be_bytes());
    p.extend_from_slice(data);
    p
}

fn push_opt(out: &mut Vec<u8>, t: u8, v: &[u8]) {
    out.push(t);
    out.push((v.len() + 2) as u8);
    out.extend_from_slice(v);
}

/// Options as (type, value); stops at the first malformed one.
fn options(mut data: &[u8]) -> Vec<(u8, &[u8])> {
    let mut out = Vec::new();
    while data.len() >= 2 {
        let len = data[1] as usize;
        if len < 2 || len > data.len() {
            break;
        }
        out.push((data[0], &data[2..len]));
        data = &data[len..];
    }
    out
}

#[cfg(test)]
mod tests {
    use super::*;

    /// A scripted server: acks what it is asked, naks IPCP with an address
    /// and DNS, and asks for its own options.
    struct Server {
        lcp_id: u8,
    }

    impl Server {
        fn answer(&mut self, f: &[u8]) -> Vec<Vec<u8>> {
            let (proto, pkt) = split_frame(f).unwrap();
            let (code, id) = (pkt[0], pkt[1]);
            let data = &pkt[4..];
            let mut out = Vec::new();
            match (proto, code) {
                (PROTO_LCP, CONF_REQ) => {
                    out.push(frame(PROTO_LCP, &control(CONF_ACK, id, data)));
                    self.lcp_id += 1;
                    let mut o = Vec::new();
                    push_opt(&mut o, LCP_MRU, &1300u16.to_be_bytes());
                    push_opt(&mut o, LCP_MAGIC, &0x1234_5678u32.to_be_bytes());
                    out.push(frame(PROTO_LCP, &control(CONF_REQ, self.lcp_id, &o)));
                }
                (PROTO_IPCP, CONF_REQ) => {
                    let addr = options(data)
                        .iter()
                        .find(|(t, _)| *t == IPCP_ADDR)
                        .map(|(_, v)| v.to_vec())
                        .unwrap();
                    if addr == [0, 0, 0, 0] {
                        let mut o = Vec::new();
                        push_opt(&mut o, IPCP_ADDR, &[10, 0, 0, 7]);
                        push_opt(&mut o, IPCP_DNS1, &[10, 0, 0, 53]);
                        push_opt(&mut o, IPCP_DNS2, &[10, 0, 0, 54]);
                        out.push(frame(PROTO_IPCP, &control(CONF_NAK, id, &o)));
                        let mut s = Vec::new();
                        push_opt(&mut s, IPCP_ADDR, &[10, 0, 0, 1]);
                        out.push(frame(PROTO_IPCP, &control(CONF_REQ, 1, &s)));
                    } else {
                        out.push(frame(PROTO_IPCP, &control(CONF_ACK, id, data)));
                    }
                }
                (PROTO_IP6CP, CONF_REQ) => {
                    let mut d = PROTO_IP6CP.to_be_bytes().to_vec();
                    d.extend_from_slice(pkt);
                    out.push(frame(PROTO_LCP, &control(PROTO_REJ, 9, &d)));
                }
                _ => {}
            }
            out
        }
    }

    fn run(p: &mut Ppp, s: &mut Server, now: Instant) {
        for _ in 0..20 {
            let mut progressed = false;
            while let Some(f) = p.poll_transmit() {
                progressed = true;
                for r in s.answer(&f) {
                    p.input(&r, now).unwrap();
                }
            }
            if !progressed {
                break;
            }
        }
    }

    #[test]
    fn negotiates_ipv4_and_dns() {
        let now = Instant::now();
        let mut p = Ppp::new(true, false, false, None, None, now);
        run(&mut p, &mut Server { lcp_id: 0 }, now);
        let n = p.negotiated().expect("up");
        assert_eq!(n.ipv4, Some(Ipv4Addr::new(10, 0, 0, 7)));
        assert_eq!(
            n.dns,
            [
                IpAddr::V4(Ipv4Addr::new(10, 0, 0, 53)),
                IpAddr::V4(Ipv4Addr::new(10, 0, 0, 54))
            ]
        );
        assert_eq!(n.mtu, 1300);
        assert_eq!(n.ipv6_ifid, None);
    }

    #[test]
    fn ipv6_rejected_by_server_falls_back_to_ipv4() {
        let now = Instant::now();
        let mut p = Ppp::new(true, true, false, None, None, now);
        run(&mut p, &mut Server { lcp_id: 0 }, now);
        let n = p.negotiated().expect("up");
        assert!(n.ipv4.is_some() && n.ipv6_ifid.is_none());
    }

    #[test]
    fn ip_packets_flow_once_up() {
        let now = Instant::now();
        let mut p = Ppp::new(true, false, false, None, None, now);
        let ip = [
            0x45, 0, 0, 20, 0, 0, 0, 0, 64, 17, 0, 0, 10, 0, 0, 7, 10, 0, 0, 1,
        ];
        assert!(p.encode_ip(&ip).is_none());
        run(&mut p, &mut Server { lcp_id: 0 }, now);
        let f = p.encode_ip(&ip).unwrap();
        assert_eq!(&f[..4], [0xff, 0x03, 0x00, 0x21]);
        // Compressed header (PFC + ACFC) from the server.
        let mut rx = vec![0x21];
        rx.extend_from_slice(&ip);
        assert_eq!(p.input(&rx, now).unwrap().unwrap(), ip);
        // IPv6 was not negotiated.
        assert!(p.encode_ip(&[0x60, 0, 0, 0]).is_none());
    }

    #[test]
    fn answers_echo_and_unknown_protocols() {
        let now = Instant::now();
        let mut p = Ppp::new(true, false, false, None, None, now);
        run(&mut p, &mut Server { lcp_id: 0 }, now);
        p.input(
            &frame(PROTO_LCP, &control(ECHO_REQ, 5, &[0, 0, 0, 9, 7])),
            now,
        )
        .unwrap();
        let reply = p.poll_transmit().unwrap();
        let (proto, pkt) = split_frame(&reply).unwrap();
        assert_eq!((proto, pkt[0], pkt[1]), (PROTO_LCP, ECHO_REP, 5));
        assert_eq!(pkt[8], 7);
        p.input(&frame(0x80fd, &[1, 1, 0, 4]), now).unwrap();
        let rej = p.poll_transmit().unwrap();
        let (_, pkt) = split_frame(&rej).unwrap();
        assert_eq!(pkt[0], PROTO_REJ);
        assert_eq!(&pkt[4..6], [0x80, 0xfd]);
    }

    #[test]
    fn rejects_unsupported_lcp_options() {
        let now = Instant::now();
        let mut p = Ppp::new(true, false, false, None, None, now);
        p.poll_transmit();
        let mut o = Vec::new();
        push_opt(&mut o, 3, &[0xc0, 0x23]); // authentication protocol: PAP
        p.input(&frame(PROTO_LCP, &control(CONF_REQ, 1, &o)), now)
            .unwrap();
        let f = p.poll_transmit().unwrap();
        let (_, pkt) = split_frame(&f).unwrap();
        assert_eq!(pkt[0], CONF_REJ);
        assert_eq!(&pkt[4..], o);
    }

    #[test]
    fn terminate_request_closes_with_reason() {
        let now = Instant::now();
        let mut p = Ppp::new(true, false, false, None, None, now);
        p.input(
            &frame(PROTO_LCP, &control(TERM_REQ, 3, b"idle timeout")),
            now,
        )
        .unwrap();
        assert_eq!(p.closed(), Some(&Some("idle timeout".to_string())));
        p.poll_transmit();
        let f = p.poll_transmit().unwrap();
        let (_, pkt) = split_frame(&f).unwrap();
        assert_eq!((pkt[0], pkt[1]), (TERM_ACK, 3));
    }

    #[test]
    fn gives_up_without_answers_and_detects_dead_peer() {
        let t0 = Instant::now();
        let mut p = Ppp::new(true, false, false, None, None, t0);
        let mut t = t0;
        let err = loop {
            t += RESTART;
            if let Err(e) = p.tick(t) {
                break e;
            }
        };
        assert_eq!(err, TunnelError::NegotiationTimeout);

        let mut p = Ppp::new(true, false, false, None, None, t0);
        run(&mut p, &mut Server { lcp_id: 0 }, t0);
        while p.poll_transmit().is_some() {}
        p.tick(t0 + ECHO_INTERVAL).unwrap();
        let f = p.poll_transmit().unwrap();
        let (_, pkt) = split_frame(&f).unwrap();
        assert_eq!(pkt[0], ECHO_REQ);
        assert_eq!(p.tick(t0 + DEAD_AFTER), Err(TunnelError::PeerTimeout));
    }
}
