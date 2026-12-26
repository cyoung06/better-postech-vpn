//! Tunnel parameters from the server's network access resource.
//!
//! `GET /vdesk/vpn/index.php3?outform=xml` lists the resource, then
//! `GET /vdesk/vpn/connect.php3?<params>&outform=xml` returns the session id,
//! framing and network settings.

use std::net::IpAddr;
use std::str::FromStr;
use std::time::Duration;

use pvpn_core::ipc::Secret;
use quick_xml::Reader;
use quick_xml::events::Event;
use reqwest::redirect::Policy;
use url::Url;

use crate::error::{TunnelError, net_err};
use crate::frame::Framing;

#[derive(Debug, Clone, PartialEq, Eq)]
pub struct TunnelConfig {
    /// Server origin, e.g. `https://vpn.postech.ac.kr/`.
    pub base: Url,
    pub session_id: String,
    pub ur_z: String,
    pub ipv4: bool,
    pub ipv6: bool,
    pub framing: Framing,
    pub dns: Vec<IpAddr>,
    pub search_domains: Vec<String>,
    /// Networks the server routes through the tunnel ("LAN" entries).
    pub split_include: Vec<String>,
    pub split_exclude: Vec<String>,
    pub default_route: bool,
    pub idle_timeout: Option<Duration>,
}

pub async fn fetch(base: &Url, cookie: &Secret) -> Result<TunnelConfig, TunnelError> {
    let client = reqwest::Client::builder()
        .redirect(Policy::none())
        .timeout(Duration::from_secs(20))
        .https_only(base.scheme() == "https")
        .build()
        .map_err(net_err)?;
    let get = |path: String| {
        let client = client.clone();
        let url = base.join(&path);
        async move {
            let url = url.map_err(|e| TunnelError::Protocol(e.to_string()))?;
            let resp = client
                .get(url)
                .header(reqwest::header::COOKIE, cookie.expose())
                .send()
                .await
                .map_err(net_err)?;
            // Without a valid session the server redirects to its logon page.
            if resp.status().is_redirection() {
                return Err(TunnelError::SessionExpired);
            }
            if !resp.status().is_success() {
                return Err(TunnelError::Protocol(format!("HTTP {}", resp.status())));
            }
            resp.text().await.map_err(net_err)
        }
    };
    let profile = get("vdesk/vpn/index.php3?outform=xml&client_version=2.0".into()).await?;
    let params = parse_profile(&profile)?;
    let options = get(format!(
        "vdesk/vpn/connect.php3?{params}&outform=xml&client_version=2.0"
    ))
    .await?;
    parse_options(base.clone(), &options)
}

/// The `params` of the first VPN favorite.
pub fn parse_profile(xml: &str) -> Result<String, TunnelError> {
    let vpn = std::cell::Cell::new(false);
    let mut found = None;
    walk(
        xml,
        |name, attr| {
            if name == "favorites" {
                vpn.set(attr("type").as_deref() == Some("VPN"));
            }
        },
        |name, text| {
            if name == "params" && vpn.get() && found.is_none() {
                found = Some(text.trim().to_string());
            }
        },
    )?;
    found.ok_or(TunnelError::NoVpnResource)
}

pub fn parse_options(base: Url, xml: &str) -> Result<TunnelConfig, TunnelError> {
    let mut cfg = TunnelConfig {
        base,
        session_id: String::new(),
        ur_z: String::new(),
        ipv4: false,
        ipv6: false,
        framing: Framing::F5,
        dns: Vec::new(),
        search_domains: Vec::new(),
        split_include: Vec::new(),
        split_exclude: Vec::new(),
        default_route: false,
        idle_timeout: None,
    };
    walk(
        xml,
        |_, _| {},
        |name, text| apply(&mut cfg, name, text.trim()),
    )?;
    if cfg.session_id.is_empty() || cfg.ur_z.is_empty() || !(cfg.ipv4 || cfg.ipv6) {
        return Err(TunnelError::NoVpnResource);
    }
    Ok(cfg)
}

/// Calls `start` for each element and `text` with each leaf element's text.
fn walk(
    xml: &str,
    mut start: impl FnMut(&str, &dyn Fn(&str) -> Option<String>),
    mut text: impl FnMut(&str, &str),
) -> Result<(), TunnelError> {
    let mut reader = Reader::from_str(xml.trim_start());
    let mut current: Option<String> = None;
    let mut buf = String::new();
    loop {
        match reader.read_event().map_err(xml_err)? {
            Event::Start(e) => {
                let name = e.name().as_ref().to_string();
                let attr = |n: &str| {
                    e.try_get_attribute(n)
                        .ok()
                        .flatten()
                        .map(|a| a.value.into_owned())
                };
                start(&name, &attr);
                current = Some(name);
                buf.clear();
            }
            Event::Text(t) => buf.push_str(&t.into_inner()),
            Event::GeneralRef(r) => {
                let s = quick_xml::escape::unescape(&format!("&{};", r.into_inner()))
                    .map_err(xml_err)?
                    .into_owned();
                buf.push_str(&s);
            }
            Event::End(_) => {
                if let Some(name) = current.take() {
                    text(&name, &buf);
                }
                buf.clear();
            }
            Event::Eof => return Ok(()),
            _ => {}
        }
    }
}

fn apply(cfg: &mut TunnelConfig, tag: &str, value: &str) {
    let numbered = |prefix: &str| {
        tag.strip_prefix(prefix)
            .is_some_and(|n| !n.is_empty() && n.bytes().all(|b| b.is_ascii_digit()))
    };
    match tag {
        "ur_Z" => cfg.ur_z = value.to_string(),
        "Session_ID" => cfg.session_id = value.to_string(),
        "IPV4_0" => cfg.ipv4 = flag(value),
        "IPV6_0" => cfg.ipv6 = flag(value),
        "hdlc_framing" => {
            cfg.framing = if flag(value) {
                Framing::Hdlc
            } else {
                Framing::F5
            }
        }
        "UseDefaultGateway0" => cfg.default_route = flag(value),
        "idle_session_timeout" => {
            cfg.idle_timeout = value.parse().ok().map(Duration::from_secs);
        }
        _ if numbered("DNS") || numbered("DNS6_") => {
            if let Ok(ip) = IpAddr::from_str(value) {
                cfg.dns.push(ip);
            }
        }
        _ if numbered("DNSSuffix") => {
            if !value.is_empty() {
                cfg.search_domains.push(value.to_string());
            }
        }
        _ if numbered("LAN") || numbered("LAN6_") => {
            cfg.split_include
                .extend(value.split_whitespace().map(str::to_string));
        }
        _ if numbered("ExcludeSubnets") || numbered("ExcludeSubnets6_") => {
            cfg.split_exclude
                .extend(value.split_whitespace().map(str::to_string));
        }
        _ => {}
    }
}

fn flag(v: &str) -> bool {
    matches!(v.to_ascii_lowercase().as_str(), "1" | "yes" | "true" | "on")
        || v.parse::<i64>().is_ok_and(|n| n != 0)
}

fn xml_err(e: impl std::fmt::Display) -> TunnelError {
    TunnelError::Protocol(format!("invalid XML: {e}"))
}

#[cfg(test)]
mod tests {
    use super::*;

    const PROFILE: &str = r#"
        <?xml version="1.0" encoding="utf-8"?>
        <favorites type="VPN" limited="YES">
          <favorite id="/Common/demo_vpn_resource">
            <caption>demo_vpn_resource</caption>
            <name>/Common/demo_vpn_resource</name>
            <params>resourcename=/Common/demo_vpn_resource</params>
          </favorite>
        </favorites>"#;

    const OPTIONS: &str = r#"
        <?xml version="1.0" encoding="UTF-8" ?><favorite>
        <object ID="ur_Host" CLASSID="CLSID:CC85ACDF-B277-486F-8C70-2C9B2ED2A4E7">
            <ur_Z>/Common/demo42</ur_Z>
            <Session_ID>abc123</Session_ID>
            <idle_session_timeout>900</idle_session_timeout>
            <IPV4_0>1</IPV4_0>
            <IPV6_0>0</IPV6_0>
            <DNS0>1.1.1.1</DNS0>
            <DNS1>8.8.8.8</DNS1>
            <DNS6_0>2606:4700:4700::1111</DNS6_0>
            <WINS0></WINS0>
            <DNSSuffix0>foo.com</DNSSuffix0>
            <LAN0>10.11.10.10/32 10.11.1.0/24</LAN0>
            <ExcludeSubnets0>10.11.1.5/32</ExcludeSubnets0>
            <hdlc_framing>yes</hdlc_framing>
        </object>
        </favorite>"#;

    #[test]
    fn profile_params() {
        assert_eq!(
            parse_profile(PROFILE).unwrap(),
            "resourcename=/Common/demo_vpn_resource"
        );
    }

    #[test]
    fn profile_without_vpn() {
        let xml = r#"<favorites type="APP"><favorite><params>x=1</params></favorite></favorites>"#;
        assert_eq!(parse_profile(xml), Err(TunnelError::NoVpnResource));
    }

    #[test]
    fn options() {
        let base = Url::parse("https://vpn.example/").unwrap();
        let c = parse_options(base, OPTIONS).unwrap();
        assert_eq!(c.session_id, "abc123");
        assert_eq!(c.ur_z, "/Common/demo42");
        assert!(c.ipv4 && !c.ipv6);
        assert_eq!(c.framing, Framing::Hdlc);
        assert_eq!(c.dns.len(), 3);
        assert_eq!(c.search_domains, ["foo.com"]);
        assert_eq!(c.split_include, ["10.11.10.10/32", "10.11.1.0/24"]);
        assert_eq!(c.split_exclude, ["10.11.1.5/32"]);
        assert_eq!(c.idle_timeout, Some(Duration::from_secs(900)));
        assert!(!c.default_route);
    }

    #[test]
    fn options_without_session() {
        let base = Url::parse("https://vpn.example/").unwrap();
        let xml = "<favorite><object><IPV4_0>1</IPV4_0></object></favorite>";
        assert_eq!(parse_options(base, xml), Err(TunnelError::NoVpnResource));
    }
}
