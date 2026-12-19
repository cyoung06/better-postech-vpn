//! Browser hand-off: exchanging an `f5-vpn://` one-time code for a session,
//! against a local mock. Not evidence that the real server behaves the same
//! (see docs/testing.md).

use pvpn_auth::{AuthError, session_from_otc_at};
use tokio::io::{AsyncReadExt, AsyncWriteExt};
use tokio::net::TcpListener;

/// Serves one response chosen from the request head.
async fn serve(respond: fn(&str) -> String) -> url::Url {
    let listener = TcpListener::bind("127.0.0.1:0").await.unwrap();
    let addr = listener.local_addr().unwrap();
    tokio::spawn(async move {
        loop {
            let (mut sock, _) = listener.accept().await.unwrap();
            tokio::spawn(async move {
                let mut buf = vec![0u8; 16384];
                let mut n = 0;
                while !String::from_utf8_lossy(&buf[..n]).contains("\r\n\r\n") {
                    let r = sock.read(&mut buf[n..]).await.unwrap();
                    if r == 0 {
                        return;
                    }
                    n += r;
                }
                let head = String::from_utf8_lossy(&buf[..n]).to_string();
                sock.write_all(respond(&head).as_bytes()).await.unwrap();
                let _ = sock.shutdown().await;
            });
        }
    });
    url::Url::parse(&format!("http://{addr}/")).unwrap()
}

fn exchange(head: &str) -> String {
    let lower = head.to_ascii_lowercase();
    let valid = head.starts_with("GET /vdesk/get_sessid_for_token.php3 ")
        && lower.contains("x-access-session-token: 0cf74555");
    if valid {
        "HTTP/1.1 200 OK\r\nX-ACCESS-Session-ID: 5df83964abc\r\nContent-Length: 0\r\nConnection: close\r\n\r\n".into()
    } else {
        "HTTP/1.1 200 OK\r\nContent-Length: 0\r\nConnection: close\r\n\r\n".into()
    }
}

#[tokio::test]
async fn exchanges_code_for_session() {
    let base = serve(exchange).await;
    let s = session_from_otc_at(&base, "0cf74555").await.unwrap();
    assert_eq!(s.expose(), "MRHSession=5df83964abc");
}

#[tokio::test]
async fn reads_session_from_cookie() {
    let base = serve(|_| {
        "HTTP/1.1 200 OK\r\nSet-Cookie: MRHSession=abc123; path=/; secure\r\nContent-Length: 0\r\nConnection: close\r\n\r\n".into()
    })
    .await;
    let s = session_from_otc_at(&base, "0cf74555").await.unwrap();
    assert_eq!(s.expose(), "MRHSession=abc123");
}

#[tokio::test]
async fn unknown_code_is_rejected() {
    let base = serve(exchange).await;
    let e = session_from_otc_at(&base, "ffffffff").await.unwrap_err();
    assert!(matches!(e, AuthError::SessionExpired(_)), "{e:?}");
}

#[tokio::test]
async fn malformed_code_is_refused_without_a_request() {
    let base = url::Url::parse("http://127.0.0.1:9/").unwrap();
    for bad in ["", "a b", "x\r\nInjected: 1", &"a".repeat(300)] {
        let e = session_from_otc_at(&base, bad).await.unwrap_err();
        assert!(matches!(e, AuthError::Protocol(_)), "{bad:?}: {e:?}");
    }
}
