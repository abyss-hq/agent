use abyss_cloudflare::{active_hosts, answer, heartbeat, panel_base, subscription};
use abyss_protocol::{LinkRequest, Report, Snapshot};
use http::{HeaderMap, HeaderValue, StatusCode, header};

const ASSIGNED: &[u8] = include_bytes!("../../../protocol/v1/testdata/config.edge.json");
const IDLE: &[u8] = include_bytes!("../../../protocol/v1/testdata/config.idle.json");
const ANSWER: &[u8] = include_bytes!("../../../protocol/v1/testdata/link-answer.app.json");

fn headers() -> HeaderMap {
    let mut headers = HeaderMap::new();
    headers.insert("cf-connecting-ip", "::ffff:203.0.113.77".parse().unwrap());
    headers
}

#[test]
fn credential_destination_must_be_an_https_origin() {
    assert_eq!(
        panel_base("https://panel.example.org/").as_deref(),
        Some("https://panel.example.org/api/node/v1")
    );
    for invalid in [
        "http://panel.example.org",
        "https://user@panel.example.org",
        "https://panel.example.org?to=other",
        "https://panel.example.org#other",
        "https://panel.example.org/other",
        "https://panel.example.org\\other",
        "https://panel.example.org\n",
    ] {
        assert!(panel_base(invalid).is_none());
    }
}

#[test]
fn request_carries_only_the_link_and_safe_client_headers() {
    let uri = "https://links.example.org/s/ABC_123/xx-YY?ignored=1".parse().unwrap();
    let mut headers = headers();
    for (name, value) in [
        ("host", "Links.Example.org:443"),
        ("connection", "Close, X-Drop"),
        ("x-drop", "hop"),
        ("cookie", "private"),
        ("authorization", "private"),
        ("proxy-authorization", "private"),
        ("cf-access-jwt-assertion", "private"),
        ("referer", "private"),
        ("x-forwarded-for", "192.0.2.1"),
        ("x-hwid", "one"),
        ("x-hwid", "two"),
        ("accept", "*/*"),
    ] {
        headers.append(name, value.parse().unwrap());
    }
    let link = subscription("HEAD", &uri, &headers).unwrap();
    assert!(link.head);
    let req = LinkRequest::decode(&link.body).unwrap();
    assert_eq!(req.host, "links.example.org");
    assert_eq!(req.client, "203.0.113.77");
    assert_eq!(req.method, "HEAD");
    assert_eq!(req.path, "/s/ABC_123/xx-YY");
    assert_eq!(req.headers.len(), 2);
    assert_eq!(req.headers[0].name, "accept");
    assert_eq!(req.headers[1].name, "x-hwid");
    assert_eq!(req.headers[1].value, "one, two");
}

#[test]
fn reject_non_links_before_contacting_the_panel() {
    let mut headers = headers();
    for url in [
        "http://links.example.org/s/id",
        "https://links.example.org:8443/s/id",
        "https://links.example.org/other",
        "https://links.example.org/s/",
        "https://links.example.org/s/a/b/c",
        "https://links.example.org/s/a%2Fb",
        "https://links.example.org/s/a/",
    ] {
        assert_eq!(
            subscription("GET", &url.parse().unwrap(), &headers).err(),
            Some(StatusCode::NOT_FOUND)
        );
    }
    let uri = "https://links.example.org/s/id".parse().unwrap();
    assert_eq!(
        subscription("POST", &uri, &headers).err(),
        Some(StatusCode::METHOD_NOT_ALLOWED)
    );
    assert_eq!(
        subscription("GET", &uri, &HeaderMap::new()).err(),
        Some(StatusCode::BAD_REQUEST)
    );
    headers.insert(header::HOST, "other.example.org".parse().unwrap());
    assert_eq!(subscription("GET", &uri, &headers).err(), Some(StatusCode::NOT_FOUND));
    headers.remove(header::HOST);
    for i in 0..65 {
        headers.insert(
            format!("x-user-{i}").parse::<header::HeaderName>().unwrap(),
            HeaderValue::from_static("value"),
        );
    }
    assert_eq!(
        subscription("GET", &uri, &headers).err(),
        Some(StatusCode::REQUEST_HEADER_FIELDS_TOO_LARGE)
    );
}

#[test]
fn assignment_and_heartbeat_follow_the_panel() {
    let mut snapshot = Snapshot::decode(ASSIGNED).unwrap();
    let report = heartbeat(&snapshot, 1796400120);
    Report::decode(&report.encode().unwrap()).unwrap();
    assert_eq!(report.roles, ["edge"]);
    assert_eq!(
        report.node_id.as_deref(),
        Some(snapshot.node.as_ref().unwrap().id.as_str())
    );
    assert_eq!(report.generation, snapshot.generation);
    assert!(report.inbound.listening);
    assert_eq!(report.edge.len(), 2);
    assert_eq!(report.edge[0].host, "links.example.org");
    assert_eq!(report.edge[0].until, 0);
    snapshot.node.as_mut().unwrap().status = "draining".into();
    assert_eq!(active_hosts(&snapshot).len(), 2);
    snapshot.node.as_mut().unwrap().status = "disabled".into();
    assert!(active_hosts(&snapshot).is_empty());
    assert!(!heartbeat(&snapshot, 1796400121).inbound.listening);
    let idle = Snapshot::decode(IDLE).unwrap();
    let report = heartbeat(&idle, 1796400122);
    report.validate().unwrap();
    assert!(report.node_id.is_none());
    assert!(!report.inbound.listening);
    assert!(active_hosts(&idle).is_empty());
}

#[test]
fn preserve_application_responses_but_never_cache_or_send_a_head_body() {
    let response = answer(ANSWER, false).unwrap();
    assert_eq!(response.status(), StatusCode::OK);
    assert_eq!(response.headers()["profile-update-interval"], "12");
    assert_eq!(response.body(), b"dmxlc3M6Ly8uLi4K");
    assert!(answer(ANSWER, true).unwrap().body().is_empty());
    let raw = br#"{"status":404,"headers":[{"name":"connection","value":"X-Skip"},
        {"name":"x-skip","value":"omit"},{"name":"content-length","value":"999"},
        {"name":"cdn-cache-control","value":"public"},{"name":"cloudflare-cdn-cache-control","value":"public"},
        {"name":"cache-control","value":"public"}],"body":"missing"}"#;
    let response = answer(raw, false).unwrap();
    assert_eq!(response.status(), StatusCode::NOT_FOUND);
    assert_eq!(response.body(), b"missing");
    assert_eq!(response.headers().len(), 1);
    assert_eq!(response.headers()[header::CACHE_CONTROL], "private, no-store");
    let empty = br#"{"status":204,"headers":[],"body":"ignored"}"#;
    assert!(answer(empty, false).unwrap().body().is_empty());
}

#[test]
fn malformed_answers_and_oversize_utf8_are_rejected() {
    assert!(
        answer(
            include_bytes!("../../../protocol/v1/testdata/invalid/link-answer.status-101.json"),
            false
        )
        .is_none()
    );
    let invalid = br#"{"status":200,"headers":[{"name":"x-a","value":"a\r\nb"}],"body":""}"#;
    assert!(answer(invalid, false).is_none());
    let body = "ё".repeat((4 << 20) + 1);
    let oversized = format!(r#"{{"status":200,"headers":[],"body":"{body}"}}"#);
    assert!(answer(oversized.as_bytes(), false).is_none());
}
