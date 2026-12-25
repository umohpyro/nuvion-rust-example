use super::*;
use axum::body::Body;
use hmac::{Hmac, Mac};
use sha2::Sha256;
use tower::ServiceExt;

const SECRET: &str = "nv_wsk_TESTSECRET";

#[test]
fn amounts() {
    for (text, want) in [("1", 100), ("12.5", 1250), ("0.05", 5)] {
        assert_eq!(minor_units(text).ok(), Some(want), "{text}");
    }
    for text in ["", "0", "-1", "1.234", "1.", ".5", "1,00", "1e3", "+1"] {
        assert!(minor_units(text).is_err(), "{text}");
    }
}

#[test]
fn the_cookie_hides_the_key_and_opens_only_where_it_was_sealed() {
    let app = App::new();
    let token = app.seal(&Session {
        key: "nv_live_sk_TESTKEY".into(),
        secret: SECRET.into(),
    });
    assert!(!token.contains("TESTKEY"));
    let mut headers = HeaderMap::new();
    headers.insert(
        header::COOKIE,
        format!("a=b; session={token}").parse().unwrap(),
    );
    assert_eq!(
        app.open(&headers).map(|s| s.secret),
        Some(SECRET.to_owned())
    );
    assert!(App::new().open(&headers).is_none());
}

#[tokio::test]
async fn cross_site_forms_are_refused_and_only_signed_events_show() {
    let app = App::new();
    let post = |path: &str, headers: &[(&str, &str)], body: &str| {
        let mut request = axum::http::Request::post(path).header("host", "desk.test");
        for (name, value) in headers {
            request = request.header(*name, *value);
        }
        routes(app.clone()).oneshot(request.body(Body::from(body.to_owned())).unwrap())
    };

    let refused = post("/pay", &[("origin", "https://evil.example")], "")
        .await
        .unwrap();
    assert_eq!(refused.status(), StatusCode::FORBIDDEN);
    let own = post("/disconnect", &[("origin", "https://desk.test")], "")
        .await
        .unwrap();
    assert_eq!(own.status(), StatusCode::SEE_OTHER);

    let now = time::OffsetDateTime::now_utc();
    let stamp = now
        .format(&time::format_description::well_known::Rfc3339)
        .unwrap();
    let event = r#"{"event":"outflows.completed","data":{"id":"tx_signed"}}"#;
    let mut mac = <Hmac<Sha256> as Mac>::new_from_slice(SECRET.as_bytes()).unwrap();
    mac.update(format!("{stamp}.{event}").as_bytes());
    let good: String = mac
        .finalize()
        .into_bytes()
        .iter()
        .map(|b| format!("{b:02x}"))
        .collect();
    let forged = event.replace("tx_signed", "tx_forged");
    for (body, signature) in [(event, good), (forged.as_str(), "0".repeat(64))] {
        let headers = [
            ("x-nuvion-event-timestamp", stamp.as_str()),
            ("x-nuvion-event-signature", signature.as_str()),
        ];
        assert_eq!(
            post("/webhooks", &headers, body).await.unwrap().status(),
            StatusCode::OK
        );
    }
    let ids: Vec<String> = app.events(SECRET).into_iter().map(|e| e.2).collect();
    assert_eq!(ids, ["tx_signed"]);
}
