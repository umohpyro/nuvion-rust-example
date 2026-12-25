//! A small payout desk on the Nuvion sandbox, built with the `nuvion-unofficial` crate.

use aes_gcm::aead::{Aead, AeadCore, KeyInit, OsRng};
use aes_gcm::{Aes256Gcm, Nonce};
use axum::body::Bytes;
use axum::extract::{DefaultBodyLimit, Query, Request, State};
use axum::http::{header, HeaderMap, HeaderValue, Method, StatusCode};
use axum::middleware::{self, Next};
use axum::response::{Html, IntoResponse, Redirect, Response};
use axum::routing::{get, post};
use axum::{Form, Router};
use base64::engine::general_purpose::URL_SAFE_NO_PAD as BASE64;
use base64::Engine;
use nuvion::{Client, Environment, Error, VerifyOptions};
use serde::{Deserialize, Serialize};
use serde_json::json;
use std::collections::{HashMap, VecDeque};
use std::sync::{Arc, Mutex};
use std::time::{SystemTime, UNIX_EPOCH};

#[cfg(test)]
mod tests;

const STYLE: &str = include_str!("../style.html");
const EIGHT_HOURS: u32 = 8 * 60 * 60;

/// What the browser holds, sealed: the server stores no keys.
#[derive(Serialize, Deserialize)]
struct Session {
    key: String,
    /// Webhook signing secret, optional.
    secret: String,
}

struct Delivery {
    at: SystemTime,
    timestamp: String,
    signature: String,
    body: Bytes,
}

struct App {
    seal: Aes256Gcm,
    // shortcut: 200 deliveries in memory shared by everyone, use a database for a real receiver.
    inbox: Mutex<VecDeque<Delivery>>,
}

type Shared = Arc<App>;

impl App {
    fn new() -> Shared {
        // shortcut: the sealing key lives as long as the process, so a restart signs everyone out.
        let seal = Aes256Gcm::new(&Aes256Gcm::generate_key(OsRng));
        Arc::new(App {
            seal,
            inbox: Mutex::default(),
        })
    }

    fn seal(&self, session: &Session) -> String {
        let nonce = Aes256Gcm::generate_nonce(&mut OsRng);
        let plain = serde_json::to_vec(session).expect("two strings");
        let sealed = self.seal.encrypt(&nonce, plain.as_slice()).expect("short");
        BASE64.encode([nonce.as_slice(), &sealed].concat())
    }

    fn open(&self, headers: &HeaderMap) -> Option<Session> {
        let cookies = headers.get(header::COOKIE)?.to_str().ok()?;
        let token = cookies
            .split(';')
            .find_map(|c| c.trim().strip_prefix("session="))?;
        let raw = BASE64.decode(token).ok()?;
        let (nonce, sealed) = raw.split_at_checked(12)?;
        let plain = self.seal.decrypt(Nonce::from_slice(nonce), sealed).ok()?;
        serde_json::from_slice(&plain).ok()
    }

    /// Verified with the viewer's own secret, so nobody sees another account's events.
    fn events(&self, secret: &str) -> Vec<(String, String, String)> {
        let inbox = self.inbox.lock().expect("inbox");
        inbox
            .iter()
            .rev()
            .filter_map(|d| {
                // Checked against the time it arrived, so an old replay never shows.
                let options = VerifyOptions {
                    now: Some(d.at),
                    ..Default::default()
                };
                let event =
                    nuvion::verify_webhook(&d.body, &d.timestamp, &d.signature, secret, options)
                        .ok()?;
                let day = d.at.duration_since(UNIX_EPOCH).ok()?.as_secs() % 86_400;
                let at = format!("{:02}:{:02}:{:02} UTC", day / 3600, day / 60 % 60, day % 60);
                let id = event.data["id"].as_str().unwrap_or_default().to_owned();
                Some((at, event.event, id))
            })
            .take(20)
            .collect()
    }
}

fn escape(text: &str) -> String {
    text.replace('&', "&amp;")
        .replace('<', "&lt;")
        .replace('>', "&gt;")
        .replace('"', "&quot;")
        .replace('\'', "&#39;")
}

/// "12.50" to 1250 without a float.
// shortcut: assumes two decimal places, read the currency's exponent before offering one that differs.
fn minor_units(text: &str) -> Result<i64, Error> {
    let digits = |s: &str| s.bytes().all(|b| b.is_ascii_digit());
    let text = text.trim();
    let (whole, fraction) = text.split_once('.').unwrap_or((text, "0"));
    let fits =
        !whole.is_empty() && whole.len() <= 12 && !fraction.is_empty() && fraction.len() <= 2;
    let amount = if fits && digits(whole) && digits(fraction) {
        format!("{whole}{fraction:0<2}").parse().unwrap_or(0)
    } else {
        0
    };
    if amount == 0 {
        return Err(Error::Invalid("enter an amount such as 10 or 12.50".into()));
    }
    Ok(amount)
}

fn money(minor: i64) -> String {
    let sign = if minor < 0 { "-" } else { "" };
    let minor = minor.unsigned_abs();
    format!("{sign}{}.{:02}", minor / 100, minor % 100)
}

fn page(body: &str, error: &str, notice: &str) -> Html<String> {
    let section = |attributes: &str, text: &str| {
        if text.is_empty() {
            String::new()
        } else {
            format!("<section {attributes}>{}</section>", escape(text))
        }
    };
    let alert = section(r#"class="alert" role="alert""#, error);
    let status = section(r#"role="status""#, notice);
    Html(format!(
        r#"<!doctype html>
<html lang="en">
<head>
<meta charset="utf-8">
<meta name="viewport" content="width=device-width, initial-scale=1">
<title>Payout desk · Nuvion Rust example</title>
{STYLE}</head>
<body>
<main>
<h1>Payout desk</h1>
<p class="muted">An unofficial example of the <a href="https://github.com/umohpyro/nuvion-rust">Rust SDK</a> on the Nuvion sandbox. No real money moves.</p>
{alert}{status}{body}
</main>
</body>
</html>
"#
    ))
}

const CONNECT: &str = r#"<section>
<h2>Connect your sandbox</h2>
<form method="post" action="/connect">
<label for="key">Sandbox secret key</label>
<input id="key" name="key" type="password" autocomplete="off" required>
<label for="secret">Webhook signing secret (optional)</label>
<input id="secret" name="secret" type="password" autocomplete="off">
<button>Connect</button>
</form>
<small>Both are sealed in a cookie in your browser for eight hours. The server does not store them.</small>
</section>"#;

fn client(key: &str) -> Result<Client, Error> {
    Client::new(key, Environment::Sandbox)
}

async fn dashboard(
    app: &App,
    client: &Client,
    session: &Session,
    host: &str,
    recipient: &str,
    mut error: String,
    notice: &str,
) -> Html<String> {
    let mut fail = |problem: Error| {
        if error.is_empty() {
            error = problem.to_string();
        }
    };
    let accounts = match client.accounts().list(&[("limit", "20")]).await {
        Ok(page) => page.data,
        Err(e) => {
            fail(e);
            Vec::new()
        }
    };
    let parties = match client.counterparties().list(&[("limit", "50")]).await {
        Ok(page) => page.data,
        Err(e) => {
            fail(e);
            Vec::new()
        }
    };
    let mut details = Vec::new();
    if !recipient.is_empty() {
        match client
            .counterparties()
            .payment_details(recipient, &[])
            .await
        {
            Ok(page) => details = page.data,
            Err(e) => fail(e),
        }
    }
    let transfers = match client.transfers().list(&[("limit", "10")]).await {
        Ok(page) => page.data,
        Err(e) => {
            fail(e);
            Vec::new()
        }
    };

    let account_rows: String = accounts
        .iter()
        .map(|a| {
            format!(
                "<li><span>{} <small>{}</small></span><strong>{} {}</strong></li>",
                escape(&a.display_name),
                escape(&a.status),
                escape(&a.currency),
                money(a.balance.available)
            )
        })
        .collect();
    let party_options: String = parties
        .iter()
        .map(|p| {
            let selected = if p.id == recipient { " selected" } else { "" };
            format!(
                r#"<option value="{}"{selected}>{}</option>"#,
                escape(&p.id),
                escape(&p.nickname)
            )
        })
        .collect();

    let mut pay = String::new();
    if !recipient.is_empty() {
        // Made when the form is shown, so sending the same form twice cannot pay twice.
        let nonce = Aes256Gcm::generate_nonce(&mut OsRng);
        let reference = format!(
            "rspay-{}",
            nonce.iter().map(|b| format!("{b:02x}")).collect::<String>()
        );
        let sources: String = accounts
            .iter()
            .map(|a| {
                format!(
                    r#"<option value="{}">{} ({} {})</option>"#,
                    escape(&a.id),
                    escape(&a.display_name),
                    escape(&a.currency),
                    money(a.balance.available)
                )
            })
            .collect();
        let targets: String = details
            .iter()
            .map(|d| {
                format!(
                    r#"<option value="{}">{} · {} · {}</option>"#,
                    escape(&d.id),
                    escape(&d.account_holder_name),
                    escape(&d.currency),
                    escape(&d.payment_method)
                )
            })
            .collect();
        pay = format!(
            r#"<section>
<h2>2. Send money</h2>
<form method="post" action="/pay">
<input type="hidden" name="reference" value="{reference}">
<label for="account">From</label>
<select id="account" name="account" required>{sources}</select>
<label for="detail">To (the account's currency must match)</label>
<select id="detail" name="detail" required>{targets}</select>
<label for="amount">Amount</label>
<input id="amount" name="amount" inputmode="decimal" placeholder="1.00" required>
<button>Send</button>
</form>
<small>Reference <code>{reference}</code>. Sending this form again cannot pay twice.</small>
</section>"#
        );
    }

    let mut transfer_rows: String = transfers
        .iter()
        .map(|t| {
            format!(
                "<li><span><code>{}</code> <small>{} · {} {}</small></span><strong>{} {}</strong></li>",
                escape(&t.unique_reference),
                escape(&t.r#type),
                escape(&t.status),
                escape(&t.status_reason),
                escape(&t.currency),
                money(t.amount)
            )
        })
        .collect();
    if transfer_rows.is_empty() {
        transfer_rows = "<li>None yet.</li>".into();
    }

    let hooks = if session.secret.is_empty() {
        r#"<p class="muted">Disconnect and add your webhook signing secret to see verified events.</p>"#
            .to_owned()
    } else {
        let mut rows: String = app
            .events(&session.secret)
            .iter()
            .map(|(at, name, id)| {
                format!(
                    "<li><span>{} <small>{}</small></span><small>{at}</small></li>",
                    escape(name),
                    escape(id)
                )
            })
            .collect();
        if rows.is_empty() {
            rows = "<li>No verified events yet.</li>".into();
        }
        format!(
            r#"<p class="muted">Point a sandbox webhook at <code>https://{}/webhooks</code>, then reload. Only events signed with your secret show here.</p>
<ul>{rows}</ul>"#,
            escape(host)
        )
    };

    let body = format!(
        r#"<section>
<h2>Accounts</h2>
<ul>{account_rows}</ul>
</section>
<section>
<h2>1. Choose a recipient</h2>
<form method="get" action="/">
<label for="recipient">Recipient</label>
<select id="recipient" name="recipient" required>{party_options}</select>
<button>Choose</button>
</form>
<form method="post" action="/recipient"><button>Add a test recipient (GBP)</button></form>
</section>
{pay}
<section>
<h2>Latest transfers</h2>
<ul>{transfer_rows}</ul>
</section>
<section>
<h2>Webhooks</h2>
{hooks}
</section>
<form method="post" action="/disconnect"><button>Disconnect</button></form>"#
    );
    page(&body, &error, notice)
}

fn host(headers: &HeaderMap) -> &str {
    headers
        .get(header::HOST)
        .and_then(|h| h.to_str().ok())
        .unwrap_or_default()
}

/// The visitor's session and a client for their key, or the connect form.
fn signed_in(app: &App, headers: &HeaderMap) -> Result<(Session, Client), Response> {
    let session = app
        .open(headers)
        .ok_or_else(|| page(CONNECT, "", "").into_response())?;
    match client(&session.key) {
        Ok(client) => Ok((session, client)),
        Err(e) => Err(page(CONNECT, &e.to_string(), "").into_response()),
    }
}

async fn home(
    State(app): State<Shared>,
    headers: HeaderMap,
    Query(query): Query<HashMap<String, String>>,
) -> Response {
    let (session, client) = match signed_in(&app, &headers) {
        Ok(found) => found,
        Err(response) => return response,
    };
    let recipient = query.get("recipient").map_or("", String::as_str);
    let host = host(&headers);
    dashboard(&app, &client, &session, host, recipient, String::new(), "")
        .await
        .into_response()
}

fn with_cookie(headers: &HeaderMap, value: &str, max_age: u32) -> Response {
    let https = headers
        .get("x-forwarded-proto")
        .is_some_and(|p| p == "https");
    let secure = if https { "; Secure" } else { "" };
    let cookie =
        format!("session={value}; Path=/; Max-Age={max_age}; HttpOnly; SameSite=Strict{secure}");
    ([(header::SET_COOKIE, cookie)], Redirect::to("/")).into_response()
}

async fn connect(
    State(app): State<Shared>,
    headers: HeaderMap,
    Form(form): Form<HashMap<String, String>>,
) -> Response {
    let field = |name: &str| form.get(name).map_or("", |v| v.trim()).to_owned();
    let session = Session {
        key: field("key"),
        secret: field("secret"),
    };
    let checked = match client(&session.key) {
        Ok(client) => client.accounts().list(&[("limit", "1")]).await.map(drop),
        Err(e) => Err(e),
    };
    match checked {
        Ok(()) => with_cookie(&headers, &app.seal(&session), EIGHT_HOURS),
        Err(e) => page(CONNECT, &e.to_string(), "").into_response(),
    }
}

async fn disconnect(headers: HeaderMap) -> Response {
    with_cookie(&headers, "", 0)
}

/// Adds a test GBP bank recipient, for a sandbox that has none.
async fn add_test_recipient(client: &Client) -> Result<String, Error> {
    let party = client
        .counterparties()
        .create(&nuvion::CounterpartyParams {
            r#type: Some("individual".into()),
            nickname: Some("Jane Smith (test)".into()),
            profile: Some(json!({ "first_name": "Jane", "last_name": "Smith", "relationship": "vendor",
                "email": "jane@example.com", "address": { "line1": "1 Canada Square", "city": "London",
                "state_or_province": "London", "postal_code": "E14 5AB", "country": "GB" } })),
            ..Default::default()
        })
        .await?;
    client
        .payment_details()
        .create(&nuvion::PaymentDetailParams {
            counterparty_id: Some(party.id.clone()),
            payment_method: Some("bank-transfer".into()),
            currency: Some("GBP".into()),
            account_holder_name: Some("Jane Smith".into()),
            country: Some("GB".into()),
            sort_code: Some("200000".into()),
            account_number: Some("55779911".into()),
            bank_name: Some("Barclays".into()),
            ..Default::default()
        })
        .await?;
    Ok(party.id)
}

async fn recipient(State(app): State<Shared>, headers: HeaderMap) -> Response {
    let (session, client) = match signed_in(&app, &headers) {
        Ok(found) => found,
        Err(response) => return response,
    };
    match add_test_recipient(&client).await {
        // Nuvion ids are letters and digits, so they need no URL encoding.
        Ok(id) if id.bytes().all(|b| b.is_ascii_alphanumeric()) => {
            Redirect::to(&format!("/?recipient={id}")).into_response()
        }
        Ok(_) => Redirect::to("/").into_response(),
        Err(e) => {
            let host = host(&headers);
            dashboard(&app, &client, &session, host, "", e.to_string(), "")
                .await
                .into_response()
        }
    }
}

async fn send(client: &Client, form: &HashMap<String, String>) -> Result<nuvion::Transfer, Error> {
    let field = |name: &str| form.get(name).cloned().unwrap_or_default();
    let amount = minor_units(&field("amount"))?;
    // The rail, currency and recipient come from Nuvion's record, not from the form.
    let detail = client.payment_details().get(&field("detail"), &[]).await?;
    client
        .transfers()
        .send(&nuvion::TransferParams {
            account_id: field("account"),
            counterparty_id: Some(detail.counterparty_id),
            payment_detail_id: Some(detail.id),
            amount,
            currency: detail.currency,
            payment_type: detail.payment_method,
            narration: Some("Rust payout desk".into()),
            unique_reference: field("reference"),
            ..Default::default()
        })
        .await
}

async fn pay(
    State(app): State<Shared>,
    headers: HeaderMap,
    Form(form): Form<HashMap<String, String>>,
) -> Response {
    let (session, client) = match signed_in(&app, &headers) {
        Ok(found) => found,
        Err(response) => return response,
    };
    let (error, notice) = match send(&client, &form).await {
        Ok(t) => (
            String::new(),
            format!(
                "Transfer {} is {}. {}",
                t.unique_reference, t.status, t.status_reason
            ),
        ),
        Err(Error::OutcomeUnknown {
            unique_reference, ..
        }) => (
            format!("Nuvion did not confirm the transfer {unique_reference}. Check the list below before trying again."),
            String::new(),
        ),
        Err(e) => (e.to_string(), String::new()),
    };
    let host = host(&headers);
    dashboard(&app, &client, &session, host, "", error, &notice)
        .await
        .into_response()
}

/// Keeps the latest deliveries as they came. They are verified when shown.
async fn receive(State(app): State<Shared>, headers: HeaderMap, body: Bytes) -> StatusCode {
    let value = |name: &str| {
        let found = headers.get(name).and_then(|v| v.to_str().ok());
        found.unwrap_or_default().to_owned()
    };
    let signature = value("x-nuvion-event-signature");
    if signature.is_empty() {
        return StatusCode::BAD_REQUEST;
    }
    let mut inbox = app.inbox.lock().expect("inbox");
    inbox.push_back(Delivery {
        at: SystemTime::now(),
        timestamp: value("x-nuvion-event-timestamp"),
        signature,
        body,
    });
    if inbox.len() > 200 {
        inbox.pop_front();
    }
    StatusCode::OK
}

/// Forms only come from this site. Nuvion's webhook posts carry no cookie and are checked by signature.
async fn guard(request: Request, next: Next) -> Response {
    let headers = request.headers();
    // Without an Origin the SameSite=Strict cookie still applies.
    let cross_site = headers.get(header::ORIGIN).is_some_and(|origin| {
        let origin = origin.to_str().unwrap_or_default();
        origin.split_once("://").map(|(_, rest)| rest) != Some(host(headers))
    });
    let mut response =
        if request.method() == Method::POST && request.uri().path() != "/webhooks" && cross_site {
            (StatusCode::FORBIDDEN, "cross-site request refused").into_response()
        } else {
            next.run(request).await
        };
    for (name, value) in [
        (header::CONTENT_SECURITY_POLICY, "default-src 'none'; style-src 'unsafe-inline'; form-action 'self'; frame-ancestors 'none'; base-uri 'none'"),
        (header::REFERRER_POLICY, "same-origin"),
        (header::X_CONTENT_TYPE_OPTIONS, "nosniff"),
        (header::CACHE_CONTROL, "no-store"),
    ] {
        response.headers_mut().insert(name, HeaderValue::from_static(value));
    }
    response
}

fn routes(app: Shared) -> Router {
    Router::new()
        .route("/", get(home))
        .route("/connect", post(connect))
        .route("/disconnect", post(disconnect))
        .route("/recipient", post(recipient))
        .route("/pay", post(pay))
        .route("/webhooks", post(receive))
        .layer(DefaultBodyLimit::max(64 << 10))
        .layer(middleware::from_fn(guard))
        .with_state(app)
}

#[tokio::main]
async fn main() -> std::io::Result<()> {
    let port = std::env::var("PORT").unwrap_or_else(|_| "8080".into());
    let listener = tokio::net::TcpListener::bind(format!("0.0.0.0:{port}")).await?;
    println!("listening on http://localhost:{port}");
    // shortcut: no read timeout of its own, the reverse proxy in front provides one.
    axum::serve(listener, routes(App::new())).await
}
