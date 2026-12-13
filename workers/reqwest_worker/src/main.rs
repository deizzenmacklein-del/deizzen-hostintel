//! Persistent reqwest worker for DEIZZEN HOSTINTEL.
//!
//! The worker reads one JSON request per line from stdin and writes one JSON
//! response per line to stdout.  It never follows a redirect: the Python
//! manager validates every destination and sends a new request, so a redirect
//! cannot move the connection outside the scope gate.  The resolved address
//! supplied by the manager is installed with reqwest's `resolve` override, so
//! the connection really goes to the address that was validated while the Host
//! header and TLS SNI remain the requested hostname.

use std::collections::HashMap;
use std::net::SocketAddr;
use std::sync::Arc;
use std::time::{Duration, Instant};

use serde::{Deserialize, Serialize};
use tokio::io::{AsyncBufReadExt, AsyncWriteExt, BufReader};
use tokio::sync::{mpsc, Mutex};

#[derive(Deserialize)]
struct Request {
    id: String,
    url: String,
    #[serde(default)]
    method: Option<String>,
    #[serde(default)]
    headers: Option<HashMap<String, String>>,
    #[serde(default)]
    body: Option<String>,
    #[serde(default)]
    timeout_ms: Option<u64>,
    #[serde(default)]
    connect_timeout_ms: Option<u64>,
    #[serde(default)]
    max_bytes: Option<usize>,
    #[serde(default)]
    resolve: Option<HashMap<String, String>>,
}

#[derive(Serialize)]
struct Response {
    id: String,
    status: Option<u16>,
    final_url: String,
    headers: HashMap<String, String>,
    body: String,
    body_bytes: usize,
    truncated: bool,
    duration_ms: u128,
    http_version: Option<String>,
    tls_version: Option<String>,
    peer_ip: Option<String>,
    error: Option<String>,
    reason: Option<String>,
}

fn safe_error(value: &str) -> String {
    let text: String = value.replace('\n', " ").chars().take(240).collect();
    text
}

fn describe_error(error: &reqwest::Error) -> String {
    let mut parts = vec![format!("{:?}", error)];
    let mut source = std::error::Error::source(error);
    while let Some(cause) = source {
        let text = cause.to_string();
        if !parts.iter().any(|item| item == &text) {
            parts.push(text);
        }
        source = cause.source();
    }
    safe_error(&parts.join(": "))
}

fn client_key(host: &str, ip: &str, port: u16, timeout_ms: u64, connect_ms: u64) -> String {
    format!("{}|{}|{}|{}|{}", host, ip, port, timeout_ms, connect_ms)
}

async fn build_client(
    host: &str,
    ip: &str,
    port: u16,
    timeout_ms: u64,
    connect_ms: u64,
    cache: &Arc<Mutex<HashMap<String, reqwest::Client>>>,
) -> Result<reqwest::Client, String> {
    let key = client_key(host, ip, port, timeout_ms, connect_ms);
    {
        let cache = cache.lock().await;
        if let Some(client) = cache.get(&key) {
            return Ok(client.clone());
        }
    }
    let ip_addr: std::net::IpAddr = ip
        .parse()
        .map_err(|_| "invalid pinned address".to_string())?;
    let socket = SocketAddr::new(ip_addr, port);
    let client = reqwest::Client::builder()
        .redirect(reqwest::redirect::Policy::none())
        .timeout(Duration::from_millis(timeout_ms))
        .connect_timeout(Duration::from_millis(connect_ms))
        .resolve(host, socket)
        .build()
        .map_err(|error| safe_error(&error.to_string()))?;
    let mut cache = cache.lock().await;
    if cache.len() > 64 {
        cache.clear();
    }
    cache.insert(key, client.clone());
    Ok(client)
}

async fn execute(
    req: Request,
    cache: Arc<Mutex<HashMap<String, reqwest::Client>>>,
) -> Response {
    let started = Instant::now();
    let method = req
        .method
        .clone()
        .unwrap_or_else(|| "GET".to_string())
        .to_uppercase();
    let timeout_ms = req.timeout_ms.unwrap_or(15_000).clamp(1_000, 120_000);
    let connect_ms = req.connect_timeout_ms.unwrap_or(8_000).clamp(500, 60_000);
    let max_bytes = req.max_bytes.unwrap_or(1_000_000).clamp(1024, 8_000_000);
    let url = match reqwest::Url::parse(&req.url) {
        Ok(value) => value,
        Err(error) => {
            return Response {
                id: req.id,
                status: None,
                final_url: req.url,
                headers: HashMap::new(),
                body: String::new(),
                body_bytes: 0,
                truncated: false,
                duration_ms: started.elapsed().as_millis(),
                http_version: None,
                tls_version: None,
                peer_ip: None,
                error: Some(safe_error(&error.to_string())),
                reason: Some("invalid_url".to_string()),
            }
        }
    };
    let host = url.host_str().unwrap_or("").to_string();
    let pinned = req
        .resolve
        .as_ref()
        .and_then(|map| map.get(&host).cloned());
    if pinned.is_none() {
        return Response {
            id: req.id,
            status: None,
            final_url: req.url,
            headers: HashMap::new(),
            body: String::new(),
            body_bytes: 0,
            truncated: false,
            duration_ms: started.elapsed().as_millis(),
            http_version: None,
            tls_version: None,
            peer_ip: None,
            error: Some("no validated address for this host".to_string()),
            reason: Some("blocked_destination".to_string()),
        };
    }
    let ip = pinned.unwrap();
    let port = url.port_or_known_default().unwrap_or(443);
    let client = match build_client(&host, &ip, port, timeout_ms, connect_ms, &cache).await {
        Ok(value) => value,
        Err(error) => {
            return Response {
                id: req.id,
                status: None,
                final_url: req.url,
                headers: HashMap::new(),
                body: String::new(),
                body_bytes: 0,
                truncated: false,
                duration_ms: started.elapsed().as_millis(),
                http_version: None,
                tls_version: None,
                peer_ip: None,
                error: Some(error),
                reason: Some("engine_error".to_string()),
            }
        }
    };
    let mut request = client.request(
        reqwest::Method::from_bytes(method.as_bytes()).unwrap_or(reqwest::Method::GET),
        url.clone(),
    );
    request = request.header(reqwest::header::USER_AGENT, "Mozilla/5.0 (compatible; DEIZZEN-HOSTINTEL/1.0)");
    if let Some(headers) = &req.headers {
        for (name, value) in headers {
            if name.eq_ignore_ascii_case("host") || name.eq_ignore_ascii_case("content-length") {
                continue;
            }
            request = request.header(name, value);
        }
    }
    if let Some(body) = req.body {
        if !body.is_empty() && method != "GET" && method != "HEAD" {
            request = request.body(body);
        }
    }
    let mut response = match request.send().await {
        Ok(value) => value,
        Err(error) => {
            let reason = if error.is_timeout() {
                "timeout"
            } else if error.is_connect() {
                "connect_failed"
            } else {
                "request_failed"
            };
            return Response {
                id: req.id,
                status: None,
                final_url: req.url,
                headers: HashMap::new(),
                body: String::new(),
                body_bytes: 0,
                truncated: false,
                duration_ms: started.elapsed().as_millis(),
                http_version: None,
                tls_version: None,
                peer_ip: Some(ip),
                error: Some(describe_error(&error)),
                reason: Some(reason.to_string()),
            };
        }
    };
    let status = response.status().as_u16();
    let http_version = match response.version() {
        reqwest::Version::HTTP_09 => Some("0.9".to_string()),
        reqwest::Version::HTTP_10 => Some("1.0".to_string()),
        reqwest::Version::HTTP_11 => Some("1.1".to_string()),
        reqwest::Version::HTTP_2 => Some("2".to_string()),
        reqwest::Version::HTTP_3 => Some("3".to_string()),
        _ => None,
    };
    let final_url = response.url().to_string();
    let mut headers = HashMap::new();
    for (name, value) in response.headers().iter() {
        let key = name.as_str().to_lowercase();
        if key == "set-cookie" || key == "authorization" {
            continue;
        }
        if let Ok(text) = value.to_str() {
            headers
                .entry(key)
                .and_modify(|current: &mut String| {
                    current.push_str(", ");
                    current.push_str(text);
                })
                .or_insert_with(|| text.to_string());
        }
    }
    let mut body = Vec::new();
    let mut truncated = false;
    loop {
        match response.chunk().await {
            Ok(Some(chunk)) => {
                let remaining = max_bytes.saturating_sub(body.len());
                if remaining == 0 {
                    truncated = true;
                    break;
                }
                let take = remaining.min(chunk.len());
                body.extend_from_slice(&chunk[..take]);
                if take < chunk.len() {
                    truncated = true;
                    break;
                }
            }
            Ok(None) => break,
            Err(error) => {
                return Response {
                    id: req.id,
                    status: Some(status),
                    final_url,
                    headers,
                    body: String::from_utf8_lossy(&body).to_string(),
                    body_bytes: body.len(),
                    truncated,
                    duration_ms: started.elapsed().as_millis(),
                    http_version: None,
                    tls_version: None,
                    peer_ip: Some(ip),
                    error: Some(describe_error(&error)),
                    reason: Some("read_failed".to_string()),
                }
            }
        }
    }
    let text = String::from_utf8_lossy(&body).to_string();
    Response {
        id: req.id,
        status: Some(status),
        final_url,
        headers,
        body: text,
        body_bytes: body.len(),
        truncated,
        duration_ms: started.elapsed().as_millis(),
        http_version,
        tls_version: None,
        peer_ip: Some(ip),
        error: None,
        reason: None,
    }
}

#[tokio::main(flavor = "multi_thread", worker_threads = 4)]
async fn main() {
    if std::env::args().any(|arg| arg == "--version" || arg == "-V") {
        println!("reqwest-worker 0.1.0");
        return;
    }
    let stdin = tokio::io::stdin();
    let mut reader = BufReader::new(stdin).lines();
    let (tx, mut rx) = mpsc::unbounded_channel::<String>();
    let writer = tokio::spawn(async move {
        let mut stdout = tokio::io::stdout();
        while let Some(line) = rx.recv().await {
            if stdout.write_all(line.as_bytes()).await.is_err() {
                break;
            }
            if stdout.write_all(b"\n").await.is_err() {
                break;
            }
            let _ = stdout.flush().await;
        }
    });
    let cache: Arc<Mutex<HashMap<String, reqwest::Client>>> = Arc::new(Mutex::new(HashMap::new()));
    while let Ok(Some(line)) = reader.next_line().await {
        let line = line.trim().to_string();
        if line.is_empty() {
            continue;
        }
        let request: Request = match serde_json::from_str(&line) {
            Ok(value) => value,
            Err(error) => {
                let payload = serde_json::json!({
                    "id": "", "status": null, "reason": "invalid_request",
                    "error": safe_error(&error.to_string()),
                });
                let _ = tx.send(payload.to_string());
                continue;
            }
        };
        let sender = tx.clone();
        let cache = cache.clone();
        tokio::spawn(async move {
            let result = execute(request, cache).await;
            if let Ok(text) = serde_json::to_string(&result) {
                let _ = sender.send(text);
            }
        });
    }
    drop(tx);
    let _ = writer.await;
}
