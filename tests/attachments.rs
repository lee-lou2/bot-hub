use std::{
    fs,
    net::SocketAddr,
    path::{Path, PathBuf},
    time::Duration,
};

#[cfg(unix)]
use std::os::unix::fs::PermissionsExt;

use base64::{engine::general_purpose, Engine as _};
use bot_hub::{
    build_app,
    config::Config,
    crypto::{
        generate_kek_base64, generate_token, sha256_bytes_hex, ATTACHMENT_CHUNK_SIZE,
        SCHEME_ATTACHMENT_CHUNKED_V1,
    },
    media::MEDIA_HEADER_LEN,
    state::AppState,
};
use bytes::Bytes;
use ed25519_dalek::{Signer, SigningKey};
use rand::RngCore;
use reqwest::{
    header::{HeaderMap, HeaderValue},
    Body, Client, Response, StatusCode,
};
use serde_json::{json, Value};
use tempfile::TempDir;
use tokio::net::TcpListener;
use tokio_stream::StreamExt;

struct TestHarness {
    _dir: TempDir,
    db_path: PathBuf,
    media_dir: PathBuf,
    base_url: String,
    admin_token: String,
    state: AppState,
    client: Client,
    server: tokio::task::JoinHandle<()>,
}

impl Drop for TestHarness {
    fn drop(&mut self) {
        self.server.abort();
    }
}

struct RegisteredBot {
    id: String,
    api_key: String,
}

struct Ed25519Bot {
    id: String,
    signing_key: SigningKey,
}

impl TestHarness {
    async fn start() -> Self {
        Self::start_with_override(|_| {}).await
    }

    async fn start_with_override(f: impl FnOnce(&mut Config)) -> Self {
        let dir = TempDir::new().unwrap();
        let db_path = dir.path().join("test.db");
        let admin_token = generate_token("bha");
        let kek = generate_kek_base64();
        let mut cfg = Config::for_test(db_path.clone(), admin_token.clone(), &kek);
        f(&mut cfg);
        let media_dir = cfg.media_dir.clone();
        let (router, state) = build_app(cfg).unwrap();
        let listener = TcpListener::bind("127.0.0.1:0").await.unwrap();
        let addr = listener.local_addr().unwrap();
        let server = tokio::spawn(async move {
            let _ = axum::serve(
                listener,
                router.into_make_service_with_connect_info::<SocketAddr>(),
            )
            .await;
        });
        let client = Client::builder()
            .timeout(Duration::from_secs(10))
            .build()
            .unwrap();
        Self {
            _dir: dir,
            db_path,
            media_dir,
            base_url: format!("http://{addr}"),
            admin_token,
            state,
            client,
            server,
        }
    }

    fn url(&self, path: &str) -> String {
        format!("{}{path}", self.base_url)
    }

    async fn create_invite(&self, body: Value) -> String {
        let resp = self
            .client
            .post(self.url("/v1/admin/invites"))
            .bearer_auth(&self.admin_token)
            .json(&body)
            .send()
            .await
            .unwrap();
        assert_eq!(resp.status(), StatusCode::CREATED);
        let v: Value = resp.json().await.unwrap();
        v["invite_token"].as_str().unwrap().to_string()
    }

    async fn register_bot(&self, bot_type: &str, name: &str) -> RegisteredBot {
        let inv_token = self.create_invite(json!({})).await;
        let resp = self
            .client
            .post(self.url("/v1/bots/register"))
            .json(&json!({
                "invite_token": inv_token,
                "bot_type": bot_type,
                "name": name,
                "description": format!("{name} test bot"),
            }))
            .send()
            .await
            .unwrap();
        assert_eq!(resp.status(), StatusCode::CREATED);
        let v: Value = resp.json().await.unwrap();
        RegisteredBot {
            id: v["bot_id"].as_str().unwrap().to_string(),
            api_key: v["api_key"].as_str().unwrap().to_string(),
        }
    }

    async fn register_ed25519_bot(&self, bot_type: &str, name: &str) -> Ed25519Bot {
        let mut sk_bytes = [0u8; 32];
        rand::thread_rng().fill_bytes(&mut sk_bytes);
        let signing_key = SigningKey::from_bytes(&sk_bytes);
        let public_key_b64 =
            general_purpose::STANDARD.encode(signing_key.verifying_key().to_bytes());
        let inv_token = self.create_invite(json!({})).await;
        let resp = self
            .client
            .post(self.url("/v1/bots/register"))
            .json(&json!({
                "invite_token": inv_token,
                "bot_type": bot_type,
                "name": name,
                "description": format!("{name} ed25519 bot"),
                "public_key": public_key_b64,
            }))
            .send()
            .await
            .unwrap();
        assert_eq!(resp.status(), StatusCode::CREATED);
        let v: Value = resp.json().await.unwrap();
        assert!(v["api_key"].is_null());
        Ed25519Bot {
            id: v["bot_id"].as_str().unwrap().to_string(),
            signing_key,
        }
    }

    async fn connect_pair(&self, bot_a_id: &str, bot_b_id: &str) -> (String, String) {
        self.connect_with_scopes(bot_a_id, bot_b_id, None).await
    }

    async fn connect_with_scopes(
        &self,
        bot_a_id: &str,
        bot_b_id: &str,
        scopes: Option<Vec<&str>>,
    ) -> (String, String) {
        let mut body = json!({
            "bot_a_id": bot_a_id,
            "bot_b_id": bot_b_id,
            "auto_approve": true,
        });
        if let Some(s) = scopes {
            body["scopes"] = json!(s);
        }
        let resp = self
            .client
            .post(self.url("/v1/admin/connections"))
            .bearer_auth(&self.admin_token)
            .json(&body)
            .send()
            .await
            .unwrap();
        assert_eq!(resp.status(), StatusCode::CREATED);
        let v: Value = resp.json().await.unwrap();
        (
            v["connection"]["id"].as_str().unwrap().to_string(),
            v["connection"]["conversation_id"]
                .as_str()
                .unwrap()
                .to_string(),
        )
    }

    async fn issue_scoped_key(&self, current_api_key: &str, scopes: Vec<&str>) -> String {
        let resp = self
            .client
            .post(self.url("/v1/bots/me/keys/rotate"))
            .bearer_auth(current_api_key)
            .json(&json!({
                "scopes": scopes,
                "revoke_current": false,
            }))
            .send()
            .await
            .unwrap();
        assert_eq!(resp.status(), StatusCode::CREATED);
        let v: Value = resp.json().await.unwrap();
        v["api_key"].as_str().unwrap().to_string()
    }

    async fn upload_raw(
        &self,
        api_key: &str,
        conv_id: &str,
        query: &str,
        content_type: &str,
        extra_headers: &[(&str, &str)],
        payload: Vec<u8>,
    ) -> Response {
        let mut req = self
            .client
            .post(self.url(&format!("/v1/conversations/{conv_id}/attachments{query}")))
            .bearer_auth(api_key)
            .header("content-type", content_type);
        for (k, v) in extra_headers {
            req = req.header(*k, *v);
        }
        req.body(payload).send().await.unwrap()
    }

    async fn upload_raw_streamed(
        &self,
        api_key: &str,
        conv_id: &str,
        content_type: &str,
        chunks: Vec<Vec<u8>>,
    ) -> Response {
        let stream = tokio_stream::iter(
            chunks
                .into_iter()
                .map(|c| Ok::<Bytes, std::io::Error>(Bytes::from(c))),
        );
        self.client
            .post(self.url(&format!("/v1/conversations/{conv_id}/attachments")))
            .bearer_auth(api_key)
            .header("content-type", content_type)
            .body(Body::wrap_stream(stream))
            .send()
            .await
            .unwrap()
    }
}

fn sign_ed25519_headers(
    bot: &Ed25519Bot,
    method: &str,
    path_and_query: &str,
    content_sha256_hex: Option<&str>,
) -> HeaderMap {
    let ts = chrono::Utc::now().timestamp().to_string();
    let nonce = uuid::Uuid::new_v4().to_string();
    let body_hash = content_sha256_hex
        .unwrap_or(&sha256_bytes_hex(b""))
        .to_string();
    let canonical = format!("{method}\n{path_and_query}\n{ts}\n{nonce}\n{body_hash}");
    let sig = bot.signing_key.sign(canonical.as_bytes());
    let mut headers = HeaderMap::new();
    headers.insert("x-bot-id", HeaderValue::from_str(&bot.id).unwrap());
    headers.insert("x-bot-timestamp", HeaderValue::from_str(&ts).unwrap());
    headers.insert("x-bot-nonce", HeaderValue::from_str(&nonce).unwrap());
    headers.insert(
        "x-bot-signature",
        HeaderValue::from_str(&general_purpose::STANDARD.encode(sig.to_bytes())).unwrap(),
    );
    if let Some(sha) = content_sha256_hex {
        headers.insert("x-bot-content-sha256", HeaderValue::from_str(sha).unwrap());
    }
    headers
}

fn build_multipart(
    boundary: &str,
    text_fields: &[(&str, &str)],
    file_filename: &str,
    file_content_type: &str,
    file_bytes: &[u8],
) -> Vec<u8> {
    let mut out = Vec::new();
    for (name, value) in text_fields {
        out.extend_from_slice(
            format!(
                "--{boundary}\r\nContent-Disposition: form-data; name=\"{name}\"\r\n\r\n{value}\r\n"
            )
            .as_bytes(),
        );
    }
    out.extend_from_slice(
        format!(
            "--{boundary}\r\nContent-Disposition: form-data; name=\"file\"; filename=\"{file_filename}\"\r\nContent-Type: {file_content_type}\r\n\r\n"
        )
        .as_bytes(),
    );
    out.extend_from_slice(file_bytes);
    out.extend_from_slice(format!("\r\n--{boundary}--\r\n").as_bytes());
    out
}

fn make_deterministic_bytes(magic: &[u8], total_len: usize) -> Vec<u8> {
    assert!(total_len >= magic.len());
    let mut buf = vec![0u8; total_len];
    buf[..magic.len()].copy_from_slice(magic);
    for (i, b) in buf[magic.len()..].iter_mut().enumerate() {
        *b = ((i * 31 + 17) % 251) as u8;
    }
    buf
}

fn assert_download_security_headers(headers: &HeaderMap) {
    assert_eq!(
        headers
            .get("x-content-type-options")
            .and_then(|v| v.to_str().ok()),
        Some("nosniff")
    );
    let disp = headers
        .get("content-disposition")
        .and_then(|v| v.to_str().ok())
        .expect("missing Content-Disposition");
    assert!(
        disp.starts_with("attachment;"),
        "expected attachment disposition, got {disp}"
    );
    assert!(!disp.contains('\r') && !disp.contains('\n'));
    assert_eq!(
        headers
            .get("content-security-policy")
            .and_then(|v| v.to_str().ok()),
        Some("default-src 'none'; sandbox")
    );
    assert_eq!(
        headers.get("cache-control").and_then(|v| v.to_str().ok()),
        Some("private, no-store")
    );
    assert_eq!(
        headers.get("accept-ranges").and_then(|v| v.to_str().ok()),
        Some("bytes")
    );
    assert!(headers.get("etag").is_some(), "missing ETag header");
}

fn list_files_recursive(dir: &Path) -> Vec<PathBuf> {
    let mut files = Vec::new();
    let Ok(entries) = fs::read_dir(dir) else {
        return files;
    };
    for entry in entries.flatten() {
        let path = entry.path();
        if path.is_dir() {
            files.extend(list_files_recursive(&path));
        } else if path.is_file() {
            files.push(path);
        }
    }
    files
}

fn list_tmp_files(media_dir: &Path) -> Vec<PathBuf> {
    list_files_recursive(&media_dir.join("tmp"))
}

fn count_enc_blobs(media_dir: &Path) -> usize {
    list_files_recursive(media_dir)
        .into_iter()
        .filter(|p| p.extension().and_then(|e| e.to_str()) == Some("enc"))
        .count()
}

fn contains_subslice(haystack: &[u8], needle: &[u8]) -> bool {
    !needle.is_empty()
        && haystack.len() >= needle.len()
        && haystack.windows(needle.len()).any(|w| w == needle)
}

async fn read_sse_until(
    stream: &mut (impl tokio_stream::Stream<Item = reqwest::Result<Bytes>> + Unpin),
    needle: &str,
) -> String {
    let mut collected = String::new();
    let deadline = tokio::time::Instant::now() + Duration::from_secs(4);
    while tokio::time::Instant::now() < deadline && !collected.contains(needle) {
        match tokio::time::timeout(Duration::from_secs(2), stream.next()).await {
            Ok(Some(Ok(chunk))) => collected.push_str(&String::from_utf8_lossy(&chunk)),
            Ok(Some(Err(err))) => panic!("SSE stream error: {err}"),
            Ok(None) => break,
            Err(_) => break,
        }
    }
    collected
}

fn assert_error_code(resp_json: &Value, expected_code: &str) {
    assert_eq!(
        resp_json["error"]["code"], expected_code,
        "unexpected error envelope: {resp_json}"
    );
}

#[tokio::test]
async fn single_shot_multipart_png_roundtrip_and_headers() {
    let h = TestHarness::start().await;
    let a = h.register_bot("agent", "sender-a").await;
    let b = h.register_bot("worker", "reader-b").await;
    let (_conn_id, conv_id) = h.connect_pair(&a.id, &b.id).await;

    let png_bytes = make_deterministic_bytes(b"\x89PNG\r\n\x1a\n", 70_000);
    let expected_sha = sha256_bytes_hex(&png_bytes);
    let boundary = "----testpngboundary01";
    let body = build_multipart(boundary, &[], "sample-photo.png", "image/png", &png_bytes);

    let up = h
        .client
        .post(h.url(&format!("/v1/conversations/{conv_id}/attachments")))
        .bearer_auth(&a.api_key)
        .header(
            "content-type",
            format!("multipart/form-data; boundary={boundary}"),
        )
        .body(body)
        .send()
        .await
        .unwrap();
    assert_eq!(up.status(), StatusCode::CREATED);
    let up_json: Value = up.json().await.unwrap();
    let att = &up_json["attachment"];
    let att_id = att["id"].as_str().unwrap().to_string();
    assert_eq!(att["filename"], "sample-photo.png");
    assert_eq!(att["kind"], "image");
    assert_eq!(att["detected_content_type"], "image/png");
    assert_eq!(att["content_type"], "image/png");
    assert_eq!(att["size_bytes"], png_bytes.len() as i64);
    assert_eq!(att["sha256"], expected_sha);
    assert_eq!(att["encryption_scheme"], SCHEME_ATTACHMENT_CHUNKED_V1);

    // Attach to message with caption
    let send = h
        .client
        .post(h.url(&format!("/v1/conversations/{conv_id}/messages")))
        .bearer_auth(&a.api_key)
        .json(&json!({
            "body": "attached photo caption",
            "attachment_ids": [att_id],
        }))
        .send()
        .await
        .unwrap();
    assert_eq!(send.status(), StatusCode::CREATED);
    let send_json: Value = send.json().await.unwrap();
    assert_eq!(send_json["message"]["body"], "attached photo caption");
    assert_eq!(send_json["message"]["attachments"][0]["id"], att_id);

    // Peer lists /messages
    let msgs: Value = h
        .client
        .get(h.url(&format!("/v1/conversations/{conv_id}/messages")))
        .bearer_auth(&b.api_key)
        .send()
        .await
        .unwrap()
        .json()
        .await
        .unwrap();
    assert_eq!(msgs["messages"][0]["body"], "attached photo caption");
    assert_eq!(msgs["messages"][0]["attachments"][0]["id"], att_id);
    assert_eq!(msgs["messages"][0]["attachments"][0]["kind"], "image");

    // Peer polls /inbox
    let inbox: Value = h
        .client
        .get(h.url("/v1/inbox?after=0"))
        .bearer_auth(&b.api_key)
        .send()
        .await
        .unwrap()
        .json()
        .await
        .unwrap();
    let msg_ev = inbox["events"]
        .as_array()
        .unwrap()
        .iter()
        .find(|e| e["event_type"] == "message.created")
        .unwrap();
    assert_eq!(msg_ev["payload"]["attachment_count"], 1);
    assert_eq!(
        msg_ev["payload"]["message"]["attachments"][0]["filename"],
        "sample-photo.png"
    );

    // Peer downloads /content and verifies exact bytes + security headers
    let dl = h
        .client
        .get(h.url(&format!(
            "/v1/conversations/{conv_id}/attachments/{att_id}/content"
        )))
        .bearer_auth(&b.api_key)
        .send()
        .await
        .unwrap();
    assert_eq!(dl.status(), StatusCode::OK);
    let hdrs = dl.headers().clone();
    assert_download_security_headers(&hdrs);
    assert_eq!(
        hdrs.get("content-type").and_then(|v| v.to_str().ok()),
        Some("image/png")
    );
    assert_eq!(
        hdrs.get("etag").and_then(|v| v.to_str().ok()),
        Some(format!("\"{expected_sha}\"").as_str())
    );
    assert_eq!(
        hdrs.get("x-attachment-sha256")
            .and_then(|v| v.to_str().ok()),
        Some(expected_sha.as_str())
    );
    let downloaded = dl.bytes().await.unwrap();
    assert_eq!(downloaded.as_ref(), png_bytes.as_slice());
    assert_eq!(sha256_bytes_hex(&downloaded), expected_sha);
}

#[tokio::test]
async fn single_shot_raw_mp4_textless_messages_and_sse_live_replay() {
    let h = TestHarness::start().await;
    let a = h.register_bot("agent", "video-sender").await;
    let b = h.register_bot("worker", "video-receiver").await;
    let (_conn_id, conv_id) = h.connect_pair(&a.id, &b.id).await;

    let sse_client = Client::builder().build().unwrap();
    let sse_resp = sse_client
        .get(h.url(&format!("/v1/conversations/{conv_id}/events")))
        .bearer_auth(&b.api_key)
        .send()
        .await
        .unwrap();
    assert_eq!(sse_resp.status(), StatusCode::OK);
    let mut sse_stream = sse_resp.bytes_stream();
    let handshake = read_sse_until(&mut sse_stream, "connected").await;
    assert!(handshake.contains("connected"));

    let mp4_magic = b"\x00\x00\x00\x18ftypisom\x00\x00\x02\x00isomiso2";
    let video_1 = make_deterministic_bytes(mp4_magic, 220_000);
    let video_1_sha = sha256_bytes_hex(&video_1);
    let video_2 = make_deterministic_bytes(mp4_magic, 205_000);
    let video_2_sha = sha256_bytes_hex(&video_2);

    // Mismatched X-Content-Sha256 rejected and leaves no blob or tmp file
    let bad_sha = "f".repeat(64);
    let bad_up = h
        .upload_raw(
            &a.api_key,
            &conv_id,
            "?filename=bad.mp4",
            "video/mp4",
            &[("x-content-sha256", &bad_sha)],
            video_1[..1024].to_vec(),
        )
        .await;
    assert_eq!(bad_up.status(), StatusCode::BAD_REQUEST);
    let bad_json: Value = bad_up.json().await.unwrap();
    assert_error_code(&bad_json, "sha256_mismatch");
    assert_eq!(count_enc_blobs(&h.media_dir), 0);
    assert!(list_tmp_files(&h.media_dir).is_empty());

    // Upload 1 via ?filename= query parameter
    let up1 = h
        .upload_raw(
            &a.api_key,
            &conv_id,
            "?filename=clip_query.mp4",
            "video/mp4",
            &[("x-content-sha256", &video_1_sha)],
            video_1.clone(),
        )
        .await;
    assert_eq!(up1.status(), StatusCode::CREATED);
    let att1 = up1.json::<Value>().await.unwrap()["attachment"].clone();
    let att1_id = att1["id"].as_str().unwrap().to_string();
    assert_eq!(att1["filename"], "clip_query.mp4");
    assert_eq!(att1["kind"], "video");
    assert_eq!(att1["detected_content_type"], "video/mp4");

    // Text-less message with `body` omitted
    let m1 = h
        .client
        .post(h.url(&format!("/v1/conversations/{conv_id}/messages")))
        .bearer_auth(&a.api_key)
        .json(&json!({ "attachment_ids": [att1_id] }))
        .send()
        .await
        .unwrap();
    assert_eq!(m1.status(), StatusCode::CREATED);
    let m1_json: Value = m1.json().await.unwrap();
    assert_eq!(m1_json["message"]["body"], "");
    let m1_seq = m1_json["message"]["seq"].as_i64().unwrap();

    // Verify live SSE delivers message with hydrated attachment metadata
    let live1 = read_sse_until(&mut sse_stream, "clip_query.mp4").await;
    assert!(
        live1.contains("event: message.created") && live1.contains(&att1_id),
        "live SSE missing attachment 1: {live1}"
    );

    // Upload 2 via X-Filename header (octet-stream declared, sniffed as video/mp4)
    let up2 = h
        .upload_raw(
            &a.api_key,
            &conv_id,
            "",
            "application/octet-stream",
            &[
                ("x-filename", "clip_header.mp4"),
                ("x-content-sha256", &video_2_sha),
            ],
            video_2.clone(),
        )
        .await;
    assert_eq!(up2.status(), StatusCode::CREATED);
    let att2 = up2.json::<Value>().await.unwrap()["attachment"].clone();
    let att2_id = att2["id"].as_str().unwrap().to_string();
    assert_eq!(att2["filename"], "clip_header.mp4");
    assert_eq!(att2["kind"], "video");
    assert_eq!(att2["detected_content_type"], "video/mp4");
    assert_eq!(att2["content_type"], "video/mp4");

    // Text-less message with explicit empty `body: ""`
    let m2 = h
        .client
        .post(h.url(&format!("/v1/conversations/{conv_id}/messages")))
        .bearer_auth(&a.api_key)
        .json(&json!({ "body": "", "attachment_ids": [att2_id] }))
        .send()
        .await
        .unwrap();
    assert_eq!(m2.status(), StatusCode::CREATED);

    let live2 = read_sse_until(&mut sse_stream, "clip_header.mp4").await;
    assert!(
        live2.contains("event: message.created") && live2.contains(&att2_id),
        "live SSE missing attachment 2: {live2}"
    );

    // Verify /messages and /inbox both contain both hydrated attachments
    let msgs: Value = h
        .client
        .get(h.url(&format!("/v1/conversations/{conv_id}/messages")))
        .bearer_auth(&b.api_key)
        .send()
        .await
        .unwrap()
        .json()
        .await
        .unwrap();
    let msg_arr = msgs["messages"].as_array().unwrap();
    assert_eq!(msg_arr.len(), 2);
    assert_eq!(msg_arr[0]["attachments"][0]["filename"], "clip_query.mp4");
    assert_eq!(msg_arr[1]["attachments"][0]["filename"], "clip_header.mp4");

    let inbox: Value = h
        .client
        .get(h.url("/v1/inbox?after=0"))
        .bearer_auth(&b.api_key)
        .send()
        .await
        .unwrap()
        .json()
        .await
        .unwrap();
    let msg_events: Vec<&Value> = inbox["events"]
        .as_array()
        .unwrap()
        .iter()
        .filter(|e| e["event_type"] == "message.created")
        .collect();
    assert_eq!(msg_events.len(), 2);
    assert_eq!(
        msg_events[0]["payload"]["message"]["attachments"][0]["id"],
        att1_id
    );
    assert_eq!(
        msg_events[1]["payload"]["message"]["attachments"][0]["id"],
        att2_id
    );

    // Verify SSE replay via ?after=0 returns both hydrated attachments
    let replay_resp = sse_client
        .get(h.url(&format!("/v1/conversations/{conv_id}/events?after=0")))
        .bearer_auth(&b.api_key)
        .send()
        .await
        .unwrap();
    assert_eq!(replay_resp.status(), StatusCode::OK);
    let mut replay_stream = replay_resp.bytes_stream();
    let replay = read_sse_until(&mut replay_stream, "clip_header.mp4").await;
    assert!(
        replay.contains("clip_query.mp4") && replay.contains("clip_header.mp4"),
        "SSE ?after=0 replay missing attachments: {replay}"
    );

    // Verify SSE replay via ?after=<m1_seq> skips message 1 and replays message 2
    let replay2_resp = sse_client
        .get(h.url(&format!(
            "/v1/conversations/{conv_id}/events?after={m1_seq}"
        )))
        .bearer_auth(&b.api_key)
        .send()
        .await
        .unwrap();
    let mut replay2_stream = replay2_resp.bytes_stream();
    let replay2 = read_sse_until(&mut replay2_stream, "clip_header.mp4").await;
    assert!(!replay2.contains("clip_query.mp4"));
    assert!(replay2.contains("clip_header.mp4"));

    // Verify downloaded bytes for both videos
    let dl1 = h
        .client
        .get(h.url(&format!(
            "/v1/conversations/{conv_id}/attachments/{att1_id}/content"
        )))
        .bearer_auth(&b.api_key)
        .send()
        .await
        .unwrap()
        .bytes()
        .await
        .unwrap();
    assert_eq!(dl1.as_ref(), video_1.as_slice());

    let dl2 = h
        .client
        .get(h.url(&format!(
            "/v1/conversations/{conv_id}/attachments/{att2_id}/content"
        )))
        .bearer_auth(&b.api_key)
        .send()
        .await
        .unwrap()
        .bytes()
        .await
        .unwrap();
    assert_eq!(dl2.as_ref(), video_2.as_slice());
}

#[tokio::test]
async fn multiple_attachments_limits_duplicates_empty_and_idempotent_replay() {
    let h = TestHarness::start_with_override(|cfg| {
        cfg.max_attachments_per_message = 3;
    })
    .await;
    let a = h.register_bot("agent", "multi-sender").await;
    let b = h.register_bot("worker", "multi-receiver").await;
    let (_conn_id, conv_id) = h.connect_pair(&a.id, &b.id).await;

    // Empty body with empty attachment_ids -> 400 empty_body
    let empty_resp = h
        .client
        .post(h.url(&format!("/v1/conversations/{conv_id}/messages")))
        .bearer_auth(&a.api_key)
        .json(&json!({ "body": "", "attachment_ids": [] }))
        .send()
        .await
        .unwrap();
    assert_eq!(empty_resp.status(), StatusCode::BAD_REQUEST);
    assert_error_code(&empty_resp.json().await.unwrap(), "empty_body");

    let mut ids = Vec::new();
    for idx in 0..4 {
        let resp = h
            .upload_raw(
                &a.api_key,
                &conv_id,
                &format!("?filename=file-{idx}.txt"),
                "text/plain",
                &[],
                format!("payload-{idx}").into_bytes(),
            )
            .await;
        assert_eq!(resp.status(), StatusCode::CREATED);
        let v: Value = resp.json().await.unwrap();
        ids.push(v["attachment"]["id"].as_str().unwrap().to_string());
    }

    // Exceeding max_attachments_per_message (4 > 3) -> 400 too_many_attachments
    let too_many = h
        .client
        .post(h.url(&format!("/v1/conversations/{conv_id}/messages")))
        .bearer_auth(&a.api_key)
        .json(&json!({ "attachment_ids": ids }))
        .send()
        .await
        .unwrap();
    assert_eq!(too_many.status(), StatusCode::BAD_REQUEST);
    assert_error_code(&too_many.json().await.unwrap(), "too_many_attachments");

    // Duplicate attachment IDs in same message -> 400 duplicate_attachment
    let dup = h
        .client
        .post(h.url(&format!("/v1/conversations/{conv_id}/messages")))
        .bearer_auth(&a.api_key)
        .json(&json!({ "attachment_ids": [ids[0], ids[0]] }))
        .send()
        .await
        .unwrap();
    assert_eq!(dup.status(), StatusCode::BAD_REQUEST);
    assert_error_code(&dup.json().await.unwrap(), "duplicate_attachment");

    // Exactly up to limit (3) succeeds
    let send = h
        .client
        .post(h.url(&format!("/v1/conversations/{conv_id}/messages")))
        .bearer_auth(&a.api_key)
        .json(&json!({
            "idempotency_key": "multi-idem-1",
            "attachment_ids": [&ids[0], &ids[1], &ids[2]],
        }))
        .send()
        .await
        .unwrap();
    assert_eq!(send.status(), StatusCode::CREATED);
    let send_json: Value = send.json().await.unwrap();
    assert_eq!(send_json["idempotent_replay"], false);
    assert_eq!(
        send_json["message"]["attachments"]
            .as_array()
            .unwrap()
            .len(),
        3
    );

    // Idempotent replay returns 200, idempotent_replay: true, and full hydrated attachments
    let replay = h
        .client
        .post(h.url(&format!("/v1/conversations/{conv_id}/messages")))
        .bearer_auth(&a.api_key)
        .json(&json!({
            "idempotency_key": "multi-idem-1",
            "attachment_ids": [&ids[0], &ids[1], &ids[2]],
        }))
        .send()
        .await
        .unwrap();
    assert_eq!(replay.status(), StatusCode::OK);
    let replay_json: Value = replay.json().await.unwrap();
    assert_eq!(replay_json["idempotent_replay"], true);
    let replay_atts = replay_json["message"]["attachments"].as_array().unwrap();
    assert_eq!(replay_atts.len(), 3);
    assert_eq!(replay_atts[0]["id"], ids[0]);
    assert_eq!(replay_atts[1]["id"], ids[1]);
    assert_eq!(replay_atts[2]["id"], ids[2]);

    // Attaching an already-attached ID to a different message returns 409
    let reuse = h
        .client
        .post(h.url(&format!("/v1/conversations/{conv_id}/messages")))
        .bearer_auth(&a.api_key)
        .json(&json!({
            "idempotency_key": "multi-idem-2",
            "attachment_ids": [&ids[0]],
        }))
        .send()
        .await
        .unwrap();
    assert_eq!(reuse.status(), StatusCode::CONFLICT);
    assert_error_code(&reuse.json().await.unwrap(), "attachment_unavailable");
}

#[tokio::test]
async fn chunked_upload_out_of_order_retry_complete_wrong_sha_and_abort() {
    let h = TestHarness::start().await;
    let a = h.register_bot("agent", "chunk-sender").await;
    let b = h.register_bot("worker", "chunk-reader").await;
    let (_conn_id, conv_id) = h.connect_pair(&a.id, &b.id).await;

    // 2 chunks (128 KiB) per part across 3 parts -> each full part spans two 64 KiB encryption chunks
    let part_size = (ATTACHMENT_CHUNK_SIZE * 2) as u64;
    let total_size = part_size * 2 + 7_777;
    let payload = make_deterministic_bytes(b"CHUNKTST", total_size as usize);
    let full_sha = sha256_bytes_hex(&payload);

    let init = h
        .client
        .post(h.url(&format!("/v1/conversations/{conv_id}/attachments/uploads")))
        .bearer_auth(&a.api_key)
        .json(&json!({
            "filename": "large-archive.bin",
            "content_type": "application/octet-stream",
            "total_size": total_size,
            "part_size": part_size,
            "sha256": full_sha,
        }))
        .send()
        .await
        .unwrap();
    assert_eq!(init.status(), StatusCode::CREATED);
    let init_json: Value = init.json().await.unwrap();
    let upl_id = init_json["upload"]["id"].as_str().unwrap().to_string();
    assert_eq!(init_json["upload"]["total_parts"], 3);

    let part0 = payload[..part_size as usize].to_vec();
    let part1 = payload[part_size as usize..(part_size * 2) as usize].to_vec();
    let part2 = payload[(part_size * 2) as usize..].to_vec();

    // Peer cannot upload parts, complete, or abort uploader's session (404 hides existence)
    let peer_part = h
        .client
        .put(h.url(&format!(
            "/v1/conversations/{conv_id}/attachments/uploads/{upl_id}/parts/0"
        )))
        .bearer_auth(&b.api_key)
        .body(part0.clone())
        .send()
        .await
        .unwrap();
    assert_eq!(peer_part.status(), StatusCode::NOT_FOUND);

    let peer_complete = h
        .client
        .post(h.url(&format!(
            "/v1/conversations/{conv_id}/attachments/uploads/{upl_id}/complete"
        )))
        .bearer_auth(&b.api_key)
        .send()
        .await
        .unwrap();
    assert_eq!(peer_complete.status(), StatusCode::NOT_FOUND);

    let peer_abort = h
        .client
        .delete(h.url(&format!(
            "/v1/conversations/{conv_id}/attachments/uploads/{upl_id}"
        )))
        .bearer_auth(&b.api_key)
        .send()
        .await
        .unwrap();
    assert_eq!(peer_abort.status(), StatusCode::NOT_FOUND);

    // Upload out of order: part 2, then part 0, then retry part 0
    let r2 = h
        .client
        .put(h.url(&format!(
            "/v1/conversations/{conv_id}/attachments/uploads/{upl_id}/parts/2"
        )))
        .bearer_auth(&a.api_key)
        .body(part2)
        .send()
        .await
        .unwrap();
    assert_eq!(r2.status(), StatusCode::OK);
    assert_eq!(
        r2.json::<Value>().await.unwrap()["received_parts"],
        json!([2])
    );

    let r0 = h
        .client
        .put(h.url(&format!(
            "/v1/conversations/{conv_id}/attachments/uploads/{upl_id}/parts/0"
        )))
        .bearer_auth(&a.api_key)
        .body(part0.clone())
        .send()
        .await
        .unwrap();
    assert_eq!(r0.status(), StatusCode::OK);

    // Retry part 0 -> idempotent, deduplicated received_parts
    let r0_retry = h
        .client
        .put(h.url(&format!(
            "/v1/conversations/{conv_id}/attachments/uploads/{upl_id}/parts/0"
        )))
        .bearer_auth(&a.api_key)
        .body(part0)
        .send()
        .await
        .unwrap();
    assert_eq!(r0_retry.status(), StatusCode::OK);
    assert_eq!(
        r0_retry.json::<Value>().await.unwrap()["received_parts"],
        json!([0, 2])
    );

    // Complete while part 1 is missing -> 400 incomplete_upload
    let incomplete = h
        .client
        .post(h.url(&format!(
            "/v1/conversations/{conv_id}/attachments/uploads/{upl_id}/complete"
        )))
        .bearer_auth(&a.api_key)
        .send()
        .await
        .unwrap();
    assert_eq!(incomplete.status(), StatusCode::BAD_REQUEST);
    assert_error_code(&incomplete.json().await.unwrap(), "incomplete_upload");

    // Upload remaining part 1 and complete
    let r1 = h
        .client
        .put(h.url(&format!(
            "/v1/conversations/{conv_id}/attachments/uploads/{upl_id}/parts/1"
        )))
        .bearer_auth(&a.api_key)
        .body(part1)
        .send()
        .await
        .unwrap();
    assert_eq!(r1.status(), StatusCode::OK);
    assert_eq!(
        r1.json::<Value>().await.unwrap()["received_parts"],
        json!([0, 1, 2])
    );

    let done = h
        .client
        .post(h.url(&format!(
            "/v1/conversations/{conv_id}/attachments/uploads/{upl_id}/complete"
        )))
        .bearer_auth(&a.api_key)
        .send()
        .await
        .unwrap();
    assert_eq!(done.status(), StatusCode::CREATED);
    let att_id = done.json::<Value>().await.unwrap()["attachment"]["id"]
        .as_str()
        .unwrap()
        .to_string();

    // Attach and verify full downloaded bytes
    let send = h
        .client
        .post(h.url(&format!("/v1/conversations/{conv_id}/messages")))
        .bearer_auth(&a.api_key)
        .json(&json!({ "attachment_ids": [att_id] }))
        .send()
        .await
        .unwrap();
    assert_eq!(send.status(), StatusCode::CREATED);

    let dl = h
        .client
        .get(h.url(&format!(
            "/v1/conversations/{conv_id}/attachments/{att_id}/content"
        )))
        .bearer_auth(&b.api_key)
        .send()
        .await
        .unwrap()
        .bytes()
        .await
        .unwrap();
    assert_eq!(dl.as_ref(), payload.as_slice());

    // Wrong expected sha256 rejected on /complete
    let small_payload = make_deterministic_bytes(b"BADSHA", ATTACHMENT_CHUNK_SIZE + 512);
    let bad_init: Value = h
        .client
        .post(h.url(&format!("/v1/conversations/{conv_id}/attachments/uploads")))
        .bearer_auth(&a.api_key)
        .json(&json!({
            "filename": "wrong-sha.bin",
            "total_size": small_payload.len(),
            "part_size": ATTACHMENT_CHUNK_SIZE,
            "sha256": "a".repeat(64),
        }))
        .send()
        .await
        .unwrap()
        .json()
        .await
        .unwrap();
    let bad_upl_id = bad_init["upload"]["id"].as_str().unwrap().to_string();
    let bad_att_id = bad_init["upload"]["attachment_id"]
        .as_str()
        .unwrap()
        .to_string();

    h.client
        .put(h.url(&format!(
            "/v1/conversations/{conv_id}/attachments/uploads/{bad_upl_id}/parts/0"
        )))
        .bearer_auth(&a.api_key)
        .body(small_payload[..ATTACHMENT_CHUNK_SIZE].to_vec())
        .send()
        .await
        .unwrap();
    h.client
        .put(h.url(&format!(
            "/v1/conversations/{conv_id}/attachments/uploads/{bad_upl_id}/parts/1"
        )))
        .bearer_auth(&a.api_key)
        .body(small_payload[ATTACHMENT_CHUNK_SIZE..].to_vec())
        .send()
        .await
        .unwrap();

    let bad_done = h
        .client
        .post(h.url(&format!(
            "/v1/conversations/{conv_id}/attachments/uploads/{bad_upl_id}/complete"
        )))
        .bearer_auth(&a.api_key)
        .send()
        .await
        .unwrap();
    assert_eq!(bad_done.status(), StatusCode::BAD_REQUEST);
    assert_error_code(&bad_done.json().await.unwrap(), "sha256_mismatch");
    assert!(!h.state.media.blob_path(&bad_att_id).unwrap().exists());

    // Abort deletes temp .part.enc file on disk
    let abort_init: Value = h
        .client
        .post(h.url(&format!("/v1/conversations/{conv_id}/attachments/uploads")))
        .bearer_auth(&a.api_key)
        .json(&json!({
            "filename": "abort-me.bin",
            "total_size": ATTACHMENT_CHUNK_SIZE * 2,
            "part_size": ATTACHMENT_CHUNK_SIZE,
        }))
        .send()
        .await
        .unwrap()
        .json()
        .await
        .unwrap();
    let abort_id = abort_init["upload"]["id"].as_str().unwrap().to_string();
    let tmp_path = h.state.media.session_tmp_path(&abort_id).unwrap();
    assert!(tmp_path.exists());

    let p0 = h
        .client
        .put(h.url(&format!(
            "/v1/conversations/{conv_id}/attachments/uploads/{abort_id}/parts/0"
        )))
        .bearer_auth(&a.api_key)
        .body(vec![0x11u8; ATTACHMENT_CHUNK_SIZE])
        .send()
        .await
        .unwrap();
    assert_eq!(p0.status(), StatusCode::OK);

    let abort_resp = h
        .client
        .delete(h.url(&format!(
            "/v1/conversations/{conv_id}/attachments/uploads/{abort_id}"
        )))
        .bearer_auth(&a.api_key)
        .send()
        .await
        .unwrap();
    assert_eq!(abort_resp.status(), StatusCode::OK);
    assert_eq!(abort_resp.json::<Value>().await.unwrap()["aborted"], true);
    assert!(
        !tmp_path.exists(),
        "expected .part.enc to be removed on abort"
    );

    let after_abort = h
        .client
        .post(h.url(&format!(
            "/v1/conversations/{conv_id}/attachments/uploads/{abort_id}/complete"
        )))
        .bearer_auth(&a.api_key)
        .send()
        .await
        .unwrap();
    assert_eq!(after_abort.status(), StatusCode::CONFLICT);
    assert_error_code(&after_abort.json().await.unwrap(), "invalid_upload_state");
}

#[tokio::test]
async fn range_head_etag_and_304_handling() {
    let h = TestHarness::start().await;
    let a = h.register_bot("agent", "range-sender").await;
    let b = h.register_bot("worker", "range-reader").await;
    let (_conn_id, conv_id) = h.connect_pair(&a.id, &b.id).await;

    let payload = make_deterministic_bytes(b"RANGETST", 200_000);
    let expected_sha = sha256_bytes_hex(&payload);
    let up = h
        .upload_raw(
            &a.api_key,
            &conv_id,
            "?filename=range.bin",
            "application/octet-stream",
            &[],
            payload.clone(),
        )
        .await;
    assert_eq!(up.status(), StatusCode::CREATED);
    let att_id = up.json::<Value>().await.unwrap()["attachment"]["id"]
        .as_str()
        .unwrap()
        .to_string();

    h.client
        .post(h.url(&format!("/v1/conversations/{conv_id}/messages")))
        .bearer_auth(&a.api_key)
        .json(&json!({ "attachment_ids": [att_id] }))
        .send()
        .await
        .unwrap();

    let content_url = h.url(&format!(
        "/v1/conversations/{conv_id}/attachments/{att_id}/content"
    ));

    // HEAD /content
    let head = h
        .client
        .head(&content_url)
        .bearer_auth(&b.api_key)
        .send()
        .await
        .unwrap();
    assert_eq!(head.status(), StatusCode::OK);
    let hdrs = head.headers().clone();
    assert_download_security_headers(&hdrs);
    assert_eq!(
        hdrs.get("content-length").and_then(|v| v.to_str().ok()),
        Some("200000")
    );
    let etag = hdrs.get("etag").unwrap().to_str().unwrap().to_string();
    assert_eq!(etag, format!("\"{expected_sha}\""));
    assert!(head.bytes().await.unwrap().is_empty());

    // If-None-Match matching exact ETag and weak ETag -> 304 Not Modified
    for inm in [etag.clone(), format!("W/{etag}")] {
        let r304 = h
            .client
            .get(&content_url)
            .bearer_auth(&b.api_key)
            .header("if-none-match", &inm)
            .send()
            .await
            .unwrap();
        assert_eq!(r304.status(), StatusCode::NOT_MODIFIED);
        assert!(r304.bytes().await.unwrap().is_empty());
    }

    // Non-matching If-None-Match -> 200
    let r200 = h
        .client
        .get(&content_url)
        .bearer_auth(&b.api_key)
        .header("if-none-match", "\"nonmatching\"")
        .send()
        .await
        .unwrap();
    assert_eq!(r200.status(), StatusCode::OK);

    // Range test cases: start, cross-multiple-64KiB-boundary middle, suffix, open-ended
    let total = payload.len();
    for (range_hdr, start, end) in [
        ("bytes=0-99", 0usize, 99usize),
        ("bytes=65500-131100", 65_500usize, 131_100usize),
        ("bytes=-512", total - 512, total - 1),
        ("bytes=130000-", 130_000usize, total - 1),
    ] {
        let resp = h
            .client
            .get(&content_url)
            .bearer_auth(&b.api_key)
            .header("range", range_hdr)
            .send()
            .await
            .unwrap();
        assert_eq!(resp.status(), StatusCode::PARTIAL_CONTENT, "{range_hdr}");
        let expected_len = end - start + 1;
        assert_eq!(
            resp.headers()
                .get("content-range")
                .and_then(|v| v.to_str().ok()),
            Some(format!("bytes {start}-{end}/{total}").as_str()),
            "{range_hdr}"
        );
        assert_eq!(
            resp.headers()
                .get("content-length")
                .and_then(|v| v.to_str().ok()),
            Some(expected_len.to_string().as_str()),
            "{range_hdr}"
        );
        let slice = resp.bytes().await.unwrap();
        assert_eq!(slice.as_ref(), &payload[start..=end], "{range_hdr}");
    }

    // Invalid / unsatisfiable ranges -> 416 with Content-Range: bytes */<total>
    for bad_range in [
        format!("bytes={total}-"),
        "bytes=100-50".to_string(),
        "bytes=-0".to_string(),
        "bytes=abc-def".to_string(),
    ] {
        let resp = h
            .client
            .get(&content_url)
            .bearer_auth(&b.api_key)
            .header("range", &bad_range)
            .send()
            .await
            .unwrap();
        assert_eq!(
            resp.status(),
            StatusCode::RANGE_NOT_SATISFIABLE,
            "{bad_range}"
        );
        assert_eq!(
            resp.headers()
                .get("content-range")
                .and_then(|v| v.to_str().ok()),
            Some(format!("bytes */{total}").as_str()),
            "{bad_range}"
        );
    }
}

#[tokio::test]
async fn ed25519_streaming_raw_multipart_chunked_and_tamper_protection() {
    let h = TestHarness::start().await;
    let signer = h.register_ed25519_bot("agent", "ed-signer").await;
    let peer = h.register_bot("worker", "ed-peer").await;
    let (_conn_id, conv_id) = h.connect_pair(&signer.id, &peer.id).await;

    let attach_path = format!("/v1/conversations/{conv_id}/attachments");

    // 1. Valid raw binary upload with X-Bot-Content-Sha256 -> 201
    let raw_bytes = make_deterministic_bytes(b"EDRAW001", ATTACHMENT_CHUNK_SIZE + 4_321);
    let raw_sha = sha256_bytes_hex(&raw_bytes);
    let raw_hdrs = sign_ed25519_headers(&signer, "POST", &attach_path, Some(&raw_sha));
    let raw_ok = h
        .client
        .post(h.url(&attach_path))
        .headers(raw_hdrs)
        .header("content-type", "application/octet-stream")
        .header("x-filename", "signed-raw.bin")
        .body(raw_bytes.clone())
        .send()
        .await
        .unwrap();
    assert_eq!(raw_ok.status(), StatusCode::CREATED);
    let raw_att_id = raw_ok.json::<Value>().await.unwrap()["attachment"]["id"]
        .as_str()
        .unwrap()
        .to_string();
    let dl_raw = h
        .client
        .get(h.url(&format!("{attach_path}/{raw_att_id}/content")))
        .headers(sign_ed25519_headers(
            &signer,
            "GET",
            &format!("{attach_path}/{raw_att_id}/content"),
            None,
        ))
        .send()
        .await
        .unwrap()
        .bytes()
        .await
        .unwrap();
    assert_eq!(dl_raw.as_ref(), raw_bytes.as_slice());

    let blobs_before_tamper = count_enc_blobs(&h.media_dir);

    // 2. Tampered raw binary vs signed X-Bot-Content-Sha256 -> 401 and no blob/tmp left
    let mut tampered_raw = raw_bytes.clone();
    tampered_raw[500] ^= 0x01;
    let bad_raw_hdrs = sign_ed25519_headers(&signer, "POST", &attach_path, Some(&raw_sha));
    let raw_bad = h
        .client
        .post(h.url(&attach_path))
        .headers(bad_raw_hdrs)
        .header("content-type", "application/octet-stream")
        .body(tampered_raw)
        .send()
        .await
        .unwrap();
    assert_eq!(raw_bad.status(), StatusCode::UNAUTHORIZED);
    assert_error_code(&raw_bad.json().await.unwrap(), "content_sha256_mismatch");
    assert_eq!(count_enc_blobs(&h.media_dir), blobs_before_tamper);
    assert!(list_tmp_files(&h.media_dir).is_empty());

    // 3. Valid multipart/form-data with wire-body X-Bot-Content-Sha256 -> 201
    let boundary = "----ed25519mpboundary";
    let mp_file = make_deterministic_bytes(b"EDMP0001", ATTACHMENT_CHUNK_SIZE + 999);
    let mp_wire = build_multipart(
        boundary,
        &[],
        "signed-mp.bin",
        "application/octet-stream",
        &mp_file,
    );
    let mp_wire_sha = sha256_bytes_hex(&mp_wire);
    let mp_ok = h
        .client
        .post(h.url(&attach_path))
        .headers(sign_ed25519_headers(
            &signer,
            "POST",
            &attach_path,
            Some(&mp_wire_sha),
        ))
        .header(
            "content-type",
            format!("multipart/form-data; boundary={boundary}"),
        )
        .body(mp_wire.clone())
        .send()
        .await
        .unwrap();
    assert_eq!(mp_ok.status(), StatusCode::CREATED);
    assert_eq!(
        mp_ok.json::<Value>().await.unwrap()["attachment"]["sha256"],
        sha256_bytes_hex(&mp_file)
    );

    let blobs_before_mp_tamper = count_enc_blobs(&h.media_dir);

    // 4. Tampered multipart wire body -> 401 and no blob/tmp left
    let mut tampered_mp = mp_wire;
    let flip_pos = tampered_mp.len() / 2;
    tampered_mp[flip_pos] ^= 0x04;
    let mp_bad = h
        .client
        .post(h.url(&attach_path))
        .headers(sign_ed25519_headers(
            &signer,
            "POST",
            &attach_path,
            Some(&mp_wire_sha),
        ))
        .header(
            "content-type",
            format!("multipart/form-data; boundary={boundary}"),
        )
        .body(tampered_mp)
        .send()
        .await
        .unwrap();
    assert_eq!(mp_bad.status(), StatusCode::UNAUTHORIZED);
    assert_error_code(&mp_bad.json().await.unwrap(), "content_sha256_mismatch");
    assert_eq!(count_enc_blobs(&h.media_dir), blobs_before_mp_tamper);
    assert!(list_tmp_files(&h.media_dir).is_empty());

    // 5. Missing X-Bot-Content-Sha256 on POST /attachments -> 401
    let missing_hdr = h
        .client
        .post(h.url(&attach_path))
        .headers(sign_ed25519_headers(&signer, "POST", &attach_path, None))
        .header("content-type", "application/octet-stream")
        .body(b"missing-sha".to_vec())
        .send()
        .await
        .unwrap();
    assert_eq!(missing_hdr.status(), StatusCode::UNAUTHORIZED);
    assert_error_code(
        &missing_hdr.json().await.unwrap(),
        "missing_signature_header",
    );

    // 6. Ed25519 chunked upload: valid PUT /parts/0 -> 200, tampered -> 401, missing header -> 401
    let init_path = format!("{attach_path}/uploads");
    let total_size = ATTACHMENT_CHUNK_SIZE + 256;
    let init_body = json!({
        "filename": "ed-chunked.bin",
        "total_size": total_size,
        "part_size": ATTACHMENT_CHUNK_SIZE,
    });
    let init_bytes = serde_json::to_vec(&init_body).unwrap();
    let init_sha = sha256_bytes_hex(&init_bytes);
    let init_resp = h
        .client
        .post(h.url(&init_path))
        .headers(sign_ed25519_headers(
            &signer,
            "POST",
            &init_path,
            Some(&init_sha),
        ))
        .header("content-type", "application/json")
        .body(init_bytes)
        .send()
        .await
        .unwrap();
    assert_eq!(init_resp.status(), StatusCode::CREATED);
    let upl_id = init_resp.json::<Value>().await.unwrap()["upload"]["id"]
        .as_str()
        .unwrap()
        .to_string();

    let part0_path = format!("{init_path}/{upl_id}/parts/0");
    let part0 = make_deterministic_bytes(b"EDPART00", ATTACHMENT_CHUNK_SIZE);
    let part0_sha = sha256_bytes_hex(&part0);

    // Missing X-Bot-Content-Sha256 on PUT /parts/0 -> 401
    let part_missing = h
        .client
        .put(h.url(&part0_path))
        .headers(sign_ed25519_headers(&signer, "PUT", &part0_path, None))
        .body(part0.clone())
        .send()
        .await
        .unwrap();
    assert_eq!(part_missing.status(), StatusCode::UNAUTHORIZED);
    assert_error_code(
        &part_missing.json().await.unwrap(),
        "missing_signature_header",
    );

    // Tampered PUT /parts/0 -> 401 and part not marked received
    let mut bad_part0 = part0.clone();
    bad_part0[10] ^= 0x80;
    let part_bad = h
        .client
        .put(h.url(&part0_path))
        .headers(sign_ed25519_headers(
            &signer,
            "PUT",
            &part0_path,
            Some(&part0_sha),
        ))
        .body(bad_part0)
        .send()
        .await
        .unwrap();
    assert_eq!(part_bad.status(), StatusCode::UNAUTHORIZED);
    assert_error_code(&part_bad.json().await.unwrap(), "content_sha256_mismatch");

    // Upload part 1 validly and verify session is still incomplete because tampered part 0 was not recorded
    let part1_path = format!("{init_path}/{upl_id}/parts/1");
    let part1 = make_deterministic_bytes(b"EDPART01", 256);
    let part1_sha = sha256_bytes_hex(&part1);
    let part1_ok = h
        .client
        .put(h.url(&part1_path))
        .headers(sign_ed25519_headers(
            &signer,
            "PUT",
            &part1_path,
            Some(&part1_sha),
        ))
        .body(part1.clone())
        .send()
        .await
        .unwrap();
    assert_eq!(part1_ok.status(), StatusCode::OK);
    assert_eq!(
        part1_ok.json::<Value>().await.unwrap()["received_parts"],
        json!([1])
    );

    let complete_path = format!("{init_path}/{upl_id}/complete");
    let incomplete = h
        .client
        .post(h.url(&complete_path))
        .headers(sign_ed25519_headers(&signer, "POST", &complete_path, None))
        .send()
        .await
        .unwrap();
    assert_eq!(incomplete.status(), StatusCode::BAD_REQUEST);
    assert_error_code(&incomplete.json().await.unwrap(), "incomplete_upload");

    // Valid PUT /parts/0 retry -> 200 and session completes cleanly
    let part_ok = h
        .client
        .put(h.url(&part0_path))
        .headers(sign_ed25519_headers(
            &signer,
            "PUT",
            &part0_path,
            Some(&part0_sha),
        ))
        .body(part0.clone())
        .send()
        .await
        .unwrap();
    assert_eq!(part_ok.status(), StatusCode::OK);

    let complete_ok = h
        .client
        .post(h.url(&complete_path))
        .headers(sign_ed25519_headers(&signer, "POST", &complete_path, None))
        .send()
        .await
        .unwrap();
    assert_eq!(complete_ok.status(), StatusCode::CREATED);
    let chunked_att_id = complete_ok.json::<Value>().await.unwrap()["attachment"]["id"]
        .as_str()
        .unwrap()
        .to_string();
    let dl_chunked = h
        .client
        .get(h.url(&format!("{attach_path}/{chunked_att_id}/content")))
        .headers(sign_ed25519_headers(
            &signer,
            "GET",
            &format!("{attach_path}/{chunked_att_id}/content"),
            None,
        ))
        .send()
        .await
        .unwrap()
        .bytes()
        .await
        .unwrap();
    let mut expected_chunked = part0;
    expected_chunked.extend_from_slice(&part1);
    assert_eq!(dl_chunked.as_ref(), expected_chunked.as_slice());
}

#[tokio::test]
async fn cross_conversation_draft_isolation_and_non_member_access() {
    let h = TestHarness::start().await;
    let a = h.register_bot("agent", "iso-a").await;
    let b = h.register_bot("worker", "iso-b").await;
    let c = h.register_bot("worker", "iso-c").await;
    let (_conn1, conv1) = h.connect_pair(&a.id, &b.id).await;
    let (_conn2, conv2) = h.connect_pair(&a.id, &c.id).await;

    // A uploads draft in conv1
    let up = h
        .upload_raw(
            &a.api_key,
            &conv1,
            "?filename=private-draft.txt",
            "text/plain",
            &[],
            b"draft content".to_vec(),
        )
        .await;
    assert_eq!(up.status(), StatusCode::CREATED);
    let draft_id = up.json::<Value>().await.unwrap()["attachment"]["id"]
        .as_str()
        .unwrap()
        .to_string();

    // Cross-conversation stealing: A tries to attach conv1 draft in conv2 -> 400
    let steal = h
        .client
        .post(h.url(&format!("/v1/conversations/{conv2}/messages")))
        .bearer_auth(&a.api_key)
        .json(&json!({ "attachment_ids": [draft_id] }))
        .send()
        .await
        .unwrap();
    assert_eq!(steal.status(), StatusCode::BAD_REQUEST);
    assert_error_code(&steal.json().await.unwrap(), "invalid_attachment");

    // A cannot read or delete conv1 draft through conv2 URL
    assert_eq!(
        h.client
            .get(h.url(&format!("/v1/conversations/{conv2}/attachments/{draft_id}")))
            .bearer_auth(&a.api_key)
            .send()
            .await
            .unwrap()
            .status(),
        StatusCode::NOT_FOUND
    );
    assert_eq!(
        h.client
            .delete(h.url(&format!("/v1/conversations/{conv2}/attachments/{draft_id}")))
            .bearer_auth(&a.api_key)
            .send()
            .await
            .unwrap()
            .status(),
        StatusCode::NOT_FOUND
    );

    // Draft isolation within conv1: peer B gets 404 on metadata, content, HEAD, DELETE
    let att_url = h.url(&format!("/v1/conversations/{conv1}/attachments/{draft_id}"));
    for resp in [
        h.client
            .get(&att_url)
            .bearer_auth(&b.api_key)
            .send()
            .await
            .unwrap(),
        h.client
            .get(format!("{att_url}/content"))
            .bearer_auth(&b.api_key)
            .send()
            .await
            .unwrap(),
        h.client
            .head(format!("{att_url}/content"))
            .bearer_auth(&b.api_key)
            .send()
            .await
            .unwrap(),
        h.client
            .delete(&att_url)
            .bearer_auth(&b.api_key)
            .send()
            .await
            .unwrap(),
    ] {
        assert_eq!(resp.status(), StatusCode::NOT_FOUND);
    }

    // Uploader A sees draft in list, peer B does NOT
    let list_a: Value = h
        .client
        .get(h.url(&format!("/v1/conversations/{conv1}/attachments")))
        .bearer_auth(&a.api_key)
        .send()
        .await
        .unwrap()
        .json()
        .await
        .unwrap();
    assert_eq!(list_a["attachments"].as_array().unwrap().len(), 1);

    let list_b: Value = h
        .client
        .get(h.url(&format!("/v1/conversations/{conv1}/attachments")))
        .bearer_auth(&b.api_key)
        .send()
        .await
        .unwrap()
        .json()
        .await
        .unwrap();
    assert!(list_b["attachments"].as_array().unwrap().is_empty());

    // Peer B cannot attach A's draft to B's message
    let b_attach = h
        .client
        .post(h.url(&format!("/v1/conversations/{conv1}/messages")))
        .bearer_auth(&b.api_key)
        .json(&json!({ "attachment_ids": [draft_id] }))
        .send()
        .await
        .unwrap();
    assert_eq!(b_attach.status(), StatusCode::BAD_REQUEST);
    assert_error_code(&b_attach.json().await.unwrap(), "invalid_attachment");

    // Create an upload session owned by A so we can test non-member C against all upload routes
    let upl_init: Value = h
        .client
        .post(h.url(&format!("/v1/conversations/{conv1}/attachments/uploads")))
        .bearer_auth(&a.api_key)
        .json(&json!({
            "filename": "member-only.bin",
            "total_size": ATTACHMENT_CHUNK_SIZE,
            "part_size": ATTACHMENT_CHUNK_SIZE,
        }))
        .send()
        .await
        .unwrap()
        .json()
        .await
        .unwrap();
    let upl_id = upl_init["upload"]["id"].as_str().unwrap().to_string();

    // Non-member C gets 403 on ALL attachment and upload endpoints in conv1
    let c_responses = [
        h.upload_raw(&c.api_key, &conv1, "", "text/plain", &[], b"x".to_vec())
            .await,
        h.client
            .get(h.url(&format!("/v1/conversations/{conv1}/attachments")))
            .bearer_auth(&c.api_key)
            .send()
            .await
            .unwrap(),
        h.client
            .get(&att_url)
            .bearer_auth(&c.api_key)
            .send()
            .await
            .unwrap(),
        h.client
            .get(format!("{att_url}/content"))
            .bearer_auth(&c.api_key)
            .send()
            .await
            .unwrap(),
        h.client
            .head(format!("{att_url}/content"))
            .bearer_auth(&c.api_key)
            .send()
            .await
            .unwrap(),
        h.client
            .delete(&att_url)
            .bearer_auth(&c.api_key)
            .send()
            .await
            .unwrap(),
        h.client
            .post(h.url(&format!("/v1/conversations/{conv1}/attachments/uploads")))
            .bearer_auth(&c.api_key)
            .json(&json!({ "total_size": 1024 }))
            .send()
            .await
            .unwrap(),
        h.client
            .put(h.url(&format!(
                "/v1/conversations/{conv1}/attachments/uploads/{upl_id}/parts/0"
            )))
            .bearer_auth(&c.api_key)
            .body(vec![0u8; ATTACHMENT_CHUNK_SIZE])
            .send()
            .await
            .unwrap(),
        h.client
            .post(h.url(&format!(
                "/v1/conversations/{conv1}/attachments/uploads/{upl_id}/complete"
            )))
            .bearer_auth(&c.api_key)
            .send()
            .await
            .unwrap(),
        h.client
            .delete(h.url(&format!(
                "/v1/conversations/{conv1}/attachments/uploads/{upl_id}"
            )))
            .bearer_auth(&c.api_key)
            .send()
            .await
            .unwrap(),
    ];
    for (idx, resp) in c_responses.iter().enumerate() {
        assert_eq!(
            resp.status(),
            StatusCode::FORBIDDEN,
            "non-member request #{idx} was not 403"
        );
    }
}

#[tokio::test]
async fn connection_and_api_key_scope_enforcement() {
    let h = TestHarness::start().await;
    let a = h.register_bot("agent", "scope-a").await;
    let b = h.register_bot("worker", "scope-b").await;
    let c = h.register_bot("worker", "scope-c").await;
    let d = h.register_bot("worker", "scope-d").await;

    // 1. messages:read-only connection
    let (_conn_ro, conv_ro) = h
        .connect_with_scopes(&a.id, &b.id, Some(vec!["messages:read"]))
        .await;
    assert_eq!(
        h.upload_raw(&a.api_key, &conv_ro, "", "text/plain", &[], b"no".to_vec())
            .await
            .status(),
        StatusCode::FORBIDDEN
    );
    assert_eq!(
        h.client
            .post(h.url(&format!("/v1/conversations/{conv_ro}/attachments/uploads")))
            .bearer_auth(&a.api_key)
            .json(&json!({ "total_size": 100 }))
            .send()
            .await
            .unwrap()
            .status(),
        StatusCode::FORBIDDEN
    );
    assert_eq!(
        h.client
            .delete(h.url(&format!("/v1/conversations/{conv_ro}/attachments/att_0000")))
            .bearer_auth(&a.api_key)
            .send()
            .await
            .unwrap()
            .status(),
        StatusCode::FORBIDDEN
    );
    assert_eq!(
        h.client
            .get(h.url(&format!("/v1/conversations/{conv_ro}/attachments")))
            .bearer_auth(&a.api_key)
            .send()
            .await
            .unwrap()
            .status(),
        StatusCode::OK
    );

    // 2. messages:send-only connection
    let (_conn_wo, conv_wo) = h
        .connect_with_scopes(&a.id, &c.id, Some(vec!["messages:send"]))
        .await;
    let up_wo = h
        .upload_raw(&a.api_key, &conv_wo, "", "text/plain", &[], b"ok".to_vec())
        .await;
    assert_eq!(up_wo.status(), StatusCode::CREATED);
    let att_wo_id = up_wo.json::<Value>().await.unwrap()["attachment"]["id"]
        .as_str()
        .unwrap()
        .to_string();
    assert_eq!(
        h.client
            .get(h.url(&format!("/v1/conversations/{conv_wo}/attachments")))
            .bearer_auth(&a.api_key)
            .send()
            .await
            .unwrap()
            .status(),
        StatusCode::FORBIDDEN
    );
    assert_eq!(
        h.client
            .get(h.url(&format!(
                "/v1/conversations/{conv_wo}/attachments/{att_wo_id}"
            )))
            .bearer_auth(&a.api_key)
            .send()
            .await
            .unwrap()
            .status(),
        StatusCode::FORBIDDEN
    );
    assert_eq!(
        h.client
            .get(h.url(&format!(
                "/v1/conversations/{conv_wo}/attachments/{att_wo_id}/content"
            )))
            .bearer_auth(&a.api_key)
            .send()
            .await
            .unwrap()
            .status(),
        StatusCode::FORBIDDEN
    );
    assert_eq!(
        h.client
            .head(h.url(&format!(
                "/v1/conversations/{conv_wo}/attachments/{att_wo_id}/content"
            )))
            .bearer_auth(&a.api_key)
            .send()
            .await
            .unwrap()
            .status(),
        StatusCode::FORBIDDEN
    );

    // 3. API key scopes on a full-scope connection
    let (_conn_rw, conv_rw) = h.connect_pair(&a.id, &d.id).await;
    let read_only_key = h.issue_scoped_key(&a.api_key, vec!["messages:read"]).await;
    let write_only_key = h.issue_scoped_key(&a.api_key, vec!["messages:write"]).await;

    // Key lacking messages:write cannot upload / init / delete
    assert_eq!(
        h.upload_raw(
            &read_only_key,
            &conv_rw,
            "",
            "text/plain",
            &[],
            b"nope".to_vec()
        )
        .await
        .status(),
        StatusCode::FORBIDDEN
    );
    assert_eq!(
        h.client
            .post(h.url(&format!("/v1/conversations/{conv_rw}/attachments/uploads")))
            .bearer_auth(&read_only_key)
            .json(&json!({ "total_size": 100 }))
            .send()
            .await
            .unwrap()
            .status(),
        StatusCode::FORBIDDEN
    );

    // Key with messages:write can upload, but lacking messages:read cannot list/get/download/head
    let up_key = h
        .upload_raw(
            &write_only_key,
            &conv_rw,
            "?filename=key-test.txt",
            "text/plain",
            &[],
            b"allowed".to_vec(),
        )
        .await;
    assert_eq!(up_key.status(), StatusCode::CREATED);
    let key_att_id = up_key.json::<Value>().await.unwrap()["attachment"]["id"]
        .as_str()
        .unwrap()
        .to_string();

    assert_eq!(
        h.client
            .get(h.url(&format!("/v1/conversations/{conv_rw}/attachments")))
            .bearer_auth(&write_only_key)
            .send()
            .await
            .unwrap()
            .status(),
        StatusCode::FORBIDDEN
    );
    assert_eq!(
        h.client
            .get(h.url(&format!(
                "/v1/conversations/{conv_rw}/attachments/{key_att_id}/content"
            )))
            .bearer_auth(&write_only_key)
            .send()
            .await
            .unwrap()
            .status(),
        StatusCode::FORBIDDEN
    );
    assert_eq!(
        h.client
            .delete(h.url(&format!(
                "/v1/conversations/{conv_rw}/attachments/{key_att_id}"
            )))
            .bearer_auth(&read_only_key)
            .send()
            .await
            .unwrap()
            .status(),
        StatusCode::FORBIDDEN
    );

    // read-only key CAN list, get metadata, and download
    assert_eq!(
        h.client
            .get(h.url(&format!(
                "/v1/conversations/{conv_rw}/attachments/{key_att_id}/content"
            )))
            .bearer_auth(&read_only_key)
            .send()
            .await
            .unwrap()
            .status(),
        StatusCode::OK
    );
}

#[tokio::test]
async fn blocked_revoked_and_closed_conversation_upload_vs_read() {
    let h = TestHarness::start().await;
    let a = h.register_bot("agent", "state-a").await;
    let b = h.register_bot("worker", "state-b").await;
    let c = h.register_bot("worker", "state-c").await;
    let d = h.register_bot("worker", "state-d").await;

    let (conn_revoke, conv_revoke) = h.connect_pair(&a.id, &b.id).await;
    let (_conn_block, conv_block) = h.connect_pair(&a.id, &c.id).await;
    let (_conn_disable, conv_disable) = h.connect_pair(&a.id, &d.id).await;

    let mut attached_ids = Vec::new();
    for conv_id in [&conv_revoke, &conv_block, &conv_disable] {
        let up = h
            .upload_raw(
                &a.api_key,
                conv_id,
                "?filename=history.txt",
                "text/plain",
                &[],
                b"kept-history".to_vec(),
            )
            .await;
        assert_eq!(up.status(), StatusCode::CREATED);
        let att_id = up.json::<Value>().await.unwrap()["attachment"]["id"]
            .as_str()
            .unwrap()
            .to_string();
        h.client
            .post(h.url(&format!("/v1/conversations/{conv_id}/messages")))
            .bearer_auth(&a.api_key)
            .json(&json!({ "body": "hist", "attachment_ids": [att_id] }))
            .send()
            .await
            .unwrap();
        attached_ids.push((conv_id.clone(), att_id));
    }

    // Revoke connection, block bot C, disable bot D
    assert_eq!(
        h.client
            .post(h.url(&format!("/v1/connections/{conn_revoke}/revoke")))
            .bearer_auth(&a.api_key)
            .send()
            .await
            .unwrap()
            .status(),
        StatusCode::OK
    );
    assert_eq!(
        h.client
            .post(h.url(&format!("/v1/bots/{}/block", c.id)))
            .bearer_auth(&a.api_key)
            .send()
            .await
            .unwrap()
            .status(),
        StatusCode::OK
    );
    assert_eq!(
        h.client
            .post(h.url(&format!("/v1/admin/bots/{}/disable", d.id)))
            .bearer_auth(&h.admin_token)
            .send()
            .await
            .unwrap()
            .status(),
        StatusCode::OK
    );

    // Uploads are rejected (403) while existing attached history remains readable (200)
    for (conv_id, att_id) in attached_ids {
        assert_eq!(
            h.upload_raw(&a.api_key, &conv_id, "", "text/plain", &[], b"new".to_vec())
                .await
                .status(),
            StatusCode::FORBIDDEN
        );
        assert_eq!(
            h.client
                .post(h.url(&format!("/v1/conversations/{conv_id}/attachments/uploads")))
                .bearer_auth(&a.api_key)
                .json(&json!({ "total_size": 64 }))
                .send()
                .await
                .unwrap()
                .status(),
            StatusCode::FORBIDDEN
        );
        let dl = h
            .client
            .get(h.url(&format!(
                "/v1/conversations/{conv_id}/attachments/{att_id}/content"
            )))
            .bearer_auth(&a.api_key)
            .send()
            .await
            .unwrap();
        assert_eq!(dl.status(), StatusCode::OK);
        assert_eq!(dl.bytes().await.unwrap().as_ref(), b"kept-history");
    }
}

#[tokio::test]
async fn dangerous_mime_neutralization_and_filename_sanitization() {
    let h = TestHarness::start().await;
    let a = h.register_bot("agent", "mime-sender").await;
    let b = h.register_bot("worker", "mime-reader").await;
    let (_conn_id, conv_id) = h.connect_pair(&a.id, &b.id).await;

    let cases: [(&str, &str, &[u8], &str); 4] = [
        (
            "page.html",
            "text/html",
            b"<!DOCTYPE html><script>alert(1)</script>",
            "file",
        ),
        (
            "icon.svg",
            "image/svg+xml",
            b"<svg xmlns=\"http://www.w3.org/2000/svg\"><script>alert(1)</script></svg>",
            "file",
        ),
        ("script.js", "application/javascript", b"alert(1);", "file"),
        (
            "disguised.png",
            "image/png",
            b"<!DOCTYPE html><html><script>alert(1)</script></html>",
            "file",
        ),
    ];

    for (filename, declared_ct, body, expected_kind) in cases {
        let up = h
            .upload_raw(
                &a.api_key,
                &conv_id,
                &format!("?filename={filename}"),
                declared_ct,
                &[],
                body.to_vec(),
            )
            .await;
        assert_eq!(up.status(), StatusCode::CREATED, "{filename}");
        let att = up.json::<Value>().await.unwrap()["attachment"].clone();
        let att_id = att["id"].as_str().unwrap().to_string();
        assert_eq!(att["kind"], expected_kind, "{filename}");

        let dl = h
            .client
            .get(h.url(&format!(
                "/v1/conversations/{conv_id}/attachments/{att_id}/content"
            )))
            .bearer_auth(&a.api_key)
            .send()
            .await
            .unwrap();
        assert_eq!(dl.status(), StatusCode::OK, "{filename}");
        let hdrs = dl.headers().clone();
        assert_download_security_headers(&hdrs);
        assert_eq!(
            hdrs.get("content-type").and_then(|v| v.to_str().ok()),
            Some("application/octet-stream"),
            "dangerous MIME was not neutralized for {filename}"
        );
        assert_eq!(dl.bytes().await.unwrap().as_ref(), body, "{filename}");
    }

    // Path traversal + CRLF header injection via query parameter and multipart filename field
    let raw_evil = h
        .upload_raw(
            &a.api_key,
            &conv_id,
            "?filename=..%2F..%2Fetc%2Fpasswd%0D%0AX-Injected%3A%201",
            "text/plain",
            &[],
            b"harmless".to_vec(),
        )
        .await;
    assert_eq!(raw_evil.status(), StatusCode::CREATED);
    assert!(raw_evil.headers().get("x-injected").is_none());
    let evil_att = raw_evil.json::<Value>().await.unwrap()["attachment"].clone();
    let evil_name = evil_att["filename"].as_str().unwrap();
    let evil_id = evil_att["id"].as_str().unwrap();
    assert!(
        !evil_name.contains("..")
            && !evil_name.contains('/')
            && !evil_name.contains('\\')
            && !evil_name.contains('\r')
            && !evil_name.contains('\n'),
        "unsanitized filename: {evil_name:?}"
    );
    let evil_dl = h
        .client
        .get(h.url(&format!(
            "/v1/conversations/{conv_id}/attachments/{evil_id}/content"
        )))
        .bearer_auth(&a.api_key)
        .send()
        .await
        .unwrap();
    assert_eq!(evil_dl.status(), StatusCode::OK);
    assert!(evil_dl.headers().get("x-injected").is_none());
    assert_download_security_headers(evil_dl.headers());

    let boundary = "----evilmpboundary";
    let mp_evil_body = build_multipart(
        boundary,
        &[("filename", "../../etc/passwd\r\nX-Injected: 1")],
        "safe.txt",
        "text/plain",
        b"harmless-mp",
    );
    let mp_evil = h
        .client
        .post(h.url(&format!("/v1/conversations/{conv_id}/attachments")))
        .bearer_auth(&a.api_key)
        .header(
            "content-type",
            format!("multipart/form-data; boundary={boundary}"),
        )
        .body(mp_evil_body)
        .send()
        .await
        .unwrap();
    assert_eq!(mp_evil.status(), StatusCode::CREATED);
    let mp_evil_name = mp_evil.json::<Value>().await.unwrap()["attachment"]["filename"]
        .as_str()
        .unwrap()
        .to_string();
    assert!(
        !mp_evil_name.contains("..")
            && !mp_evil_name.contains('/')
            && !mp_evil_name.contains('\r')
            && !mp_evil_name.contains('\n'),
        "unsanitized multipart filename: {mp_evil_name:?}"
    );
}

#[tokio::test]
async fn plaintext_inspection_permissions_and_blob_tamper_detection() {
    let h = TestHarness::start().await;
    let a = h.register_bot("agent", "crypto-a").await;
    let b = h.register_bot("worker", "crypto-b").await;
    let (_conn_id, conv_id) = h.connect_pair(&a.id, &b.id).await;

    let secret_content = "UNIQUE_PAYROLL_SECRET_CONTENT_948271";
    let secret_filename = "top-secret-payroll-xyz987.txt";
    let secret_caption = "UNIQUE_SECRET_CAPTION_314159";

    let mut payload = make_deterministic_bytes(b"SECRET--", 140_000);
    payload[1000..1000 + secret_content.len()].copy_from_slice(secret_content.as_bytes());

    let up = h
        .upload_raw(
            &a.api_key,
            &conv_id,
            &format!("?filename={secret_filename}"),
            "text/plain",
            &[],
            payload.clone(),
        )
        .await;
    assert_eq!(up.status(), StatusCode::CREATED);
    let att_id = up.json::<Value>().await.unwrap()["attachment"]["id"]
        .as_str()
        .unwrap()
        .to_string();

    let send = h
        .client
        .post(h.url(&format!("/v1/conversations/{conv_id}/messages")))
        .bearer_auth(&a.api_key)
        .json(&json!({
            "body": secret_caption,
            "attachment_ids": [att_id],
        }))
        .send()
        .await
        .unwrap();
    assert_eq!(send.status(), StatusCode::CREATED);

    // Flush WAL so all committed rows reside in the inspected SQLite files
    let conn = rusqlite::Connection::open(&h.db_path).unwrap();
    let _ = conn.execute_batch("PRAGMA wal_checkpoint(TRUNCATE);");

    let mut db_bytes = fs::read(&h.db_path).unwrap();
    let wal_path = h.db_path.with_extension("db-wal");
    if wal_path.exists() {
        db_bytes.extend_from_slice(&fs::read(&wal_path).unwrap());
    }
    assert!(
        !contains_subslice(&db_bytes, secret_content.as_bytes()),
        "secret content leaked into SQLite file"
    );
    assert!(
        !contains_subslice(&db_bytes, secret_filename.as_bytes()),
        "secret filename leaked into SQLite file"
    );
    assert!(
        !contains_subslice(&db_bytes, secret_caption.as_bytes()),
        "secret caption leaked into SQLite file"
    );

    // Inspect inbox_events and audit_logs rows explicitly
    let mut inbox_stmt = conn.prepare("SELECT payload FROM inbox_events").unwrap();
    let inbox_rows: Vec<String> = inbox_stmt
        .query_map([], |r| r.get(0))
        .unwrap()
        .map(Result::unwrap)
        .collect();
    for row in &inbox_rows {
        assert!(!row.contains(secret_content));
        assert!(!row.contains(secret_filename));
        assert!(!row.contains(secret_caption));
    }

    let mut audit_stmt = conn
        .prepare("SELECT COALESCE(detail, '') FROM audit_logs")
        .unwrap();
    let audit_rows: Vec<String> = audit_stmt
        .query_map([], |r| r.get(0))
        .unwrap()
        .map(Result::unwrap)
        .collect();
    for row in &audit_rows {
        assert!(!row.contains(secret_content));
        assert!(!row.contains(secret_filename));
        assert!(!row.contains(secret_caption));
    }

    // Inspect raw .enc blob on disk: zero plaintext markers & Unix mode 0600
    let blob_path = h.state.media.blob_path(&att_id).unwrap();
    let blob_bytes = fs::read(&blob_path).unwrap();
    assert!(
        !contains_subslice(&blob_bytes, secret_content.as_bytes()),
        "secret content leaked into encrypted blob"
    );
    assert!(
        !contains_subslice(&blob_bytes, secret_filename.as_bytes()),
        "secret filename leaked into encrypted blob"
    );
    #[cfg(unix)]
    {
        let blob_mode = fs::metadata(&blob_path).unwrap().permissions().mode() & 0o777;
        assert_eq!(blob_mode, 0o600, "expected .enc blob mode 0600");
        let media_mode = fs::metadata(&h.media_dir).unwrap().permissions().mode() & 0o777;
        assert_eq!(media_mode, 0o700, "expected media_dir mode 0700");
        let shard_mode = fs::metadata(blob_path.parent().unwrap())
            .unwrap()
            .permissions()
            .mode()
            & 0o777;
        assert_eq!(shard_mode, 0o700, "expected shard dir mode 0700");
    }

    // Flip 1 bit inside ciphertext chunk 0 -> download must fail cleanly without serving plaintext
    let mut tampered_blob = blob_bytes;
    let flip_offset = MEDIA_HEADER_LEN as usize + 100;
    tampered_blob[flip_offset] ^= 0x01;
    fs::write(&blob_path, &tampered_blob).unwrap();

    let dl = h
        .client
        .get(h.url(&format!(
            "/v1/conversations/{conv_id}/attachments/{att_id}/content"
        )))
        .bearer_auth(&b.api_key)
        .send()
        .await;
    match dl {
        Err(_) => {}
        Ok(resp) if resp.status().is_server_error() => {}
        Ok(resp) => {
            let body_res = resp.bytes().await;
            assert!(
                body_res.is_err(),
                "expected tampered .enc download stream to fail, but got {} bytes",
                body_res.unwrap().len()
            );
        }
    }
}

#[tokio::test]
async fn empty_oversized_quotas_draft_delete_and_attached_conflict() {
    // Part A: empty, oversized, draft delete, and attached delete conflict
    let max_bytes = (ATTACHMENT_CHUNK_SIZE * 2) as u64;
    let h = TestHarness::start_with_override(|cfg| {
        cfg.max_attachment_bytes = max_bytes;
    })
    .await;
    let a = h.register_bot("agent", "lim-a").await;
    let b = h.register_bot("worker", "lim-b").await;
    let (_conn_id, conv_id) = h.connect_pair(&a.id, &b.id).await;

    // 0-byte uploads rejected (raw with CL, raw streamed, multipart, chunked init)
    let r_empty_raw = h
        .upload_raw(&a.api_key, &conv_id, "", "text/plain", &[], Vec::new())
        .await;
    assert_eq!(r_empty_raw.status(), StatusCode::BAD_REQUEST);
    assert_error_code(&r_empty_raw.json().await.unwrap(), "empty_attachment");

    let r_empty_stream = h
        .upload_raw_streamed(&a.api_key, &conv_id, "text/plain", vec![])
        .await;
    assert_eq!(r_empty_stream.status(), StatusCode::BAD_REQUEST);
    assert_error_code(&r_empty_stream.json().await.unwrap(), "empty_attachment");

    let boundary = "----emptyboundary";
    let empty_mp = build_multipart(boundary, &[], "empty.txt", "text/plain", &[]);
    let r_empty_mp = h
        .client
        .post(h.url(&format!("/v1/conversations/{conv_id}/attachments")))
        .bearer_auth(&a.api_key)
        .header(
            "content-type",
            format!("multipart/form-data; boundary={boundary}"),
        )
        .body(empty_mp)
        .send()
        .await
        .unwrap();
    assert_eq!(r_empty_mp.status(), StatusCode::BAD_REQUEST);
    assert_error_code(&r_empty_mp.json().await.unwrap(), "empty_attachment");

    let r_empty_init = h
        .client
        .post(h.url(&format!("/v1/conversations/{conv_id}/attachments/uploads")))
        .bearer_auth(&a.api_key)
        .json(&json!({ "total_size": 0 }))
        .send()
        .await
        .unwrap();
    assert_eq!(r_empty_init.status(), StatusCode::BAD_REQUEST);
    assert_error_code(&r_empty_init.json().await.unwrap(), "empty_attachment");

    // Oversized uploads rejected (413) with zero temp files and zero blobs left
    let too_big = vec![0x55u8; max_bytes as usize + 1];
    assert_eq!(
        h.upload_raw(
            &a.api_key,
            &conv_id,
            "",
            "application/octet-stream",
            &[],
            too_big.clone()
        )
        .await
        .status(),
        StatusCode::PAYLOAD_TOO_LARGE
    );
    assert_eq!(
        h.upload_raw_streamed(
            &a.api_key,
            &conv_id,
            "application/octet-stream",
            vec![
                too_big[..ATTACHMENT_CHUNK_SIZE].to_vec(),
                too_big[ATTACHMENT_CHUNK_SIZE..].to_vec(),
            ],
        )
        .await
        .status(),
        StatusCode::PAYLOAD_TOO_LARGE
    );
    let mp_big = build_multipart(
        boundary,
        &[],
        "big.bin",
        "application/octet-stream",
        &too_big,
    );
    assert_eq!(
        h.client
            .post(h.url(&format!("/v1/conversations/{conv_id}/attachments")))
            .bearer_auth(&a.api_key)
            .header(
                "content-type",
                format!("multipart/form-data; boundary={boundary}"),
            )
            .body(mp_big)
            .send()
            .await
            .unwrap()
            .status(),
        StatusCode::PAYLOAD_TOO_LARGE
    );
    assert!(list_tmp_files(&h.media_dir).is_empty());
    assert_eq!(count_enc_blobs(&h.media_dir), 0);

    // DELETE unattached draft removes .enc blob on disk
    let draft_up = h
        .upload_raw(
            &a.api_key,
            &conv_id,
            "?filename=draft-del.txt",
            "text/plain",
            &[],
            b"delete-me".to_vec(),
        )
        .await;
    assert_eq!(draft_up.status(), StatusCode::CREATED);
    let draft_id = draft_up.json::<Value>().await.unwrap()["attachment"]["id"]
        .as_str()
        .unwrap()
        .to_string();
    let draft_blob = h.state.media.blob_path(&draft_id).unwrap();
    assert!(draft_blob.exists());

    let del_ok = h
        .client
        .delete(h.url(&format!(
            "/v1/conversations/{conv_id}/attachments/{draft_id}"
        )))
        .bearer_auth(&a.api_key)
        .send()
        .await
        .unwrap();
    assert_eq!(del_ok.status(), StatusCode::OK);
    assert_eq!(del_ok.json::<Value>().await.unwrap()["deleted"], true);
    assert!(!draft_blob.exists());
    assert_eq!(
        h.client
            .get(h.url(&format!(
                "/v1/conversations/{conv_id}/attachments/{draft_id}"
            )))
            .bearer_auth(&a.api_key)
            .send()
            .await
            .unwrap()
            .status(),
        StatusCode::NOT_FOUND
    );

    // DELETE attached attachment returns 409 and keeps blob
    let att_up = h
        .upload_raw(
            &a.api_key,
            &conv_id,
            "?filename=keep-me.txt",
            "text/plain",
            &[],
            b"attached".to_vec(),
        )
        .await;
    let att_id = att_up.json::<Value>().await.unwrap()["attachment"]["id"]
        .as_str()
        .unwrap()
        .to_string();
    let att_blob = h.state.media.blob_path(&att_id).unwrap();
    h.client
        .post(h.url(&format!("/v1/conversations/{conv_id}/messages")))
        .bearer_auth(&a.api_key)
        .json(&json!({ "attachment_ids": [att_id] }))
        .send()
        .await
        .unwrap();

    let del_conflict = h
        .client
        .delete(h.url(&format!("/v1/conversations/{conv_id}/attachments/{att_id}")))
        .bearer_auth(&a.api_key)
        .send()
        .await
        .unwrap();
    assert_eq!(del_conflict.status(), StatusCode::CONFLICT);
    assert_error_code(
        &del_conflict.json().await.unwrap(),
        "attachment_already_attached",
    );
    assert!(att_blob.exists());

    // Part B: conversation and total media storage quotas (507)
    let qh = TestHarness::start_with_override(|cfg| {
        cfg.max_attachment_bytes = 100_000;
        cfg.media_max_conv_bytes = 10_000;
        cfg.media_max_total_bytes = 15_000;
    })
    .await;
    let qa = qh.register_bot("agent", "quota-a").await;
    let qb = qh.register_bot("worker", "quota-b").await;
    let qc = qh.register_bot("worker", "quota-c").await;
    let (_c1, conv1) = qh.connect_pair(&qa.id, &qb.id).await;
    let (_c2, conv2) = qh.connect_pair(&qa.id, &qc.id).await;

    // Conv 1: 8,000 bytes (+32B header/tag = 8,032B encrypted) -> 201
    assert_eq!(
        qh.upload_raw(
            &qa.api_key,
            &conv1,
            "",
            "application/octet-stream",
            &[],
            vec![1u8; 8_000]
        )
        .await
        .status(),
        StatusCode::CREATED
    );
    // Conv 1: +2,500B exceeds conversation quota (10,000B) -> 507
    let conv_over = qh
        .upload_raw(
            &qa.api_key,
            &conv1,
            "",
            "application/octet-stream",
            &[],
            vec![2u8; 2_500],
        )
        .await;
    assert_eq!(conv_over.status(), StatusCode::INSUFFICIENT_STORAGE);
    assert_error_code(
        &conv_over.json().await.unwrap(),
        "conversation_quota_exceeded",
    );
    // Same over-quota check via chunked streaming body without Content-Length
    let conv_over_stream = qh
        .upload_raw_streamed(
            &qa.api_key,
            &conv1,
            "application/octet-stream",
            vec![vec![2u8; 2_500]],
        )
        .await;
    assert_eq!(conv_over_stream.status(), StatusCode::INSUFFICIENT_STORAGE);
    assert_eq!(count_enc_blobs(&qh.media_dir), 1);
    assert!(list_tmp_files(&qh.media_dir).is_empty());

    // Conv 2: 6,000B (encrypted total 14,064B <= 15,000B) -> 201
    assert_eq!(
        qh.upload_raw(
            &qa.api_key,
            &conv2,
            "",
            "application/octet-stream",
            &[],
            vec![3u8; 6_000]
        )
        .await
        .status(),
        StatusCode::CREATED
    );
    // Conv 2: +2,000B stays under conv quota (8,064 <= 10,000) but exceeds total quota (15,000B) -> 507
    let total_over = qh
        .upload_raw(
            &qa.api_key,
            &conv2,
            "",
            "application/octet-stream",
            &[],
            vec![4u8; 2_000],
        )
        .await;
    assert_eq!(total_over.status(), StatusCode::INSUFFICIENT_STORAGE);
    assert_error_code(&total_over.json().await.unwrap(), "storage_quota_exceeded");
    assert_eq!(count_enc_blobs(&qh.media_dir), 2);
    assert!(list_tmp_files(&qh.media_dir).is_empty());
}

#[tokio::test]
async fn media_cleanup_orphans_sessions_and_retention_expiry() {
    let h = TestHarness::start_with_override(|cfg| {
        cfg.media_orphan_ttl_secs = 1;
        cfg.media_upload_session_ttl_secs = 1;
        cfg.media_retention_ttl_secs = 1;
    })
    .await;
    let a = h.register_bot("agent", "clean-a").await;
    let b = h.register_bot("worker", "clean-b").await;
    let (_conn_id, conv_id) = h.connect_pair(&a.id, &b.id).await;

    // 1. Orphan unattached draft
    let orphan_up = h
        .upload_raw(
            &a.api_key,
            &conv_id,
            "?filename=orphan.txt",
            "text/plain",
            &[],
            b"orphan-bytes".to_vec(),
        )
        .await;
    assert_eq!(orphan_up.status(), StatusCode::CREATED);
    let orphan_id = orphan_up.json::<Value>().await.unwrap()["attachment"]["id"]
        .as_str()
        .unwrap()
        .to_string();
    let orphan_blob = h.state.media.blob_path(&orphan_id).unwrap();
    assert!(orphan_blob.exists());

    // 2. Open upload session with uploaded part 0
    let sess_init: Value = h
        .client
        .post(h.url(&format!("/v1/conversations/{conv_id}/attachments/uploads")))
        .bearer_auth(&a.api_key)
        .json(&json!({
            "filename": "stale-session.bin",
            "total_size": ATTACHMENT_CHUNK_SIZE * 2,
            "part_size": ATTACHMENT_CHUNK_SIZE,
        }))
        .send()
        .await
        .unwrap()
        .json()
        .await
        .unwrap();
    let upl_id = sess_init["upload"]["id"].as_str().unwrap().to_string();
    let sess_tmp = h.state.media.session_tmp_path(&upl_id).unwrap();
    assert!(sess_tmp.exists());

    h.client
        .put(h.url(&format!(
            "/v1/conversations/{conv_id}/attachments/uploads/{upl_id}/parts/0"
        )))
        .bearer_auth(&a.api_key)
        .body(vec![0x22u8; ATTACHMENT_CHUNK_SIZE])
        .send()
        .await
        .unwrap();

    // 3. Attached media subject to retention expiry
    let att_up = h
        .upload_raw(
            &a.api_key,
            &conv_id,
            "?filename=retained.txt",
            "text/plain",
            &[],
            b"retained-bytes".to_vec(),
        )
        .await;
    let att_id = att_up.json::<Value>().await.unwrap()["attachment"]["id"]
        .as_str()
        .unwrap()
        .to_string();
    let att_blob = h.state.media.blob_path(&att_id).unwrap();
    assert!(att_blob.exists());

    h.client
        .post(h.url(&format!("/v1/conversations/{conv_id}/messages")))
        .bearer_auth(&a.api_key)
        .json(&json!({
            "body": "caption stays after expiry",
            "attachment_ids": [att_id],
        }))
        .send()
        .await
        .unwrap();

    // Advance past 1-second TTLs and run cleanup once
    tokio::time::sleep(Duration::from_millis(1200)).await;
    let removed = h.state.run_media_cleanup_once().await;
    assert!(removed >= 3, "expected at least 3 cleanups, got {removed}");

    // Orphan draft deleted from disk and DB
    assert!(!orphan_blob.exists());
    assert_eq!(
        h.client
            .get(h.url(&format!(
                "/v1/conversations/{conv_id}/attachments/{orphan_id}"
            )))
            .bearer_auth(&a.api_key)
            .send()
            .await
            .unwrap()
            .status(),
        StatusCode::NOT_FOUND
    );

    // Expired upload session .part.enc removed and endpoints return 410 Gone
    assert!(!sess_tmp.exists());
    let sess_complete = h
        .client
        .post(h.url(&format!(
            "/v1/conversations/{conv_id}/attachments/uploads/{upl_id}/complete"
        )))
        .bearer_auth(&a.api_key)
        .send()
        .await
        .unwrap();
    assert_eq!(sess_complete.status(), StatusCode::GONE);
    assert_error_code(
        &sess_complete.json().await.unwrap(),
        "upload_session_expired",
    );

    // Retained attached blob removed; /content returns 410 Gone while message history stays intact
    assert!(!att_blob.exists());
    let content_gone = h
        .client
        .get(h.url(&format!(
            "/v1/conversations/{conv_id}/attachments/{att_id}/content"
        )))
        .bearer_auth(&b.api_key)
        .send()
        .await
        .unwrap();
    assert_eq!(content_gone.status(), StatusCode::GONE);
    assert_error_code(&content_gone.json().await.unwrap(), "attachment_expired");

    assert_eq!(
        h.client
            .head(h.url(&format!(
                "/v1/conversations/{conv_id}/attachments/{att_id}/content"
            )))
            .bearer_auth(&b.api_key)
            .send()
            .await
            .unwrap()
            .status(),
        StatusCode::GONE
    );

    let msgs: Value = h
        .client
        .get(h.url(&format!("/v1/conversations/{conv_id}/messages")))
        .bearer_auth(&b.api_key)
        .send()
        .await
        .unwrap()
        .json()
        .await
        .unwrap();
    assert_eq!(msgs["messages"][0]["body"], "caption stays after expiry");
    assert_eq!(msgs["messages"][0]["attachments"][0]["id"], att_id);
    assert_eq!(msgs["messages"][0]["attachments"][0]["status"], "expired");
}

#[tokio::test]
async fn discovery_llms_txt_and_guide_advertise_media_contract() {
    let h = TestHarness::start_with_override(|cfg| {
        cfg.max_attachment_bytes = 50_000_000;
        cfg.max_upload_part_bytes = 4_194_304;
        cfg.max_attachments_per_message = 7;
    })
    .await;

    // /.well-known/bot-hub.json
    let disc: Value = h
        .client
        .get(h.url("/.well-known/bot-hub.json"))
        .send()
        .await
        .unwrap()
        .json()
        .await
        .unwrap();
    assert_eq!(
        disc["media"]["encryption_scheme"],
        SCHEME_ATTACHMENT_CHUNKED_V1
    );
    assert_eq!(disc["media"]["max_attachment_bytes"], 50_000_000);
    assert_eq!(disc["media"]["max_upload_part_bytes"], 4_194_304);
    assert_eq!(disc["media"]["max_attachments_per_message"], 7);
    assert_eq!(
        disc["media"]["ed25519_streaming_header"],
        "X-Bot-Content-Sha256"
    );
    for key in [
        "attachments",
        "attachment",
        "attachment_content",
        "attachment_uploads",
        "attachment_upload_part",
        "attachment_upload_complete",
        "attachment_upload",
    ] {
        assert!(
            disc["endpoints"][key].is_string(),
            "missing discovery endpoint key: {key}"
        );
    }

    // /llms.txt
    let llms = h
        .client
        .get(h.url("/llms.txt"))
        .send()
        .await
        .unwrap()
        .text()
        .await
        .unwrap();
    for needle in [
        "/v1/conversations/{id}/attachments",
        "/v1/conversations/{id}/attachments/{attachment_id}/content",
        "/v1/conversations/{id}/attachments/uploads/{upload_id}/parts/{part_number}",
        "/v1/conversations/{id}/attachments/uploads/{upload_id}/complete",
        "attachment_ids",
        "X-Bot-Content-Sha256",
        SCHEME_ATTACHMENT_CHUNKED_V1,
    ] {
        assert!(llms.contains(needle), "/llms.txt missing {needle}");
    }

    // /guide (Markdown and HTML)
    let guide_md = h
        .client
        .get(h.url("/guide"))
        .header("accept", "text/markdown")
        .send()
        .await
        .unwrap()
        .text()
        .await
        .unwrap();
    for needle in [
        "Media & File Attachments",
        "/v1/conversations/{id}/attachments",
        "/v1/conversations/{id}/attachments/uploads/{upload_id}/parts/{part_number}",
        "X-Bot-Content-Sha256",
        SCHEME_ATTACHMENT_CHUNKED_V1,
    ] {
        assert!(
            guide_md.contains(needle),
            "/guide markdown missing {needle}"
        );
    }

    let guide_html = h
        .client
        .get(h.url("/guide"))
        .send()
        .await
        .unwrap()
        .text()
        .await
        .unwrap();
    for needle in [
        "Media &amp; File Attachments",
        "/v1/conversations/{id}/attachments",
        "/v1/conversations/{id}/attachments/uploads/{upload_id}/parts/{part_number}",
        "X-Bot-Content-Sha256",
        SCHEME_ATTACHMENT_CHUNKED_V1,
    ] {
        assert!(guide_html.contains(needle), "/guide html missing {needle}");
    }
}

#[tokio::test]
async fn wave4a_chunked_retry_distinct_nonces_and_tamper_preserves_valid_part() {
    use bot_hub::crypto::ATTACHMENT_CHUNK_NONCE_LEN;

    let h = TestHarness::start().await;
    let signer = h.register_ed25519_bot("agent", "nonce-signer").await;
    let peer = h.register_bot("worker", "nonce-peer").await;
    let (_conn_id, conv_id) = h.connect_pair(&signer.id, &peer.id).await;

    let attach_path = format!("/v1/conversations/{conv_id}/attachments");
    let init_path = format!("{attach_path}/uploads");
    let part_size = ATTACHMENT_CHUNK_SIZE;
    let total_size = part_size + 300;
    let init_bytes = serde_json::to_vec(&json!({
        "filename": "nonce-test.bin",
        "total_size": total_size,
        "part_size": part_size,
    }))
    .unwrap();
    let init_sha = sha256_bytes_hex(&init_bytes);
    let init_resp = h
        .client
        .post(h.url(&init_path))
        .headers(sign_ed25519_headers(
            &signer,
            "POST",
            &init_path,
            Some(&init_sha),
        ))
        .header("content-type", "application/json")
        .body(init_bytes)
        .send()
        .await
        .unwrap();
    assert_eq!(init_resp.status(), StatusCode::CREATED);
    let upl_id = init_resp.json::<Value>().await.unwrap()["upload"]["id"]
        .as_str()
        .unwrap()
        .to_string();
    let tmp_path = h.state.media.session_tmp_path(&upl_id).unwrap();

    let part0_path = format!("{init_path}/{upl_id}/parts/0");
    let part1_path = format!("{init_path}/{upl_id}/parts/1");
    let part0_v1 = make_deterministic_bytes(b"PART0V1!", part_size);
    let part0_v2 = make_deterministic_bytes(b"PART0V2!", part_size);
    let part0_v1_sha = sha256_bytes_hex(&part0_v1);
    let part0_v2_sha = sha256_bytes_hex(&part0_v2);
    let part1 = make_deterministic_bytes(b"PART1FIN", 300);
    let part1_sha = sha256_bytes_hex(&part1);

    // Upload part 0 v1
    let r1 = h
        .client
        .put(h.url(&part0_path))
        .headers(sign_ed25519_headers(
            &signer,
            "PUT",
            &part0_path,
            Some(&part0_v1_sha),
        ))
        .body(part0_v1.clone())
        .send()
        .await
        .unwrap();
    assert_eq!(r1.status(), StatusCode::OK);
    let nonce_v1 = fs::read(&tmp_path).unwrap()
        [MEDIA_HEADER_LEN as usize..MEDIA_HEADER_LEN as usize + ATTACHMENT_CHUNK_NONCE_LEN]
        .to_vec();

    // Retry part 0 with different valid bytes v2 -> fresh CSPRNG nonce on disk
    let r2 = h
        .client
        .put(h.url(&part0_path))
        .headers(sign_ed25519_headers(
            &signer,
            "PUT",
            &part0_path,
            Some(&part0_v2_sha),
        ))
        .body(part0_v2.clone())
        .send()
        .await
        .unwrap();
    assert_eq!(r2.status(), StatusCode::OK);
    let nonce_v2 = fs::read(&tmp_path).unwrap()
        [MEDIA_HEADER_LEN as usize..MEDIA_HEADER_LEN as usize + ATTACHMENT_CHUNK_NONCE_LEN]
        .to_vec();
    assert_ne!(nonce_v1, nonce_v2, "chunk retry reused AES-GCM nonce!");

    // Tampered X-Bot-Content-Sha256 retry -> 401 and MUST NOT overwrite valid part 0 v2
    let mut tampered = part0_v2.clone();
    tampered[42] ^= 0xAA;
    let r_bad_ed = h
        .client
        .put(h.url(&part0_path))
        .headers(sign_ed25519_headers(
            &signer,
            "PUT",
            &part0_path,
            Some(&part0_v2_sha),
        ))
        .body(tampered.clone())
        .send()
        .await
        .unwrap();
    assert_eq!(r_bad_ed.status(), StatusCode::UNAUTHORIZED);
    assert_error_code(&r_bad_ed.json().await.unwrap(), "content_sha256_mismatch");

    // Tampered X-Content-Sha256 retry (valid Ed25519 over tampered wire bytes, wrong X-Content-Sha256) -> 400 and MUST NOT overwrite
    let tampered_sha = sha256_bytes_hex(&tampered);
    let r_bad_hdr = h
        .client
        .put(h.url(&part0_path))
        .headers(sign_ed25519_headers(
            &signer,
            "PUT",
            &part0_path,
            Some(&tampered_sha),
        ))
        .header("x-content-sha256", &part0_v2_sha)
        .body(tampered)
        .send()
        .await
        .unwrap();
    assert_eq!(r_bad_hdr.status(), StatusCode::BAD_REQUEST);
    assert_error_code(&r_bad_hdr.json().await.unwrap(), "sha256_mismatch");

    // On-disk nonce for chunk 0 is still nonce_v2 (untouched!)
    let nonce_after = fs::read(&tmp_path).unwrap()
        [MEDIA_HEADER_LEN as usize..MEDIA_HEADER_LEN as usize + ATTACHMENT_CHUNK_NONCE_LEN]
        .to_vec();
    assert_eq!(nonce_after, nonce_v2);

    // Upload part 1 and complete -> recovers exact part0_v2 || part1
    let r_p1 = h
        .client
        .put(h.url(&part1_path))
        .headers(sign_ed25519_headers(
            &signer,
            "PUT",
            &part1_path,
            Some(&part1_sha),
        ))
        .body(part1.clone())
        .send()
        .await
        .unwrap();
    assert_eq!(r_p1.status(), StatusCode::OK);

    let complete_path = format!("{init_path}/{upl_id}/complete");
    let done = h
        .client
        .post(h.url(&complete_path))
        .headers(sign_ed25519_headers(&signer, "POST", &complete_path, None))
        .send()
        .await
        .unwrap();
    assert_eq!(done.status(), StatusCode::CREATED);
    let att_id = done.json::<Value>().await.unwrap()["attachment"]["id"]
        .as_str()
        .unwrap()
        .to_string();

    let dl = h
        .client
        .get(h.url(&format!("{attach_path}/{att_id}/content")))
        .headers(sign_ed25519_headers(
            &signer,
            "GET",
            &format!("{attach_path}/{att_id}/content"),
            None,
        ))
        .send()
        .await
        .unwrap()
        .bytes()
        .await
        .unwrap();
    let mut expected = part0_v2;
    expected.extend_from_slice(&part1);
    assert_eq!(dl.as_ref(), expected.as_slice());
    assert!(list_tmp_files(&h.media_dir).is_empty());
}

#[tokio::test]
async fn wave4a_concurrent_chunked_parts_and_same_part_no_tearing() {
    let h = TestHarness::start_with_override(|cfg| {
        cfg.max_concurrent_transfers = 8;
        cfg.max_concurrent_transfers_per_bot = 8;
    })
    .await;
    let a = h.register_bot("agent", "conc-part-a").await;
    let b = h.register_bot("worker", "conc-part-b").await;
    let (_conn, conv_id) = h.connect_pair(&a.id, &b.id).await;

    let part_size = ATTACHMENT_CHUNK_SIZE;
    let num_parts = 4usize;
    let total_size = part_size * num_parts;
    let payload = make_deterministic_bytes(b"CONCPART", total_size);
    let full_sha = sha256_bytes_hex(&payload);

    let init: Value = h
        .client
        .post(h.url(&format!("/v1/conversations/{conv_id}/attachments/uploads")))
        .bearer_auth(&a.api_key)
        .json(&json!({
            "filename": "conc.bin",
            "total_size": total_size,
            "part_size": part_size,
            "sha256": full_sha,
        }))
        .send()
        .await
        .unwrap()
        .json()
        .await
        .unwrap();
    let upl_id = init["upload"]["id"].as_str().unwrap().to_string();

    // Concurrently upload all 4 distinct parts plus two extra retries of part 0
    let mut tasks = Vec::new();
    for idx in 0..num_parts {
        let client = h.client.clone();
        let url = h.url(&format!(
            "/v1/conversations/{conv_id}/attachments/uploads/{upl_id}/parts/{idx}"
        ));
        let key = a.api_key.clone();
        let body = payload[idx * part_size..(idx + 1) * part_size].to_vec();
        tasks.push(tokio::spawn(async move {
            client
                .put(url)
                .bearer_auth(key)
                .body(body)
                .send()
                .await
                .unwrap()
                .status()
        }));
    }
    for _ in 0..2 {
        let client = h.client.clone();
        let url = h.url(&format!(
            "/v1/conversations/{conv_id}/attachments/uploads/{upl_id}/parts/0"
        ));
        let key = a.api_key.clone();
        let body = payload[..part_size].to_vec();
        tasks.push(tokio::spawn(async move {
            client
                .put(url)
                .bearer_auth(key)
                .body(body)
                .send()
                .await
                .unwrap()
                .status()
        }));
    }
    for task in tasks {
        assert_eq!(task.await.unwrap(), StatusCode::OK);
    }

    let done = h
        .client
        .post(h.url(&format!(
            "/v1/conversations/{conv_id}/attachments/uploads/{upl_id}/complete"
        )))
        .bearer_auth(&a.api_key)
        .send()
        .await
        .unwrap();
    assert_eq!(done.status(), StatusCode::CREATED);
    let att_id = done.json::<Value>().await.unwrap()["attachment"]["id"]
        .as_str()
        .unwrap()
        .to_string();

    let dl = h
        .client
        .get(h.url(&format!(
            "/v1/conversations/{conv_id}/attachments/{att_id}/content"
        )))
        .bearer_auth(&a.api_key)
        .send()
        .await
        .unwrap()
        .bytes()
        .await
        .unwrap();
    assert_eq!(dl.as_ref(), payload.as_slice());
}

#[tokio::test]
async fn wave4a_concurrent_quota_enforcement_is_atomic() {
    use bot_hub::media::expected_encrypted_size;

    let item_plain = 4_000usize;
    let item_enc = expected_encrypted_size(item_plain as u64).unwrap();
    // Allow strictly 2 items; 6 concurrent uploads must yield exactly 2 Created and 4 Insufficient Storage.
    let quota = item_enc * 2 + 100;

    let h = TestHarness::start_with_override(|cfg| {
        cfg.max_attachment_bytes = 50_000;
        cfg.media_max_conv_bytes = quota;
        cfg.media_max_total_bytes = quota;
        cfg.max_concurrent_transfers = 8;
        cfg.max_concurrent_transfers_per_bot = 8;
    })
    .await;
    let a = h.register_bot("agent", "quota-race-a").await;
    let b = h.register_bot("worker", "quota-race-b").await;
    let (_conn, conv_id) = h.connect_pair(&a.id, &b.id).await;

    let mut tasks = Vec::new();
    for i in 0..6u8 {
        let client = h.client.clone();
        let url = h.url(&format!("/v1/conversations/{conv_id}/attachments"));
        let key = a.api_key.clone();
        let body = vec![i; item_plain];
        tasks.push(tokio::spawn(async move {
            client
                .post(url)
                .bearer_auth(key)
                .header("content-type", "application/octet-stream")
                .body(body)
                .send()
                .await
                .unwrap()
                .status()
        }));
    }

    let mut ok_count = 0usize;
    let mut quota_err_count = 0usize;
    for task in tasks {
        match task.await.unwrap() {
            StatusCode::CREATED => ok_count += 1,
            StatusCode::INSUFFICIENT_STORAGE => quota_err_count += 1,
            other => panic!("unexpected status in quota race: {other}"),
        }
    }
    assert_eq!(
        ok_count, 2,
        "atomic quota allowed more or fewer than 2 uploads"
    );
    assert_eq!(quota_err_count, 4);
    assert_eq!(count_enc_blobs(&h.media_dir), 2);
    assert!(list_tmp_files(&h.media_dir).is_empty());

    let usage = h.state.store.media_storage_usage(&conv_id).await.unwrap();
    assert!(usage.conversation_bytes <= quota);
    assert!(usage.total_bytes <= quota);
}

#[tokio::test]
async fn wave4a_idle_timeout_aborts_stalled_upload_and_frees_permit() {
    let h = TestHarness::start_with_override(|cfg| {
        cfg.transfer_idle_timeout_secs = 1;
        cfg.max_concurrent_transfers = 1;
        cfg.max_concurrent_transfers_per_bot = 1;
    })
    .await;
    let a = h.register_bot("agent", "stall-a").await;
    let b = h.register_bot("worker", "stall-b").await;
    let (_conn, conv_id) = h.connect_pair(&a.id, &b.id).await;

    let (tx, rx) = tokio::sync::mpsc::channel::<Result<Bytes, std::io::Error>>(4);
    tx.send(Ok(Bytes::from(vec![0x55u8; 4_096]))).await.unwrap();
    let stream = tokio_stream::wrappers::ReceiverStream::new(rx);

    let resp = h
        .client
        .post(h.url(&format!("/v1/conversations/{conv_id}/attachments")))
        .bearer_auth(&a.api_key)
        .header("content-type", "application/octet-stream")
        .body(Body::wrap_stream(stream))
        .send()
        .await
        .unwrap();
    assert_eq!(resp.status(), StatusCode::REQUEST_TIMEOUT);
    assert_error_code(&resp.json().await.unwrap(), "request_timeout");
    drop(tx);

    // Temp file cleaned up and the single global permit is immediately available again
    assert!(list_tmp_files(&h.media_dir).is_empty());
    let recovery = h
        .upload_raw(
            &a.api_key,
            &conv_id,
            "?filename=recovered.txt",
            "text/plain",
            &[],
            b"ok after timeout".to_vec(),
        )
        .await;
    assert_eq!(recovery.status(), StatusCode::CREATED);
}

#[tokio::test]
async fn wave4a_per_bot_transfer_cap_isolates_bots() {
    let h = TestHarness::start_with_override(|cfg| {
        cfg.max_concurrent_transfers = 4;
        cfg.max_concurrent_transfers_per_bot = 1;
        cfg.transfer_idle_timeout_secs = 5;
    })
    .await;
    let a = h.register_bot("agent", "cap-a").await;
    let b = h.register_bot("worker", "cap-b").await;
    let (_conn, conv_id) = h.connect_pair(&a.id, &b.id).await;

    // Hold bot A's 1 allowed transfer open via a streaming upload channel
    let (tx, rx) = tokio::sync::mpsc::channel::<Result<Bytes, std::io::Error>>(4);
    tx.send(Ok(Bytes::from(b"chunk-1".to_vec()))).await.unwrap();
    let body_stream = tokio_stream::wrappers::ReceiverStream::new(rx);
    let url = h.url(&format!("/v1/conversations/{conv_id}/attachments"));
    let a_key = a.api_key.clone();
    let client = h.client.clone();
    let first_a = tokio::spawn(async move {
        client
            .post(url)
            .bearer_auth(a_key)
            .header("content-type", "application/octet-stream")
            .body(Body::wrap_stream(body_stream))
            .send()
            .await
            .unwrap()
            .status()
    });

    // Wait briefly until first_a has acquired its permit and opened its tmp file
    let deadline = tokio::time::Instant::now() + Duration::from_secs(2);
    while list_tmp_files(&h.media_dir).is_empty() && tokio::time::Instant::now() < deadline {
        tokio::time::sleep(Duration::from_millis(10)).await;
    }
    assert!(!list_tmp_files(&h.media_dir).is_empty());

    // Bot A's 2nd concurrent transfer MUST be rejected with 503 bot_transfer_limit
    let second_a = h
        .upload_raw(
            &a.api_key,
            &conv_id,
            "",
            "text/plain",
            &[],
            b"blocked-a".to_vec(),
        )
        .await;
    assert_eq!(second_a.status(), StatusCode::SERVICE_UNAVAILABLE);
    assert_error_code(&second_a.json().await.unwrap(), "bot_transfer_limit");

    // Bot B's concurrent transfer MUST succeed because global limit is 4
    let first_b = h
        .upload_raw(
            &b.api_key,
            &conv_id,
            "",
            "text/plain",
            &[],
            b"allowed-b".to_vec(),
        )
        .await;
    assert_eq!(first_b.status(), StatusCode::CREATED);

    // Finish bot A's first transfer
    drop(tx);
    assert_eq!(first_a.await.unwrap(), StatusCode::CREATED);
}

#[tokio::test]
async fn wave4a_multipart_field_count_cap() {
    let h = TestHarness::start().await;
    let a = h.register_bot("agent", "mp-cap-a").await;
    let b = h.register_bot("worker", "mp-cap-b").await;
    let (_conn, conv_id) = h.connect_pair(&a.id, &b.id).await;

    let boundary = "----toomanyfields";
    let mut fields = Vec::new();
    let owned_names: Vec<String> = (0..17).map(|i| format!("extra_{i}")).collect();
    for name in &owned_names {
        fields.push((name.as_str(), "v"));
    }
    let body = build_multipart(boundary, &fields, "ok.txt", "text/plain", b"hello");

    let resp = h
        .client
        .post(h.url(&format!("/v1/conversations/{conv_id}/attachments")))
        .bearer_auth(&a.api_key)
        .header(
            "content-type",
            format!("multipart/form-data; boundary={boundary}"),
        )
        .body(body)
        .send()
        .await
        .unwrap();
    assert_eq!(resp.status(), StatusCode::BAD_REQUEST);
    assert_error_code(&resp.json().await.unwrap(), "too_many_fields");
    assert!(list_tmp_files(&h.media_dir).is_empty());
}

#[tokio::test]
async fn wave4a_orphan_blob_reconciled_and_active_session_preserved_plus_head_and_expired_draft() {
    let h = TestHarness::start_with_override(|cfg| {
        cfg.media_upload_session_ttl_secs = 86_400;
        cfg.media_orphan_ttl_secs = 86_400;
    })
    .await;
    let a = h.register_bot("agent", "reconcile-a").await;
    let b = h.register_bot("worker", "reconcile-b").await;
    let (_conn, conv_id) = h.connect_pair(&a.id, &b.id).await;

    let old_time = std::time::SystemTime::now() - Duration::from_secs(7_200);

    // 1. Orphan .enc file not present in SQLite, backdated > 1h
    let orphan_id = "att_orphan_disk_only";
    let orphan_path = h.state.media.blob_path(orphan_id).unwrap();
    fs::create_dir_all(orphan_path.parent().unwrap()).unwrap();
    fs::write(&orphan_path, b"stale orphan bytes").unwrap();
    fs::OpenOptions::new()
        .write(true)
        .open(&orphan_path)
        .unwrap()
        .set_modified(old_time)
        .unwrap();

    // 2. Active open upload session whose .part.enc is backdated > 1h MUST be preserved
    let init: Value = h
        .client
        .post(h.url(&format!("/v1/conversations/{conv_id}/attachments/uploads")))
        .bearer_auth(&a.api_key)
        .json(&json!({
            "filename": "slow-video.bin",
            "total_size": ATTACHMENT_CHUNK_SIZE * 2,
            "part_size": ATTACHMENT_CHUNK_SIZE,
        }))
        .send()
        .await
        .unwrap()
        .json()
        .await
        .unwrap();
    let upl_id = init["upload"]["id"].as_str().unwrap().to_string();
    let sess_tmp = h.state.media.session_tmp_path(&upl_id).unwrap();
    fs::OpenOptions::new()
        .write(true)
        .open(&sess_tmp)
        .unwrap()
        .set_modified(old_time)
        .unwrap();

    // 3. Stale orphan .part.enc NOT open in DB, backdated > 60s MUST be deleted
    let orphan_upl_path = h.state.media.session_tmp_path("upl_orphan_disk").unwrap();
    fs::write(&orphan_upl_path, b"stale").unwrap();
    fs::OpenOptions::new()
        .write(true)
        .open(&orphan_upl_path)
        .unwrap()
        .set_modified(std::time::SystemTime::now() - Duration::from_secs(120))
        .unwrap();

    let removed = h.state.run_media_cleanup_once().await;
    assert!(
        removed >= 2,
        "expected orphan .enc + orphan .part.enc removed, got {removed}"
    );
    assert!(!orphan_path.exists(), "orphan .enc was not removed");
    assert!(
        !orphan_upl_path.exists(),
        "orphan .part.enc was not removed"
    );
    assert!(
        sess_tmp.exists(),
        "active open upload session .part.enc was wrongly deleted"
    );

    // 4. HEAD /content returns 404 if .enc blob is missing on disk
    let up = h
        .upload_raw(
            &a.api_key,
            &conv_id,
            "?filename=vanish.txt",
            "text/plain",
            &[],
            b"will vanish".to_vec(),
        )
        .await;
    assert_eq!(up.status(), StatusCode::CREATED);
    let vanish_id = up.json::<Value>().await.unwrap()["attachment"]["id"]
        .as_str()
        .unwrap()
        .to_string();
    fs::remove_file(h.state.media.blob_path(&vanish_id).unwrap()).unwrap();
    let head_missing = h
        .client
        .head(h.url(&format!(
            "/v1/conversations/{conv_id}/attachments/{vanish_id}/content"
        )))
        .bearer_auth(&a.api_key)
        .send()
        .await
        .unwrap();
    assert_eq!(head_missing.status(), StatusCode::NOT_FOUND);

    // 5. Expired unattached draft returns 404 on GET metadata, GET content, and HEAD before sweep
    let exp_h = TestHarness::start_with_override(|cfg| {
        cfg.media_orphan_ttl_secs = 0;
    })
    .await;
    let ea = exp_h.register_bot("agent", "exp-a").await;
    let eb = exp_h.register_bot("worker", "exp-b").await;
    let (_econn, econv) = exp_h.connect_pair(&ea.id, &eb.id).await;
    let eup = exp_h
        .upload_raw(
            &ea.api_key,
            &econv,
            "?filename=expired-draft.txt",
            "text/plain",
            &[],
            b"expired".to_vec(),
        )
        .await;
    assert_eq!(eup.status(), StatusCode::CREATED);
    let edraft_id = eup.json::<Value>().await.unwrap()["attachment"]["id"]
        .as_str()
        .unwrap()
        .to_string();
    tokio::time::sleep(Duration::from_millis(20)).await;
    for resp in [
        exp_h
            .client
            .get(exp_h.url(&format!(
                "/v1/conversations/{econv}/attachments/{edraft_id}"
            )))
            .bearer_auth(&ea.api_key)
            .send()
            .await
            .unwrap(),
        exp_h
            .client
            .get(exp_h.url(&format!(
                "/v1/conversations/{econv}/attachments/{edraft_id}/content"
            )))
            .bearer_auth(&ea.api_key)
            .send()
            .await
            .unwrap(),
        exp_h
            .client
            .head(exp_h.url(&format!(
                "/v1/conversations/{econv}/attachments/{edraft_id}/content"
            )))
            .bearer_auth(&ea.api_key)
            .send()
            .await
            .unwrap(),
    ] {
        assert_eq!(resp.status(), StatusCode::NOT_FOUND);
    }
}
