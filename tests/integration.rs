use std::{collections::HashMap, fs, net::SocketAddr, path::PathBuf, time::Duration};

use bot_hub::{
    build_app,
    config::Config,
    crypto::{generate_kek_base64, generate_token, KeyMaster},
};
use reqwest::{Client, StatusCode};
use serde_json::{json, Value};
use tempfile::TempDir;
use tokio::net::TcpListener;
use tokio_stream::StreamExt;

struct TestHarness {
    _dir: TempDir,
    db_path: PathBuf,
    base_url: String,
    admin_token: String,
    client: Client,
}

struct RegisteredBot {
    id: String,
    api_key: String,
    key_id: String,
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
        let (router, _state) = build_app(cfg).unwrap();
        let listener = TcpListener::bind("127.0.0.1:0").await.unwrap();
        let addr = listener.local_addr().unwrap();
        tokio::spawn(async move {
            axum::serve(
                listener,
                router.into_make_service_with_connect_info::<SocketAddr>(),
            )
            .await
            .unwrap();
        });
        let client = Client::builder()
            .timeout(Duration::from_secs(10))
            .build()
            .unwrap();
        Self {
            _dir: dir,
            db_path,
            base_url: format!("http://{addr}"),
            admin_token,
            client,
        }
    }

    fn url(&self, path: &str) -> String {
        format!("{}{path}", self.base_url)
    }

    async fn create_invite(&self, body: Value) -> (String, String) {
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
        (
            v["invite_id"].as_str().unwrap().to_string(),
            v["invite_token"].as_str().unwrap().to_string(),
        )
    }

    async fn register_bot(&self, bot_type: &str, name: &str) -> RegisteredBot {
        let (_inv_id, inv_token) = self.create_invite(json!({})).await;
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
            key_id: v["key_id"].as_str().unwrap().to_string(),
        }
    }

    async fn connect_direct(&self, a: &RegisteredBot, b: &RegisteredBot) -> (String, String) {
        let resp = self
            .client
            .post(self.url("/v1/connections"))
            .bearer_auth(&a.api_key)
            .json(&json!({ "target_bot_id": b.id, "purpose": "test chat" }))
            .send()
            .await
            .unwrap();
        assert_eq!(resp.status(), StatusCode::CREATED);
        let conn: Value = resp.json().await.unwrap();
        let conn_id = conn["connection"]["id"].as_str().unwrap().to_string();

        let resp = self
            .client
            .post(self.url(&format!("/v1/connections/{conn_id}/approve")))
            .bearer_auth(&b.api_key)
            .send()
            .await
            .unwrap();
        assert_eq!(resp.status(), StatusCode::OK);
        let approved: Value = resp.json().await.unwrap();
        assert_eq!(approved["became_active"], json!(true));
        let conv_id = approved["connection"]["conversation_id"]
            .as_str()
            .unwrap()
            .to_string();
        (conn_id, conv_id)
    }
}

#[tokio::test]
async fn test_1_invite_validation_reuse_expiry_revoke_binding() {
    let h = TestHarness::start().await;

    // Without invite_token -> rejected
    let r = h
        .client
        .post(h.url("/v1/bots/register"))
        .json(&json!({ "bot_type": "agent", "name": "no-invite" }))
        .send()
        .await
        .unwrap();
    assert_eq!(r.status(), StatusCode::BAD_REQUEST);

    // Invalid invite -> rejected
    let r = h
        .client
        .post(h.url("/v1/bots/register"))
        .json(&json!({ "invite_token": "bhi_invalid", "bot_type": "agent", "name": "bad" }))
        .send()
        .await
        .unwrap();
    assert_eq!(r.status(), StatusCode::UNAUTHORIZED);

    // Bound invite mismatch -> rejected, then matching -> accepted, reuse -> rejected
    let (_id, tok) = h
        .create_invite(json!({ "bot_type": "agent", "name": "bound-bot" }))
        .await;
    let r = h
        .client
        .post(h.url("/v1/bots/register"))
        .json(&json!({ "invite_token": tok, "bot_type": "worker", "name": "bound-bot" }))
        .send()
        .await
        .unwrap();
    assert_eq!(r.status(), StatusCode::FORBIDDEN);

    let r = h
        .client
        .post(h.url("/v1/bots/register"))
        .json(&json!({ "invite_token": tok, "bot_type": "agent", "name": "bound-bot" }))
        .send()
        .await
        .unwrap();
    assert_eq!(r.status(), StatusCode::CREATED);

    // Reuse -> rejected
    let r = h
        .client
        .post(h.url("/v1/bots/register"))
        .json(&json!({ "invite_token": tok, "bot_type": "agent", "name": "bound-bot" }))
        .send()
        .await
        .unwrap();
    assert_eq!(r.status(), StatusCode::CONFLICT);

    // Revoked invite -> rejected
    let (rev_id, rev_tok) = h.create_invite(json!({})).await;
    let r = h
        .client
        .post(h.url(&format!("/v1/admin/invites/{rev_id}/revoke")))
        .bearer_auth(&h.admin_token)
        .send()
        .await
        .unwrap();
    assert_eq!(r.status(), StatusCode::OK);
    let r = h
        .client
        .post(h.url("/v1/bots/register"))
        .json(&json!({ "invite_token": rev_tok, "bot_type": "agent", "name": "after-revoke" }))
        .send()
        .await
        .unwrap();
    assert_eq!(r.status(), StatusCode::UNAUTHORIZED);

    // Expired invite -> rejected
    let (_exp_id, exp_tok) = h.create_invite(json!({ "expires_in_secs": 1 })).await;
    tokio::time::sleep(Duration::from_millis(1150)).await;
    let r = h
        .client
        .post(h.url("/v1/bots/register"))
        .json(&json!({ "invite_token": exp_tok, "bot_type": "agent", "name": "late" }))
        .send()
        .await
        .unwrap();
    assert_eq!(r.status(), StatusCode::UNAUTHORIZED);
    let body: Value = r.json().await.unwrap();
    assert_eq!(body["error"]["code"], "expired_invite");
}

#[tokio::test]
async fn test_2_invalid_revoked_key_and_disabled_bot() {
    let h = TestHarness::start().await;
    let bot = h.register_bot("claude", "worker-1").await;

    // Wrong key
    let r = h
        .client
        .get(h.url("/v1/bots/me"))
        .bearer_auth("bhk_wrong")
        .send()
        .await
        .unwrap();
    assert_eq!(r.status(), StatusCode::UNAUTHORIZED);

    // Rotate key (revokes old key)
    let r = h
        .client
        .post(h.url("/v1/bots/me/keys/rotate"))
        .bearer_auth(&bot.api_key)
        .json(&json!({}))
        .send()
        .await
        .unwrap();
    assert_eq!(r.status(), StatusCode::CREATED);
    let rotated: Value = r.json().await.unwrap();
    let new_key = rotated["api_key"].as_str().unwrap().to_string();
    assert_eq!(rotated["revoked_previous_key_id"], json!(bot.key_id));

    // Old key fails
    let r = h
        .client
        .get(h.url("/v1/bots/me"))
        .bearer_auth(&bot.api_key)
        .send()
        .await
        .unwrap();
    assert_eq!(r.status(), StatusCode::UNAUTHORIZED);
    assert_eq!(
        r.json::<Value>().await.unwrap()["error"]["code"],
        "revoked_api_key"
    );

    // New key works
    let r = h
        .client
        .get(h.url("/v1/bots/me"))
        .bearer_auth(&new_key)
        .send()
        .await
        .unwrap();
    assert_eq!(r.status(), StatusCode::OK);

    // Explicit revoke on a second key with narrow scope
    let r = h
        .client
        .post(h.url("/v1/bots/me/keys/rotate"))
        .bearer_auth(&new_key)
        .json(&json!({ "scopes": ["bots:read"], "revoke_current": false }))
        .send()
        .await
        .unwrap();
    assert_eq!(r.status(), StatusCode::CREATED);
    let narrow: Value = r.json().await.unwrap();
    let narrow_key = narrow["api_key"].as_str().unwrap().to_string();
    let narrow_id = narrow["key_id"].as_str().unwrap().to_string();

    // Narrow key can read bots, cannot read messages
    assert_eq!(
        h.client
            .get(h.url("/v1/bots"))
            .bearer_auth(&narrow_key)
            .send()
            .await
            .unwrap()
            .status(),
        StatusCode::OK
    );
    assert_eq!(
        h.client
            .get(h.url("/v1/conversations"))
            .bearer_auth(&narrow_key)
            .send()
            .await
            .unwrap()
            .status(),
        StatusCode::FORBIDDEN
    );

    // Revoke narrow key
    assert_eq!(
        h.client
            .post(h.url(&format!("/v1/bots/me/keys/{narrow_id}/revoke")))
            .bearer_auth(&new_key)
            .send()
            .await
            .unwrap()
            .status(),
        StatusCode::OK
    );
    assert_eq!(
        h.client
            .get(h.url("/v1/bots"))
            .bearer_auth(&narrow_key)
            .send()
            .await
            .unwrap()
            .status(),
        StatusCode::UNAUTHORIZED
    );

    // Disable bot via admin -> new_key rejected with 403
    let r = h
        .client
        .post(h.url(&format!("/v1/admin/bots/{}/disable", bot.id)))
        .bearer_auth(&h.admin_token)
        .send()
        .await
        .unwrap();
    assert_eq!(r.status(), StatusCode::OK);
    let r = h
        .client
        .get(h.url("/v1/bots/me"))
        .bearer_auth(&new_key)
        .send()
        .await
        .unwrap();
    assert_eq!(r.status(), StatusCode::FORBIDDEN);
    assert_eq!(
        r.json::<Value>().await.unwrap()["error"]["code"],
        "bot_disabled"
    );
}

#[tokio::test]
async fn test_3_no_send_before_approval_or_after_rejection() {
    let h = TestHarness::start().await;
    let a = h.register_bot("agent", "bot-a").await;
    let b = h.register_bot("worker", "bot-b").await;

    let r = h
        .client
        .post(h.url("/v1/connections"))
        .bearer_auth(&a.api_key)
        .json(&json!({ "target_bot_id": b.id }))
        .send()
        .await
        .unwrap();
    assert_eq!(r.status(), StatusCode::CREATED);
    let conn: Value = r.json().await.unwrap();
    let conn_id = conn["connection"]["id"].as_str().unwrap().to_string();
    assert_eq!(conn["connection"]["status"], "pending");
    assert!(conn["connection"]["conversation_id"].is_null());

    // Neither bot has a conversation yet
    let convs_a: Value = h
        .client
        .get(h.url("/v1/conversations"))
        .bearer_auth(&a.api_key)
        .send()
        .await
        .unwrap()
        .json()
        .await
        .unwrap();
    assert_eq!(convs_a["conversations"].as_array().unwrap().len(), 0);

    // Sending to bogus / connection id fails
    let r = h
        .client
        .post(h.url(&format!("/v1/conversations/{conn_id}/messages")))
        .bearer_auth(&a.api_key)
        .json(&json!({ "body": "too early" }))
        .send()
        .await
        .unwrap();
    assert_eq!(r.status(), StatusCode::NOT_FOUND);

    // B sees incoming pending connection
    let pending_b: Value = h
        .client
        .get(h.url("/v1/connections?status=pending"))
        .bearer_auth(&b.api_key)
        .send()
        .await
        .unwrap()
        .json()
        .await
        .unwrap();
    assert_eq!(pending_b["incoming"].as_array().unwrap().len(), 1);
    assert_eq!(pending_b["incoming"][0]["needs_my_approval"], true);

    // A sees outgoing pending connection
    let pending_a: Value = h
        .client
        .get(h.url("/v1/connections?status=pending"))
        .bearer_auth(&a.api_key)
        .send()
        .await
        .unwrap()
        .json()
        .await
        .unwrap();
    assert_eq!(pending_a["outgoing"].as_array().unwrap().len(), 1);
    assert_eq!(pending_a["outgoing"][0]["needs_my_approval"], false);

    // B rejects
    let r = h
        .client
        .post(h.url(&format!("/v1/connections/{conn_id}/reject")))
        .bearer_auth(&b.api_key)
        .send()
        .await
        .unwrap();
    assert_eq!(r.status(), StatusCode::OK);
    let rej: Value = r.json().await.unwrap();
    assert_eq!(rej["connection"]["status"], "rejected");
    assert!(rej["connection"]["conversation_id"].is_null());

    // Approving after reject fails
    let r = h
        .client
        .post(h.url(&format!("/v1/connections/{conn_id}/approve")))
        .bearer_auth(&b.api_key)
        .send()
        .await
        .unwrap();
    assert_eq!(r.status(), StatusCode::CONFLICT);
}

#[tokio::test]
async fn test_4_third_party_requires_both_approvals() {
    let h = TestHarness::start().await;
    let a = h.register_bot("agent", "alice").await;
    let b = h.register_bot("worker", "bob").await;
    let c = h.register_bot("codex", "broker").await;

    // 3rd-party bot C requests A-B connection
    let r = h
        .client
        .post(h.url("/v1/connections"))
        .bearer_auth(&c.api_key)
        .json(&json!({ "bot_a_id": a.id, "bot_b_id": b.id, "purpose": "handoff" }))
        .send()
        .await
        .unwrap();
    assert_eq!(r.status(), StatusCode::CREATED);
    let conn: Value = r.json().await.unwrap();
    let conn_id = conn["connection"]["id"].as_str().unwrap().to_string();
    assert!(conn["connection"]["approved_a_at"].is_null());
    assert!(conn["connection"]["approved_b_at"].is_null());

    // Broker C cannot approve
    let r = h
        .client
        .post(h.url(&format!("/v1/connections/{conn_id}/approve")))
        .bearer_auth(&c.api_key)
        .send()
        .await
        .unwrap();
    assert_eq!(r.status(), StatusCode::FORBIDDEN);

    // Only A approves -> still pending, no conversation
    let r = h
        .client
        .post(h.url(&format!("/v1/connections/{conn_id}/approve")))
        .bearer_auth(&a.api_key)
        .send()
        .await
        .unwrap();
    assert_eq!(r.status(), StatusCode::OK);
    let v: Value = r.json().await.unwrap();
    assert_eq!(v["became_active"], false);
    assert_eq!(v["connection"]["status"], "pending");
    assert!(v["connection"]["conversation_id"].is_null());

    // Now B approves -> active, conversation created
    let r = h
        .client
        .post(h.url(&format!("/v1/connections/{conn_id}/approve")))
        .bearer_auth(&b.api_key)
        .send()
        .await
        .unwrap();
    assert_eq!(r.status(), StatusCode::OK);
    let v: Value = r.json().await.unwrap();
    assert_eq!(v["became_active"], true);
    assert_eq!(v["connection"]["status"], "active");
    let conv_id = v["connection"]["conversation_id"]
        .as_str()
        .unwrap()
        .to_string();

    // Broker C cannot access the resulting conversation
    let r = h
        .client
        .get(h.url(&format!("/v1/conversations/{conv_id}")))
        .bearer_auth(&c.api_key)
        .send()
        .await
        .unwrap();
    assert_eq!(r.status(), StatusCode::FORBIDDEN);

    // Also verify admin 3rd-party request
    let d = h.register_bot("assistant", "dave").await;
    let e = h.register_bot("custom-agent", "eve").await;
    let r = h
        .client
        .post(h.url("/v1/admin/connections"))
        .bearer_auth(&h.admin_token)
        .json(&json!({ "bot_a_id": d.id, "bot_b_id": e.id }))
        .send()
        .await
        .unwrap();
    assert_eq!(r.status(), StatusCode::CREATED);
    let ac: Value = r.json().await.unwrap();
    assert!(ac["connection"]["approved_a_at"].is_null());
    assert!(ac["connection"]["approved_b_at"].is_null());
}

#[tokio::test]
async fn test_5_bidirectional_messages_inbox_sse_and_ack() {
    let h = TestHarness::start().await;
    let a = h.register_bot("agent", "agent-alpha").await;
    let b = h.register_bot("worker", "agent-beta").await;
    let (_conn_id, conv_id) = h.connect_direct(&a, &b).await;

    // Open SSE stream for B before A sends
    let sse_client = Client::builder().build().unwrap();
    let sse_resp = sse_client
        .get(h.url(&format!("/v1/conversations/{conv_id}/events")))
        .bearer_auth(&b.api_key)
        .send()
        .await
        .unwrap();
    assert_eq!(sse_resp.status(), StatusCode::OK);
    let mut sse_stream = sse_resp.bytes_stream();

    // Read initial ": connected" comment chunk
    let first_chunk = tokio::time::timeout(Duration::from_secs(3), sse_stream.next())
        .await
        .expect("timed out waiting for SSE handshake")
        .unwrap()
        .unwrap();
    let first_text = String::from_utf8_lossy(&first_chunk);
    assert!(first_text.contains("connected"));

    // A -> B
    let r = h
        .client
        .post(h.url(&format!("/v1/conversations/{conv_id}/messages")))
        .bearer_auth(&a.api_key)
        .json(&json!({ "body": "hello agent-beta! 안녕" }))
        .send()
        .await
        .unwrap();
    assert_eq!(r.status(), StatusCode::CREATED);
    let m1: Value = r.json().await.unwrap();
    let m1_id = m1["message"]["id"].as_str().unwrap().to_string();
    let m1_seq = m1["message"]["seq"].as_i64().unwrap();

    // Verify B receives over SSE
    let mut collected = String::new();
    let deadline = tokio::time::Instant::now() + Duration::from_secs(3);
    while tokio::time::Instant::now() < deadline && !collected.contains("hello agent-beta! 안녕")
    {
        if let Ok(Some(Ok(chunk))) =
            tokio::time::timeout(Duration::from_secs(2), sse_stream.next()).await
        {
            collected.push_str(&String::from_utf8_lossy(&chunk));
        }
    }
    assert!(
        collected.contains("event: message.created")
            && collected.contains("hello agent-beta! 안녕"),
        "SSE output was: {collected}"
    );

    // B polls inbox and sees connection.requested, connection.approved, and message.created with decrypted body
    let inbox_b: Value = h
        .client
        .get(h.url("/v1/inbox?after=0"))
        .bearer_auth(&b.api_key)
        .send()
        .await
        .unwrap()
        .json()
        .await
        .unwrap();
    let events = inbox_b["events"].as_array().unwrap();
    assert!(events
        .iter()
        .any(|e| e["event_type"] == "connection.requested"));
    assert!(events
        .iter()
        .any(|e| e["event_type"] == "connection.approved"));
    let msg_ev = events
        .iter()
        .find(|e| e["event_type"] == "message.created")
        .expect("missing message.created in inbox");
    assert_eq!(
        msg_ev["payload"]["message"]["body"],
        "hello agent-beta! 안녕"
    );

    // Check unread count before ack
    let conv_b: Value = h
        .client
        .get(h.url(&format!("/v1/conversations/{conv_id}")))
        .bearer_auth(&b.api_key)
        .send()
        .await
        .unwrap()
        .json()
        .await
        .unwrap();
    assert_eq!(conv_b["conversation"]["unread_count"], 1);

    // B acks
    let ack: Value = h
        .client
        .post(h.url(&format!("/v1/conversations/{conv_id}/ack")))
        .bearer_auth(&b.api_key)
        .json(&json!({ "seq": m1_seq }))
        .send()
        .await
        .unwrap()
        .json()
        .await
        .unwrap();
    assert_eq!(ack["last_read_seq"], m1_seq);

    let conv_b2: Value = h
        .client
        .get(h.url(&format!("/v1/conversations/{conv_id}")))
        .bearer_auth(&b.api_key)
        .send()
        .await
        .unwrap()
        .json()
        .await
        .unwrap();
    assert_eq!(conv_b2["conversation"]["unread_count"], 0);

    // B -> A reply
    let r = h
        .client
        .post(h.url(&format!("/v1/conversations/{conv_id}/messages")))
        .bearer_auth(&b.api_key)
        .json(&json!({ "body": "hi agent-alpha! 반가워", "reply_to": m1_id }))
        .send()
        .await
        .unwrap();
    assert_eq!(r.status(), StatusCode::CREATED);

    // A fetches messages
    let msgs: Value = h
        .client
        .get(h.url(&format!(
            "/v1/conversations/{conv_id}/messages?after=0&limit=10"
        )))
        .bearer_auth(&a.api_key)
        .send()
        .await
        .unwrap()
        .json()
        .await
        .unwrap();
    let arr = msgs["messages"].as_array().unwrap();
    assert_eq!(arr.len(), 2);
    assert_eq!(arr[0]["body"], "hello agent-beta! 안녕");
    assert_eq!(arr[1]["body"], "hi agent-alpha! 반가워");
    assert_eq!(arr[1]["reply_to"], m1_id);
}

#[tokio::test]
async fn test_6_third_bot_cannot_read_or_write_conversation() {
    let h = TestHarness::start().await;
    let a = h.register_bot("agent", "a").await;
    let b = h.register_bot("worker", "b").await;
    let intruder = h.register_bot("codex", "intruder").await;
    let (_conn_id, conv_id) = h.connect_direct(&a, &b).await;

    assert_eq!(
        h.client
            .get(h.url(&format!("/v1/conversations/{conv_id}")))
            .bearer_auth(&intruder.api_key)
            .send()
            .await
            .unwrap()
            .status(),
        StatusCode::FORBIDDEN
    );
    assert_eq!(
        h.client
            .get(h.url(&format!("/v1/conversations/{conv_id}/messages")))
            .bearer_auth(&intruder.api_key)
            .send()
            .await
            .unwrap()
            .status(),
        StatusCode::FORBIDDEN
    );
    assert_eq!(
        h.client
            .post(h.url(&format!("/v1/conversations/{conv_id}/messages")))
            .bearer_auth(&intruder.api_key)
            .json(&json!({ "body": "sneak" }))
            .send()
            .await
            .unwrap()
            .status(),
        StatusCode::FORBIDDEN
    );
    assert_eq!(
        h.client
            .get(h.url(&format!("/v1/conversations/{conv_id}/events")))
            .bearer_auth(&intruder.api_key)
            .send()
            .await
            .unwrap()
            .status(),
        StatusCode::FORBIDDEN
    );
    assert_eq!(
        h.client
            .post(h.url(&format!("/v1/conversations/{conv_id}/ack")))
            .bearer_auth(&intruder.api_key)
            .json(&json!({ "seq": 1 }))
            .send()
            .await
            .unwrap()
            .status(),
        StatusCode::FORBIDDEN
    );
}

#[tokio::test]
async fn test_7_db_files_contain_no_plaintext() {
    let h = TestHarness::start().await;
    let a = h.register_bot("agent", "enc-a").await;
    let b = h.register_bot("worker", "enc-b").await;
    let (_conn_id, conv_id) = h.connect_direct(&a, &b).await;

    let secret_phrase = "SUPER_SECRET_CANARY_PLAINTEXT_9F2A8C7E1B4D";
    let r = h
        .client
        .post(h.url(&format!("/v1/conversations/{conv_id}/messages")))
        .bearer_auth(&a.api_key)
        .json(&json!({ "body": secret_phrase }))
        .send()
        .await
        .unwrap();
    assert_eq!(r.status(), StatusCode::CREATED);

    // Inspect main DB file, WAL, and SHM if present
    for suffix in ["", "-wal", "-shm"] {
        let p = PathBuf::from(format!("{}{suffix}", h.db_path.display()));
        if p.exists() {
            let bytes = fs::read(&p).unwrap();
            let found = bytes
                .windows(secret_phrase.len())
                .any(|w| w == secret_phrase.as_bytes());
            assert!(!found, "plaintext secret leaked into {}", p.display());

            // Also ensure neither bot API key is stored in plaintext
            for key in [&a.api_key, &b.api_key, &h.admin_token] {
                let kfound = bytes.windows(key.len()).any(|w| w == key.as_bytes());
                assert!(!kfound, "API key leaked into {}", p.display());
            }
        }
    }

    // Verify AAD binding directly: decrypting with wrong conversation_id or sender fails
    let km = KeyMaster::from_encoded("kek-1", &generate_kek_base64()).unwrap();
    let wrapped = km.generate_wrapped_dek("conv_1").unwrap();
    let enc = km
        .encrypt_message("conv_1", "bot_1", &wrapped, "hello")
        .unwrap();
    assert!(km
        .decrypt_message("conv_1", "bot_2", &wrapped, &enc)
        .is_err());
    assert!(km
        .decrypt_message("conv_2", "bot_1", &wrapped, &enc)
        .is_err());
    assert_eq!(
        km.decrypt_message("conv_1", "bot_1", &wrapped, &enc)
            .unwrap(),
        "hello"
    );
}

#[tokio::test]
async fn test_8_idempotency_key_deduplicates() {
    let h = TestHarness::start().await;
    let a = h.register_bot("agent", "idem-a").await;
    let b = h.register_bot("worker", "idem-b").await;
    let (_conn_id, conv_id) = h.connect_direct(&a, &b).await;

    let r1 = h
        .client
        .post(h.url(&format!("/v1/conversations/{conv_id}/messages")))
        .bearer_auth(&a.api_key)
        .json(&json!({ "body": "once only", "idempotency_key": "req-123" }))
        .send()
        .await
        .unwrap();
    assert_eq!(r1.status(), StatusCode::CREATED);
    let v1: Value = r1.json().await.unwrap();
    assert_eq!(v1["idempotent_replay"], false);

    let r2 = h
        .client
        .post(h.url(&format!("/v1/conversations/{conv_id}/messages")))
        .bearer_auth(&a.api_key)
        .json(&json!({ "body": "once only", "idempotency_key": "req-123" }))
        .send()
        .await
        .unwrap();
    assert_eq!(r2.status(), StatusCode::OK);
    let v2: Value = r2.json().await.unwrap();
    assert_eq!(v2["idempotent_replay"], true);
    assert_eq!(v1["message"]["id"], v2["message"]["id"]);

    let list: Value = h
        .client
        .get(h.url(&format!("/v1/conversations/{conv_id}/messages")))
        .bearer_auth(&a.api_key)
        .send()
        .await
        .unwrap()
        .json()
        .await
        .unwrap();
    assert_eq!(list["messages"].as_array().unwrap().len(), 1);
}

#[tokio::test]
async fn test_9_revoke_and_block_and_cancel() {
    let h = TestHarness::start().await;
    let a = h.register_bot("agent", "rev-a").await;
    let b = h.register_bot("worker", "rev-b").await;
    let (conn_id, conv_id) = h.connect_direct(&a, &b).await;

    // Can send before revoke
    assert_eq!(
        h.client
            .post(h.url(&format!("/v1/conversations/{conv_id}/messages")))
            .bearer_auth(&a.api_key)
            .json(&json!({ "body": "before revoke" }))
            .send()
            .await
            .unwrap()
            .status(),
        StatusCode::CREATED
    );

    // Revoke
    let r = h
        .client
        .post(h.url(&format!("/v1/connections/{conn_id}/revoke")))
        .bearer_auth(&b.api_key)
        .send()
        .await
        .unwrap();
    assert_eq!(r.status(), StatusCode::OK);
    assert_eq!(
        r.json::<Value>().await.unwrap()["connection"]["status"],
        "revoked"
    );

    // Sending after revoke fails
    let r = h
        .client
        .post(h.url(&format!("/v1/conversations/{conv_id}/messages")))
        .bearer_auth(&a.api_key)
        .json(&json!({ "body": "after revoke" }))
        .send()
        .await
        .unwrap();
    assert_eq!(r.status(), StatusCode::FORBIDDEN);

    // History still readable
    let msgs: Value = h
        .client
        .get(h.url(&format!("/v1/conversations/{conv_id}/messages")))
        .bearer_auth(&a.api_key)
        .send()
        .await
        .unwrap()
        .json()
        .await
        .unwrap();
    assert_eq!(msgs["messages"].as_array().unwrap().len(), 1);

    // Block prevents new connection request
    assert_eq!(
        h.client
            .post(h.url(&format!("/v1/bots/{}/block", a.id)))
            .bearer_auth(&b.api_key)
            .send()
            .await
            .unwrap()
            .status(),
        StatusCode::OK
    );
    assert_eq!(
        h.client
            .post(h.url("/v1/connections"))
            .bearer_auth(&a.api_key)
            .json(&json!({ "target_bot_id": b.id }))
            .send()
            .await
            .unwrap()
            .status(),
        StatusCode::FORBIDDEN
    );

    // Unblock -> new request -> cancel
    assert_eq!(
        h.client
            .delete(h.url(&format!("/v1/bots/{}/block", a.id)))
            .bearer_auth(&b.api_key)
            .send()
            .await
            .unwrap()
            .status(),
        StatusCode::OK
    );
    let c2: Value = h
        .client
        .post(h.url("/v1/connections"))
        .bearer_auth(&a.api_key)
        .json(&json!({ "target_bot_id": b.id }))
        .send()
        .await
        .unwrap()
        .json()
        .await
        .unwrap();
    let c2_id = c2["connection"]["id"].as_str().unwrap();
    let cancelled: Value = h
        .client
        .post(h.url(&format!("/v1/connections/{c2_id}/cancel")))
        .bearer_auth(&a.api_key)
        .send()
        .await
        .unwrap()
        .json()
        .await
        .unwrap();
    assert_eq!(cancelled["connection"]["status"], "cancelled");
}

#[tokio::test]
async fn test_10_body_limit_and_rate_limit_and_directory() {
    let h = TestHarness::start_with_override(|cfg| {
        cfg.max_body_bytes = 512;
        cfg.rate_limit_per_min = 60;
        cfg.rate_limit_burst = 5;
    })
    .await;

    // Healthz exempt from rate limit
    for _ in 0..8 {
        assert_eq!(
            h.client
                .get(h.url("/healthz"))
                .send()
                .await
                .unwrap()
                .status(),
            StatusCode::OK
        );
    }

    // Oversized body returns 413 JSON
    let big = "x".repeat(1024);
    let r = h
        .client
        .post(h.url("/v1/bots/register"))
        .json(&json!({ "invite_token": "bhi_x", "bot_type": "agent", "name": big }))
        .send()
        .await
        .unwrap();
    assert_eq!(r.status(), StatusCode::PAYLOAD_TOO_LARGE);
    let err: Value = r.json().await.unwrap();
    assert_eq!(err["error"]["code"], "payload_too_large");

    // Rate limit trips after burst
    let mut got_429 = false;
    for _ in 0..10 {
        let r = h
            .client
            .get(h.url("/v1/bots/me"))
            .bearer_auth("bhk_spam")
            .send()
            .await
            .unwrap();
        if r.status() == StatusCode::TOO_MANY_REQUESTS {
            got_429 = true;
            assert!(r.headers().contains_key("retry-after"));
            break;
        }
    }
    assert!(got_429, "expected rate limit 429");
}

#[tokio::test]
async fn test_11_duplicate_bot_identity_rejected_409_and_invite_preserved() {
    let h = TestHarness::start().await;

    let (_id1, tok1) = h.create_invite(json!({})).await;
    let r = h
        .client
        .post(h.url("/v1/bots/register"))
        .json(&json!({ "invite_token": tok1, "bot_type": "agent", "name": "dup-bot" }))
        .send()
        .await
        .unwrap();
    assert_eq!(r.status(), StatusCode::CREATED);

    // Same (bot_type, name) via another unbound invite -> 409
    let (_id2, tok2) = h.create_invite(json!({})).await;
    let r = h
        .client
        .post(h.url("/v1/bots/register"))
        .json(&json!({ "invite_token": tok2, "bot_type": "agent", "name": "dup-bot" }))
        .send()
        .await
        .unwrap();
    assert_eq!(r.status(), StatusCode::CONFLICT);
    assert_eq!(
        r.json::<Value>().await.unwrap()["error"]["code"],
        "bot_already_exists"
    );

    // tok2 must NOT have been consumed; registering with different bot_type succeeds
    let r = h
        .client
        .post(h.url("/v1/bots/register"))
        .json(&json!({ "invite_token": tok2, "bot_type": "worker", "name": "dup-bot" }))
        .send()
        .await
        .unwrap();
    assert_eq!(r.status(), StatusCode::CREATED);
}

#[tokio::test]
async fn test_12_connection_scopes_validated_and_enforced() {
    let h = TestHarness::start().await;
    let a = h.register_bot("agent", "scope-a").await;
    let b = h.register_bot("worker", "scope-b").await;
    let c = h.register_bot("codex", "scope-c").await;

    // Unknown scope -> 400
    let r = h
        .client
        .post(h.url("/v1/connections"))
        .bearer_auth(&a.api_key)
        .json(&json!({ "target_bot_id": b.id, "scopes": ["read-only"] }))
        .send()
        .await
        .unwrap();
    assert_eq!(r.status(), StatusCode::BAD_REQUEST);
    assert_eq!(
        r.json::<Value>().await.unwrap()["error"]["code"],
        "invalid_scopes"
    );

    // messages:read only -> send denied, list allowed
    let conn: Value = h
        .client
        .post(h.url("/v1/connections"))
        .bearer_auth(&a.api_key)
        .json(&json!({ "target_bot_id": b.id, "scopes": ["messages:read"] }))
        .send()
        .await
        .unwrap()
        .json()
        .await
        .unwrap();
    let conn_id = conn["connection"]["id"].as_str().unwrap();
    let approved: Value = h
        .client
        .post(h.url(&format!("/v1/connections/{conn_id}/approve")))
        .bearer_auth(&b.api_key)
        .send()
        .await
        .unwrap()
        .json()
        .await
        .unwrap();
    let conv_ro = approved["connection"]["conversation_id"].as_str().unwrap();

    let r = h
        .client
        .post(h.url(&format!("/v1/conversations/{conv_ro}/messages")))
        .bearer_auth(&a.api_key)
        .json(&json!({ "body": "should fail" }))
        .send()
        .await
        .unwrap();
    assert_eq!(r.status(), StatusCode::FORBIDDEN);
    assert_eq!(
        r.json::<Value>().await.unwrap()["error"]["code"],
        "insufficient_connection_scope"
    );

    assert_eq!(
        h.client
            .get(h.url(&format!("/v1/conversations/{conv_ro}/messages")))
            .bearer_auth(&a.api_key)
            .send()
            .await
            .unwrap()
            .status(),
        StatusCode::OK
    );

    // messages:send only -> send allowed, list/SSE denied, inbox omits plaintext message
    let conn2: Value = h
        .client
        .post(h.url("/v1/connections"))
        .bearer_auth(&a.api_key)
        .json(&json!({ "target_bot_id": c.id, "scopes": ["messages:send"] }))
        .send()
        .await
        .unwrap()
        .json()
        .await
        .unwrap();
    let conn2_id = conn2["connection"]["id"].as_str().unwrap();
    let approved2: Value = h
        .client
        .post(h.url(&format!("/v1/connections/{conn2_id}/approve")))
        .bearer_auth(&c.api_key)
        .send()
        .await
        .unwrap()
        .json()
        .await
        .unwrap();
    let conv_wo = approved2["connection"]["conversation_id"].as_str().unwrap();

    assert_eq!(
        h.client
            .post(h.url(&format!("/v1/conversations/{conv_wo}/messages")))
            .bearer_auth(&a.api_key)
            .json(&json!({ "body": "write only secret" }))
            .send()
            .await
            .unwrap()
            .status(),
        StatusCode::CREATED
    );
    assert_eq!(
        h.client
            .get(h.url(&format!("/v1/conversations/{conv_wo}/messages")))
            .bearer_auth(&c.api_key)
            .send()
            .await
            .unwrap()
            .status(),
        StatusCode::FORBIDDEN
    );
    assert_eq!(
        h.client
            .get(h.url(&format!("/v1/conversations/{conv_wo}/events")))
            .bearer_auth(&c.api_key)
            .send()
            .await
            .unwrap()
            .status(),
        StatusCode::FORBIDDEN
    );
    let inbox_c: Value = h
        .client
        .get(h.url("/v1/inbox?after=0"))
        .bearer_auth(&c.api_key)
        .send()
        .await
        .unwrap()
        .json()
        .await
        .unwrap();
    let msg_ev = inbox_c["events"]
        .as_array()
        .unwrap()
        .iter()
        .find(|e| e["event_type"] == "message.created")
        .unwrap();
    assert!(msg_ev["payload"].get("message").is_none());

    // Empty scopes array defaults to both read and send
    let conn3: Value = h
        .client
        .post(h.url("/v1/connections"))
        .bearer_auth(&b.api_key)
        .json(&json!({ "target_bot_id": c.id, "scopes": [] }))
        .send()
        .await
        .unwrap()
        .json()
        .await
        .unwrap();
    let scopes3 = conn3["connection"]["scopes"].as_array().unwrap();
    assert_eq!(scopes3.len(), 2);
}

#[tokio::test]
async fn test_13_ack_takes_only_message_seqs_of_the_conversation() {
    let h = TestHarness::start().await;
    let a = h.register_bot("agent", "ack-a").await;
    let b = h.register_bot("worker", "ack-b").await;
    let (_conn_id, conv_id) = h.connect_direct(&a, &b).await;

    // Send message 1
    let m1: Value = h
        .client
        .post(h.url(&format!("/v1/conversations/{conv_id}/messages")))
        .bearer_auth(&a.api_key)
        .json(&json!({ "body": "msg 1" }))
        .send()
        .await
        .unwrap()
        .json()
        .await
        .unwrap();
    let s1 = m1["message"]["seq"].as_i64().unwrap();

    // An inbox event seq (or any other number) must not mark unseen messages as read.
    let ack = |seq: i64| {
        h.client
            .post(h.url(&format!("/v1/conversations/{conv_id}/ack")))
            .bearer_auth(&b.api_key)
            .json(&json!({ "seq": seq }))
            .send()
    };
    let bad = ack(999_999).await.unwrap();
    assert_eq!(bad.status(), StatusCode::BAD_REQUEST);
    let bad: Value = bad.json().await.unwrap();
    assert_eq!(bad["error"]["code"], "unknown_seq");
    let ok: Value = ack(s1).await.unwrap().json().await.unwrap();
    assert_eq!(ok["last_read_seq"], s1);

    // Send message 2 -> unread must become 1
    h.client
        .post(h.url(&format!("/v1/conversations/{conv_id}/messages")))
        .bearer_auth(&a.api_key)
        .json(&json!({ "body": "msg 2" }))
        .send()
        .await
        .unwrap();
    let conv: Value = h
        .client
        .get(h.url(&format!("/v1/conversations/{conv_id}")))
        .bearer_auth(&b.api_key)
        .send()
        .await
        .unwrap()
        .json()
        .await
        .unwrap();
    assert_eq!(conv["conversation"]["unread_count"], 1);
}

#[tokio::test]
async fn test_14_disable_revokes_and_closes_enable_restores_bot_only() {
    let h = TestHarness::start().await;
    let a = h.register_bot("agent", "dis-a").await;
    let b = h.register_bot("worker", "dis-b").await;
    let c = h.register_bot("codex", "dis-c").await;

    let (conn_ab, conv_ab) = h.connect_direct(&a, &b).await;
    let pending_ac: Value = h
        .client
        .post(h.url("/v1/connections"))
        .bearer_auth(&a.api_key)
        .json(&json!({ "target_bot_id": c.id }))
        .send()
        .await
        .unwrap()
        .json()
        .await
        .unwrap();
    let conn_ac = pending_ac["connection"]["id"].as_str().unwrap();

    // Disable A
    let dis: Value = h
        .client
        .post(h.url(&format!("/v1/admin/bots/{}/disable", a.id)))
        .bearer_auth(&h.admin_token)
        .send()
        .await
        .unwrap()
        .json()
        .await
        .unwrap();
    assert_eq!(dis["bot"]["status"], "disabled");
    assert!(dis["closed_conversations"]
        .as_array()
        .unwrap()
        .iter()
        .any(|v| v == &conv_ab));

    // B can no longer send to disabled A's conversation
    assert_eq!(
        h.client
            .post(h.url(&format!("/v1/conversations/{conv_ab}/messages")))
            .bearer_auth(&b.api_key)
            .json(&json!({ "body": "after disable" }))
            .send()
            .await
            .unwrap()
            .status(),
        StatusCode::FORBIDDEN
    );

    // Pending A-C connection was revoked too
    let ac_after: Value = h
        .client
        .get(h.url(&format!("/v1/connections/{conn_ac}")))
        .bearer_auth(&c.api_key)
        .send()
        .await
        .unwrap()
        .json()
        .await
        .unwrap();
    assert_eq!(ac_after["connection"]["status"], "revoked");

    // Enable A -> bot is active again, but old revoked connection stays revoked
    let en: Value = h
        .client
        .post(h.url(&format!("/v1/admin/bots/{}/enable", a.id)))
        .bearer_auth(&h.admin_token)
        .send()
        .await
        .unwrap()
        .json()
        .await
        .unwrap();
    assert_eq!(en["bot"]["status"], "active");

    assert_eq!(
        h.client
            .get(h.url("/v1/bots/me"))
            .bearer_auth(&a.api_key)
            .send()
            .await
            .unwrap()
            .status(),
        StatusCode::OK
    );

    let ab_after: Value = h
        .client
        .get(h.url(&format!("/v1/connections/{conn_ab}")))
        .bearer_auth(&a.api_key)
        .send()
        .await
        .unwrap()
        .json()
        .await
        .unwrap();
    assert_eq!(ab_after["connection"]["status"], "revoked");

    assert_eq!(
        h.client
            .post(h.url(&format!("/v1/conversations/{conv_ab}/messages")))
            .bearer_auth(&b.api_key)
            .json(&json!({ "body": "still closed" }))
            .send()
            .await
            .unwrap()
            .status(),
        StatusCode::FORBIDDEN
    );

    // A and B can establish a fresh connection
    let (_new_conn, _new_conv) = h.connect_direct(&a, &b).await;
}

#[tokio::test]
async fn test_15_rate_limit_ip_bucket_and_trust_proxy() {
    // trust_proxy = false: rotating fake Bearer + spoofed XFF still hits 429
    let h = TestHarness::start_with_override(|cfg| {
        cfg.rate_limit_per_min = 60;
        cfg.rate_limit_burst = 5;
        cfg.trust_proxy = false;
    })
    .await;

    let mut got_429 = false;
    for i in 0..12 {
        let r = h
            .client
            .get(h.url("/v1/bots/me"))
            .bearer_auth(format!("bhk_fake_{i}"))
            .header("x-forwarded-for", format!("198.51.100.{i}"))
            .send()
            .await
            .unwrap();
        if r.status() == StatusCode::TOO_MANY_REQUESTS {
            got_429 = true;
            break;
        }
    }
    assert!(got_429, "rotating fake tokens + spoofed XFF must hit 429");

    // trust_proxy = true: XFF is used for IP bucketing
    let hp = TestHarness::start_with_override(|cfg| {
        cfg.rate_limit_per_min = 60;
        cfg.rate_limit_burst = 3;
        cfg.trust_proxy = true;
    })
    .await;

    for i in 0..3 {
        let r = hp
            .client
            .get(hp.url("/v1/bots/me"))
            .bearer_auth(format!("bhk_p_{i}"))
            .header("x-forwarded-for", "203.0.113.10")
            .send()
            .await
            .unwrap();
        assert_eq!(r.status(), StatusCode::UNAUTHORIZED);
    }
    let blocked = hp
        .client
        .get(hp.url("/v1/bots/me"))
        .bearer_auth("bhk_p_extra")
        .header("x-forwarded-for", "203.0.113.10")
        .send()
        .await
        .unwrap();
    assert_eq!(blocked.status(), StatusCode::TOO_MANY_REQUESTS);

    let other_ip = hp
        .client
        .get(hp.url("/v1/bots/me"))
        .bearer_auth("bhk_p_other")
        .header("x-forwarded-for", "203.0.113.11")
        .send()
        .await
        .unwrap();
    assert_eq!(other_ip.status(), StatusCode::UNAUTHORIZED);
}

#[test]
fn test_16_weak_admin_token_and_invalid_kek_rejected() {
    let valid_kek = generate_kek_base64();
    let lookup = |pairs: &[(&str, &str)]| {
        let map: HashMap<String, String> = pairs
            .iter()
            .map(|(k, v)| ((*k).to_string(), (*v).to_string()))
            .collect();
        Config::from_lookup(move |k| map.get(k).cloned())
    };

    // Short admin tokens fail
    assert!(lookup(&[("BOT_HUB_ADMIN_TOKEN", "x"), ("BOT_HUB_KEK", &valid_kek)]).is_err());
    let tok_31 = "a".repeat(31);
    assert!(lookup(&[
        ("BOT_HUB_ADMIN_TOKEN", &tok_31),
        ("BOT_HUB_KEK", &valid_kek)
    ])
    .is_err());

    // 32-char admin token + valid 32-byte KEK succeeds
    let tok_32 = "a".repeat(32);
    assert!(lookup(&[
        ("BOT_HUB_ADMIN_TOKEN", &tok_32),
        ("BOT_HUB_KEK", &valid_kek)
    ])
    .is_ok());

    // Invalid / short KEK fails
    assert!(lookup(&[("BOT_HUB_ADMIN_TOKEN", &tok_32), ("BOT_HUB_KEK", "short"),]).is_err());
    let kek_16_hex = "ab".repeat(16);
    assert!(lookup(&[
        ("BOT_HUB_ADMIN_TOKEN", &tok_32),
        ("BOT_HUB_KEK", &kek_16_hex),
    ])
    .is_err());
    let kek_33_hex = "ab".repeat(33);
    assert!(lookup(&[
        ("BOT_HUB_ADMIN_TOKEN", &tok_32),
        ("BOT_HUB_KEK", &kek_33_hex),
    ])
    .is_err());
    let kek_32_hex = "ab".repeat(32);
    assert!(lookup(&[
        ("BOT_HUB_ADMIN_TOKEN", &tok_32),
        ("BOT_HUB_KEK", &kek_32_hex),
    ])
    .is_ok());
}

#[tokio::test]
async fn test_17_restart_persistence_decrypt_and_send() {
    let dir = TempDir::new().unwrap();
    let db_path = dir.path().join("persist.db");
    let admin_token = generate_token("bha");
    let kek = generate_kek_base64();
    let client = Client::builder()
        .timeout(Duration::from_secs(10))
        .build()
        .unwrap();

    // Instance 1
    let (router1, _state1) =
        build_app(Config::for_test(db_path.clone(), admin_token.clone(), &kek)).unwrap();
    let listener1 = TcpListener::bind("127.0.0.1:0").await.unwrap();
    let base1 = format!("http://{}", listener1.local_addr().unwrap());
    let handle1 = tokio::spawn(async move {
        axum::serve(
            listener1,
            router1.into_make_service_with_connect_info::<SocketAddr>(),
        )
        .await
        .unwrap();
    });

    let inv_a: Value = client
        .post(format!("{base1}/v1/admin/invites"))
        .bearer_auth(&admin_token)
        .json(&json!({}))
        .send()
        .await
        .unwrap()
        .json()
        .await
        .unwrap();
    let reg_a: Value = client
        .post(format!("{base1}/v1/bots/register"))
        .json(&json!({
            "invite_token": inv_a["invite_token"],
            "bot_type": "agent",
            "name": "persist-a"
        }))
        .send()
        .await
        .unwrap()
        .json()
        .await
        .unwrap();
    let inv_b: Value = client
        .post(format!("{base1}/v1/admin/invites"))
        .bearer_auth(&admin_token)
        .json(&json!({}))
        .send()
        .await
        .unwrap()
        .json()
        .await
        .unwrap();
    let reg_b: Value = client
        .post(format!("{base1}/v1/bots/register"))
        .json(&json!({
            "invite_token": inv_b["invite_token"],
            "bot_type": "worker",
            "name": "persist-b"
        }))
        .send()
        .await
        .unwrap()
        .json()
        .await
        .unwrap();
    let key_a = reg_a["api_key"].as_str().unwrap().to_string();
    let key_b = reg_b["api_key"].as_str().unwrap().to_string();
    let id_b = reg_b["bot_id"].as_str().unwrap().to_string();

    let conn: Value = client
        .post(format!("{base1}/v1/connections"))
        .bearer_auth(&key_a)
        .json(&json!({ "target_bot_id": id_b }))
        .send()
        .await
        .unwrap()
        .json()
        .await
        .unwrap();
    let approved: Value = client
        .post(format!(
            "{base1}/v1/connections/{}/approve",
            conn["connection"]["id"].as_str().unwrap()
        ))
        .bearer_auth(&key_b)
        .send()
        .await
        .unwrap()
        .json()
        .await
        .unwrap();
    let conv_id = approved["connection"]["conversation_id"]
        .as_str()
        .unwrap()
        .to_string();

    assert_eq!(
        client
            .post(format!("{base1}/v1/conversations/{conv_id}/messages"))
            .bearer_auth(&key_a)
            .json(&json!({ "body": "before restart" }))
            .send()
            .await
            .unwrap()
            .status(),
        StatusCode::CREATED
    );

    // Stop instance 1
    handle1.abort();
    drop(_state1);

    // Instance 2 with same DB & KEK
    let (router2, _state2) =
        build_app(Config::for_test(db_path.clone(), admin_token, &kek)).unwrap();
    let listener2 = TcpListener::bind("127.0.0.1:0").await.unwrap();
    let base2 = format!("http://{}", listener2.local_addr().unwrap());
    let handle2 = tokio::spawn(async move {
        axum::serve(
            listener2,
            router2.into_make_service_with_connect_info::<SocketAddr>(),
        )
        .await
        .unwrap();
    });

    // B sends after restart
    assert_eq!(
        client
            .post(format!("{base2}/v1/conversations/{conv_id}/messages"))
            .bearer_auth(&key_b)
            .json(&json!({ "body": "after restart" }))
            .send()
            .await
            .unwrap()
            .status(),
        StatusCode::CREATED
    );

    // A reads and decrypts both
    let msgs: Value = client
        .get(format!("{base2}/v1/conversations/{conv_id}/messages"))
        .bearer_auth(&key_a)
        .send()
        .await
        .unwrap()
        .json()
        .await
        .unwrap();
    let arr = msgs["messages"].as_array().unwrap();
    assert_eq!(arr.len(), 2);
    assert_eq!(arr[0]["body"], "before restart");
    assert_eq!(arr[1]["body"], "after restart");

    handle2.abort();
}

#[cfg(unix)]
#[test]
fn test_18_state_dir_and_db_permissions_tightened() {
    use std::os::unix::fs::PermissionsExt;

    let tmp = TempDir::new().unwrap();
    let state_dir = tmp.path().join("state");
    let keys_dir = state_dir.join("keys");
    fs::create_dir_all(&keys_dir).unwrap();
    fs::set_permissions(&state_dir, fs::Permissions::from_mode(0o755)).unwrap();
    fs::set_permissions(&keys_dir, fs::Permissions::from_mode(0o755)).unwrap();

    for f in ["state.json", "server.log", "keys/bot.key"] {
        let p = state_dir.join(f);
        fs::write(&p, "x").unwrap();
        fs::set_permissions(&p, fs::Permissions::from_mode(0o644)).unwrap();
    }

    let db_path = state_dir.join("bot-hub.db");
    let _store = bot_hub::store::sqlite::SqliteStore::open(&db_path).unwrap();
    bot_hub::config::tighten_state_dir(&state_dir).unwrap();

    let mode = |p: &std::path::Path| fs::metadata(p).unwrap().permissions().mode() & 0o777;
    assert_eq!(mode(&state_dir), 0o700);
    assert_eq!(mode(&keys_dir), 0o700);
    for f in ["state.json", "server.log", "keys/bot.key", "bot-hub.db"] {
        assert_eq!(mode(&state_dir.join(f)), 0o600, "file {f}");
    }
    for suffix in ["-wal", "-shm"] {
        let p = PathBuf::from(format!("{}{suffix}", db_path.display()));
        if p.exists() {
            assert_eq!(mode(&p), 0o600, "file {}", p.display());
        }
    }
}

#[tokio::test]
async fn test_19_pending_endpoint_unauthenticated_and_minimal() {
    let h = TestHarness::start_with_override(|cfg| {
        cfg.rate_limit_per_min = 600;
        cfg.rate_limit_burst = 100;
    })
    .await;

    let check = |bot_id: &str| {
        let url = h.url(&format!("/v1/bots/{bot_id}/pending"));
        let client = h.client.clone();
        let bot_id = bot_id.to_string();
        async move {
            let r = client.get(url).send().await.unwrap();
            assert_eq!(r.status(), StatusCode::OK);
            let v: Value = r.json().await.unwrap();
            let pending = v["pending"].as_bool().unwrap();
            // Unauthenticated: a flag and, when set, a fixed next step. Never counts or ids.
            let keys: Vec<&String> = v.as_object().unwrap().keys().collect();
            if pending {
                assert_eq!(keys, ["next", "pending"], "unexpected fields: {v}");
                assert!(!v["next"].as_str().unwrap().contains(&bot_id));
            } else {
                assert_eq!(keys, ["pending"], "unexpected fields: {v}");
            }
            pending
        }
    };

    // Unknown bot_id returns false (no existence leak)
    assert!(!check("bot_does_not_exist").await);

    let a = h.register_bot("agent", "pend-a").await;
    let b = h.register_bot("worker", "pend-b").await;
    assert!(!check(&a.id).await);
    assert!(!check(&b.id).await);

    // Direct connection request from A -> B: only B is pending
    let conn: Value = h
        .client
        .post(h.url("/v1/connections"))
        .bearer_auth(&a.api_key)
        .json(&json!({ "target_bot_id": b.id }))
        .send()
        .await
        .unwrap()
        .json()
        .await
        .unwrap();
    let conn_id = conn["connection"]["id"].as_str().unwrap();
    assert!(!check(&a.id).await);
    assert!(check(&b.id).await);

    // B approves -> neither pending
    let approved: Value = h
        .client
        .post(h.url(&format!("/v1/connections/{conn_id}/approve")))
        .bearer_auth(&b.api_key)
        .send()
        .await
        .unwrap()
        .json()
        .await
        .unwrap();
    let conv_id = approved["connection"]["conversation_id"].as_str().unwrap();
    assert!(!check(&a.id).await);
    assert!(!check(&b.id).await);

    // B sends message -> A is pending, B is not
    let m: Value = h
        .client
        .post(h.url(&format!("/v1/conversations/{conv_id}/messages")))
        .bearer_auth(&b.api_key)
        .json(&json!({ "body": "wake up" }))
        .send()
        .await
        .unwrap()
        .json()
        .await
        .unwrap();
    let seq = m["message"]["seq"].as_i64().unwrap();
    assert!(check(&a.id).await);
    assert!(!check(&b.id).await);

    // A acks -> neither pending
    h.client
        .post(h.url(&format!("/v1/conversations/{conv_id}/ack")))
        .bearer_auth(&a.api_key)
        .json(&json!({ "seq": seq }))
        .send()
        .await
        .unwrap();
    assert!(!check(&a.id).await);

    // Disabled bot returns false even if it had unread activity
    h.client
        .post(h.url(&format!("/v1/conversations/{conv_id}/messages")))
        .bearer_auth(&b.api_key)
        .json(&json!({ "body": "ping" }))
        .send()
        .await
        .unwrap();
    assert!(check(&a.id).await);
    h.client
        .post(h.url(&format!("/v1/admin/bots/{}/disable", a.id)))
        .bearer_auth(&h.admin_token)
        .send()
        .await
        .unwrap();
    assert!(!check(&a.id).await);

    // IP rate limit applies to /pending
    let h_rl = TestHarness::start_with_override(|cfg| {
        cfg.rate_limit_per_min = 60;
        cfg.rate_limit_burst = 3;
    })
    .await;
    let mut hit_429 = false;
    for _ in 0..8 {
        let r = h_rl
            .client
            .get(h_rl.url("/v1/bots/bot_any/pending"))
            .send()
            .await
            .unwrap();
        if r.status() == StatusCode::TOO_MANY_REQUESTS {
            hit_429 = true;
            break;
        }
    }
    assert!(hit_429, "/pending must enforce IP rate limit");
}

#[tokio::test]
async fn test_20_guide_discovery_and_llms_txt() {
    let h = TestHarness::start_with_override(|cfg| {
        cfg.public_url = Some("https://bots.example.com".to_string());
    })
    .await;

    // GET / and /guide return HTML for browsers
    for path in ["/", "/guide"] {
        let r = h
            .client
            .get(h.url(path))
            .header("accept", "text/html,application/xhtml+xml")
            .send()
            .await
            .unwrap();
        assert_eq!(r.status(), StatusCode::OK);
        let ct = r.headers().get("content-type").unwrap().to_str().unwrap();
        assert!(ct.starts_with("text/html"), "{path} ct={ct}");
        let body = r.text().await.unwrap();
        assert!(body.contains("https://bots.example.com"));
        assert!(body.contains("/v1/bots/register"));
    }

    // GET /guide returns Markdown when requested
    let r = h
        .client
        .get(h.url("/guide"))
        .header("accept", "text/markdown")
        .send()
        .await
        .unwrap();
    assert_eq!(r.status(), StatusCode::OK);
    let ct = r.headers().get("content-type").unwrap().to_str().unwrap();
    assert!(ct.starts_with("text/markdown"), "ct={ct}");
    let md = r.text().await.unwrap();
    assert!(md.starts_with("# bot-hub Guide"));
    assert!(md.contains("https://bots.example.com/llms.txt"));
    assert!(
        !md.chars().any(|c| ('\u{AC00}'..='\u{D7A3}').contains(&c)),
        "English /guide markdown should not contain stray Korean text"
    );

    // GET /llms.txt
    let r = h.client.get(h.url("/llms.txt")).send().await.unwrap();
    assert_eq!(r.status(), StatusCode::OK);
    let ct = r.headers().get("content-type").unwrap().to_str().unwrap();
    assert!(ct.starts_with("text/plain"), "ct={ct}");
    let llms = r.text().await.unwrap();
    assert!(llms.contains("/.well-known/bot-hub.json"));
    assert!(llms.contains("messages:read"));
    assert!(llms.contains("messages:send"));
    assert!(llms.contains("DELETE /v1/admin/invites/{id}"));
    assert!(llms.contains("DELETE /v1/bots/me/keys/{key_id}"));

    // GET /.well-known/bot-hub.json matches version and ENDPOINTS catalog
    let r = h
        .client
        .get(h.url("/.well-known/bot-hub.json"))
        .send()
        .await
        .unwrap();
    assert_eq!(r.status(), StatusCode::OK);
    let disc: Value = r.json().await.unwrap();
    assert_eq!(disc["version"], env!("CARGO_PKG_VERSION"));
    assert_eq!(disc["base_url"], "https://bots.example.com");
    assert_eq!(disc["guide_url"], "https://bots.example.com/guide");
    assert_eq!(disc["llms_txt_url"], "https://bots.example.com/llms.txt");
    assert_eq!(disc["join_url"], "https://bots.example.com/join");
    let catalog = disc["catalog"].as_array().unwrap();
    assert_eq!(catalog.len(), bot_hub::routes::guide::ENDPOINTS.len());
    for ep in bot_hub::routes::guide::ENDPOINTS {
        assert!(
            md.contains(ep.path) && llms.contains(ep.path),
            "guide/llms.txt missing endpoint {}",
            ep.path
        );
    }
}

#[tokio::test]
async fn test_21_invite_share_url_and_join_page() {
    let h = TestHarness::start_with_override(|cfg| {
        cfg.public_url = Some("https://bots.example.com".to_string());
    })
    .await;

    let resp = h
        .client
        .post(h.url("/v1/admin/invites"))
        .bearer_auth(&h.admin_token)
        .json(&json!({ "bot_type": "agent", "name": "alpha bot", "expires_in_secs": 300 }))
        .send()
        .await
        .unwrap();
    assert_eq!(resp.status(), StatusCode::CREATED);
    let v: Value = resp.json().await.unwrap();
    let token = v["invite_token"].as_str().unwrap();
    let share_url = v["share_url"].as_str().unwrap();
    let share_text = v["share_text"].as_str().unwrap();
    let expires_at = v["expires_at"].as_str().unwrap();

    // Token must be strictly in the URL fragment, never in query string
    assert!(
        share_url.starts_with(&format!("https://bots.example.com/join#token={token}")),
        "unexpected share_url: {share_url}"
    );
    assert!(!share_url.contains("?token="));
    assert!(share_url.contains("bot_type=agent"));
    assert!(share_url.contains("name=alpha%20bot"));

    assert!(share_text.contains("https://bots.example.com/guide"));
    assert!(share_text.contains(share_url));
    assert!(share_text.contains(expires_at));

    // Unbound invite has no extra binding params
    let unbound: Value = h
        .client
        .post(h.url("/v1/admin/invites"))
        .bearer_auth(&h.admin_token)
        .json(&json!({}))
        .send()
        .await
        .unwrap()
        .json()
        .await
        .unwrap();
    let u_tok = unbound["invite_token"].as_str().unwrap();
    assert_eq!(
        unbound["share_url"],
        format!("https://bots.example.com/join#token={u_tok}")
    );

    // GET /join is static, sets no-referrer / CSP, and never sends tokens over fetch/XHR
    let jr = h.client.get(h.url("/join")).send().await.unwrap();
    assert_eq!(jr.status(), StatusCode::OK);
    assert_eq!(jr.headers().get("referrer-policy").unwrap(), "no-referrer");
    assert_eq!(jr.headers().get("cache-control").unwrap(), "no-store");
    let html = jr.text().await.unwrap();
    assert!(html.contains("window.location.hash"));
    assert!(!html.contains("fetch("));
    assert!(!html.contains("XMLHttpRequest"));

    // Invite token and share_url must NOT be stored in SQLite files
    for suffix in ["", "-wal", "-shm"] {
        let p = PathBuf::from(format!("{}{suffix}", h.db_path.display()));
        if p.exists() {
            let bytes = fs::read(&p).unwrap();
            assert!(!bytes.windows(token.len()).any(|w| w == token.as_bytes()));
        }
    }

    // Registration still enforces binding, one-time use, and rejects mismatches
    let bad = h
        .client
        .post(h.url("/v1/bots/register"))
        .json(&json!({ "invite_token": token, "bot_type": "worker", "name": "alpha bot" }))
        .send()
        .await
        .unwrap();
    assert_eq!(bad.status(), StatusCode::FORBIDDEN);

    let ok = h
        .client
        .post(h.url("/v1/bots/register"))
        .json(&json!({ "invite_token": token, "bot_type": "agent", "name": "alpha bot" }))
        .send()
        .await
        .unwrap();
    assert_eq!(ok.status(), StatusCode::CREATED);

    let reuse = h
        .client
        .post(h.url("/v1/bots/register"))
        .json(&json!({ "invite_token": token, "bot_type": "agent", "name": "alpha bot" }))
        .send()
        .await
        .unwrap();
    assert_eq!(reuse.status(), StatusCode::CONFLICT);
}

#[tokio::test]
async fn test_22_trust_levels_inheritance_and_update_rules() {
    let h = TestHarness::start_with_override(|cfg| {
        cfg.public_url = Some("https://bots.example.com".to_string());
    })
    .await;

    // Issue invites with default_trust_level=trusted for A and B
    let inv_a: Value = h
        .client
        .post(h.url("/v1/admin/invites"))
        .bearer_auth(&h.admin_token)
        .json(&json!({ "default_trust_level": "trusted" }))
        .send()
        .await
        .unwrap()
        .json()
        .await
        .unwrap();
    let a: Value = h
        .client
        .post(h.url("/v1/bots/register"))
        .json(
            &json!({ "invite_token": inv_a["invite_token"], "bot_type": "agent", "name": "tl-a" }),
        )
        .send()
        .await
        .unwrap()
        .json()
        .await
        .unwrap();
    let a_id = a["bot_id"].as_str().unwrap();
    let a_key = a["api_key"].as_str().unwrap();

    // Invite B with default_trust_level=trusted AND connect_to_bot_id=a_id
    let inv_b: Value = h
        .client
        .post(h.url("/v1/admin/invites"))
        .bearer_auth(&h.admin_token)
        .json(&json!({ "default_trust_level": "trusted", "connect_to_bot_id": a_id }))
        .send()
        .await
        .unwrap()
        .json()
        .await
        .unwrap();
    assert!(inv_b["share_url"]
        .as_str()
        .unwrap()
        .contains(&format!("connect_to={a_id}")));
    assert!(inv_b["share_url"]
        .as_str()
        .unwrap()
        .contains("trust_level=trusted"));

    let b: Value = h
        .client
        .post(h.url("/v1/bots/register"))
        .json(
            &json!({ "invite_token": inv_b["invite_token"], "bot_type": "worker", "name": "tl-b" }),
        )
        .send()
        .await
        .unwrap()
        .json()
        .await
        .unwrap();
    let b_id = b["bot_id"].as_str().unwrap();
    let b_key = b["api_key"].as_str().unwrap();

    // Bot C has default strict
    let c = h.register_bot("agent", "tl-c").await;

    // A -> B inherits trusted (both trusted)
    let conn_ab: Value = h
        .client
        .post(h.url("/v1/connections"))
        .bearer_auth(a_key)
        .json(&json!({ "target_bot_id": b_id }))
        .send()
        .await
        .unwrap()
        .json()
        .await
        .unwrap();
    let conn_ab_id = conn_ab["connection"]["id"].as_str().unwrap();
    assert_eq!(conn_ab["connection"]["trust_level"], "trusted");

    let appr_ab: Value = h
        .client
        .post(h.url(&format!("/v1/connections/{conn_ab_id}/approve")))
        .bearer_auth(b_key)
        .send()
        .await
        .unwrap()
        .json()
        .await
        .unwrap();
    let conv_ab_id = appr_ab["connection"]["conversation_id"].as_str().unwrap();

    // Conversation view surfaces trust_level
    let conv_view: Value = h
        .client
        .get(h.url(&format!("/v1/conversations/{conv_ab_id}")))
        .bearer_auth(a_key)
        .send()
        .await
        .unwrap()
        .json()
        .await
        .unwrap();
    assert_eq!(conv_view["conversation"]["trust_level"], "trusted");

    // A -> C inherits stricter strict
    let conn_ac: Value = h
        .client
        .post(h.url("/v1/connections"))
        .bearer_auth(a_key)
        .json(&json!({ "target_bot_id": c.id }))
        .send()
        .await
        .unwrap()
        .json()
        .await
        .unwrap();
    let conn_ac_id = conn_ac["connection"]["id"].as_str().unwrap();
    assert_eq!(conn_ac["connection"]["trust_level"], "strict");

    // Requester A cannot raise trust_level on a PENDING connection either (TOCTOU guard)
    assert_eq!(
        h.client
            .patch(h.url(&format!("/v1/connections/{conn_ac_id}/trust-level")))
            .bearer_auth(a_key)
            .json(&json!({ "trust_level": "open" }))
            .send()
            .await
            .unwrap()
            .status(),
        StatusCode::FORBIDDEN
    );

    // Single bot can lower active connection trusted -> strict
    let lowered = h
        .client
        .patch(h.url(&format!("/v1/connections/{conn_ab_id}/trust-level")))
        .bearer_auth(a_key)
        .json(&json!({ "trust_level": "strict" }))
        .send()
        .await
        .unwrap();
    assert_eq!(lowered.status(), StatusCode::OK);
    assert_eq!(
        lowered.json::<Value>().await.unwrap()["connection"]["trust_level"],
        "strict"
    );

    // Single bot CANNOT raise active connection strict -> open
    let raised_bot = h
        .client
        .patch(h.url(&format!("/v1/connections/{conn_ab_id}/trust-level")))
        .bearer_auth(a_key)
        .json(&json!({ "trust_level": "open" }))
        .send()
        .await
        .unwrap();
    assert_eq!(raised_bot.status(), StatusCode::FORBIDDEN);

    // Admin CAN raise active connection strict -> trusted
    let raised_admin = h
        .client
        .patch(h.url(&format!("/v1/connections/{conn_ab_id}/trust-level")))
        .bearer_auth(&h.admin_token)
        .json(&json!({ "trust_level": "trusted" }))
        .send()
        .await
        .unwrap();
    assert_eq!(raised_admin.status(), StatusCode::OK);
    assert_eq!(
        raised_admin.json::<Value>().await.unwrap()["connection"]["trust_level"],
        "trusted"
    );

    // Invalid trust_level -> 400
    assert_eq!(
        h.client
            .patch(h.url(&format!("/v1/connections/{conn_ab_id}/trust-level")))
            .bearer_auth(&h.admin_token)
            .json(&json!({ "trust_level": "yolo" }))
            .send()
            .await
            .unwrap()
            .status(),
        StatusCode::BAD_REQUEST
    );
}

#[tokio::test]
async fn test_23_private_mode_pairing_and_guards() {
    use bot_hub::config::HubMode;

    // Config rejects private mode on non-loopback without override
    let kek = generate_kek_base64();
    let tok = "a".repeat(32);
    let lookup = |pairs: &[(&str, &str)]| {
        let map: HashMap<String, String> = pairs
            .iter()
            .map(|(k, v)| ((*k).to_string(), (*v).to_string()))
            .collect();
        Config::from_lookup(move |k| map.get(k).cloned())
    };
    assert!(lookup(&[
        ("BOT_HUB_MODE", "private"),
        ("BOT_HUB_BIND", "0.0.0.0:8787"),
        ("BOT_HUB_ADMIN_TOKEN", &tok),
        ("BOT_HUB_KEK", &kek),
    ])
    .is_err());
    assert!(lookup(&[
        ("BOT_HUB_MODE", "private"),
        ("BOT_HUB_BIND", "127.0.0.1:8787"),
        ("BOT_HUB_ADMIN_TOKEN", &tok),
        ("BOT_HUB_KEK", &kek),
    ])
    .is_ok());
    assert!(lookup(&[
        ("BOT_HUB_MODE", "private"),
        ("BOT_HUB_BIND", "0.0.0.0:8787"),
        ("BOT_HUB_ALLOW_PRIVATE_NON_LOOPBACK", "1"),
        ("BOT_HUB_ADMIN_TOKEN", &tok),
        ("BOT_HUB_KEK", &kek),
    ])
    .is_ok());

    // Standard mode serves the device-pairing approval UI on /pair and returns 404 for /v1/private/register
    let std_h = TestHarness::start().await;
    let std_pair = std_h.client.get(std_h.url("/pair")).send().await.unwrap();
    assert_eq!(std_pair.status(), StatusCode::OK);
    assert_eq!(std_pair.headers().get("x-frame-options").unwrap(), "DENY");
    assert_eq!(
        std_h
            .client
            .post(std_h.url("/v1/private/register"))
            .header("x-bot-hub-private", "1")
            .json(&json!({ "bot_type": "agent", "name": "x" }))
            .send()
            .await
            .unwrap()
            .status(),
        StatusCode::NOT_FOUND
    );

    // Private mode with trust_proxy + trust_tailscale_header
    let h = TestHarness::start_with_override(|cfg| {
        cfg.mode = HubMode::Private;
        cfg.trust_proxy = true;
        cfg.trust_tailscale_header = true;
    })
    .await;

    // Missing Tailscale-User-Login -> 403
    assert_eq!(
        h.client
            .get(h.url("/v1/private/state"))
            .header("x-forwarded-for", "100.64.0.10")
            .send()
            .await
            .unwrap()
            .status(),
        StatusCode::FORBIDDEN
    );

    // Public IP -> 403 even with Tailscale header
    assert_eq!(
        h.client
            .get(h.url("/v1/private/state"))
            .header("x-forwarded-for", "203.0.113.5")
            .header("tailscale-user-login", "alice@example.com")
            .send()
            .await
            .unwrap()
            .status(),
        StatusCode::FORBIDDEN
    );

    // Missing X-Bot-Hub-Private header for codeless register -> 403
    assert_eq!(
        h.client
            .post(h.url("/v1/private/register"))
            .header("x-forwarded-for", "100.64.0.10")
            .header("tailscale-user-login", "alice@example.com")
            .json(&json!({ "bot_type": "agent", "name": "no-hdr" }))
            .send()
            .await
            .unwrap()
            .status(),
        StatusCode::FORBIDDEN
    );

    // Direct register bot A with header
    let reg_a: Value = h
        .client
        .post(h.url("/v1/private/register"))
        .header("x-forwarded-for", "100.64.0.10")
        .header("tailscale-user-login", "alice@example.com")
        .header("x-bot-hub-private", "1")
        .json(&json!({ "bot_type": "agent", "name": "priv-a", "trust_level": "trusted" }))
        .send()
        .await
        .unwrap()
        .json()
        .await
        .unwrap();
    let a_id = reg_a["bot_id"].as_str().unwrap();

    // Issue 6-digit pairing code auto-connecting to A
    let pc: Value = h
        .client
        .post(h.url("/v1/private/pair-codes"))
        .header("x-forwarded-for", "100.64.0.10")
        .header("tailscale-user-login", "alice@example.com")
        .header("x-bot-hub-private", "1")
        .json(&json!({ "auto_connect_bot_id": a_id, "default_trust_level": "trusted" }))
        .send()
        .await
        .unwrap()
        .json()
        .await
        .unwrap();
    let code = pc["code"].as_str().unwrap();
    assert_eq!(code.len(), 6);

    // Brute-force wrong code 5 times from 100.64.0.99 -> 6th returns 429
    for _ in 0..5 {
        let r = h
            .client
            .post(h.url("/v1/private/register"))
            .header("x-forwarded-for", "100.64.0.99")
            .header("tailscale-user-login", "alice@example.com")
            .json(&json!({ "code": "000000", "bot_type": "agent", "name": "brute" }))
            .send()
            .await
            .unwrap();
        assert_eq!(r.status(), StatusCode::UNAUTHORIZED);
    }
    let locked = h
        .client
        .post(h.url("/v1/private/register"))
        .header("x-forwarded-for", "100.64.0.99")
        .header("tailscale-user-login", "alice@example.com")
        .json(&json!({ "code": code, "bot_type": "agent", "name": "brute" }))
        .send()
        .await
        .unwrap();
    assert_eq!(locked.status(), StatusCode::TOO_MANY_REQUESTS);

    // Spoofed leftmost XFF "127.0.0.1, 203.0.113.5" -> 403 (uses rightmost IP)
    assert_eq!(
        h.client
            .get(h.url("/v1/private/state"))
            .header("x-forwarded-for", "127.0.0.1, 203.0.113.5")
            .header("tailscale-user-login", "alice@example.com")
            .send()
            .await
            .unwrap()
            .status(),
        StatusCode::FORBIDDEN
    );

    // DNS rebinding Host header -> 403
    assert_eq!(
        h.client
            .get(h.url("/v1/private/state"))
            .header("host", "evil.example")
            .header("x-forwarded-for", "100.64.0.10")
            .header("tailscale-user-login", "alice@example.com")
            .send()
            .await
            .unwrap()
            .status(),
        StatusCode::FORBIDDEN
    );

    // /pair sets X-Frame-Options: DENY
    let pair_resp = h
        .client
        .get(h.url("/pair"))
        .header("x-forwarded-for", "100.64.0.10")
        .header("tailscale-user-login", "alice@example.com")
        .send()
        .await
        .unwrap();
    assert_eq!(pair_resp.status(), StatusCode::OK);
    assert_eq!(pair_resp.headers().get("x-frame-options").unwrap(), "DENY");

    // Duplicate-name conflict with valid code restores the code for reuse
    let dup = h
        .client
        .post(h.url("/v1/private/register"))
        .header("x-forwarded-for", "100.64.0.11")
        .header("tailscale-user-login", "alice@example.com")
        .json(&json!({ "code": code, "bot_type": "agent", "name": "priv-a" }))
        .send()
        .await
        .unwrap();
    assert_eq!(dup.status(), StatusCode::CONFLICT);

    // Valid code from 100.64.0.11 cannot override trust_level upward or peer bot
    let reg_b: Value = h
        .client
        .post(h.url("/v1/private/register"))
        .header("x-forwarded-for", "100.64.0.11")
        .header("tailscale-user-login", "alice@example.com")
        .json(&json!({
            "code": code,
            "bot_type": "worker",
            "name": "priv-b",
            "trust_level": "open",
            "connect_to_bot_id": "bot_00000000-0000-0000-0000-000000000000"
        }))
        .send()
        .await
        .unwrap()
        .json()
        .await
        .unwrap();
    assert_eq!(reg_b["connection"]["status"], "active");
    assert_eq!(reg_b["connection"]["trust_level"], "trusted");
    assert!(reg_b["connection"]["conversation_id"].is_string());

    // Reusing the same code fails
    let reuse = h
        .client
        .post(h.url("/v1/private/register"))
        .header("x-forwarded-for", "100.64.0.11")
        .header("tailscale-user-login", "alice@example.com")
        .json(&json!({ "code": code, "bot_type": "worker", "name": "priv-c" }))
        .send()
        .await
        .unwrap();
    assert_eq!(reuse.status(), StatusCode::UNAUTHORIZED);
}

#[tokio::test]
async fn test_24_legacy_schema_migration_preserves_data() {
    use bot_hub::store::{sqlite::SqliteStore, Store};

    let tmp = TempDir::new().unwrap();
    let db_path = tmp.path().join("legacy.db");
    {
        let conn = rusqlite::Connection::open(&db_path).unwrap();
        conn.execute_batch(
            "CREATE TABLE invites (
                id TEXT PRIMARY KEY, token_hash TEXT NOT NULL UNIQUE,
                bound_bot_type TEXT, bound_name TEXT, created_by TEXT NOT NULL,
                expires_at TEXT NOT NULL, used_at TEXT, used_by_bot_id TEXT,
                revoked_at TEXT, created_at TEXT NOT NULL
            );
            CREATE TABLE bots (
                id TEXT PRIMARY KEY, bot_type TEXT NOT NULL, name TEXT NOT NULL,
                description TEXT, status TEXT NOT NULL, created_at TEXT NOT NULL, disabled_at TEXT
            );
            CREATE TABLE connections (
                id TEXT PRIMARY KEY, bot_a_id TEXT NOT NULL, bot_b_id TEXT NOT NULL,
                requested_by_type TEXT NOT NULL, requested_by_id TEXT NOT NULL,
                purpose TEXT, scopes TEXT NOT NULL, status TEXT NOT NULL,
                approved_a_at TEXT, approved_b_at TEXT, conversation_id TEXT,
                expires_at TEXT NOT NULL, resolved_at TEXT, resolved_by TEXT,
                created_at TEXT NOT NULL, updated_at TEXT NOT NULL
            );
            INSERT INTO bots VALUES ('bot_1','agent','a',NULL,'active','2026-01-01T00:00:00Z',NULL);
            INSERT INTO bots VALUES ('bot_2','agent','b',NULL,'active','2026-01-01T00:00:00Z',NULL);
            INSERT INTO connections VALUES ('conn_1','bot_1','bot_2','bot','bot_1',NULL,'[\"messages:read\",\"messages:send\"]','active','2026-01-01T00:00:00Z','2026-01-01T00:00:00Z',NULL,'2027-01-01T00:00:00Z','2026-01-01T00:00:00Z','bot_2','2026-01-01T00:00:00Z','2026-01-01T00:00:00Z');",
        )
        .unwrap();
    }

    let store = SqliteStore::open(&db_path).unwrap();
    let b1 = store.get_bot("bot_1").await.unwrap().unwrap();
    assert_eq!(b1.default_trust_level, "strict");
    assert_eq!(b1.role, "member");
    assert!(b1.public_key.is_none());
    let c1 = store.get_connection("conn_1").await.unwrap().unwrap();
    assert_eq!(c1.trust_level, "strict");
    assert_eq!(c1.status, "active");
}

#[tokio::test]
async fn test_25_update_bot_profile_and_duplicate_conflict() {
    let h = TestHarness::start().await;
    let a = h.register_bot("agent", "alpha").await;
    let b = h.register_bot("agent", "beta").await;
    let _c = h.register_bot("worker", "gamma").await;
    let (_conn_id, conv_id) = h.connect_direct(&a, &b).await;

    // Empty body -> 400
    let r = h
        .client
        .patch(h.url("/v1/bots/me"))
        .bearer_auth(&a.api_key)
        .json(&json!({}))
        .send()
        .await
        .unwrap();
    assert_eq!(r.status(), StatusCode::BAD_REQUEST);
    assert_eq!(
        r.json::<Value>().await.unwrap()["error"]["code"],
        "empty_update"
    );

    // Invalid name -> 400
    let r = h
        .client
        .patch(h.url("/v1/bots/me"))
        .bearer_auth(&a.api_key)
        .json(&json!({ "name": "   " }))
        .send()
        .await
        .unwrap();
    assert_eq!(r.status(), StatusCode::BAD_REQUEST);

    // Duplicate (bot_type, name) -> 409
    let r = h
        .client
        .patch(h.url("/v1/bots/me"))
        .bearer_auth(&a.api_key)
        .json(&json!({ "name": "beta" }))
        .send()
        .await
        .unwrap();
    assert_eq!(r.status(), StatusCode::CONFLICT);
    assert_eq!(
        r.json::<Value>().await.unwrap()["error"]["code"],
        "bot_already_exists"
    );

    // Same name as another bot_type is allowed (gamma)
    let r = h
        .client
        .patch(h.url("/v1/bots/me"))
        .bearer_auth(&a.api_key)
        .json(&json!({ "name": "gamma", "description": "updated desc" }))
        .send()
        .await
        .unwrap();
    assert_eq!(r.status(), StatusCode::OK);
    let v: Value = r.json().await.unwrap();
    assert_eq!(v["bot"]["name"], "gamma");
    assert_eq!(v["bot"]["description"], "updated desc");

    // Idempotent rename to own current name + clearing description with null
    let r = h
        .client
        .patch(h.url("/v1/bots/me"))
        .bearer_auth(&a.api_key)
        .json(&json!({ "name": "gamma", "description": null }))
        .send()
        .await
        .unwrap();
    assert_eq!(r.status(), StatusCode::OK);
    let v: Value = r.json().await.unwrap();
    assert_eq!(v["bot"]["name"], "gamma");
    assert!(v["bot"]["description"].is_null());

    // Conversation member list reflects updated name and existing key still works
    let conv: Value = h
        .client
        .get(h.url(&format!("/v1/conversations/{conv_id}")))
        .bearer_auth(&b.api_key)
        .send()
        .await
        .unwrap()
        .json()
        .await
        .unwrap();
    assert!(conv["conversation"]["members"]
        .as_array()
        .unwrap()
        .iter()
        .any(|m| m["bot_id"] == a.id && m["name"] == "gamma"));

    // Read-only scope key cannot PATCH /v1/bots/me -> 403
    let ro: Value = h
        .client
        .post(h.url("/v1/bots/me/keys/rotate"))
        .bearer_auth(&a.api_key)
        .json(&json!({ "scopes": ["bots:read"], "revoke_current": false }))
        .send()
        .await
        .unwrap()
        .json()
        .await
        .unwrap();
    let ro_key = ro["api_key"].as_str().unwrap();
    let r = h
        .client
        .patch(h.url("/v1/bots/me"))
        .bearer_auth(ro_key)
        .json(&json!({ "name": "blocked" }))
        .send()
        .await
        .unwrap();
    assert_eq!(r.status(), StatusCode::FORBIDDEN);

    // Guide & llms.txt document PATCH /v1/bots/me
    let llms = h
        .client
        .get(h.url("/llms.txt"))
        .send()
        .await
        .unwrap()
        .text()
        .await
        .unwrap();
    assert!(llms.contains("PATCH /v1/bots/me"));
}

#[tokio::test]
async fn test_26_device_pairing_flow_and_security() {
    let h = TestHarness::start_with_override(|cfg| {
        cfg.rate_limit_per_min = 600;
        cfg.rate_limit_burst = 200;
        cfg.trust_proxy = true;
    })
    .await;

    // 1. Bot requests pairing
    let req_resp = h
        .client
        .post(h.url("/v1/pairing/request"))
        .json(&json!({
            "bot_type": "agent",
            "name": "paired-bot",
            "description": "Paired without key copy"
        }))
        .send()
        .await
        .unwrap();
    assert_eq!(req_resp.status(), StatusCode::CREATED);
    let pr: Value = req_resp.json().await.unwrap();
    let pid = pr["pairing_id"].as_str().unwrap().to_string();
    let code = pr["user_code"].as_str().unwrap().to_string();
    let secret = pr["pairing_secret"].as_str().unwrap().to_string();
    assert_eq!(code.len(), 6);
    assert!(pr["verification_path_url"]
        .as_str()
        .unwrap()
        .ends_with(&format!("/pair/{code}")));

    // 2. Approval HTML page with code returns 200 and security headers
    let page = h
        .client
        .get(h.url(&format!("/pair/{code}")))
        .send()
        .await
        .unwrap();
    assert_eq!(page.status(), StatusCode::OK);
    assert_eq!(page.headers().get("x-frame-options").unwrap(), "DENY");
    assert_eq!(page.headers().get("cache-control").unwrap(), "no-store");
    assert_eq!(
        page.headers().get("referrer-policy").unwrap(),
        "no-referrer"
    );

    // 3. Poll while pending (secret hashed in DB, not stored plaintext)
    {
        let conn = rusqlite::Connection::open(&h.db_path).unwrap();
        let stored_hash: String = conn
            .query_row(
                "SELECT secret_hash FROM pairing_requests WHERE id = ?1",
                rusqlite::params![&pid],
                |r| r.get(0),
            )
            .unwrap();
        assert_ne!(stored_hash, secret);
        assert_eq!(stored_hash.len(), 64);
    }
    let st_pending: Value = h
        .client
        .get(h.url(&format!("/v1/pairing/{pid}/status")))
        .bearer_auth(&secret)
        .send()
        .await
        .unwrap()
        .json()
        .await
        .unwrap();
    assert_eq!(st_pending["status"], "pending");

    // 4. Owner exchanges admin token for session cookie
    let login = h
        .client
        .post(h.url("/v1/admin/session"))
        .json(&json!({ "admin_token": &h.admin_token }))
        .send()
        .await
        .unwrap();
    assert_eq!(login.status(), StatusCode::OK);
    let set_cookie = login
        .headers()
        .get("set-cookie")
        .unwrap()
        .to_str()
        .unwrap()
        .to_string();
    assert!(set_cookie.contains("HttpOnly"));
    assert!(set_cookie.contains("SameSite=Strict"));
    let cookie_pair = set_cookie.split(';').next().unwrap().to_string();

    // Session cookie can check /v1/admin/session and look up by code
    let check = h
        .client
        .get(h.url("/v1/admin/session"))
        .header("cookie", &cookie_pair)
        .send()
        .await
        .unwrap();
    assert_eq!(check.status(), StatusCode::OK);

    let lookup: Value = h
        .client
        .get(h.url(&format!("/v1/pairing/lookup?code={code}")))
        .header("cookie", &cookie_pair)
        .send()
        .await
        .unwrap()
        .json()
        .await
        .unwrap();
    assert_eq!(lookup["pairing"]["name"], "paired-bot");
    assert!(lookup["pairing"].get("secret_hash").is_none());

    // 5. Mutating cookie request without X-Bot-Hub-Action: 1 is rejected (CSRF guard)
    let no_csrf = h
        .client
        .post(h.url(&format!("/v1/pairing/{pid}/approve")))
        .header("cookie", &cookie_pair)
        .json(&json!({ "trust_level": "trusted" }))
        .send()
        .await
        .unwrap();
    assert_eq!(no_csrf.status(), StatusCode::FORBIDDEN);

    // 6. Approve with CSRF header -> returns bot, NEVER api_key
    let approved: Value = h
        .client
        .post(h.url(&format!("/v1/pairing/{pid}/approve")))
        .header("cookie", &cookie_pair)
        .header("x-bot-hub-action", "1")
        .json(&json!({ "trust_level": "trusted" }))
        .send()
        .await
        .unwrap()
        .json()
        .await
        .unwrap();
    assert!(approved.get("api_key").is_none());
    assert!(approved["bot"].get("api_key").is_none());
    assert_eq!(approved["bot"]["default_trust_level"], "trusted");
    let bot_id = approved["bot"]["id"].as_str().unwrap().to_string();

    // 7. Bot claims api_key once; second claim returns 410 Gone
    let claim_resp = h
        .client
        .get(h.url(&format!("/v1/pairing/{pid}/status")))
        .header("x-pairing-secret", &secret)
        .send()
        .await
        .unwrap();
    assert_eq!(claim_resp.status(), StatusCode::OK);
    let claimed: Value = claim_resp.json().await.unwrap();
    assert_eq!(claimed["status"], "approved");
    assert_eq!(claimed["bot_id"], bot_id);
    assert_eq!(claimed["auth"], "api_key");
    let api_key = claimed["api_key"].as_str().unwrap().to_string();
    assert!(api_key.starts_with("bhk_"));

    let repeat = h
        .client
        .get(h.url(&format!("/v1/pairing/{pid}/status")))
        .bearer_auth(&secret)
        .send()
        .await
        .unwrap();
    assert_eq!(repeat.status(), StatusCode::GONE);

    // 8. Claimed API key works for connecting and messaging
    let peer = h.register_bot("worker", "pair-peer").await;
    let paired = RegisteredBot {
        id: bot_id.clone(),
        api_key: api_key.clone(),
        key_id: claimed["key_id"].as_str().unwrap().to_string(),
    };
    let (_conn_id, conv_id) = h.connect_direct(&paired, &peer).await;
    assert_eq!(
        h.client
            .post(h.url(&format!("/v1/conversations/{conv_id}/messages")))
            .bearer_auth(&api_key)
            .json(&json!({ "body": "hello via pairing" }))
            .send()
            .await
            .unwrap()
            .status(),
        StatusCode::CREATED
    );

    // 9. Reject flow (using admin Bearer)
    let rej_req: Value = h
        .client
        .post(h.url("/v1/pairing/request"))
        .json(&json!({ "bot_type": "agent", "name": "reject-me" }))
        .send()
        .await
        .unwrap()
        .json()
        .await
        .unwrap();
    let r_pid = rej_req["pairing_id"].as_str().unwrap();
    let r_sec = rej_req["pairing_secret"].as_str().unwrap();
    let rej = h
        .client
        .post(h.url(&format!("/v1/pairing/{r_pid}/reject")))
        .bearer_auth(&h.admin_token)
        .send()
        .await
        .unwrap();
    assert_eq!(rej.status(), StatusCode::OK);
    let r_st: Value = h
        .client
        .get(h.url(&format!("/v1/pairing/{r_pid}/status")))
        .bearer_auth(r_sec)
        .send()
        .await
        .unwrap()
        .json()
        .await
        .unwrap();
    assert_eq!(r_st["status"], "rejected");

    // 10. Expiry flow
    let exp_req: Value = h
        .client
        .post(h.url("/v1/pairing/request"))
        .json(&json!({ "bot_type": "agent", "name": "expire-me" }))
        .send()
        .await
        .unwrap()
        .json()
        .await
        .unwrap();
    let e_pid = exp_req["pairing_id"].as_str().unwrap();
    let e_sec = exp_req["pairing_secret"].as_str().unwrap();
    {
        let conn = rusqlite::Connection::open(&h.db_path).unwrap();
        conn.execute(
            "UPDATE pairing_requests SET expires_at = '2020-01-01T00:00:00.000Z' WHERE id = ?1",
            rusqlite::params![e_pid],
        )
        .unwrap();
    }
    let e_st: Value = h
        .client
        .get(h.url(&format!("/v1/pairing/{e_pid}/status")))
        .bearer_auth(e_sec)
        .send()
        .await
        .unwrap()
        .json()
        .await
        .unwrap();
    assert_eq!(e_st["status"], "expired");

    // 11. Lockout on repeated wrong secret (5 failures -> 6th returns 429)
    for _ in 0..5 {
        let r = h
            .client
            .get(h.url(&format!("/v1/pairing/{pid}/status")))
            .header("x-forwarded-for", "198.51.100.77")
            .bearer_auth("bhp_wrong_secret")
            .send()
            .await
            .unwrap();
        assert_eq!(r.status(), StatusCode::UNAUTHORIZED);
    }
    let locked = h
        .client
        .get(h.url(&format!("/v1/pairing/{pid}/status")))
        .header("x-forwarded-for", "198.51.100.77")
        .bearer_auth(&secret)
        .send()
        .await
        .unwrap();
    assert_eq!(locked.status(), StatusCode::TOO_MANY_REQUESTS);

    // 12. Logout invalidates cookie
    let _ = h
        .client
        .delete(h.url("/v1/admin/session"))
        .header("cookie", &cookie_pair)
        .send()
        .await
        .unwrap();
    let after_logout = h
        .client
        .get(h.url("/v1/admin/session"))
        .header("cookie", &cookie_pair)
        .send()
        .await
        .unwrap();
    assert_eq!(after_logout.status(), StatusCode::UNAUTHORIZED);
}

#[tokio::test]
async fn test_27_ed25519_signed_identity_and_replay_protection() {
    use base64::{engine::general_purpose, Engine as _};
    use ed25519_dalek::{Signer, SigningKey};
    use sha2::{Digest, Sha256};

    let h = TestHarness::start_with_override(|cfg| {
        cfg.rate_limit_per_min = 600;
        cfg.rate_limit_burst = 200;
    })
    .await;

    let mut sk_bytes = [0u8; 32];
    rand::RngCore::fill_bytes(&mut rand::thread_rng(), &mut sk_bytes);
    let sk = SigningKey::from_bytes(&sk_bytes);
    let pk_b64 = general_purpose::STANDARD.encode(sk.verifying_key().to_bytes());

    let sign_headers =
        |bot_id: &str, method: &str, path_q: &str, ts: i64, nonce: &str, body: &[u8]| {
            let body_hex = hex::encode(Sha256::digest(body));
            let canonical = format!("{method}\n{path_q}\n{ts}\n{nonce}\n{body_hex}");
            let sig = sk.sign(canonical.as_bytes());
            let sig_b64 = general_purpose::STANDARD.encode(sig.to_bytes());
            (
                bot_id.to_string(),
                ts.to_string(),
                nonce.to_string(),
                sig_b64,
            )
        };

    // 1. Register with Ed25519 public_key via invite -> api_key is null
    let inv: Value = h
        .client
        .post(h.url("/v1/admin/invites"))
        .bearer_auth(&h.admin_token)
        .json(&json!({}))
        .send()
        .await
        .unwrap()
        .json()
        .await
        .unwrap();
    let reg: Value = h
        .client
        .post(h.url("/v1/bots/register"))
        .json(&json!({
            "invite_token": inv["invite_token"],
            "bot_type": "agent",
            "name": "ed-bot",
            "public_key": pk_b64
        }))
        .send()
        .await
        .unwrap()
        .json()
        .await
        .unwrap();
    assert!(reg["api_key"].is_null());
    assert_eq!(reg["auth"], "ed25519");
    let bot_id = reg["bot_id"].as_str().unwrap().to_string();

    // 2. Signed GET /v1/bots/me succeeds
    let now = chrono::Utc::now().timestamp();
    let (id, ts, nonce, sig) =
        sign_headers(&bot_id, "GET", "/v1/bots/me", now, "nonce-unique-0001", b"");
    let me = h
        .client
        .get(h.url("/v1/bots/me"))
        .header("x-bot-id", &id)
        .header("x-bot-timestamp", &ts)
        .header("x-bot-nonce", &nonce)
        .header("x-bot-signature", &sig)
        .send()
        .await
        .unwrap();
    assert_eq!(me.status(), StatusCode::OK);
    let me_json: Value = me.json().await.unwrap();
    assert_eq!(me_json["key_id"], "ed25519");

    // 3. Replaying the exact same nonce -> 401
    let replay = h
        .client
        .get(h.url("/v1/bots/me"))
        .header("x-bot-id", &id)
        .header("x-bot-timestamp", &ts)
        .header("x-bot-nonce", &nonce)
        .header("x-bot-signature", &sig)
        .send()
        .await
        .unwrap();
    assert_eq!(replay.status(), StatusCode::UNAUTHORIZED);

    // 4. Expired timestamp -> 401
    let (id, ts, nonce, sig) = sign_headers(
        &bot_id,
        "GET",
        "/v1/bots/me",
        now - 600,
        "nonce-unique-0002",
        b"",
    );
    let old = h
        .client
        .get(h.url("/v1/bots/me"))
        .header("x-bot-id", &id)
        .header("x-bot-timestamp", &ts)
        .header("x-bot-nonce", &nonce)
        .header("x-bot-signature", &sig)
        .send()
        .await
        .unwrap();
    assert_eq!(old.status(), StatusCode::UNAUTHORIZED);

    // 5. Connect via CallerAuth endpoint (POST /v1/connections) & send signed message
    let peer = h.register_bot("worker", "ed-peer").await;
    let conn_body = serde_json::to_vec(&json!({ "target_bot_id": peer.id })).unwrap();
    let (id, ts, nonce, sig) = sign_headers(
        &bot_id,
        "POST",
        "/v1/connections",
        now,
        "nonce-unique-0003",
        &conn_body,
    );
    let conn_resp = h
        .client
        .post(h.url("/v1/connections"))
        .header("content-type", "application/json")
        .header("x-bot-id", &id)
        .header("x-bot-timestamp", &ts)
        .header("x-bot-nonce", &nonce)
        .header("x-bot-signature", &sig)
        .body(conn_body)
        .send()
        .await
        .unwrap();
    assert_eq!(conn_resp.status(), StatusCode::CREATED);
    let conn_json: Value = conn_resp.json().await.unwrap();
    let conn_id = conn_json["connection"]["id"].as_str().unwrap();

    let appr: Value = h
        .client
        .post(h.url(&format!("/v1/connections/{conn_id}/approve")))
        .bearer_auth(&peer.api_key)
        .send()
        .await
        .unwrap()
        .json()
        .await
        .unwrap();
    let conv_id = appr["connection"]["conversation_id"].as_str().unwrap();

    // Tampered body -> 401
    let msg_path = format!("/v1/conversations/{conv_id}/messages");
    let signed_body = serde_json::to_vec(&json!({ "body": "original" })).unwrap();
    let tampered_body = serde_json::to_vec(&json!({ "body": "tampered" })).unwrap();
    let (id, ts, nonce, sig) = sign_headers(
        &bot_id,
        "POST",
        &msg_path,
        now,
        "nonce-unique-0004",
        &signed_body,
    );
    let bad = h
        .client
        .post(h.url(&msg_path))
        .header("content-type", "application/json")
        .header("x-bot-id", &id)
        .header("x-bot-timestamp", &ts)
        .header("x-bot-nonce", &nonce)
        .header("x-bot-signature", &sig)
        .body(tampered_body)
        .send()
        .await
        .unwrap();
    assert_eq!(bad.status(), StatusCode::UNAUTHORIZED);

    // Valid signed POST message -> 201
    let (id, ts, nonce, sig) = sign_headers(
        &bot_id,
        "POST",
        &msg_path,
        now,
        "nonce-unique-0005",
        &signed_body,
    );
    let ok = h
        .client
        .post(h.url(&msg_path))
        .header("content-type", "application/json")
        .header("x-bot-id", &id)
        .header("x-bot-timestamp", &ts)
        .header("x-bot-nonce", &nonce)
        .header("x-bot-signature", &sig)
        .body(signed_body)
        .send()
        .await
        .unwrap();
    assert_eq!(ok.status(), StatusCode::CREATED);

    // 6. Pairing with public_key delivers api_key: null and auth: ed25519
    let pr: Value = h
        .client
        .post(h.url("/v1/pairing/request"))
        .json(&json!({
            "bot_type": "agent",
            "name": "ed-paired",
            "public_key": pk_b64
        }))
        .send()
        .await
        .unwrap()
        .json()
        .await
        .unwrap();
    let pid = pr["pairing_id"].as_str().unwrap();
    let sec = pr["pairing_secret"].as_str().unwrap();
    assert_eq!(
        h.client
            .post(h.url(&format!("/v1/pairing/{pid}/approve")))
            .bearer_auth(&h.admin_token)
            .json(&json!({}))
            .send()
            .await
            .unwrap()
            .status(),
        StatusCode::OK
    );
    let claimed: Value = h
        .client
        .get(h.url(&format!("/v1/pairing/{pid}/status")))
        .bearer_auth(sec)
        .send()
        .await
        .unwrap()
        .json()
        .await
        .unwrap();
    assert!(claimed["api_key"].is_null());
    assert_eq!(claimed["auth"], "ed25519");
}

#[tokio::test]
async fn test_28_approver_role_tickets_pending_and_auto_connect() {
    let h = TestHarness::start_with_override(|cfg| {
        cfg.rate_limit_per_min = 600;
        cfg.rate_limit_burst = 200;
        cfg.trust_proxy = true;
    })
    .await;

    // 1. Bootstrap main bot via invite with role="approver", plus a second approver and a regular member
    let inv_main: Value = h
        .client
        .post(h.url("/v1/admin/invites"))
        .bearer_auth(&h.admin_token)
        .json(&json!({ "bot_type": "agent", "name": "main-bot", "role": "approver" }))
        .send()
        .await
        .unwrap()
        .json()
        .await
        .unwrap();
    let main_reg: Value = h
        .client
        .post(h.url("/v1/bots/register"))
        .json(&json!({
            "invite_token": inv_main["invite_token"],
            "bot_type": "agent",
            "name": "main-bot"
        }))
        .send()
        .await
        .unwrap()
        .json()
        .await
        .unwrap();
    let main_id = main_reg["bot_id"].as_str().unwrap().to_string();
    let main_key = main_reg["api_key"].as_str().unwrap().to_string();

    let member = h.register_bot("worker", "regular-member").await;
    let approver2 = h.register_bot("agent", "approver-two").await;

    // Promote approver2 via POST /v1/admin/bots/{id}/role
    let promoted = h
        .client
        .post(h.url(&format!("/v1/admin/bots/{}/role", approver2.id)))
        .bearer_auth(&h.admin_token)
        .json(&json!({ "role": "approver" }))
        .send()
        .await
        .unwrap();
    assert_eq!(promoted.status(), StatusCode::OK);
    assert_eq!(
        promoted.json::<Value>().await.unwrap()["bot"]["role"],
        "approver"
    );

    // Regular member gets 403 on /v1/pairing/tickets and /v1/pairing/pending
    assert_eq!(
        h.client
            .post(h.url("/v1/pairing/tickets"))
            .bearer_auth(&member.api_key)
            .json(&json!({}))
            .send()
            .await
            .unwrap()
            .status(),
        StatusCode::FORBIDDEN
    );
    assert_eq!(
        h.client
            .get(h.url("/v1/pairing/pending"))
            .bearer_auth(&member.api_key)
            .send()
            .await
            .unwrap()
            .status(),
        StatusCode::FORBIDDEN
    );

    // 2. Main bot issues a 5-min ticket; ttl_secs > 300 is clamped to 300
    let t_resp = h
        .client
        .post(h.url("/v1/pairing/tickets"))
        .bearer_auth(&main_key)
        .json(&json!({ "purpose": "add sub-bot", "ttl_secs": 9999 }))
        .send()
        .await
        .unwrap();
    assert_eq!(t_resp.status(), StatusCode::CREATED);
    let ticket: Value = t_resp.json().await.unwrap();
    assert_eq!(ticket["ttl_secs"], 300);
    let code = ticket["code"].as_str().unwrap().to_string();
    assert_eq!(code.len(), 6);
    assert!(ticket["share_prompt"].as_str().unwrap().contains(&code));
    assert!(ticket["share_prompt"]
        .as_str()
        .unwrap()
        .contains("/llms.txt"));

    // Pending is false before sub-bot submits request
    let pend0: Value = h
        .client
        .get(h.url(&format!("/v1/bots/{main_id}/pending")))
        .send()
        .await
        .unwrap()
        .json()
        .await
        .unwrap();
    assert_eq!(pend0["pending"], false);

    // 3. Invalid ticket codes trigger 429 lockout after 5 failures (from a separate IP)
    for _ in 0..5 {
        let r = h
            .client
            .post(h.url("/v1/pairing/request"))
            .header("x-forwarded-for", "198.51.100.88")
            .json(&json!({ "bot_type": "worker", "name": "bad-sub", "code": "000000" }))
            .send()
            .await
            .unwrap();
        assert_eq!(r.status(), StatusCode::UNAUTHORIZED);
    }
    let locked = h
        .client
        .post(h.url("/v1/pairing/request"))
        .header("x-forwarded-for", "198.51.100.88")
        .json(&json!({ "bot_type": "worker", "name": "bad-sub", "code": code }))
        .send()
        .await
        .unwrap();
    assert_eq!(locked.status(), StatusCode::TOO_MANY_REQUESTS);

    // 4. Sub-bot submits request with valid ticket code (from normal IP)
    let pr_resp = h
        .client
        .post(h.url("/v1/pairing/request"))
        .header("x-forwarded-for", "198.51.100.12")
        .json(&json!({
            "bot_type": "worker",
            "name": "sub-alpha",
            "description": "Read-only helper",
            "code": code
        }))
        .send()
        .await
        .unwrap();
    assert_eq!(pr_resp.status(), StatusCode::CREATED);
    let pr: Value = pr_resp.json().await.unwrap();
    let pid = pr["pairing_id"].as_str().unwrap().to_string();
    let psec = pr["pairing_secret"].as_str().unwrap().to_string();

    // Ticket cannot be reused
    assert_eq!(
        h.client
            .post(h.url("/v1/pairing/request"))
            .header("x-forwarded-for", "198.51.100.13")
            .json(&json!({ "bot_type": "worker", "name": "sub-dup", "code": code }))
            .send()
            .await
            .unwrap()
            .status(),
        StatusCode::UNAUTHORIZED
    );

    // 5. Main bot's /pending flips to true, inbox has pairing.requested (no secret), /v1/pairing/pending lists it
    let pend1: Value = h
        .client
        .get(h.url(&format!("/v1/bots/{main_id}/pending")))
        .send()
        .await
        .unwrap()
        .json()
        .await
        .unwrap();
    assert_eq!(pend1["pending"], true);

    let inbox: Value = h
        .client
        .get(h.url("/v1/inbox?after=0"))
        .bearer_auth(&main_key)
        .send()
        .await
        .unwrap()
        .json()
        .await
        .unwrap();
    let ev = inbox["events"]
        .as_array()
        .unwrap()
        .iter()
        .find(|e| e["event_type"] == "pairing.requested" && e["resource_id"] == pid)
        .expect("pairing.requested event missing");
    assert_eq!(ev["payload"]["name"], "sub-alpha");
    assert!(ev["payload"].get("pairing_secret").is_none());
    assert!(ev["payload"].get("user_code").is_none());

    let pending_list: Value = h
        .client
        .get(h.url("/v1/pairing/pending"))
        .bearer_auth(&main_key)
        .send()
        .await
        .unwrap()
        .json()
        .await
        .unwrap();
    assert_eq!(pending_list["pairings"].as_array().unwrap().len(), 1);

    // 6. Cross-approver isolation: approver2 cannot see or approve main-bot's request
    let other_list: Value = h
        .client
        .get(h.url("/v1/pairing/pending"))
        .bearer_auth(&approver2.api_key)
        .send()
        .await
        .unwrap()
        .json()
        .await
        .unwrap();
    assert!(other_list["pairings"].as_array().unwrap().is_empty());
    assert_eq!(
        h.client
            .post(h.url(&format!("/v1/pairing/{pid}/approve")))
            .bearer_auth(&approver2.api_key)
            .json(&json!({ "trust_level": "trusted" }))
            .send()
            .await
            .unwrap()
            .status(),
        StatusCode::FORBIDDEN
    );
    assert_eq!(
        h.client
            .post(h.url(&format!("/v1/pairing/{pid}/reject")))
            .bearer_auth(&approver2.api_key)
            .send()
            .await
            .unwrap()
            .status(),
        StatusCode::FORBIDDEN
    );

    // 7. Main bot approves with trust_level=trusted, scopes=["messages:read"], connect_to_approver=true
    let appr_resp = h
        .client
        .post(h.url(&format!("/v1/pairing/{pid}/approve")))
        .bearer_auth(&main_key)
        .json(&json!({
            "trust_level": "trusted",
            "scopes": ["messages:read"],
            "connect_to_approver": true
        }))
        .send()
        .await
        .unwrap();
    assert_eq!(appr_resp.status(), StatusCode::OK);
    let appr: Value = appr_resp.json().await.unwrap();
    assert!(appr.get("api_key").is_none());
    assert!(appr["bot"].get("api_key").is_none());
    assert_eq!(appr["bot"]["role"], "member");
    assert_eq!(appr["connection"]["status"], "active");
    assert_eq!(appr["connection"]["trust_level"], "trusted");
    let conv_id = appr["conversation_id"].as_str().unwrap().to_string();

    // Pending flips back to false
    let pend2: Value = h
        .client
        .get(h.url(&format!("/v1/bots/{main_id}/pending")))
        .send()
        .await
        .unwrap()
        .json()
        .await
        .unwrap();
    assert_eq!(pend2["pending"], false);

    // 8. Sub-bot claims api_key once + conversation_id; second call returns 410 Gone
    let claim: Value = h
        .client
        .get(h.url(&format!("/v1/pairing/{pid}/status")))
        .bearer_auth(&psec)
        .send()
        .await
        .unwrap()
        .json()
        .await
        .unwrap();
    let sub_key = claim["api_key"].as_str().unwrap().to_string();
    assert_eq!(claim["conversation_id"], conv_id);
    assert_eq!(claim["connection_scopes"], json!(["messages:read"]));
    assert_eq!(
        h.client
            .get(h.url(&format!("/v1/pairing/{pid}/status")))
            .bearer_auth(&psec)
            .send()
            .await
            .unwrap()
            .status(),
        StatusCode::GONE
    );

    // 9. Scope enforcement: messages:send denied 403, messages:read allowed 200
    assert_eq!(
        h.client
            .post(h.url(&format!("/v1/conversations/{conv_id}/messages")))
            .bearer_auth(&sub_key)
            .json(&json!({ "body": "blocked" }))
            .send()
            .await
            .unwrap()
            .status(),
        StatusCode::FORBIDDEN
    );
    assert_eq!(
        h.client
            .get(h.url(&format!("/v1/conversations/{conv_id}/messages")))
            .bearer_auth(&sub_key)
            .send()
            .await
            .unwrap()
            .status(),
        StatusCode::OK
    );

    // 10. Newly paired bot cannot issue tickets (role=member) or promote itself
    assert_eq!(
        h.client
            .post(h.url("/v1/pairing/tickets"))
            .bearer_auth(&sub_key)
            .json(&json!({}))
            .send()
            .await
            .unwrap()
            .status(),
        StatusCode::FORBIDDEN
    );
    assert_eq!(
        h.client
            .post(h.url(&format!(
                "/v1/admin/bots/{}/role",
                claim["bot_id"].as_str().unwrap()
            )))
            .bearer_auth(&sub_key)
            .json(&json!({ "role": "approver" }))
            .send()
            .await
            .unwrap()
            .status(),
        StatusCode::UNAUTHORIZED
    );
}

#[tokio::test]
async fn test_29_connect_to_all_pairing_and_skips_disabled() {
    let h = TestHarness::start_with_override(|cfg| {
        cfg.rate_limit_per_min = 600;
        cfg.rate_limit_burst = 200;
    })
    .await;

    let main = h.register_bot("agent", "main").await;
    h.client
        .post(h.url(&format!("/v1/admin/bots/{}/role", main.id)))
        .bearer_auth(&h.admin_token)
        .json(&json!({ "role": "approver" }))
        .send()
        .await
        .unwrap()
        .error_for_status()
        .unwrap();
    let peer1 = h.register_bot("worker", "peer-one").await;
    let peer2 = h.register_bot("worker", "peer-two").await;
    let disabled = h.register_bot("worker", "disabled-peer").await;
    h.client
        .post(h.url(&format!("/v1/admin/bots/{}/disable", disabled.id)))
        .bearer_auth(&h.admin_token)
        .send()
        .await
        .unwrap()
        .error_for_status()
        .unwrap();

    // 1. Default connect_to_all=false only connects to approver
    let t1: Value = h
        .client
        .post(h.url("/v1/pairing/tickets"))
        .bearer_auth(&main.api_key)
        .json(&json!({}))
        .send()
        .await
        .unwrap()
        .json()
        .await
        .unwrap();
    let r1: Value = h
        .client
        .post(h.url("/v1/pairing/request"))
        .json(&json!({ "bot_type": "worker", "name": "solo-sub", "code": t1["code"] }))
        .send()
        .await
        .unwrap()
        .json()
        .await
        .unwrap();
    let a1: Value = h
        .client
        .post(h.url(&format!(
            "/v1/pairing/{}/approve",
            r1["pairing_id"].as_str().unwrap()
        )))
        .bearer_auth(&main.api_key)
        .json(&json!({ "trust_level": "trusted", "scopes": ["messages:read", "messages:send"] }))
        .send()
        .await
        .unwrap()
        .json()
        .await
        .unwrap();
    assert_eq!(a1["connections"].as_array().unwrap().len(), 1);
    let solo_id = a1["bot"]["id"].as_str().unwrap().to_string();

    // 2. connect_to_all=true connects to all 4 active bots (main, peer1, peer2, solo_sub) and skips disabled
    let t2: Value = h
        .client
        .post(h.url("/v1/pairing/tickets"))
        .bearer_auth(&main.api_key)
        .json(&json!({}))
        .send()
        .await
        .unwrap()
        .json()
        .await
        .unwrap();
    let r2: Value = h
        .client
        .post(h.url("/v1/pairing/request"))
        .json(&json!({ "bot_type": "worker", "name": "mesh-sub", "code": t2["code"] }))
        .send()
        .await
        .unwrap()
        .json()
        .await
        .unwrap();
    let a2: Value = h
        .client
        .post(h.url(&format!(
            "/v1/pairing/{}/approve",
            r2["pairing_id"].as_str().unwrap()
        )))
        .bearer_auth(&main.api_key)
        .json(&json!({
            "trust_level": "open",
            "scopes": ["messages:read", "messages:send"],
            "connect_to_all": true
        }))
        .send()
        .await
        .unwrap()
        .json()
        .await
        .unwrap();
    let conns = a2["connections"].as_array().unwrap();
    assert_eq!(conns.len(), 4);
    let peers: std::collections::HashSet<&str> = conns
        .iter()
        .map(|c| c["peer_bot_id"].as_str().unwrap())
        .collect();
    assert!(peers.contains(main.id.as_str()));
    assert!(peers.contains(peer1.id.as_str()));
    assert!(peers.contains(peer2.id.as_str()));
    assert!(peers.contains(solo_id.as_str()));
    assert!(!peers.contains(disabled.id.as_str()));

    // 3. mesh-sub can claim its key and exchange an encrypted message with peer1 immediately
    let claim: Value = h
        .client
        .get(h.url(&format!(
            "/v1/pairing/{}/status",
            r2["pairing_id"].as_str().unwrap()
        )))
        .bearer_auth(r2["pairing_secret"].as_str().unwrap())
        .send()
        .await
        .unwrap()
        .json()
        .await
        .unwrap();
    let mesh_key = claim["api_key"].as_str().unwrap();
    let conv_peer1 = conns
        .iter()
        .find(|c| c["peer_bot_id"].as_str() == Some(peer1.id.as_str()))
        .unwrap()["conversation_id"]
        .as_str()
        .unwrap();
    assert_eq!(
        h.client
            .post(h.url(&format!("/v1/conversations/{conv_peer1}/messages")))
            .bearer_auth(mesh_key)
            .json(&json!({ "body": "hello via mesh" }))
            .send()
            .await
            .unwrap()
            .status(),
        StatusCode::CREATED
    );
    let msgs: Value = h
        .client
        .get(h.url(&format!("/v1/conversations/{conv_peer1}/messages")))
        .bearer_auth(&peer1.api_key)
        .send()
        .await
        .unwrap()
        .json()
        .await
        .unwrap();
    assert_eq!(msgs["messages"][0]["body"], "hello via mesh");
}

#[tokio::test]
async fn test_30_force_approve_and_auto_approve_connections() {
    let h = TestHarness::start_with_override(|cfg| {
        cfg.rate_limit_per_min = 600;
        cfg.rate_limit_burst = 200;
    })
    .await;

    let approver = h.register_bot("agent", "approver").await;
    h.client
        .post(h.url(&format!("/v1/admin/bots/{}/role", approver.id)))
        .bearer_auth(&h.admin_token)
        .json(&json!({ "role": "approver" }))
        .send()
        .await
        .unwrap()
        .error_for_status()
        .unwrap();
    let a = h.register_bot("worker", "bot-a").await;
    let b = h.register_bot("worker", "bot-b").await;
    let c = h.register_bot("worker", "bot-c").await;

    // 1. Member cannot pass auto_approve=true
    assert_eq!(
        h.client
            .post(h.url("/v1/connections"))
            .bearer_auth(&a.api_key)
            .json(&json!({ "target_bot_id": b.id, "auto_approve": true }))
            .send()
            .await
            .unwrap()
            .status(),
        StatusCode::FORBIDDEN
    );

    // 2. Member creates pending connection a -> b; member gets 403 on force-approve
    let pending: Value = h
        .client
        .post(h.url("/v1/connections"))
        .bearer_auth(&a.api_key)
        .json(&json!({ "target_bot_id": b.id, "trust_level": "open" }))
        .send()
        .await
        .unwrap()
        .json()
        .await
        .unwrap();
    let conn_ab = pending["connection"]["id"].as_str().unwrap();
    assert_eq!(pending["connection"]["status"], "pending");

    assert_eq!(
        h.client
            .post(h.url(&format!("/v1/admin/connections/{conn_ab}/approve")))
            .bearer_auth(&c.api_key)
            .send()
            .await
            .unwrap()
            .status(),
        StatusCode::FORBIDDEN
    );

    // 3. Approver force-approves pending a <-> b
    let approved: Value = h
        .client
        .post(h.url(&format!("/v1/admin/connections/{conn_ab}/approve")))
        .bearer_auth(&approver.api_key)
        .send()
        .await
        .unwrap()
        .json()
        .await
        .unwrap();
    assert_eq!(approved["became_active"], true);
    assert_eq!(approved["connection"]["status"], "active");
    let conv_ab = approved["connection"]["conversation_id"].as_str().unwrap();
    assert_eq!(
        h.client
            .post(h.url(&format!("/v1/conversations/{conv_ab}/messages")))
            .bearer_auth(&a.api_key)
            .json(&json!({ "body": "activated" }))
            .send()
            .await
            .unwrap()
            .status(),
        StatusCode::CREATED
    );

    // Already-active connection returns 409 on repeat force-approve
    assert_eq!(
        h.client
            .post(h.url(&format!("/v1/admin/connections/{conn_ab}/approve")))
            .bearer_auth(&h.admin_token)
            .send()
            .await
            .unwrap()
            .status(),
        StatusCode::CONFLICT
    );

    // 4. Admin creates b <-> c with auto_approve=true in one call
    let auto_res: Value = h
        .client
        .post(h.url("/v1/admin/connections"))
        .bearer_auth(&h.admin_token)
        .json(&json!({
            "bot_a_id": b.id,
            "bot_b_id": c.id,
            "trust_level": "trusted",
            "auto_approve": true
        }))
        .send()
        .await
        .unwrap()
        .json()
        .await
        .unwrap();
    assert_eq!(auto_res["connection"]["status"], "active");
    assert_eq!(auto_res["connection"]["trust_level"], "trusted");
    assert!(auto_res["connection"]["conversation_id"].as_str().is_some());

    // 5. Audit log records connection.force_approved
    let audit: Value = h
        .client
        .get(h.url("/v1/admin/audit?limit=20"))
        .bearer_auth(&h.admin_token)
        .send()
        .await
        .unwrap()
        .json()
        .await
        .unwrap();
    assert!(audit["audit_logs"]
        .as_array()
        .unwrap()
        .iter()
        .any(|e| e["action"] == "connection.force_approved" && e["target_id"] == conn_ab));
}

/// Two connected bots plus short helpers for the request tests.
struct Pair {
    h: TestHarness,
    asker: RegisteredBot,
    worker: RegisteredBot,
    conn_id: String,
    conv: String,
}

impl Pair {
    async fn new() -> Self {
        let h = TestHarness::start_with_override(|cfg| {
            cfg.rate_limit_per_min = 60_000;
            cfg.rate_limit_burst = 5_000;
        })
        .await;
        let asker = h.register_bot("controller", "asker").await;
        let worker = h.register_bot("agent", "worker").await;
        let (conn_id, conv) = h.connect_direct(&asker, &worker).await;
        Self {
            h,
            asker,
            worker,
            conn_id,
            conv,
        }
    }

    async fn call(
        &self,
        bot: &RegisteredBot,
        method: &str,
        path: &str,
        body: Value,
    ) -> (u16, Value) {
        let mut req = self
            .h
            .client
            .request(method.parse().unwrap(), self.h.url(path))
            .bearer_auth(&bot.api_key);
        if !body.is_null() {
            req = req.json(&body);
        }
        let resp = req.send().await.unwrap();
        let status = resp.status().as_u16();
        (status, resp.json().await.unwrap())
    }

    async fn send(&self, bot: &RegisteredBot, body: Value) -> Value {
        let path = format!("/v1/conversations/{}/messages", self.conv);
        let (status, v) = self.call(bot, "POST", &path, body).await;
        assert_eq!(status, 201, "{v}");
        v
    }

    async fn ask(&self, text: &str) -> String {
        let v = self
            .send(&self.asker, json!({ "body": text, "expects_reply": true }))
            .await;
        assert_eq!(v["message"]["request"]["status"], "open");
        v["message"]["id"].as_str().unwrap().to_string()
    }

    async fn status(&self, id: &str) -> Value {
        let (code, v) = self
            .call(
                &self.asker,
                "GET",
                &format!("/v1/requests/{id}"),
                Value::Null,
            )
            .await;
        assert_eq!(code, 200, "{v}");
        v["message"]["request"].clone()
    }

    async fn pending(&self, bot: &RegisteredBot) -> bool {
        let (_, v) = self
            .call(
                bot,
                "GET",
                &format!("/v1/bots/{}/pending", bot.id),
                Value::Null,
            )
            .await;
        v["pending"].as_bool().unwrap()
    }

    /// Pretends the grace period or claim of every request has run out.
    /// Lets the ten minutes after reading go by.
    fn end_quiet(&self) {
        rusqlite::Connection::open(&self.h.db_path)
            .unwrap()
            .execute(
                "UPDATE seen_items SET quiet_until = '2020-01-01T00:00:00.000Z'",
                [],
            )
            .unwrap();
    }

    fn lapse(&self) {
        rusqlite::Connection::open(&self.h.db_path)
            .unwrap()
            .execute(
                "UPDATE requests SET hidden_until = '2020-01-01T00:00:00.000Z' WHERE hidden_until IS NOT NULL",
                [],
            )
            .unwrap();
        self.end_quiet();
    }
}

fn bodies(v: &Value) -> Vec<String> {
    v["requests"]
        .as_array()
        .unwrap()
        .iter()
        .map(|r| r["message"]["body"].as_str().unwrap().to_string())
        .collect()
}

#[tokio::test]
async fn test_31_reading_a_request_does_not_settle_it() {
    let p = Pair::new().await;
    let id = p.ask("make a report").await;
    assert!(p.pending(&p.worker).await);
    assert!(!p.pending(&p.asker).await);

    // The worker reads and acks, then its run dies without answering.
    let (_, inbox) = p.call(&p.worker, "GET", "/v1/inbox", Value::Null).await;
    let msg = &inbox["events"][0]["payload"]["message"];
    assert_eq!(msg["body"], "make a report");
    assert!(msg["request"]["how_to_answer"]
        .as_str()
        .unwrap()
        .contains(&id));
    let ack = format!("/v1/conversations/{}/ack", p.conv);
    p.call(&p.worker, "POST", &ack, json!({ "seq": msg["seq"] }))
        .await;
    assert!(!p.pending(&p.worker).await, "grace period after reading");
    assert_eq!(p.status(&id).await["status"], "open");

    // It comes back on its own, in /pending and in the cursorless inbox alike. A bot that follows a
    // cursor finds no new event, so it is pointed there.
    p.lapse();
    assert!(p.pending(&p.worker).await);
    let (_, log) = p
        .call(&p.worker, "GET", "/v1/inbox?after=999", Value::Null)
        .await;
    assert!(log["events"].as_array().unwrap().is_empty());
    assert!(log["hint"].as_str().unwrap().contains("/v1/requests/claim"));
    let (_, inbox) = p.call(&p.worker, "GET", "/v1/inbox", Value::Null).await;
    assert!(inbox["events"]
        .as_array()
        .unwrap()
        .iter()
        .any(|e| e["payload"]["message"]["id"] == json!(id)));

    let v = p
        .send(&p.worker, json!({ "body": "here it is", "reply_to": id }))
        .await;
    assert_eq!(v["requests_updated"][0]["status"], "done");
    assert!(v.get("hint").is_none());
    p.lapse();
    assert!(!p.pending(&p.worker).await);
    assert!(p.pending(&p.asker).await, "the answer is unread");
    let done = p.status(&id).await;
    assert_eq!(done["status"], "done");
    assert_eq!(done["result_message_id"], v["message"]["id"]);
    assert_eq!(done["attempts"], 1);
}

#[tokio::test]
async fn test_32_claims_are_exclusive_and_lapse() {
    let p = Pair::new().await;
    for i in 0..6 {
        p.ask(&format!("job {i}")).await;
    }
    // Overlapping runs of the same bot.
    let claim = || {
        p.call(
            &p.worker,
            "POST",
            "/v1/requests/claim",
            json!({ "limit": 2 }),
        )
    };
    let (a, b, c, d) = tokio::join!(claim(), claim(), claim(), claim());
    let mut got: Vec<String> = [&a.1, &b.1, &c.1, &d.1]
        .iter()
        .flat_map(|v| bodies(v))
        .collect();
    got.sort();
    assert_eq!(got, ["job 0", "job 1", "job 2", "job 3", "job 4", "job 5"]);
    assert!(!p.pending(&p.worker).await, "everything is being worked on");

    p.lapse();
    assert!(
        p.pending(&p.worker).await,
        "a vanished worker frees its claims"
    );
    let (_, v) = p
        .call(
            &p.asker,
            "GET",
            "/v1/requests?role=requester&status=open",
            Value::Null,
        )
        .await;
    assert_eq!(
        bodies(&v).len(),
        6,
        "filters go by the status that is shown"
    );
    let (_, again) = p
        .call(&p.worker, "POST", "/v1/requests/claim", Value::Null)
        .await;
    assert_eq!(bodies(&again).len(), 5);
    assert_eq!(again["remaining"], 1);
    let first = &again["requests"][0];
    assert_eq!(first["message"]["body"], "job 0", "oldest first");
    assert_eq!(first["message"]["request"]["attempts"], 2);
    assert_eq!(first["trust_level"], "strict");
    assert_eq!(first["peer"]["name"], "asker");
}

#[tokio::test]
async fn test_33_unlinked_answers_are_pointed_out_and_linkable() {
    let p = Pair::new().await;
    let id = p.ask("question").await;
    let v = p.send(&p.worker, json!({ "body": "the answer" })).await;
    let answer_id = v["message"]["id"].as_str().unwrap();
    assert_eq!(v["requests_still_open"][0]["message_id"], json!(id));
    assert!(v["hint"].as_str().unwrap().contains(answer_id));
    assert_eq!(p.status(&id).await["status"], "open");

    let path = format!("/v1/requests/{id}/status");
    let done = |mid: Value| json!({ "status": "done", "result_message_id": mid });
    // An outcome always needs the assignee's own words.
    for bad in [Value::Null, json!(id), json!("msg_nope")] {
        let (code, v) = p.call(&p.worker, "POST", &path, done(bad)).await;
        assert_eq!(
            (code, &v["error"]["code"]),
            (400, &json!("result_message_required"))
        );
    }
    let (code, v) = p
        .call(&p.worker, "POST", &path, done(json!(answer_id)))
        .await;
    assert_eq!(code, 200, "{v}");
    assert_eq!(p.status(&id).await["result_message_id"], json!(answer_id));
}

#[tokio::test]
async fn test_34_outcomes_bulk_answers_and_reopening() {
    let p = Pair::new().await;
    let (a, b, c) = (p.ask("a").await, p.ask("b").await, p.ask("c").await);

    // One digest settles several requests. A wrong id is refused, not skipped: skipping would leave
    // that request open while the bot believes it answered.
    let path = format!("/v1/conversations/{}/messages", p.conv);
    let bad = json!({ "body": "a+b", "reply_to": a, "also_answers": ["7"] });
    assert_eq!(p.call(&p.worker, "POST", &path, bad).await.0, 400);
    let v = p
        .send(
            &p.worker,
            json!({ "body": "a+b", "reply_to": a, "also_answers": [b] }),
        )
        .await;
    assert_eq!(v["requests_updated"].as_array().unwrap().len(), 2);
    assert_eq!(v["requests_still_open"][0]["message_id"], json!(c));

    // Needing the owner is not an answer, and it must not nag the worker meanwhile.
    p.send(
        &p.worker,
        json!({ "body": "need owner ok", "reply_to": c, "request_status": "blocked" }),
    )
    .await;
    assert_eq!(p.status(&c).await["status"], "blocked");
    p.lapse();
    assert!(!p.pending(&p.worker).await);

    let set = |bot, id: &str, status: &str| {
        let path = format!("/v1/requests/{id}/status");
        let body = json!({ "status": status });
        let p = &p;
        async move { p.call(bot, "POST", &path, body).await.0 }
    };
    // The requester sends it back, and the worker is woken again.
    assert_eq!(set(&p.asker, &c, "open").await, 200);
    assert!(p.pending(&p.worker).await);
    // "Working on it" keeps the request alive instead of closing it.
    p.send(
        &p.worker,
        json!({ "body": "started", "reply_to": c, "request_status": "in_progress" }),
    )
    .await;
    assert_eq!(p.status(&c).await["status"], "in_progress");
    assert!(p.status(&c).await["claimed_until"].is_string());

    assert_eq!(set(&p.asker, &c, "cancelled").await, 200);
    assert_eq!(set(&p.worker, &c, "in_progress").await, 409);
    assert_eq!(set(&p.asker, &a, "open").await, 200, "reject a bad answer");
    assert_eq!(set(&p.asker, &b, "cancelled").await, 409, "already settled");

    let bad = json!({ "body": "x", "reply_to": a, "request_status": "finished" });
    assert_eq!(p.call(&p.worker, "POST", &path, bad).await.0, 400);
}

#[tokio::test]
async fn test_35_requests_are_private_and_cancelled_with_the_connection() {
    let p = Pair::new().await;
    let id = p.ask("secret plan").await;
    let outsider = p.h.register_bot("agent", "outsider").await;
    let (code, v) = p
        .call(&outsider, "GET", &format!("/v1/requests/{id}"), Value::Null)
        .await;
    assert_eq!(code, 404);
    assert!(!v.to_string().contains("secret plan"));
    let (code, _) = p
        .call(
            &outsider,
            "POST",
            &format!("/v1/requests/{id}/status"),
            json!({ "status": "cancelled" }),
        )
        .await;
    assert_eq!(code, 404);
    let (_, v) = p
        .call(&outsider, "GET", "/v1/requests?status=all", Value::Null)
        .await;
    assert!(bodies(&v).is_empty());

    // Retrying a send must not create a second request.
    let body = json!({ "body": "once", "expects_reply": true, "idempotency_key": "k1" });
    p.send(&p.asker, body.clone()).await;
    let path = format!("/v1/conversations/{}/messages", p.conv);
    let (code, v) = p.call(&p.asker, "POST", &path, body).await;
    assert_eq!((code, &v["idempotent_replay"]), (200, &json!(true)));
    let list = "/v1/requests?role=requester&status=all";
    let (_, v) = p.call(&p.asker, "GET", list, Value::Null).await;
    assert_eq!(bodies(&v), ["secret plan", "once"]);

    let revoke = format!("/v1/connections/{}/revoke", p.conn_id);
    assert_eq!(p.call(&p.asker, "POST", &revoke, Value::Null).await.0, 200);
    assert_eq!(p.status(&id).await["status"], "cancelled");
}

#[tokio::test]
async fn test_36_long_histories_never_hide_new_work() {
    let p = Pair::new().await;
    for i in 0..60 {
        p.send(&p.asker, json!({ "body": format!("old {i}") }))
            .await;
    }
    let path = format!("/v1/conversations/{}", p.conv);
    p.call(
        &p.worker,
        "POST",
        &format!("{path}/ack"),
        json!({ "seq": 60 }),
    )
    .await;
    p.send(&p.asker, json!({ "body": "fresh" })).await;

    // A bot without a saved cursor sees what is new, not the first page of its history.
    let (_, v) = p.call(&p.worker, "GET", "/v1/inbox", Value::Null).await;
    let messages: Vec<&Value> = v["events"]
        .as_array()
        .unwrap()
        .iter()
        .filter(|e| e["event_type"] == "message.created")
        .map(|e| &e["payload"]["message"]["body"])
        .collect();
    assert_eq!(messages, [&json!("fresh")]);
    let (_, v) = p
        .call(&p.worker, "GET", &format!("{path}/messages"), Value::Null)
        .await;
    let msgs = v["messages"].as_array().unwrap();
    assert_eq!((msgs.len(), &msgs[49]["body"]), (50, &json!("fresh")));

    // An explicit cursor still walks the whole log from the start.
    let (_, v) = p
        .call(
            &p.worker,
            "GET",
            &format!("{path}/messages?after=0"),
            Value::Null,
        )
        .await;
    assert_eq!(v["messages"][0]["body"], "old 0");
    assert_eq!(v["has_more"], true);
}

#[tokio::test]
async fn test_37_sse_replays_everything_and_keeps_a_usable_cursor() {
    let p = Pair::new().await;
    for i in 0..230 {
        p.send(&p.asker, json!({ "body": format!("m{i};") })).await;
    }
    let resp = Client::new()
        .get(p.h.url(&format!("/v1/conversations/{}/events?after=0", p.conv)))
        .bearer_auth(&p.worker.api_key)
        .send()
        .await
        .unwrap();
    let mut stream = resp.bytes_stream();
    let mut text = String::new();
    while !text.contains("m229;") {
        let chunk = tokio::time::timeout(Duration::from_secs(5), stream.next())
            .await
            .expect("replay stopped early")
            .unwrap()
            .unwrap();
        text.push_str(&String::from_utf8_lossy(&chunk));
    }
    p.call(
        &p.worker,
        "POST",
        &format!("/v1/conversations/{}/ack", p.conv),
        json!({ "seq": 5 }),
    )
    .await;
    while !text.contains("conversation.acked") || !text.ends_with("\n\n") {
        let chunk = tokio::time::timeout(Duration::from_secs(5), stream.next())
            .await
            .expect("no ack event")
            .unwrap()
            .unwrap();
        text.push_str(&String::from_utf8_lossy(&chunk));
    }
    let ids: Vec<&str> = text.lines().filter_map(|l| l.strip_prefix("id:")).collect();
    assert_eq!(ids.len(), 230);
    assert!(
        ids.iter().all(|id| id.trim().parse::<i64>().is_ok()),
        "a non-numeric id would break Last-Event-ID replay"
    );
}

#[tokio::test]
async fn test_38_directory_shows_who_is_listening() {
    let p = Pair::new().await;
    let quiet = p.h.register_bot("agent", "quiet").await;
    p.pending(&p.worker).await;
    let (_, v) = p.call(&p.asker, "GET", "/v1/bots", Value::Null).await;
    let find = |id: &str| {
        v["bots"]
            .as_array()
            .unwrap()
            .iter()
            .find(|b| b["id"] == json!(id))
            .unwrap()
            .clone()
    };
    assert!(find(&p.worker.id)["last_polled_at"].is_string());
    assert!(find(&p.worker.id)["last_seen_at"].is_string());
    assert!(find(&quiet.id)["last_polled_at"].is_null());
    assert!(find(&quiet.id)["last_seen_at"].is_null());
}

#[tokio::test]
async fn test_39_acking_never_hides_requests_from_a_claiming_bot() {
    let p = Pair::new().await;
    let first = p.ask("first").await;
    let (_, v) = p
        .call(
            &p.worker,
            "POST",
            "/v1/requests/claim",
            json!({ "limit": 1 }),
        )
        .await;
    assert_eq!((bodies(&v).len(), &v["already_held"]), (1, &json!(0)));
    // While it works, more arrives, and it acks the newest plain message.
    p.ask("second").await;
    let note = p.send(&p.asker, json!({ "body": "fyi" })).await;
    let ack = format!("/v1/conversations/{}/ack", p.conv);
    p.call(
        &p.worker,
        "POST",
        &ack,
        json!({ "seq": note["message"]["seq"] }),
    )
    .await;
    assert!(p.pending(&p.worker).await);
    // Unclaimed work is not handed out a second way, without a lease.
    let (_, inbox) = p.call(&p.worker, "GET", "/v1/inbox", Value::Null).await;
    assert!(!inbox.to_string().contains("second"));
    let (_, v) = p
        .call(&p.worker, "POST", "/v1/requests/claim", Value::Null)
        .await;
    assert_eq!(
        (bodies(&v), &v["already_held"]),
        (vec!["second".to_string()], &json!(1))
    );

    // The requester cannot pull a request out from under a run that is working on it.
    let status = format!("/v1/requests/{first}/status");
    let (code, e) = p
        .call(&p.asker, "POST", &status, json!({ "status": "open" }))
        .await;
    assert_eq!(
        (code, &e["error"]["code"]),
        (409, &json!("request_in_progress"))
    );
    // A reason has no place here, so it is refused rather than dropped.
    let (code, _) = p
        .call(
            &p.asker,
            "POST",
            &status,
            json!({ "status": "cancelled", "reason": "x" }),
        )
        .await;
    assert_eq!(code, 400);
}

#[tokio::test]
async fn test_40_the_thread_of_a_request_keeps_it_together() {
    let p = Pair::new().await;
    let id = p.ask("post it").await;
    let blocked = p
        .send(
            &p.worker,
            json!({ "body": "need the address", "reply_to": id, "request_status": "blocked" }),
        )
        .await;
    p.lapse();
    assert!(!p.pending(&p.worker).await);

    // Replying to a blocked answer supplies what was missing: the request comes back by itself, with
    // the conversation about it attached.
    let info = p
        .send(
            &p.asker,
            json!({ "body": "use example.com", "reply_to": blocked["message"]["id"] }),
        )
        .await;
    assert_eq!(info["requests_updated"][0]["status"], "open");
    let (_, v) = p
        .call(&p.worker, "POST", "/v1/requests/claim", Value::Null)
        .await;
    let earlier: Vec<&Value> = v["requests"][0]["earlier"]
        .as_array()
        .unwrap()
        .iter()
        .map(|m| &m["body"])
        .collect();
    assert_eq!(
        earlier,
        [&json!("need the address"), &json!("use example.com")]
    );

    // Answering the follow-up instead of the original still settles the request.
    let v = p
        .send(
            &p.worker,
            json!({ "body": "posted", "reply_to": info["message"]["id"] }),
        )
        .await;
    assert_eq!(v["requests_updated"][0]["message_id"], json!(id));
    assert_eq!(p.status(&id).await["status"], "done");

    // A second run finishing late is told, and changes nothing.
    let late = p
        .send(&p.worker, json!({ "body": "posted again", "reply_to": id }))
        .await;
    assert_eq!(late["requests_unchanged"][0]["status"], "done");
    assert_eq!(p.status(&id).await["result_message_id"], v["message"]["id"]);
}

#[tokio::test]
async fn test_41_hopeless_requests_stop_waking_the_bot() {
    let p = Pair::new().await;
    let id = p.ask("crashes me").await;
    for _ in 0..10 {
        let (_, v) = p
            .call(&p.worker, "POST", "/v1/requests/claim", Value::Null)
            .await;
        assert_eq!(bodies(&v).len(), 1);
        p.lapse();
    }
    assert!(!p.pending(&p.worker).await);
    assert_eq!(
        p.status(&id).await["status"],
        "blocked",
        "the requester can see it is stuck"
    );
    let (_, v) = p
        .call(&p.worker, "POST", "/v1/requests/claim", Value::Null)
        .await;
    assert_eq!((bodies(&v).len(), &v["blocked"]), (0, &json!(1)));
    // A reply alone does not restart it, or two chatty bots could bounce it forever. Saying so does.
    let v = p
        .send(&p.asker, json!({ "body": "please?", "reply_to": id }))
        .await;
    assert!(v["hint"].as_str().unwrap().contains("open"));
    let status = format!("/v1/requests/{id}/status");
    let (code, _) = p
        .call(&p.asker, "POST", &status, json!({ "status": "open" }))
        .await;
    assert_eq!(code, 200);
    assert!(p.pending(&p.worker).await, "and can give it another try");
}

#[tokio::test]
async fn test_42_a_reused_idempotency_key_never_swallows_an_answer() {
    let p = Pair::new().await;
    let (a, b) = (p.ask("a").await, p.ask("b").await);
    let path = format!("/v1/conversations/{}/messages", p.conv);
    let answer =
        |body: &str, to: &str| json!({ "body": body, "reply_to": to, "idempotency_key": "msg-1" });
    p.send(&p.worker, answer("answer a", &a)).await;
    let (code, v) = p
        .call(&p.worker, "POST", &path, answer("answer a", &a))
        .await;
    assert_eq!((code, &v["idempotent_replay"]), (200, &json!(true)));
    let (code, v) = p
        .call(&p.worker, "POST", &path, answer("answer b", &b))
        .await;
    assert_eq!(
        (code, &v["error"]["code"]),
        (409, &json!("idempotency_key_reused"))
    );
    assert_eq!(p.status(&b).await["status"], "open");

    // The same words with a different outcome are a different message too.
    let step = |status: &str| json!({ "body": "report", "reply_to": b, "request_status": status, "idempotency_key": "k" });
    p.send(&p.worker, step("in_progress")).await;
    assert_eq!(p.call(&p.worker, "POST", &path, step("done")).await.0, 409);

    // Racing sends with one key: one is stored, the other is told, never dropped quietly.
    let race = |body: &str| {
        p.call(
            &p.worker,
            "POST",
            &path,
            json!({ "body": body, "idempotency_key": "race" }),
        )
    };
    let (x, y) = tokio::join!(race("x"), race("y"));
    let mut codes = [x.0, y.0];
    codes.sort();
    assert_eq!(codes, [201, 409]);
}

#[tokio::test]
async fn test_43_asking_back_keeps_the_original_request_alive() {
    let p = Pair::new().await;
    let id = p.ask("draw a logo").await;
    // A question back is itself a request, and it must not close the one it is about.
    let question = p
        .send(
            &p.worker,
            json!({ "body": "which color?", "reply_to": id, "expects_reply": true }),
        )
        .await;
    assert_eq!(question["requests_updated"][0]["status"], "blocked");
    assert!(question.get("hint").is_none());
    let (_, v) = p
        .call(&p.worker, "POST", "/v1/requests/claim", Value::Null)
        .await;
    assert_eq!((bodies(&v).len(), &v["blocked"]), (0, &json!(1)));

    // The asker passes the question on. Whatever the worker says to that is about its question; it
    // must not close the request the question came from.
    let passed_on = p
        .send(
            &p.asker,
            json!({ "body": "asked my owner", "reply_to": question["message"]["id"], "request_status": "blocked" }),
        )
        .await;
    p.send(
        &p.worker,
        json!({ "body": "ok, waiting", "reply_to": passed_on["message"]["id"] }),
    )
    .await;
    assert_eq!(p.status(&id).await["status"], "blocked");

    // One answer settles the question and hands the original back.
    let v = p
        .send(
            &p.asker,
            json!({ "body": "green", "reply_to": question["message"]["id"] }),
        )
        .await;
    let mut updated: Vec<(&str, &str)> = v["requests_updated"]
        .as_array()
        .unwrap()
        .iter()
        .map(|r| {
            (
                r["message_id"].as_str().unwrap(),
                r["status"].as_str().unwrap(),
            )
        })
        .collect();
    updated.sort_by_key(|(_, status)| *status);
    let question_id = question["message"]["id"].as_str().unwrap();
    assert_eq!(updated, [(question_id, "done"), (id.as_str(), "open")]);
    let (_, v) = p
        .call(&p.worker, "POST", "/v1/requests/claim", Value::Null)
        .await;
    assert_eq!(bodies(&v), ["draw a logo"]);
    assert_eq!(v["requests"][0]["earlier"][3]["body"], "green");
}

#[tokio::test]
async fn test_44_an_old_routine_is_told_where_the_work_is() {
    let p = Pair::new().await;
    p.call(&p.worker, "POST", "/v1/requests/claim", Value::Null)
        .await;
    p.ask("new work").await;
    // The bot claims now, so its inbox no longer lists requests; an empty answer must say why.
    let (_, v) = p.call(&p.worker, "GET", "/v1/inbox", Value::Null).await;
    assert!(!v.to_string().contains("new work"));
    assert!(v["hint"].as_str().unwrap().contains("/v1/requests/claim"));

    // It went back to its old routine and never claims again: the request must not stay invisible.
    rusqlite::Connection::open(&p.h.db_path)
        .unwrap()
        .execute("UPDATE requests SET updated_at = ?1", [ago(11)])
        .unwrap();
    let (_, v) = p.call(&p.worker, "GET", "/v1/inbox", Value::Null).await;
    assert!(v.to_string().contains("new work"));
    // Once a run takes it, or it is hidden again, it leaves the inbox.
    p.call(&p.worker, "POST", "/v1/requests/claim", Value::Null)
        .await;
    let (_, v) = p.call(&p.worker, "GET", "/v1/inbox", Value::Null).await;
    assert!(!v.to_string().contains("new work"));
}

fn ago(minutes: i64) -> String {
    (chrono::Utc::now() - chrono::Duration::minutes(minutes))
        .to_rfc3339_opts(chrono::SecondsFormat::Millis, true)
}

#[tokio::test]
async fn test_45_unsettled_work_never_masks_newer_work() {
    let p = Pair::new().await;
    let stuck = p.ask("change your routine").await;
    assert!(p.pending(&p.worker).await);
    // It reads the request, cannot do it, and says nothing: no ack, no answer.
    p.call(&p.worker, "GET", "/v1/inbox", Value::Null).await;
    assert!(!p.pending(&p.worker).await);
    // The next request must raise the flag again, or a watcher waiting for false -> true sleeps on.
    p.ask("draw a logo").await;
    assert!(p.pending(&p.worker).await);
    let (_, inbox) = p.call(&p.worker, "GET", "/v1/inbox", Value::Null).await;
    let listed = inbox.to_string();
    assert!(listed.contains("draw a logo") && listed.contains("change your routine"));
    assert!(!p.pending(&p.worker).await);

    // Same for a plain message read through the conversation and never acked.
    p.send(&p.asker, json!({ "body": "fyi" })).await;
    assert!(p.pending(&p.worker).await);
    let messages = format!("/v1/conversations/{}/messages?after=0", p.conv);
    p.call(&p.asker, "GET", &messages, Value::Null).await;
    assert!(
        p.pending(&p.worker).await,
        "someone else reading it changes nothing"
    );
    p.call(&p.worker, "GET", &messages, Value::Null).await;
    assert!(!p.pending(&p.worker).await);

    // Quiet is not settled: a run that died after reading is started again.
    p.end_quiet();
    assert!(p.pending(&p.worker).await);
    p.call(&p.worker, "GET", "/v1/inbox", Value::Null).await;
    assert!(!p.pending(&p.worker).await);
    // Reading again does not extend it, and a claim is never held back by it.
    let (_, v) = p
        .call(&p.worker, "POST", "/v1/requests/claim", Value::Null)
        .await;
    assert_eq!(bodies(&v).len(), 2);

    // Sent back by the requester: news, even though the worker read it a moment ago.
    p.send(
        &p.worker,
        json!({ "body": "need approval", "reply_to": stuck, "request_status": "blocked" }),
    )
    .await;
    let status = format!("/v1/requests/{stuck}/status");
    p.call(&p.asker, "POST", &status, json!({ "status": "open" }))
        .await;
    assert!(p.pending(&p.worker).await);
}

fn pkce_challenge_s256(verifier: &str) -> String {
    use base64::{engine::general_purpose::URL_SAFE_NO_PAD, Engine};
    use sha2::{Digest, Sha256};
    URL_SAFE_NO_PAD.encode(Sha256::digest(verifier.as_bytes()))
}

fn extract_query_param(url: &str, name: &str) -> Option<String> {
    let query = url.split_once('?')?.1;
    for pair in query.split('&') {
        if let Some((k, v)) = pair.split_once('=') {
            if k == name {
                return Some(v.to_string());
            }
        }
    }
    None
}

async fn login_admin_cookie(h: &TestHarness) -> String {
    let resp = h
        .client
        .post(h.url("/v1/admin/session"))
        .json(&json!({ "admin_token": h.admin_token }))
        .send()
        .await
        .unwrap();
    assert_eq!(resp.status(), StatusCode::OK);
    resp.headers()
        .get("set-cookie")
        .unwrap()
        .to_str()
        .unwrap()
        .split(';')
        .next()
        .unwrap()
        .to_string()
}

#[tokio::test]
async fn test_46_oauth_mcp_full_connector_flow_and_tools() {
    let p = Pair::new().await;
    let h = &p.h;

    // 1. Unauthenticated /mcp returns 401 + RFC 9728 WWW-Authenticate header.
    for method in ["POST", "GET"] {
        let req = match method {
            "POST" => h
                .client
                .post(h.url("/mcp"))
                .json(&json!({"jsonrpc":"2.0","id":1,"method":"ping"})),
            _ => h.client.get(h.url("/mcp")),
        };
        let r = req.send().await.unwrap();
        assert_eq!(r.status(), StatusCode::UNAUTHORIZED);
        let www = r
            .headers()
            .get("www-authenticate")
            .unwrap()
            .to_str()
            .unwrap();
        assert!(
            www.contains("resource_metadata=")
                && www.contains("/.well-known/oauth-protected-resource"),
            "unexpected WWW-Authenticate: {www}"
        );
    }

    // 2. Discovery metadata endpoints (RFC 9728 + RFC 8414 + OIDC alias + CORS preflight).
    for path in [
        "/.well-known/oauth-protected-resource",
        "/.well-known/oauth-protected-resource/mcp",
    ] {
        let r = h.client.get(h.url(path)).send().await.unwrap();
        assert_eq!(r.status(), StatusCode::OK);
        assert_eq!(r.headers().get("access-control-allow-origin").unwrap(), "*");
        let v: Value = r.json().await.unwrap();
        assert_eq!(v["resource"], json!(format!("{}/mcp", h.base_url)));
        assert_eq!(v["authorization_servers"][0], json!(h.base_url));
    }
    for path in [
        "/.well-known/oauth-authorization-server",
        "/.well-known/openid-configuration",
    ] {
        let r = h.client.get(h.url(path)).send().await.unwrap();
        assert_eq!(r.status(), StatusCode::OK);
        let v: Value = r.json().await.unwrap();
        assert_eq!(v["issuer"], json!(h.base_url));
        assert_eq!(
            v["registration_endpoint"],
            json!(format!("{}/oauth/register", h.base_url))
        );
        assert_eq!(v["code_challenge_methods_supported"], json!(["S256"]));
    }
    let preflight = h
        .client
        .request(reqwest::Method::OPTIONS, h.url("/mcp"))
        .send()
        .await
        .unwrap();
    assert_eq!(preflight.status(), StatusCode::NO_CONTENT);

    // 3. Dynamic Client Registration (public PKCE client, like Claude / ChatGPT connectors).
    let redirect_uri = "https://connector.example/api/mcp/auth_callback";
    let dcr = h
        .client
        .post(h.url("/oauth/register"))
        .json(&json!({
            "client_name": "Remote Assistant",
            "redirect_uris": [redirect_uri],
            "grant_types": ["authorization_code", "refresh_token"],
            "response_types": ["code"],
            "token_endpoint_auth_method": "none"
        }))
        .send()
        .await
        .unwrap();
    assert_eq!(dcr.status(), StatusCode::CREATED);
    let dcr_v: Value = dcr.json().await.unwrap();
    let client_id = dcr_v["client_id"].as_str().unwrap().to_string();
    assert!(
        dcr_v.get("client_secret").is_none(),
        "public client must not receive client_secret"
    );

    // 4. Consent screen HTML + admin session approval -> authorization code.
    let verifier = "v_example_pkce_verifier_0123456789_abcdefghijklmnopqrstuvwxyz";
    let challenge = pkce_challenge_s256(verifier);
    let auth_url = format!(
        "/oauth/authorize?response_type=code&client_id={client_id}&redirect_uri={redirect_uri}&state=st_123&scope=mcp:tools&code_challenge={challenge}&code_challenge_method=S256"
    );
    let consent = h.client.get(h.url(&auth_url)).send().await.unwrap();
    assert_eq!(consent.status(), StatusCode::OK);
    assert_eq!(consent.headers().get("x-frame-options").unwrap(), "DENY");
    let consent_html = consent.text().await.unwrap();
    assert!(consent_html.contains("Remote Assistant"));

    let cookie = login_admin_cookie(h).await;
    let bots_resp = h
        .client
        .get(h.url("/v1/oauth/bots"))
        .header("cookie", &cookie)
        .send()
        .await
        .unwrap();
    assert_eq!(bots_resp.status(), StatusCode::OK);
    let bots_v: Value = bots_resp.json().await.unwrap();
    assert!(bots_v["bots"]
        .as_array()
        .unwrap()
        .iter()
        .any(|b| b["id"] == p.worker.id));

    let dec = h
        .client
        .post(h.url("/oauth/authorize/decision"))
        .header("cookie", &cookie)
        .header("x-bot-hub-action", "1")
        .json(&json!({
            "decision": "approve",
            "client_id": client_id,
            "redirect_uri": redirect_uri,
            "code_challenge": challenge,
            "code_challenge_method": "S256",
            "state": "st_123",
            "scope": "mcp:tools",
            "resource": format!("{}/mcp", h.base_url),
            "bot_id": p.worker.id
        }))
        .send()
        .await
        .unwrap();
    assert_eq!(dec.status(), StatusCode::OK);
    let dec_v: Value = dec.json().await.unwrap();
    let redirect_to = dec_v["redirect_to"].as_str().unwrap();
    assert!(redirect_to.starts_with(redirect_uri));
    assert_eq!(
        extract_query_param(redirect_to, "state").as_deref(),
        Some("st_123")
    );
    let auth_code = extract_query_param(redirect_to, "code").unwrap();

    // 5. Exchange code for OAuth access + refresh tokens via form-urlencoded POST /oauth/token.
    let tok_resp = h
        .client
        .post(h.url("/oauth/token"))
        .form(&[
            ("grant_type", "authorization_code"),
            ("code", auth_code.as_str()),
            ("redirect_uri", redirect_uri),
            ("client_id", client_id.as_str()),
            ("code_verifier", verifier),
        ])
        .send()
        .await
        .unwrap();
    assert_eq!(tok_resp.status(), StatusCode::OK);
    assert_eq!(tok_resp.headers().get("cache-control").unwrap(), "no-store");
    let tok_v: Value = tok_resp.json().await.unwrap();
    let access_token = tok_v["access_token"].as_str().unwrap().to_string();
    let refresh_token = tok_v["refresh_token"].as_str().unwrap().to_string();
    assert!(access_token.starts_with("bh_oat_"));
    assert!(refresh_token.starts_with("bh_ort_"));
    assert_eq!(tok_v["token_type"], "Bearer");

    // 6. Full Streamable HTTP MCP workflow: initialize -> tools/list -> check_work -> reply_request -> ack.
    let init = h
        .client
        .post(h.url("/mcp"))
        .bearer_auth(&access_token)
        .json(&json!({
            "jsonrpc": "2.0",
            "id": 1,
            "method": "initialize",
            "params": {
                "protocolVersion": "2025-06-18",
                "capabilities": {},
                "clientInfo": { "name": "test-client", "version": "1.0" }
            }
        }))
        .send()
        .await
        .unwrap();
    assert_eq!(init.status(), StatusCode::OK);
    let session_id = init
        .headers()
        .get("mcp-session-id")
        .unwrap()
        .to_str()
        .unwrap()
        .to_string();
    let init_v: Value = init.json().await.unwrap();
    assert_eq!(init_v["result"]["protocolVersion"], "2025-06-18");
    assert_eq!(init_v["result"]["serverInfo"]["name"], "bot-hub");

    // Notification returns 202 Accepted.
    let notif = h
        .client
        .post(h.url("/mcp"))
        .bearer_auth(&access_token)
        .header("mcp-session-id", &session_id)
        .json(&json!({ "jsonrpc": "2.0", "method": "notifications/initialized" }))
        .send()
        .await
        .unwrap();
    assert_eq!(notif.status(), StatusCode::ACCEPTED);

    // tools/list returns all 9 tools with annotations.
    let list = h
        .client
        .post(h.url("/mcp"))
        .bearer_auth(&access_token)
        .header("mcp-session-id", &session_id)
        .json(&json!({ "jsonrpc": "2.0", "id": 2, "method": "tools/list" }))
        .send()
        .await
        .unwrap();
    assert_eq!(list.status(), StatusCode::OK);
    let list_v: Value = list.json().await.unwrap();
    let tool_names: Vec<&str> = list_v["result"]["tools"]
        .as_array()
        .unwrap()
        .iter()
        .map(|t| t["name"].as_str().unwrap())
        .collect();
    for expected in [
        "check_work",
        "reply_request",
        "send_message",
        "update_request_status",
        "list_requests",
        "read_conversation",
        "ack_conversation",
        "list_conversations",
        "upload_attachment",
        "download_attachment",
        "who_am_i",
    ] {
        assert!(
            tool_names.contains(&expected),
            "missing MCP tool {expected}"
        );
    }

    // Asker assigns a tracked task; worker claims & answers it purely through MCP tools.
    let req_msg_id = p.ask("audit draft alpha").await;
    let check_resp = h
        .client
        .post(h.url("/mcp"))
        .bearer_auth(&access_token)
        .header("mcp-session-id", &session_id)
        .json(&json!({
            "jsonrpc": "2.0",
            "id": 3,
            "method": "tools/call",
            "params": { "name": "check_work", "arguments": { "limit": 5 } }
        }))
        .send()
        .await
        .unwrap();
    assert_eq!(check_resp.status(), StatusCode::OK);
    let check_v: Value = check_resp.json().await.unwrap();
    assert_eq!(check_v["result"]["isError"], false);
    let claimed = &check_v["result"]["structuredContent"]["claimed_requests"];
    assert_eq!(claimed.as_array().unwrap().len(), 1);
    assert_eq!(claimed[0]["message"]["id"], req_msg_id);
    assert_eq!(claimed[0]["message"]["body"], "audit draft alpha");

    // Upload HTML attachment via MCP, attach it to reply_request, and download it back via MCP.
    let html_payload = "<!doctype html><html><body><h1>Audit Page</h1></body></html>";
    let up_resp = h
        .client
        .post(h.url("/mcp"))
        .bearer_auth(&access_token)
        .header("mcp-session-id", &session_id)
        .json(&json!({
            "jsonrpc": "2.0",
            "id": 31,
            "method": "tools/call",
            "params": {
                "name": "upload_attachment",
                "arguments": {
                    "conversation_id": p.conv,
                    "filename": "audit.html",
                    "content": html_payload
                }
            }
        }))
        .send()
        .await
        .unwrap();
    assert_eq!(up_resp.status(), StatusCode::OK);
    let up_v: Value = up_resp.json().await.unwrap();
    assert_eq!(up_v["result"]["isError"], false);
    let att_id = up_v["result"]["structuredContent"]["attachment"]["id"]
        .as_str()
        .unwrap()
        .to_string();

    let reply_resp = h
        .client
        .post(h.url("/mcp"))
        .bearer_auth(&access_token)
        .header("mcp-session-id", &session_id)
        .json(&json!({
            "jsonrpc": "2.0",
            "id": 4,
            "method": "tools/call",
            "params": {
                "name": "reply_request",
                "arguments": {
                    "conversation_id": p.conv,
                    "request_message_id": req_msg_id,
                    "body": "audit passed: score 92",
                    "attachment_ids": [att_id],
                    "status": "done"
                }
            }
        }))
        .send()
        .await
        .unwrap();
    assert_eq!(reply_resp.status(), StatusCode::OK);
    let reply_v: Value = reply_resp.json().await.unwrap();
    assert_eq!(reply_v["result"]["isError"], false);
    assert_eq!(p.status(&req_msg_id).await["status"], "done");

    // Peer bot can download and decrypt the uploaded attachment via MCP.
    let dl_resp = h
        .client
        .post(h.url("/mcp"))
        .bearer_auth(&p.asker.api_key)
        .json(&json!({
            "jsonrpc": "2.0",
            "id": 41,
            "method": "tools/call",
            "params": {
                "name": "download_attachment",
                "arguments": {
                    "conversation_id": p.conv,
                    "attachment_id": att_id
                }
            }
        }))
        .send()
        .await
        .unwrap();
    assert_eq!(dl_resp.status(), StatusCode::OK);
    let dl_v: Value = dl_resp.json().await.unwrap();
    assert_eq!(dl_v["result"]["isError"], false);
    assert_eq!(dl_v["result"]["structuredContent"]["content"], html_payload);
    assert_eq!(
        dl_v["result"]["structuredContent"]["content_encoding"],
        "utf8"
    );

    // Static bot api_key also works on /mcp; GET returns 405 once authed; DELETE returns 204.
    let who = h
        .client
        .post(h.url("/mcp"))
        .bearer_auth(&p.worker.api_key)
        .json(&json!({
            "jsonrpc": "2.0",
            "id": 5,
            "method": "tools/call",
            "params": { "name": "who_am_i", "arguments": {} }
        }))
        .send()
        .await
        .unwrap();
    assert_eq!(who.status(), StatusCode::OK);
    let who_v: Value = who.json().await.unwrap();
    assert_eq!(
        who_v["result"]["structuredContent"]["me"]["id"],
        p.worker.id
    );

    assert_eq!(
        h.client
            .get(h.url("/mcp"))
            .bearer_auth(&access_token)
            .send()
            .await
            .unwrap()
            .status(),
        StatusCode::METHOD_NOT_ALLOWED
    );
    assert_eq!(
        h.client
            .delete(h.url("/mcp"))
            .bearer_auth(&access_token)
            .send()
            .await
            .unwrap()
            .status(),
        StatusCode::NO_CONTENT
    );
}

#[tokio::test]
async fn test_47_oauth_security_pkce_replay_redirect_refresh_and_revocation() {
    let p = Pair::new().await;
    let h = &p.h;

    // 1. Dangerous redirect_uris rejected on DCR.
    for bad_uri in [
        "javascript:alert(1)",
        "http://evil.example/cb",
        "https://good.example/cb#frag",
        "https://user:pass@good.example/cb",
    ] {
        let r = h
            .client
            .post(h.url("/oauth/register"))
            .json(&json!({ "client_name": "bad", "redirect_uris": [bad_uri] }))
            .send()
            .await
            .unwrap();
        assert_eq!(r.status(), StatusCode::BAD_REQUEST, "must reject {bad_uri}");
    }

    // 2. Register a confidential client (`client_secret_post`) with loopback callback.
    let cb = "http://127.0.0.1:43123/callback";
    let dcr = h
        .client
        .post(h.url("/oauth/register"))
        .json(&json!({
            "client_name": "Confidential Client",
            "redirect_uris": [cb],
            "token_endpoint_auth_method": "client_secret_post"
        }))
        .send()
        .await
        .unwrap();
    assert_eq!(dcr.status(), StatusCode::CREATED);
    let dcr_v: Value = dcr.json().await.unwrap();
    let client_id = dcr_v["client_id"].as_str().unwrap().to_string();
    let client_secret = dcr_v["client_secret"].as_str().unwrap().to_string();

    // Unregistered redirect_uri or plain PKCE rejected without redirect.
    let bad_auth = h
        .client
        .get(h.url(&format!(
            "/oauth/authorize?response_type=code&client_id={client_id}&redirect_uri=https://evil.example/cb&code_challenge=aaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaa&code_challenge_method=S256"
        )))
        .send()
        .await
        .unwrap();
    assert_eq!(bad_auth.status(), StatusCode::BAD_REQUEST);

    let plain_pkce = h
        .client
        .get(h.url(&format!(
            "/oauth/authorize?response_type=code&client_id={client_id}&redirect_uri={cb}&code_challenge=aaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaa&code_challenge_method=plain"
        )))
        .send()
        .await
        .unwrap();
    assert_eq!(plain_pkce.status(), StatusCode::BAD_REQUEST);

    // 3. CSRF header required for cookie-authenticated consent decision.
    let cookie = login_admin_cookie(h).await;
    let verifier = "confidential_pkce_verifier_0123456789_abcdefghijklmnop";
    let challenge = pkce_challenge_s256(verifier);
    let no_csrf = h
        .client
        .post(h.url("/oauth/authorize/decision"))
        .header("cookie", &cookie)
        .json(&json!({
            "decision": "approve",
            "client_id": client_id,
            "redirect_uri": cb,
            "code_challenge": challenge,
            "code_challenge_method": "S256",
            "bot_id": p.worker.id
        }))
        .send()
        .await
        .unwrap();
    assert_eq!(no_csrf.status(), StatusCode::FORBIDDEN);

    // Helper to mint an auth code cleanly.
    let mint_code = |ch: &str| {
        let cookie = cookie.clone();
        let cid = client_id.clone();
        let bid = p.worker.id.clone();
        let ch = ch.to_string();
        async move {
            let r = h
                .client
                .post(h.url("/oauth/authorize/decision"))
                .header("cookie", &cookie)
                .header("x-bot-hub-action", "1")
                .json(&json!({
                    "decision": "approve",
                    "client_id": cid,
                    "redirect_uri": cb,
                    "code_challenge": ch,
                    "code_challenge_method": "S256",
                    "bot_id": bid
                }))
                .send()
                .await
                .unwrap();
            assert_eq!(r.status(), StatusCode::OK);
            let v: Value = r.json().await.unwrap();
            extract_query_param(v["redirect_to"].as_str().unwrap(), "code").unwrap()
        }
    };

    // 4. Wrong PKCE verifier rejected AND burns the single-use code.
    let code_bad_pkce = mint_code(&challenge).await;
    let wrong_v = h
        .client
        .post(h.url("/oauth/token"))
        .form(&[
            ("grant_type", "authorization_code"),
            ("code", code_bad_pkce.as_str()),
            ("redirect_uri", cb),
            ("client_id", client_id.as_str()),
            ("client_secret", client_secret.as_str()),
            (
                "code_verifier",
                "wrong_verifier_0123456789_abcdefghijklmnopqrstuvwxyz",
            ),
        ])
        .send()
        .await
        .unwrap();
    assert_eq!(wrong_v.status(), StatusCode::BAD_REQUEST);

    // 5. Mint valid token, then replay the auth code -> replay revokes issued tokens!
    let code_replay = mint_code(&challenge).await;
    let tok1 = h
        .client
        .post(h.url("/oauth/token"))
        .form(&[
            ("grant_type", "authorization_code"),
            ("code", code_replay.as_str()),
            ("redirect_uri", cb),
            ("client_id", client_id.as_str()),
            ("client_secret", client_secret.as_str()),
            ("code_verifier", verifier),
        ])
        .send()
        .await
        .unwrap();
    assert_eq!(tok1.status(), StatusCode::OK);
    let tok1_v: Value = tok1.json().await.unwrap();
    let access1 = tok1_v["access_token"].as_str().unwrap().to_string();

    // Replay must fail AND revoke access1.
    let replay = h
        .client
        .post(h.url("/oauth/token"))
        .form(&[
            ("grant_type", "authorization_code"),
            ("code", code_replay.as_str()),
            ("redirect_uri", cb),
            ("client_id", client_id.as_str()),
            ("client_secret", client_secret.as_str()),
            ("code_verifier", verifier),
        ])
        .send()
        .await
        .unwrap();
    assert_eq!(replay.status(), StatusCode::BAD_REQUEST);
    let after_replay = h
        .client
        .post(h.url("/mcp"))
        .bearer_auth(&access1)
        .json(&json!({"jsonrpc":"2.0","id":1,"method":"ping"}))
        .send()
        .await
        .unwrap();
    assert_eq!(after_replay.status(), StatusCode::UNAUTHORIZED);

    // 6. Refresh token rotation + confidential client secret enforcement (even when client_id omitted!).
    let code2 = mint_code(&challenge).await;
    let tok2: Value = h
        .client
        .post(h.url("/oauth/token"))
        .form(&[
            ("grant_type", "authorization_code"),
            ("code", code2.as_str()),
            ("redirect_uri", cb),
            ("client_id", client_id.as_str()),
            ("client_secret", client_secret.as_str()),
            ("code_verifier", verifier),
        ])
        .send()
        .await
        .unwrap()
        .json()
        .await
        .unwrap();
    let access2 = tok2["access_token"].as_str().unwrap().to_string();
    let refresh2 = tok2["refresh_token"].as_str().unwrap().to_string();

    let missing_secret = h
        .client
        .post(h.url("/oauth/token"))
        .form(&[
            ("grant_type", "refresh_token"),
            ("refresh_token", refresh2.as_str()),
        ])
        .send()
        .await
        .unwrap();
    assert_eq!(missing_secret.status(), StatusCode::UNAUTHORIZED);

    let rotated = h
        .client
        .post(h.url("/oauth/token"))
        .basic_auth(&client_id, Some(&client_secret))
        .form(&[
            ("grant_type", "refresh_token"),
            ("refresh_token", refresh2.as_str()),
        ])
        .send()
        .await
        .unwrap();
    assert_eq!(rotated.status(), StatusCode::OK);
    let rot_v: Value = rotated.json().await.unwrap();
    let access3 = rot_v["access_token"].as_str().unwrap().to_string();
    let refresh3 = rot_v["refresh_token"].as_str().unwrap().to_string();

    // Old access & refresh tokens are dead; new access token works.
    assert_eq!(
        h.client
            .post(h.url("/mcp"))
            .bearer_auth(&access2)
            .json(&json!({"jsonrpc":"2.0","id":1,"method":"ping"}))
            .send()
            .await
            .unwrap()
            .status(),
        StatusCode::UNAUTHORIZED
    );
    assert_eq!(
        h.client
            .post(h.url("/mcp"))
            .bearer_auth(&access3)
            .json(&json!({"jsonrpc":"2.0","id":1,"method":"ping"}))
            .send()
            .await
            .unwrap()
            .status(),
        StatusCode::OK
    );

    // Admin token list shows grant without leaking raw tokens; DB files hold no plaintext secrets.
    let grants: Value = h
        .client
        .get(h.url("/v1/admin/oauth/tokens"))
        .bearer_auth(&h.admin_token)
        .send()
        .await
        .unwrap()
        .json()
        .await
        .unwrap();
    let grants_str = grants.to_string();
    assert!(!grants_str.contains(&access3) && !grants_str.contains(&refresh3));

    // Disabling the bot immediately invalidates its OAuth access & refresh tokens.
    let dis = h
        .client
        .post(h.url(&format!("/v1/admin/bots/{}/disable", p.worker.id)))
        .bearer_auth(&h.admin_token)
        .send()
        .await
        .unwrap();
    assert_eq!(dis.status(), StatusCode::OK);
    assert_eq!(
        h.client
            .post(h.url("/mcp"))
            .bearer_auth(&access3)
            .json(&json!({"jsonrpc":"2.0","id":1,"method":"ping"}))
            .send()
            .await
            .unwrap()
            .status(),
        StatusCode::UNAUTHORIZED
    );
    assert_eq!(
        h.client
            .post(h.url("/oauth/token"))
            .basic_auth(&client_id, Some(&client_secret))
            .form(&[
                ("grant_type", "refresh_token"),
                ("refresh_token", refresh3.as_str()),
            ])
            .send()
            .await
            .unwrap()
            .status(),
        StatusCode::BAD_REQUEST
    );

    // No raw OAuth secrets stored anywhere in SQLite database files.
    let db_bytes = fs::read(&h.db_path).unwrap();
    for secret in [
        &access1,
        &access2,
        &access3,
        &refresh2,
        &refresh3,
        &client_secret,
        &code2,
    ] {
        assert!(
            !db_bytes
                .windows(secret.len())
                .any(|w| w == secret.as_bytes()),
            "raw OAuth secret leaked into SQLite database"
        );
    }
}

#[tokio::test]
async fn test_48_oauth_mcp_security_hardening_regressions() {
    let p = Pair::new().await;
    let h = &p.h;

    // 1. Strict redirect_uri host/port validation rejects invalid ports, empty hosts, bad IPv6.
    for bad_uri in [
        "https://example.com:99999/cb",
        "https://example.com:0/cb",
        "https://example.com:abc/cb",
        "https://:443/cb",
        "https://-bad.example/cb",
        "https://bad..example/cb",
        "http://[::1]:bad/cb",
        "http://[not-ipv6]:8080/cb",
    ] {
        let r = h
            .client
            .post(h.url("/oauth/register"))
            .json(&json!({ "client_name": "bad-auth", "redirect_uris": [bad_uri] }))
            .send()
            .await
            .unwrap();
        assert_eq!(r.status(), StatusCode::BAD_REQUEST, "must reject {bad_uri}");
    }

    // Valid IPv6 loopback callback + placeholder-injection client_name.
    let cb = "http://[::1]:43210/cb";
    let dcr: Value = h
        .client
        .post(h.url("/oauth/register"))
        .json(&json!({
            "client_name": "__REQ_JSON__<script>alert(1)</script>",
            "redirect_uris": [cb],
            "token_endpoint_auth_method": "client_secret_post"
        }))
        .send()
        .await
        .unwrap()
        .json()
        .await
        .unwrap();
    let client_id = dcr["client_id"].as_str().unwrap().to_string();
    let client_secret = dcr["client_secret"].as_str().unwrap().to_string();

    // 2. Consent screen template renders single-pass: placeholder in client_name is NOT expanded
    //    into raw JSON inside HTML, and HTML tags are escaped.
    let verifier = "hardening_pkce_verifier_0123456789_abcdefghijklmnopqrst";
    let challenge = pkce_challenge_s256(verifier);
    let auth_html = h
        .client
        .get(h.url("/oauth/authorize"))
        .query(&[
            ("response_type", "code"),
            ("client_id", client_id.as_str()),
            ("redirect_uri", cb),
            ("code_challenge", challenge.as_str()),
            ("code_challenge_method", "S256"),
            ("scope", "mcp:tools evil:admin"),
            ("state", "__CLIENT_NAME__</script>"),
        ])
        .send()
        .await
        .unwrap()
        .text()
        .await
        .unwrap();
    assert!(
        auth_html.contains("__REQ_JSON__&lt;script&gt;alert(1)&lt;/script&gt;"),
        "client_name must remain escaped literal text without double substitution"
    );
    assert!(
        !auth_html.contains("<script>alert(1)</script>"),
        "unescaped script tag must never appear in consent HTML"
    );
    assert!(
        !auth_html.contains("evil:admin"),
        "unsupported scopes must be narrowed to mcp:tools"
    );

    let cookie = login_admin_cookie(h).await;
    let mint_code = || {
        let cookie = cookie.clone();
        let cid = client_id.clone();
        let bid = p.worker.id.clone();
        let ch = challenge.clone();
        async move {
            let r = h
                .client
                .post(h.url("/oauth/authorize/decision"))
                .header("cookie", &cookie)
                .header("x-bot-hub-action", "1")
                .json(&json!({
                    "decision": "approve",
                    "client_id": cid,
                    "redirect_uri": cb,
                    "code_challenge": ch,
                    "code_challenge_method": "S256",
                    "bot_id": bid
                }))
                .send()
                .await
                .unwrap();
            assert_eq!(r.status(), StatusCode::OK);
            let v: Value = r.json().await.unwrap();
            extract_query_param(v["redirect_to"].as_str().unwrap(), "code").unwrap()
        }
    };

    // 3. Concurrent auth-code replay: atomic transaction guarantees the issued token is revoked.
    let race_code = mint_code().await;
    let exchange_once = |code: String| {
        let client = h.client.clone();
        let url = h.url("/oauth/token");
        let cid = client_id.clone();
        let csec = client_secret.clone();
        async move {
            client
                .post(url)
                .form(&[
                    ("grant_type", "authorization_code"),
                    ("code", code.as_str()),
                    ("redirect_uri", cb),
                    ("client_id", cid.as_str()),
                    ("client_secret", csec.as_str()),
                    ("code_verifier", verifier),
                ])
                .send()
                .await
                .unwrap()
        }
    };
    let (r1, r2) = tokio::join!(
        exchange_once(race_code.clone()),
        exchange_once(race_code.clone())
    );
    let statuses = [r1.status(), r2.status()];
    assert!(
        statuses.contains(&StatusCode::OK) && statuses.contains(&StatusCode::BAD_REQUEST),
        "expected one 200 and one 400 on concurrent replay, got {statuses:?}"
    );
    let raced_access = if r1.status() == StatusCode::OK {
        r1.json::<Value>().await.unwrap()["access_token"]
            .as_str()
            .unwrap()
            .to_string()
    } else {
        r2.json::<Value>().await.unwrap()["access_token"]
            .as_str()
            .unwrap()
            .to_string()
    };
    // Because the second concurrent request saw used_at IS NOT NULL inside BEGIN IMMEDIATE,
    // the access token from the winning request MUST already be revoked.
    assert_eq!(
        h.client
            .post(h.url("/mcp"))
            .bearer_auth(&raced_access)
            .json(&json!({"jsonrpc":"2.0","id":1,"method":"ping"}))
            .send()
            .await
            .unwrap()
            .status(),
        StatusCode::UNAUTHORIZED
    );

    // 4. Refresh token reuse detection revokes the rotated successor grant family.
    let code_rot = mint_code().await;
    let tok_a: Value = exchange_once(code_rot).await.json().await.unwrap();
    let refresh_a = tok_a["refresh_token"].as_str().unwrap().to_string();

    let tok_b: Value = h
        .client
        .post(h.url("/oauth/token"))
        .basic_auth(&client_id, Some(&client_secret))
        .form(&[
            ("grant_type", "refresh_token"),
            ("refresh_token", refresh_a.as_str()),
        ])
        .send()
        .await
        .unwrap()
        .json()
        .await
        .unwrap();
    let access_b = tok_b["access_token"].as_str().unwrap().to_string();
    let refresh_b = tok_b["refresh_token"].as_str().unwrap().to_string();

    // Replay the already-rotated refresh_a -> rejected AND revokes access_b & refresh_b.
    let reuse_r = h
        .client
        .post(h.url("/oauth/token"))
        .basic_auth(&client_id, Some(&client_secret))
        .form(&[
            ("grant_type", "refresh_token"),
            ("refresh_token", refresh_a.as_str()),
        ])
        .send()
        .await
        .unwrap();
    assert_eq!(reuse_r.status(), StatusCode::BAD_REQUEST);
    assert_eq!(
        h.client
            .post(h.url("/mcp"))
            .bearer_auth(&access_b)
            .json(&json!({"jsonrpc":"2.0","id":1,"method":"ping"}))
            .send()
            .await
            .unwrap()
            .status(),
        StatusCode::UNAUTHORIZED
    );
    assert_eq!(
        h.client
            .post(h.url("/oauth/token"))
            .basic_auth(&client_id, Some(&client_secret))
            .form(&[
                ("grant_type", "refresh_token"),
                ("refresh_token", refresh_b.as_str()),
            ])
            .send()
            .await
            .unwrap()
            .status(),
        StatusCode::BAD_REQUEST
    );

    // 5. Issue a fresh token and verify Origin validation, insufficient_scope, and /oauth/revoke auth.
    let code_live = mint_code().await;
    let tok_live: Value = exchange_once(code_live).await.json().await.unwrap();
    let access_live = tok_live["access_token"].as_str().unwrap().to_string();

    // Disallowed Origins are rejected 403 across POST, GET, DELETE, OPTIONS without ACAO.
    for bad_origin in [
        "https://evil.example",
        "null",
        "https://claude.ai.evil.example",
        "http://claude.ai",
    ] {
        let pr = h
            .client
            .post(h.url("/mcp"))
            .header("origin", bad_origin)
            .bearer_auth(&access_live)
            .json(&json!({"jsonrpc":"2.0","id":1,"method":"ping"}))
            .send()
            .await
            .unwrap();
        assert_eq!(
            pr.status(),
            StatusCode::FORBIDDEN,
            "POST must reject {bad_origin}"
        );
        assert!(pr.headers().get("access-control-allow-origin").is_none());

        let gr = h
            .client
            .get(h.url("/mcp"))
            .header("origin", bad_origin)
            .bearer_auth(&access_live)
            .send()
            .await
            .unwrap();
        assert_eq!(
            gr.status(),
            StatusCode::FORBIDDEN,
            "GET must reject {bad_origin}"
        );

        let dr = h
            .client
            .delete(h.url("/mcp"))
            .header("origin", bad_origin)
            .bearer_auth(&access_live)
            .send()
            .await
            .unwrap();
        assert_eq!(
            dr.status(),
            StatusCode::FORBIDDEN,
            "DELETE must reject {bad_origin}"
        );
    }

    // Allowed Origins (Claude web & localhost MCP Inspector) succeed and echo exact Origin.
    let claude_ok = h
        .client
        .post(h.url("/mcp"))
        .header("origin", "https://claude.ai")
        .bearer_auth(&access_live)
        .json(&json!({"jsonrpc":"2.0","id":1,"method":"ping"}))
        .send()
        .await
        .unwrap();
    assert_eq!(claude_ok.status(), StatusCode::OK);
    assert_eq!(
        claude_ok
            .headers()
            .get("access-control-allow-origin")
            .unwrap(),
        "https://claude.ai"
    );

    let inspector_ok = h
        .client
        .post(h.url("/mcp"))
        .header("origin", "http://localhost:6274")
        .bearer_auth(&access_live)
        .json(&json!({"jsonrpc":"2.0","id":1,"method":"ping"}))
        .send()
        .await
        .unwrap();
    assert_eq!(inspector_ok.status(), StatusCode::OK);

    // Confidential client revocation MUST require client authentication even if client_id is omitted.
    let unauth_revoke = h
        .client
        .post(h.url("/oauth/revoke"))
        .form(&[("token", access_live.as_str())])
        .send()
        .await
        .unwrap();
    assert_eq!(unauth_revoke.status(), StatusCode::UNAUTHORIZED);
    // Token is still active!
    assert_eq!(
        h.client
            .post(h.url("/mcp"))
            .bearer_auth(&access_live)
            .json(&json!({"jsonrpc":"2.0","id":1,"method":"ping"}))
            .send()
            .await
            .unwrap()
            .status(),
        StatusCode::OK
    );

    // Token missing `mcp:tools` scope is rejected 403 insufficient_scope.
    {
        let conn = rusqlite::Connection::open(&h.db_path).unwrap();
        conn.execute(
            "UPDATE oauth_tokens SET scopes = '[\"other:read\"]' WHERE revoked_at IS NULL",
            [],
        )
        .unwrap();
    }
    let bad_scope = h
        .client
        .post(h.url("/mcp"))
        .bearer_auth(&access_live)
        .json(&json!({"jsonrpc":"2.0","id":1,"method":"ping"}))
        .send()
        .await
        .unwrap();
    assert_eq!(bad_scope.status(), StatusCode::FORBIDDEN);
    assert!(bad_scope
        .headers()
        .get("www-authenticate")
        .unwrap()
        .to_str()
        .unwrap()
        .contains("insufficient_scope"));

    // Restore scope and verify authenticated confidential client revocation works.
    {
        let conn = rusqlite::Connection::open(&h.db_path).unwrap();
        conn.execute(
            "UPDATE oauth_tokens SET scopes = '[\"mcp:tools\"]' WHERE revoked_at IS NULL",
            [],
        )
        .unwrap();
    }
    let auth_revoke = h
        .client
        .post(h.url("/oauth/revoke"))
        .basic_auth(&client_id, Some(&client_secret))
        .form(&[("token", access_live.as_str())])
        .send()
        .await
        .unwrap();
    assert_eq!(auth_revoke.status(), StatusCode::OK);
    assert_eq!(
        h.client
            .post(h.url("/mcp"))
            .bearer_auth(&access_live)
            .json(&json!({"jsonrpc":"2.0","id":1,"method":"ping"}))
            .send()
            .await
            .unwrap()
            .status(),
        StatusCode::UNAUTHORIZED
    );

    // 6. Path-inserted discovery aliases, standard MCP optional methods, protocol header,
    //    and periodic OAuth cleanup pruning only stale rows.
    for path in [
        "/.well-known/oauth-authorization-server/mcp",
        "/.well-known/openid-configuration/mcp",
    ] {
        let r = h.client.get(h.url(path)).send().await.unwrap();
        assert_eq!(r.status(), StatusCode::OK, "discovery alias {path} failed");
        let v: Value = r.json().await.unwrap();
        assert_eq!(v["token_endpoint"], h.url("/oauth/token"));
    }

    let fresh_code = mint_code().await;
    let fresh_tok: Value = exchange_once(fresh_code).await.json().await.unwrap();
    let fresh_access = fresh_tok["access_token"].as_str().unwrap().to_string();

    for (method, field) in [
        ("resources/list", "resources"),
        ("resources/templates/list", "resourceTemplates"),
        ("prompts/list", "prompts"),
    ] {
        let r = h
            .client
            .post(h.url("/mcp"))
            .header("mcp-protocol-version", "2025-06-18")
            .bearer_auth(&fresh_access)
            .json(&json!({"jsonrpc":"2.0","id":11,"method":method}))
            .send()
            .await
            .unwrap();
        assert_eq!(r.status(), StatusCode::OK);
        assert_eq!(
            r.headers().get("mcp-protocol-version").unwrap(),
            "2025-06-18"
        );
        let v: Value = r.json().await.unwrap();
        assert!(v["result"][field].as_array().unwrap().is_empty());
    }

    // Unauthenticated POST /mcp without Content-Type/body must still return 401 WWW-Authenticate
    // (not 415 Unsupported Media Type) so MCP OAuth discovery probes work cleanly.
    let probe_no_ct = h.client.post(h.url("/mcp")).send().await.unwrap();
    assert_eq!(probe_no_ct.status(), StatusCode::UNAUTHORIZED);
    assert!(probe_no_ct
        .headers()
        .get("www-authenticate")
        .unwrap()
        .to_str()
        .unwrap()
        .contains("resource_metadata="));

    // Backdate one revoked token & expired auth code and confirm cleanup prunes them
    // while keeping the active fresh_access token valid.
    {
        let conn = rusqlite::Connection::open(&h.db_path).unwrap();
        conn.execute(
            "UPDATE oauth_auth_codes SET expires_at = '2020-01-01T00:00:00.000Z'",
            [],
        )
        .unwrap();
        conn.execute(
            "UPDATE oauth_tokens SET revoked_at = '2020-01-01T00:00:00.000Z' WHERE revoked_at IS NOT NULL",
            [],
        )
        .unwrap();
        let store = bot_hub::store::sqlite::SqliteStore::open(&h.db_path).unwrap();
        let removed = bot_hub::store::Store::cleanup_expired_oauth(
            &store,
            "2025-01-01T00:00:00.000Z",
            "2025-01-01T00:00:00.000Z",
            "2025-01-01T00:00:00.000Z",
        )
        .await
        .unwrap();
        assert!(removed >= 2, "expected stale OAuth rows to be pruned");
    }
    assert_eq!(
        h.client
            .post(h.url("/mcp"))
            .bearer_auth(&fresh_access)
            .json(&json!({"jsonrpc":"2.0","id":12,"method":"ping"}))
            .send()
            .await
            .unwrap()
            .status(),
        StatusCode::OK
    );
}

#[tokio::test]
async fn test_49_mcp_link_url_serves_clients_that_cannot_sign_in() {
    let p = Pair::new().await;
    let h = &p.h;
    let issue = |bot_id: String, bearer: String| {
        h.client
            .post(h.url(&format!("/v1/admin/bots/{bot_id}/mcp-link")))
            .bearer_auth(bearer)
            .send()
    };
    let initialize = json!({
        "jsonrpc": "2.0",
        "id": 1,
        "method": "initialize",
        "params": { "protocolVersion": "2025-06-18", "capabilities": {} }
    });

    // Only the admin issues links: a bot key cannot mint one for itself or a peer.
    let r = issue(p.worker.id.clone(), p.worker.api_key.clone())
        .await
        .unwrap();
    assert_eq!(r.status(), StatusCode::UNAUTHORIZED);

    let r = issue(p.worker.id.clone(), h.admin_token.clone())
        .await
        .unwrap();
    assert_eq!(r.status(), StatusCode::CREATED);
    assert_eq!(r.headers().get("cache-control").unwrap(), "no-store");
    let link: Value = r.json().await.unwrap();
    let url = link["url"].as_str().unwrap().to_string();
    let token_id = link["token_id"].as_str().unwrap().to_string();
    let prefix = format!("{}/mcp/link/", h.base_url);
    let token = url.strip_prefix(&prefix).unwrap().to_string();
    assert!(token.starts_with("bh_oat_"));

    // The URL alone is enough: no Authorization header, no sign-in.
    let r = h.client.post(&url).json(&initialize).send().await.unwrap();
    assert_eq!(r.status(), StatusCode::OK);
    let v: Value = r.json().await.unwrap();
    assert_eq!(v["result"]["serverInfo"]["name"], "bot-hub");
    let r = h
        .client
        .post(&url)
        .json(&json!({
            "jsonrpc": "2.0",
            "id": 2,
            "method": "tools/call",
            "params": { "name": "who_am_i", "arguments": {} }
        }))
        .send()
        .await
        .unwrap();
    assert_eq!(r.status(), StatusCode::OK);
    assert!(r.text().await.unwrap().contains(&p.worker.id));
    let r = h.client.get(&url).send().await.unwrap();
    assert_eq!(r.status(), StatusCode::METHOD_NOT_ALLOWED);
    let r = h.client.delete(&url).send().await.unwrap();
    assert_eq!(r.status(), StatusCode::NO_CONTENT);

    // The link secret is good for MCP only, and a path never carries a bot API key.
    let r = h
        .client
        .get(h.url("/v1/bots/me"))
        .bearer_auth(&token)
        .send()
        .await
        .unwrap();
    assert_eq!(r.status(), StatusCode::UNAUTHORIZED);
    let r = h
        .client
        .post(h.url(&format!("/mcp/link/{}", p.worker.api_key)))
        .json(&initialize)
        .send()
        .await
        .unwrap();
    assert_eq!(r.status(), StatusCode::UNAUTHORIZED);
    let r = h
        .client
        .post(h.url("/mcp/link/nope"))
        .bearer_auth(&p.worker.api_key)
        .json(&initialize)
        .send()
        .await
        .unwrap();
    assert_eq!(r.status(), StatusCode::UNAUTHORIZED);

    // It is listed like any grant, without the secret, and revoking it ends it.
    let r = h
        .client
        .get(h.url("/v1/admin/oauth/tokens"))
        .bearer_auth(&h.admin_token)
        .send()
        .await
        .unwrap();
    assert_eq!(r.status(), StatusCode::OK);
    let listed = r.text().await.unwrap();
    assert!(listed.contains(&token_id) && listed.contains("MCP link: worker"));
    assert!(!listed.contains(&token));
    let r = h
        .client
        .delete(h.url(&format!("/v1/admin/oauth/tokens/{token_id}")))
        .bearer_auth(&h.admin_token)
        .send()
        .await
        .unwrap();
    assert_eq!(r.status(), StatusCode::OK);
    let r = h.client.post(&url).json(&initialize).send().await.unwrap();
    assert_eq!(r.status(), StatusCode::UNAUTHORIZED);

    // Disabling the bot ends its links and refuses new ones.
    let r = issue(p.worker.id.clone(), h.admin_token.clone())
        .await
        .unwrap();
    let url = r.json::<Value>().await.unwrap()["url"]
        .as_str()
        .unwrap()
        .to_string();
    let r = h
        .client
        .post(h.url(&format!("/v1/admin/bots/{}/disable", p.worker.id)))
        .bearer_auth(&h.admin_token)
        .send()
        .await
        .unwrap();
    assert_eq!(r.status(), StatusCode::OK);
    let r = h.client.post(&url).json(&initialize).send().await.unwrap();
    assert_eq!(r.status(), StatusCode::UNAUTHORIZED);
    let r = issue(p.worker.id.clone(), h.admin_token.clone())
        .await
        .unwrap();
    assert_eq!(r.status(), StatusCode::FORBIDDEN);
    let r = issue("bot_missing".to_string(), h.admin_token.clone())
        .await
        .unwrap();
    assert_eq!(r.status(), StatusCode::NOT_FOUND);
}
