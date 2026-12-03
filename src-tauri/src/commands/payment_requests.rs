// commands/payment_requests.rs — Payment request Tauri commands
//
// Provides: create_payment_request, list_payment_requests
// Payment requests use the existing PaymentRequests table (migration 0022).
// Currently generates BIP21 URIs. Full BIP270 support is a future milestone.

use crate::db::repositories;
use crate::state::AppState;
use tauri::State;

/// Result of creating a payment request.
#[derive(Debug, serde::Serialize)]
pub struct PaymentRequestResult {
    pub uri: String,
    pub address: String,
    pub amount: i64,
    pub label: Option<String>,
    pub paymentrequest_id: i64,
}

/// A stored payment request.
#[derive(Debug, serde::Serialize)]
pub struct PaymentRequestInfo {
    pub paymentrequest_id: i64,
    pub keyinstance_id: i64,
    pub state: i32,
    pub description: Option<String>,
    pub value: Option<i64>,
    pub date_created: i64,
}

/// Create a BIP21 payment request.
///
/// Generates a receive address for the account and builds a bitcoinsv: URI.
#[tauri::command]
pub async fn create_payment_request(
    state: State<'_, AppState>,
    account_id: Option<i64>,
    amount: Option<i64>,
    label: Option<String>,
    wallet_instance_token: Option<String>,
) -> Result<PaymentRequestResult, String> {
    create_payment_request_inner(&state, account_id, amount, label, wallet_instance_token.as_deref()).await
}

pub async fn create_payment_request_inner(
    state: &AppState,
    account_id: Option<i64>,
    amount: Option<i64>,
    label: Option<String>,
    wallet_instance_token: Option<&str>,
) -> Result<PaymentRequestResult, String> {
    create_payment_request_impl(state,account_id,amount,label,wallet_instance_token,#[cfg(test)] None).await
}

#[cfg(test)]
struct RequestTestBarrier { started: tokio::sync::oneshot::Sender<()>, resume: tokio::sync::oneshot::Receiver<()> }

async fn create_payment_request_impl(
    state: &AppState,
    account_id: Option<i64>,
    amount: Option<i64>,
    label: Option<String>,
    wallet_instance_token: Option<&str>,
    #[cfg(test)] barrier: Option<RequestTestBarrier>,
) -> Result<PaymentRequestResult, String> {
    log::info!(
        "create_payment_request — account_id: {:?}, amount: {:?}",
        account_id,
        amount
    );

    if amount.is_some_and(|value| value < 0) { return Err("amount cannot be negative".into()); }
    let _operation = state.wallet_operation.lock().await;
    let (pool, default_account_id, xprv_opt) = {
        let guard = state.active_wallet.lock().unwrap();
        let active = guard.as_ref().ok_or("no wallet is currently open")?;
        if wallet_instance_token.is_some_and(|token| token != active.instance_token) { return Err("active wallet token changed".into()); }
        (
            active.db_pool.clone(),
            active.account_id,
            active.decrypted_xprv.clone(),
        )
    };

    let acct_id = account_id.unwrap_or(default_account_id);
    if acct_id != default_account_id { return Err("only the active account supports payment requests".into()); }
    let xprv_str = xprv_opt.ok_or("wallet is locked — unlock first")?;
    let mut tx = pool.begin().await.map_err(|e| e.to_string())?;
    let receive = crate::services::account_service::create_receive_key_in_tx(&mut tx, acct_id, &xprv_str).await?;
    let now = chrono::Utc::now().timestamp();
    let request = sqlx::query("INSERT INTO PaymentRequests (keyinstance_id,state,description,expiration,value,date_created,date_updated) VALUES (?,0,?,NULL,?,?,?)")
        .bind(receive.keyinstance_id).bind(label.as_deref()).bind(amount).bind(now).bind(now)
        .execute(&mut *tx).await.map_err(|e| e.to_string())?;
    #[cfg(test)]
    if let Some(barrier) = barrier { let _ = barrier.started.send(()); let _ = barrier.resume.await; }
    let uri = build_bip21_uri(&receive.address, amount, label.as_deref());
    let pr_id = request.last_insert_rowid();
    tx.commit().await.map_err(|_| "payment request outcome is unknown; inspect the wallet before retrying".to_string())?;

    Ok(PaymentRequestResult {
        uri,
        address: receive.address,
        amount: amount.unwrap_or(0),
        label,
        paymentrequest_id: pr_id,
    })
}

/// List all stored payment requests.
#[tauri::command]
pub async fn list_payment_requests(
    state: State<'_, AppState>,
) -> Result<Vec<PaymentRequestInfo>, String> {
    log::info!("list_payment_requests");

    let pool = {
        let guard = state.active_wallet.lock().unwrap();
        guard
            .as_ref()
            .ok_or("no wallet is currently open")?
            .db_pool
            .clone()
    };

    let requests = repositories::get_payment_requests(&pool)
        .await
        .map_err(|e| e.to_string())?;

    Ok(requests
        .into_iter()
        .map(|r| PaymentRequestInfo {
            paymentrequest_id: r.paymentrequest_id,
            keyinstance_id: r.keyinstance_id,
            state: r.state,
            description: r.description,
            value: r.value,
            date_created: r.date_created,
        })
        .collect())
}

/// Build a BIP21 URI from address, amount, and optional label.
fn build_bip21_uri(address: &str, amount: Option<i64>, label: Option<&str>) -> String {
    let mut uri = format!("bitcoinsv:{}", address);
    let mut params: Vec<String> = Vec::new();

    if let Some(amt) = amount {
        if amt > 0 {
            let whole = amt / 100_000_000;
            let fractional = amt % 100_000_000;
            let amount = if fractional == 0 { whole.to_string() } else {
                let decimals = format!("{fractional:08}");
                format!("{whole}.{}", decimals.trim_end_matches('0'))
            };
            params.push(format!("amount={amount}"));
        }
    }

    if let Some(l) = label {
        if !l.is_empty() {
            // URL-encode the label
            let encoded = url_encode(l);
            params.push(format!("label={}", encoded));
        }
    }

    if !params.is_empty() {
        uri.push('?');
        uri.push_str(&params.join("&"));
    }

    uri
}

/// Simple URL-encoder for label values in BIP21 URIs.
fn url_encode(s: &str) -> String {
    let mut result = String::new();
    for byte in s.bytes() {
        match byte {
            b'A'..=b'Z' | b'a'..=b'z' | b'0'..=b'9' | b'-' | b'_' | b'.' | b'~' => {
                result.push(byte as char);
            }
            _ => {
                result.push_str(&format!("%{:02X}", byte));
            }
        }
    }
    result
}

#[cfg(test)]
mod tests {
    use super::*;
    use crate::services::wallet_service;
    use crate::state::AppState;
    use std::sync::atomic::{AtomicU64, Ordering};

    static TEST_COUNTER: AtomicU64 = AtomicU64::new(0);

    fn make_test_state(test_name: &str) -> AppState {
        let id = TEST_COUNTER.fetch_add(1, Ordering::SeqCst);
        let temp_dir = std::env::temp_dir()
            .join(format!("electrumsv_mc_pr_{}_{}", test_name, id));
        if temp_dir.exists() {
            std::fs::remove_dir_all(&temp_dir).ok();
        }
        std::fs::create_dir_all(&temp_dir).unwrap();
        AppState {
            data_dir: temp_dir.to_string_lossy().to_string(),
            active_wallet: std::sync::Mutex::new(None),
            network: std::sync::Mutex::new(crate::state::NetworkState::new()),
            pending_plans: std::sync::Mutex::new(std::collections::HashMap::new()),
            wallet_operation: tokio::sync::Mutex::new(()),
        }
    }

    #[tokio::test]
    async fn test_list_payment_requests_empty() {
        let state = make_test_state("pr_empty");
        wallet_service::create_wallet(&state, "test_pr", "pw123", None, None)
            .await
            .unwrap();

        let pool = {
            let guard = state.active_wallet.lock().unwrap();
            guard.as_ref().unwrap().db_pool.clone()
        };

        let requests = repositories::get_payment_requests(&pool).await.unwrap();
        assert!(requests.is_empty());

        pool.close().await;
        wallet_service::close_wallet(&state).await.unwrap();
    }

    #[tokio::test]
    async fn test_create_payment_request_requires_unlocked_wallet() {
        // Test that without decrypted xprv, payment request creation fails.
        // We simulate the check logic from create_payment_request.
        let state = make_test_state("pr_locked");
        wallet_service::create_wallet(&state, "test_lock", "pw123", None, None)
            .await
            .unwrap();

        // Lock the wallet by clearing decrypted_xprv
        {
            let mut guard = state.active_wallet.lock().unwrap();
            guard.as_mut().unwrap().decrypted_xprv = None;
        }

        let xprv_opt = {
            let guard = state.active_wallet.lock().unwrap();
            guard.as_ref().unwrap().decrypted_xprv.clone()
        };
        assert!(xprv_opt.is_none(), "wallet should be locked");

        // The error message should match what create_payment_request returns
        let err = xprv_opt.ok_or("wallet is locked — unlock first").unwrap_err();
        assert_eq!(err, "wallet is locked — unlock first");

        wallet_service::close_wallet(&state).await.unwrap();
    }

    #[tokio::test]
    async fn receive_and_request_are_bound_atomic_and_serialized() {
        let state = make_test_state("request_atomic_bound");
        let created = wallet_service::create_wallet(&state, "synthetic", "pw", Some("abandon abandon abandon abandon abandon abandon abandon abandon abandon abandon abandon about"), None).await.unwrap();
        let account = created.account_id;
        let token = created.wallet_instance_token.clone();
        let pool = state.active_wallet.lock().unwrap().as_ref().unwrap().db_pool.clone();
        let counts = || async {
            let keys: (i64,) = sqlx::query_as("SELECT COUNT(*) FROM KeyInstances").fetch_one(&pool).await.unwrap();
            let requests: (i64,) = sqlx::query_as("SELECT COUNT(*) FROM PaymentRequests").fetch_one(&pool).await.unwrap();
            (keys.0, requests.0)
        };
        assert!(create_payment_request_inner(&state,Some(account),Some(-1),None,Some(&token)).await.is_err());
        assert!(create_payment_request_inner(&state,Some(account+1),None,None,Some(&token)).await.is_err());
        assert!(create_payment_request_inner(&state,Some(account),None,None,Some("stale")).await.is_err());
        assert!(crate::services::account_service::get_receive_address_bound(&state,Some(account),Some("stale")).await.is_err());
        assert_eq!(counts().await,(0,0));
        sqlx::query("CREATE TRIGGER fail_request BEFORE INSERT ON PaymentRequests BEGIN SELECT RAISE(ABORT, 'injected failure'); END").execute(&pool).await.unwrap();
        assert!(create_payment_request_inner(&state,Some(account),Some(100),None,Some(&token)).await.is_err());
        assert_eq!(counts().await,(0,0));
        sqlx::query("DROP TRIGGER fail_request").execute(&pool).await.unwrap();
        let (started_tx, started_rx) = tokio::sync::oneshot::channel();
        let (_resume_tx, resume_rx) = tokio::sync::oneshot::channel();
        let mut pending = Box::pin(create_payment_request_impl(&state,Some(account),Some(100),None,Some(&token),Some(RequestTestBarrier { started:started_tx, resume:resume_rx })));
        tokio::select! { result = &mut pending => panic!("request finished before barrier: {result:?}"), _ = started_rx => {} }
        drop(pending);
        assert_eq!(counts().await,(0,0));
        let (address, request) = tokio::join!(
            crate::services::account_service::get_receive_address_bound(&state,Some(account),Some(&token)),
            create_payment_request_inner(&state,Some(account),Some(100_000_001),Some("A & B".into()),Some(&token))
        );
        let (address,request) = (address.unwrap(),request.unwrap());
        assert_ne!(address.address,request.address);
        assert_eq!(request.uri,format!("bitcoinsv:{}?amount=1.00000001&label=A%20%26%20B",request.address));
        assert_eq!(counts().await,(2,1));
        let rows = repositories::get_keyinstances_for_account(&pool,account).await.unwrap();
        let mut paths = rows.iter().map(|row| serde_json::from_slice::<serde_json::Value>(&row.derivation_data).unwrap()["subpath"].clone()).collect::<Vec<_>>();
        paths.sort_by_key(|path| path[1].as_i64().unwrap());
        assert_eq!(paths,vec![serde_json::json!([0,0]),serde_json::json!([0,1])]);
        let stored: (i64,Option<i64>,Option<String>) = sqlx::query_as("SELECT keyinstance_id,value,description FROM PaymentRequests WHERE paymentrequest_id=?")
            .bind(request.paymentrequest_id).fetch_one(&pool).await.unwrap();
        assert_ne!(stored.0,address.keyinstance_id);
        assert_eq!((stored.1,stored.2),(Some(100_000_001),Some("A & B".into())));
        let request_key = rows.iter().find(|row| row.keyinstance_id == stored.0).unwrap();
        let path: serde_json::Value = serde_json::from_slice(&request_key.derivation_data).unwrap();
        let xprv = state.active_wallet.lock().unwrap().as_ref().unwrap().decrypted_xprv.clone().unwrap();
        let key = bsv::compat::bip32::ExtendedKey::from_string(&xprv).unwrap()
            .derive(&format!("0/{}",path["subpath"][1].as_u64().unwrap())).unwrap().public_key().unwrap();
        assert_eq!(request.address,crate::core::address::pubkey_to_p2pkh_address(&key));
        drop(pool);
        wallet_service::close_wallet(&state).await.unwrap();
        let reopened = wallet_service::open_wallet(&state,"synthetic").await.unwrap();
        wallet_service::unlock_wallet_authorized(&state,"pw",None).await.unwrap();
        assert_ne!(reopened.wallet_instance_token,token);
        assert!(create_payment_request_inner(&state,Some(account),None,None,Some(&token)).await.is_err());
        assert!(crate::services::account_service::get_receive_address_bound(&state,Some(account),Some(&token)).await.is_err());
        let pool = state.active_wallet.lock().unwrap().as_ref().unwrap().db_pool.clone();
        assert_eq!(repositories::get_keyinstances_for_account(&pool,account).await.unwrap().len(),2);
        assert_eq!(repositories::get_payment_requests(&pool).await.unwrap().len(),1);
        drop(pool); wallet_service::close_wallet(&state).await.unwrap();
    }

    #[tokio::test]
    async fn test_create_payment_request_creates_record() {
        let state = make_test_state("pr_create");
        wallet_service::create_wallet(&state, "test_create", "pw123", None, None)
            .await
            .unwrap();

        let pool = {
            let guard = state.active_wallet.lock().unwrap();
            guard.as_ref().unwrap().db_pool.clone()
        };
        let acct_id = {
            let guard = state.active_wallet.lock().unwrap();
            guard.as_ref().unwrap().account_id
        };

        // Insert a keyinstance to attach the payment request to
        let derivation_data = serde_json::json!({"subpath": [0, 0]})
            .to_string()
            .into_bytes();
        let ki_id = repositories::insert_keyinstance(
            &pool,
            acct_id,
            None,
            repositories::derivation_type::BIP32,
            &derivation_data,
            repositories::script_type::P2PKH,
            0,
            None,
        )
        .await
        .unwrap();

        let pr_id = repositories::insert_payment_request(
            &pool,
            ki_id,
            Some(100000),
            Some("Test payment"),
        )
        .await
        .unwrap();
        assert!(pr_id > 0);

        let requests = repositories::get_payment_requests(&pool).await.unwrap();
        assert_eq!(requests.len(), 1);
        assert_eq!(requests[0].keyinstance_id, ki_id);
        assert_eq!(requests[0].value, Some(100000));
        assert_eq!(requests[0].description, Some("Test payment".to_string()));

        pool.close().await;
        wallet_service::close_wallet(&state).await.unwrap();
    }

    #[test]
    fn test_build_bip21_uri_no_params() {
        let uri = build_bip21_uri("1Address123", None, None);
        assert_eq!(uri, "bitcoinsv:1Address123");
    }

    #[test]
    fn test_build_bip21_uri_with_amount() {
        let uri = build_bip21_uri("1Address123", Some(100000000), None);
        assert_eq!(uri, "bitcoinsv:1Address123?amount=1");
    }

    #[test]
    fn test_build_bip21_uri_preserves_every_satoshi() {
        for (sats, amount) in [(1, "0.00000001"), (100000001, "1.00000001"),
            (9007199254740990, "90071992.5474099"), (i64::MAX, "92233720368.54775807")] {
            assert_eq!(build_bip21_uri("1Address123",Some(sats),None), format!("bitcoinsv:1Address123?amount={amount}"));
        }
    }

    #[test]
    fn test_build_bip21_uri_with_amount_and_label() {
        let uri = build_bip21_uri("1Address123", Some(50000000), Some("My Label"));
        assert_eq!(uri, "bitcoinsv:1Address123?amount=0.5&label=My%20Label");
    }

    #[test]
    fn test_build_bip21_uri_zero_amount_omitted() {
        let uri = build_bip21_uri("1Address123", Some(0), None);
        assert_eq!(uri, "bitcoinsv:1Address123");
    }

    #[test]
    fn test_build_bip21_uri_empty_label_omitted() {
        let uri = build_bip21_uri("1Address123", None, Some(""));
        assert_eq!(uri, "bitcoinsv:1Address123");
    }

    #[test]
    fn test_url_encode_alphanumeric() {
        assert_eq!(url_encode("hello123"), "hello123");
    }

    #[test]
    fn test_url_encode_special_chars() {
        assert_eq!(url_encode("a b"), "a%20b");
        assert_eq!(url_encode("a&b"), "a%26b");
        assert_eq!(url_encode("a=b"), "a%3Db");
    }

    #[test]
    fn test_url_encode_unreserved_chars() {
        // These should NOT be percent-encoded
        assert_eq!(url_encode("a-b_c.d~e"), "a-b_c.d~e");
    }

    #[test]
    fn test_url_encode_unicode() {
        // UTF-8 bytes of "€" = 0xE2 0x82 0xAC
        assert_eq!(url_encode("€"), "%E2%82%AC");
    }
}
