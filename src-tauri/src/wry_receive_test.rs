//! Private synthetic receive and payment-request integration host.
use std::{borrow::Cow, path::PathBuf, sync::{Arc, atomic::{AtomicU8, Ordering}}, time::Duration};
use tauri::{Assets, Runtime, State, WebviewUrl, WebviewWindowBuilder};
use tauri::utils::assets::{AssetKey, AssetsIter, CspHash};
use serde_json::{json, Value};

struct ReceiveAssets(PathBuf);
impl<R: Runtime> Assets<R> for ReceiveAssets {
    fn get(&self, key: &AssetKey) -> Option<Cow<'_, [u8]>> {
        let name = match key.as_ref() { "/" | "/index.html" => "index.html", "/gate.js" => "gate.js", "/gate.css" => "gate.css", _ => return None };
        std::fs::read(self.0.join(name)).ok().map(Cow::Owned)
    }
    fn iter(&self) -> Box<AssetsIter<'_>> { Box::new(std::iter::empty()) }
    fn csp_hashes(&self, _: &AssetKey) -> Box<dyn Iterator<Item = CspHash<'_>> + '_> { Box::new(std::iter::empty()) }
}
struct Fixture { path: String, token: String, account: i64 }
#[tauri::command]
fn receive_identity(fixture: State<'_, Fixture>) -> Value { json!({"path":fixture.path,"token":fixture.token,"account":fixture.account}) }
#[tauri::command]
async fn receive_observe(state: State<'_, crate::state::AppState>, fixture: State<'_, Fixture>, uri: String, payment_svg: String, address_svg: String, address_text: String) -> Result<(), String> {
    let (pool,xprv) = {
        let active = state.active_wallet.lock().unwrap();
        let wallet = active.as_ref().ok_or("no wallet")?;
        if wallet.instance_token != fixture.token { return Err("wallet changed".into()); }
        (wallet.db_pool.clone(),wallet.decrypted_xprv.clone().ok_or("locked")?)
    };
    let keys = crate::db::repositories::get_keyinstances_for_account(&pool,fixture.account).await.map_err(|e| e.to_string())?;
    let requests = crate::db::repositories::get_payment_requests(&pool).await.map_err(|e| e.to_string())?;
    if keys.len() != 3 || requests.len() != 1 || requests[0].value != Some(9_007_199_254_740_990) || requests[0].description.as_deref() != Some("R & D") { return Err("unexpected receive records".into()); }
    let key = keys.iter().find(|key| key.keyinstance_id == requests[0].keyinstance_id).ok_or("missing request key")?;
    let path: Value = serde_json::from_slice(&key.derivation_data).map_err(|e| e.to_string())?;
    if path["subpath"] != json!([0,2]) { return Err("unexpected derivation path".into()); }
    let public = bsv::compat::bip32::ExtendedKey::from_string(&xprv).map_err(|e| e.to_string())?
        .derive("0/2").map_err(|e| e.to_string())?.public_key().map_err(|e| e.to_string())?;
    let address = crate::core::address::pubkey_to_p2pkh_address(&public);
    if uri != format!("bitcoinsv:{address}?amount=90071992.5474099&label=R%20%26%20D") { return Err("URI differs from stored request".into()); }
    let first_public = bsv::compat::bip32::ExtendedKey::from_string(&xprv).map_err(|e| e.to_string())?
        .derive("0/0").map_err(|e| e.to_string())?.public_key().map_err(|e| e.to_string())?;
    if address_text != crate::core::address::pubkey_to_p2pkh_address(&first_public) { return Err("unexpected displayed address".into()); }
    if payment_svg.len() > 1_000_000 || address_svg.len() > 1_000_000 { return Err("oversized QR fixture".into()); }
    let dir = std::path::Path::new(&fixture.path).parent().ok_or("missing fixture directory")?;
    for (name,data) in [("payment.svg",payment_svg),("address.svg",address_svg),("payment.txt",uri),("address.txt",address_text)] {
        std::fs::write(dir.join(name),data).map_err(|e| e.to_string())?;
    }
    Ok(())
}

#[test]
#[ignore = "private Wry receive host; isolated child process only"]
fn real_wry_receive_request_with_synthetic_wallet() {
    std::thread::spawn(|| { std::thread::sleep(Duration::from_secs(90)); eprintln!("WRY_RECEIVE_TIMEOUT"); std::process::exit(124); });
    let assets = PathBuf::from(std::env::var_os("WALLET_WRY_RECEIVE_ASSET_DIR").expect("asset directory"));
    let dir = PathBuf::from(std::env::var_os("WALLET_WRY_RECEIVE_DATA_DIR").expect("private data directory"));
    let mut state = crate::state::AppState::new(); state.data_dir = dir.to_string_lossy().into();
    let created = tauri::async_runtime::block_on(async {
        let created = crate::services::wallet_service::create_wallet(&state,"synthetic","test-password",Some("abandon abandon abandon abandon abandon abandon abandon abandon abandon abandon abandon about"),None).await.unwrap();
        for _ in 0..2 { crate::services::account_service::get_receive_address_bound(&state,Some(created.account_id),Some(&created.wallet_instance_token)).await.unwrap(); }
        created
    });
    let result = Arc::new(AtomicU8::new(0));
    let mut context = tauri::generate_context!(); context.config_mut().build.dev_url = None; context.config_mut().app.windows.clear(); context.set_assets(Box::new(ReceiveAssets(assets)));
    let setup_result = result.clone();
    let app = tauri::Builder::default().any_thread().manage(state).manage(Fixture { path:created.wallet_path, token:created.wallet_instance_token, account:created.account_id })
        .invoke_handler(tauri::generate_handler![receive_identity,receive_observe,crate::commands::account::list_receive_addresses,
            crate::commands::account::get_receive_address,crate::commands::payment_requests::create_payment_request,crate::commands::qrcode::generate_qr])
        .setup(move |app| {
            let handle = app.handle().clone(); let result = setup_result.clone();
            WebviewWindowBuilder::new(app,"main",WebviewUrl::App("index.html".into())).title("Private receive test")
                .on_navigation(move |url| {
                    if url.scheme() == "https" && url.host_str() == Some("wallet-receive.invalid") {
                        let pass = url.path() == "/pass"; if !pass { eprintln!("WRY_RECEIVE_FAIL {}",url.path()); } result.store(if pass {1} else {2},Ordering::SeqCst); handle.exit(if pass {0} else {1}); return false;
                    }
                    url.scheme() == "tauri" || (url.scheme() == "http" && url.host_str() == Some("tauri.localhost"))
                }).build()?; Ok(())
        }).build(context).expect("build receive Wry host");
    let exit = app.run_return(|_, _| {});
    assert_eq!(exit,0); assert_eq!(result.load(Ordering::SeqCst),1);
    println!("WRY_RECEIVE_PASS request_uri qr_context stored_key stale_token");
}
