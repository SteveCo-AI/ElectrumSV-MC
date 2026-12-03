use crate::commands::account::{
    get_active_wallet_data, AccountError, BalanceInfo, ReceiveAddressResult,
};
use crate::core::address;
use crate::db::repositories;
use crate::state::AppState;
use bsv::compat::bip32::ExtendedKey;

pub async fn get_balance(state: &AppState, account_id: Option<i64>) -> Result<BalanceInfo, String> {
    log::info!("get_balance — account_id: {:?}", account_id);
    let _operation = state.wallet_operation.lock().await;

    let (pool, default_account_id, _) =
        get_active_wallet_data(&state).map_err(|e| e.to_string())?;
    let acct_id = account_id.unwrap_or(default_account_id);
    crate::services::transaction_service::expire_prepared(&pool, chrono::Utc::now().timestamp()).await?;

    let (confirmed, unconfirmed, total) = repositories::get_balance_for_account(&pool, acct_id)
        .await
        .map_err(|e| e.to_string())?;

    let (reserved, available): (i64, i64) = sqlx::query_as(
        "SELECT COALESCE(SUM(CASE WHEN r.plan_id IS NOT NULL THEN o.value ELSE 0 END),0), COALESCE(SUM(CASE WHEN r.plan_id IS NULL AND (o.flags & ?) = 0 AND k.derivation_type = ? AND o.script_pubkey IS NOT NULL AND o.script_pubkey <> '' AND t.tx_data IS NOT NULL THEN o.value ELSE 0 END),0) FROM TransactionOutputs o JOIN KeyInstances k ON k.keyinstance_id=o.keyinstance_id JOIN Transactions t ON t.tx_hash=o.tx_hash LEFT JOIN SpendReservations r ON r.tx_hash=o.tx_hash AND r.tx_index=o.tx_index WHERE k.account_id=? AND (o.flags & ?) = 0")
        .bind(repositories::txo_flags::IS_COINBASE).bind(repositories::derivation_type::BIP32).bind(acct_id).bind(repositories::txo_flags::IS_SPENT)
        .fetch_one(&pool).await.map_err(|e| e.to_string())?;
    Ok(BalanceInfo { confirmed, unconfirmed, total, reserved, available })
}

pub async fn get_receive_address(
    state: &AppState,
    account_id: Option<i64>,
) -> Result<ReceiveAddressResult, String> {
    get_receive_address_bound(state, account_id, None).await
}

pub async fn get_receive_address_bound(
    state: &AppState,
    account_id: Option<i64>,
    wallet_instance_token: Option<&str>,
) -> Result<ReceiveAddressResult, String> {
    let _operation = state.wallet_operation.lock().await;
    log::info!("get_receive_address — account_id: {:?}", account_id);
    let (pool, default_account_id, xprv_opt) = {
        let active = state.active_wallet.lock().unwrap();
        let wallet = active.as_ref().ok_or("no wallet is currently open")?;
        if wallet_instance_token.is_some_and(|token| token != wallet.instance_token) { return Err("active wallet token changed".into()); }
        (wallet.db_pool.clone(), wallet.account_id, wallet.decrypted_xprv.clone())
    };
    let acct_id = account_id.unwrap_or(default_account_id);
    if acct_id != default_account_id {
        return Err("only the active account supports address derivation".into());
    }
    let xprv_str = xprv_opt.ok_or(AccountError::WalletLocked.to_string())?;
    let mut tx = pool.begin().await.map_err(|e| e.to_string())?;
    let result = create_receive_key_in_tx(&mut tx, acct_id, &xprv_str).await?;
    tx.commit().await.map_err(|_| "address creation outcome is unknown; inspect the wallet before retrying".to_string())?;
    Ok(result)
}

pub(crate) async fn create_receive_key_in_tx(
    tx: &mut sqlx::Transaction<'_, sqlx::Sqlite>,
    acct_id: i64,
    xprv_str: &str,
) -> Result<ReceiveAddressResult, String> {
    let account_key = ExtendedKey::from_string(xprv_str)
        .map_err(|e| AccountError::InvalidXprv(e.to_string()).to_string())?;
    let next_index = repositories::next_keyinstance_index_in_tx(tx, acct_id, 0)
        .await
        .map_err(|e| e.to_string())?;
    let derivation_path = format!("0/{}", next_index);
    let child_key = account_key
        .derive(&derivation_path)
        .map_err(|e| AccountError::DerivationFailed(e.to_string()).to_string())?;

    let pubkey = child_key
        .public_key()
        .map_err(|e| AccountError::DerivationFailed(e.to_string()).to_string())?;

    let address_str = address::pubkey_to_p2pkh_address(&pubkey);

    let derivation_data = serde_json::json!({
        "subpath": [0, next_index]
    })
    .to_string()
    .into_bytes();

    let masterkey_id: (i64,) = sqlx::query_as("SELECT default_masterkey_id FROM Accounts WHERE account_id=? AND default_masterkey_id IS NOT NULL")
        .bind(acct_id).fetch_one(&mut **tx).await.map_err(|e| format!("account master key unavailable: {e}"))?;
    let now = chrono::Utc::now().timestamp();
    let inserted = sqlx::query("INSERT INTO KeyInstances (account_id,masterkey_id,derivation_type,derivation_data,script_type,flags,description,date_created,date_updated) VALUES (?,?,?,?,?,0,NULL,?,?)")
        .bind(acct_id).bind(masterkey_id.0).bind(repositories::derivation_type::BIP32).bind(&derivation_data)
        .bind(repositories::script_type::P2PKH).bind(now).bind(now).execute(&mut **tx).await.map_err(|e| e.to_string())?;
    let keyinstance_id = inserted.last_insert_rowid();

    log::info!(
        "Generated receive address {} at 0/{} (keyinstance {})",
        address_str,
        next_index,
        keyinstance_id
    );

    Ok(ReceiveAddressResult {
        address: address_str,
        keyinstance_id,
        derivation_index: next_index,
    })
}
