use crate::{
    EncryptionContext,
    sql::timestamp_to_db,
    tests::{
        bill::{offer_to_sell_block, paid_data, request_recourse_block, request_to_pay_block},
        bill_chain::get_first_block,
        tests::{
            bill_id_test, bill_id_test_other, cached_bill, get_bill_keys, node_id_test,
            node_id_test_other, test_ts,
        },
        transaction_test_utils::{seed_bill_blocks, seed_bill_keys},
    },
    traits::{
        bill::{BillChainStoreApi, BillStoreApi},
        mint::MintStoreApi,
        notification::{NotificationFilter, NotificationStoreApi},
    },
};
use bcr_common::{core::BillId, ecash::DEFAULT_CURRENCY_UNIT};
use bcr_ebill_core::{
    application::{
        bill::{InMempoolData, PaymentState},
        notification::{Notification, NotificationLevel},
    },
    protocol::{
        SumV1,
        blockchain::{Blockchain, bill::BillOpCode},
        crypto::BcrKeys,
        event::{ActionType, BillChainEventPayloadV1, BillEventType},
        mint::MintRequestStatus,
        money::Amount,
    },
};
use serde_json::json;
use sqlx::types::Json;
use std::sync::Arc;
use uuid::Uuid;

#[cfg(feature = "sqlite")]
const PRE_FIAT_SQLITE_VERSION: i64 = 3;

#[cfg(feature = "postgres")]
const PRE_FIAT_POSTGRES_VERSION: i64 = 3;

macro_rules! monetary_upgrade_test {
    (
        $name:ident,
        $pool:ty,
        $migration_path:literal,
        $old_version:expr,
        $bill_store:ty,
        $chain_store:ty,
        $transaction_mgr:ty,
        $mint_store:ty,
        $notification_store:ty
    ) => {
        #[sqlx::test(migrations = false)]
        async fn $name(pool: $pool) {
            let migrations = sqlx::migrate!($migration_path);
            assert!(migrations.version_exists($old_version));
            migrations.run_to($old_version, &pool).await.unwrap();
            let encryption_ctx = Arc::new(EncryptionContext::new(BcrKeys::new()));
            let bill_store = <$bill_store>::new(pool.clone(), encryption_ctx.clone());
            let chain_store = <$chain_store>::new(pool.clone());
            let transaction_mgr = <$transaction_mgr>::new(pool.clone(), encryption_ctx.clone());
            let mint_store = <$mint_store>::new(pool.clone(), encryption_ctx.clone());
            let notification_store = <$notification_store>::new(pool.clone());

            let keys = get_bill_keys();
            let mut unconfirmed = paid_data();
            unconfirmed.confirmations = 1;
            let cases = [
                (
                    bill_id_test(),
                    BillOpCode::RequestToPay,
                    PaymentState::PaidUnconfirmed(unconfirmed),
                ),
                (
                    bill_id_test_other(),
                    BillOpCode::OfferToSell,
                    PaymentState::PaidConfirmed(paid_data()),
                ),
                (
                    BillId::new(BcrKeys::new().pub_key(), bitcoin::Network::Testnet),
                    BillOpCode::RequestRecourse,
                    PaymentState::InMempool(InMempoolData {
                        tx_id: "legacy-recourse-tx".to_owned(),
                    }),
                ),
            ];

            // Bill Cache
            let mut historical_bills = Vec::new();
            for (bill_id, op_code, state) in cases {
                let first = get_first_block(&bill_id);
                let request = match &op_code {
                    BillOpCode::RequestToPay => request_to_pay_block(&bill_id, &first, test_ts()),
                    BillOpCode::OfferToSell => offer_to_sell_block(&bill_id, &first, test_ts()),
                    BillOpCode::RequestRecourse => {
                        request_recourse_block(&bill_id, &first, test_ts())
                    }
                    _ => unreachable!(),
                };
                let block_id = request.id;
                let blocks = vec![first, request];
                seed_bill_keys(&transaction_mgr, &bill_id, &keys).await;
                seed_bill_blocks(&transaction_mgr, &bill_id, None, &blocks).await;
                match &op_code {
                    BillOpCode::RequestToPay => {
                        bill_store
                            .set_payment_state(&bill_id, &state)
                            .await
                            .unwrap();
                    }
                    BillOpCode::OfferToSell => {
                        bill_store
                            .set_offer_to_sell_payment_state(&bill_id, block_id, &state)
                            .await
                            .unwrap();
                    }
                    BillOpCode::RequestRecourse => {
                        bill_store
                            .set_recourse_payment_state(&bill_id, block_id, &state)
                            .await
                            .unwrap();
                    }
                    _ => unreachable!(),
                }
                historical_bills.push((bill_id, op_code, blocks, state));
            }

            for (bill_id, _, _, _) in &historical_bills {
                sqlx::query(
                    "INSERT INTO bill_cache (
                        bill_id,
                        identity_node_id,
                        payload
                    ) VALUES ($1, $2, $3)",
                )
                .bind(bill_id.to_string())
                .bind(node_id_test().to_string())
                .bind(Json(json!({
                    "legacy_cache": true
                })))
                .execute(&pool)
                .await
                .unwrap();
            }

            let cache_count: i64 = sqlx::query_scalar(
                "SELECT COUNT(*) FROM bill_cache",
            )
            .fetch_one(&pool)
            .await
            .unwrap();
            assert_eq!(cache_count, 3);

            // Mint Offers
            let mint_cases = [
                (
                    MintRequestStatus::Pending,
                    None,
                    false,
                    false,
                ),
                (
                    MintRequestStatus::Offered,
                    None,
                    false,
                    false,
                ),
                (
                    MintRequestStatus::Accepted,
                    None,
                    false,
                    false,
                ),
                (
                    MintRequestStatus::MintingEnabled,
                    None,
                    true,
                    false,
                ),
                (
                    MintRequestStatus::MintingEnabled,
                    Some("legacy-unspent-proofs"),
                    true,
                    false,
                ),
                (
                    MintRequestStatus::MintingEnabled,
                    Some("legacy-spent-proofs"),
                    true,
                    true,
                ),
            ];

            let mut historical_offers = Vec::new();
            for (status, proofs, has_recovery, spent) in mint_cases {
                let request_id = Uuid::new_v4();

                let bill_id = BillId::new(
                    BcrKeys::new().pub_key(),
                    bitcoin::Network::Testnet,
                );

                mint_store
                    .add_request(
                        &node_id_test(),
                        &bill_id,
                        &node_id_test_other(),
                        &request_id,
                        test_ts(),
                    )
                    .await
                    .unwrap();

                mint_store
                    .update_request(&request_id, &status)
                    .await
                    .unwrap();

                let encrypted_proofs = proofs.map(|value| {
                    encryption_ctx
                        .encrypt(value.as_bytes())
                        .unwrap()
                });

                let encrypted_recovery = has_recovery.then(|| {
                    let recovery = json!({
                        "secrets": ["legacy-secret"],
                        "rs": ["legacy-r"]
                    });

                    encryption_ctx
                        .encrypt(
                            recovery.to_string().as_bytes(),
                        )
                        .unwrap()
                });

                if status != MintRequestStatus::Pending {
                    sqlx::query(
                        "INSERT INTO mint_offers (
                            mint_request_id,
                            keyset_id,
                            expiration_timestamp,
                            discounted_sum_amount,
                            discounted_sum_currency_code,
                            discounted_sum_currency_decimals,
                            discounted_sum_reference_exchange_rate,
                            proofs,
                            proofs_spent,
                            recovery_data
                        ) VALUES (
                            $1, $2, $3,
                            9500, 'SAT', 0, '1021.00',
                            $4, $5, $6
                        )",
                    )
                    .bind(request_id.to_string())
                    .bind("legacy-keyset")
                    .bind(timestamp_to_db(test_ts()).unwrap())
                    .bind(encrypted_proofs.clone())
                    .bind(spent)
                    .bind(encrypted_recovery.clone())
                    .execute(&pool)
                    .await
                    .unwrap();
                }

                historical_offers.push((
                    request_id,
                    bill_id,
                    status,
                    proofs,
                    has_recovery,
                    spent,
                    encrypted_proofs,
                    encrypted_recovery,
                ));
            }

            // Notifications
            let mut historical_notifications = Vec::new();
            for active in [true, false] {
                let legacy = BillChainEventPayloadV1 {
                    event_type: BillEventType::BillPaymentRequested,
                    bill_id: bill_id_test(),
                    action_type: Some(ActionType::PayBill),
                    sum: Some(SumV1::new_sat(1500).unwrap()),
                    sender_node_id: Some(node_id_test_other()),
                    sender_name: None,
                };

                let mut notification =
                    Notification::new_bill_notification(
                        &bill_id_test(),
                        &node_id_test(),
                        "Historical payment notification",
                        Some(serde_json::to_value(legacy).unwrap()),
                        NotificationLevel::ActionRequired,
                    );

                notification.active = active;

                notification.event_id = Some(
                    format!("legacy-notification-{active}"),
                );

                notification_store
                    .add(notification.clone())
                    .await
                    .unwrap();

                let raw_payload: String = sqlx::query_scalar(
                    "SELECT payload
                     FROM notifications
                     WHERE id = $1",
                )
                .bind(&notification.id)
                .fetch_one(&pool)
                .await
                .unwrap();

                let json: serde_json::Value =
                    serde_json::from_str(&raw_payload).unwrap();

                assert!(json.get("sum").is_some());
                assert!(json.get("amount").is_none());

                historical_notifications.push((
                    notification,
                    raw_payload,
                ));
            }

            notification_store
                .set_bill_notification_sent(
                    &bill_id_test(),
                    2,
                    ActionType::PayBill,
                )
                .await
                .unwrap();

            // run migrations
            migrations.run(&pool).await.unwrap();

            // Check Cache
            let cache_count: i64 = sqlx::query_scalar(
                "SELECT COUNT(*) FROM bill_cache",
            )
            .fetch_one(&pool)
            .await
            .unwrap();
            assert_eq!(cache_count, 0);

            for (bill_id, op_code, blocks, expected_state)
                in &historical_bills
            {
                let restored_keys = bill_store
                    .get_keys(bill_id)
                    .await
                    .unwrap();
                assert_eq!(
                    restored_keys.get_private_key(),
                    keys.get_private_key(),
                );

                let restored_chain = chain_store
                    .get_chain(bill_id)
                    .await
                    .unwrap();
                assert_eq!(
                    restored_chain.blocks().len(),
                    blocks.len(),
                );

                for (before, after) in blocks
                    .iter()
                    .zip(restored_chain.blocks().iter())
                {
                    assert_eq!(
                        borsh::to_vec(before).unwrap(),
                        borsh::to_vec(after).unwrap(),
                    );
                }

                let request = restored_chain.get_latest_block();
                let block_id = request.id;
                let state = match op_code {
                    BillOpCode::RequestToPay => {
                        bill_store
                            .get_payment_state(bill_id)
                            .await
                            .unwrap()
                    }
                    BillOpCode::OfferToSell => {
                        bill_store
                            .get_offer_to_sell_payment_state(
                                bill_id,
                                block_id,
                            )
                            .await
                            .unwrap()
                    }
                    BillOpCode::RequestRecourse => {
                        bill_store
                            .get_recourse_payment_state(
                                bill_id,
                                block_id,
                            )
                            .await
                            .unwrap()
                    }
                    _ => unreachable!(),
                };
                assert_eq!(
                    state.as_ref(),
                    Some(expected_state),
                );
                let instruction = restored_chain
                    .get_payment_instruction(
                        block_id,
                        &restored_keys,
                    )
                    .unwrap();
                let expected_sats = match op_code {
                    BillOpCode::RequestToPay => 1500,
                    BillOpCode::OfferToSell
                    | BillOpCode::RequestRecourse => 15_000,
                    _ => unreachable!(),
                };
                assert_eq!(
                    instruction.settlement_amount,
                    Amount {
                        amount: expected_sats,
                        unit: DEFAULT_CURRENCY_UNIT,
                    },
                );
            }

            // Check Mint Offers
            for (
                request_id,
                bill_id,
                expected_status,
                expected_proofs,
                has_recovery,
                spent,
                encrypted_proofs,
                encrypted_recovery,
            ) in historical_offers {
                let request = mint_store
                    .get_request(&request_id)
                    .await
                    .unwrap()
                    .unwrap();
                assert_eq!(request.bill_id, bill_id);
                assert_eq!(request.status, expected_status);
                assert_eq!(request.timestamp, test_ts());
                assert_eq!(
                    request.requester_node_id,
                    node_id_test(),
                );
                assert_eq!(
                    request.mint_node_id,
                    node_id_test_other(),
                );
                let offer = mint_store
                    .get_offer(&request_id)
                    .await
                    .unwrap();
                if expected_status == MintRequestStatus::Pending {
                    assert!(offer.is_none());
                    continue;
                }
                let offer = offer.unwrap();
                assert_eq!(
                    offer.discounted_amount,
                    Amount {
                        amount: 9500,
                        unit: DEFAULT_CURRENCY_UNIT,
                    },
                );
                assert_eq!(offer.keyset_id, "legacy-keyset");
                assert_eq!(
                    offer.expiration_timestamp,
                    test_ts(),
                );
                assert_eq!(
                    offer.proofs.as_deref(),
                    expected_proofs,
                );
                assert_eq!(offer.proofs_spent, spent);
                if has_recovery {
                    let recovery = offer.recovery_data.unwrap();

                    assert_eq!(
                        recovery.secrets,
                        vec!["legacy-secret"],
                    );

                    assert_eq!(
                        recovery.rs,
                        vec!["legacy-r"],
                    );
                } else {
                    assert!(offer.recovery_data.is_none());
                }
                let stored: (
                    Option<Vec<u8>>,
                    Option<Vec<u8>>,
                    bool,
                ) = sqlx::query_as(
                    "SELECT
                        proofs,
                        recovery_data,
                        proofs_spent
                     FROM mint_offers
                     WHERE mint_request_id = $1",
                )
                .bind(request_id.to_string())
                .fetch_one(&pool)
                .await
                .unwrap();
                assert_eq!(
                    stored,
                    (
                        encrypted_proofs,
                        encrypted_recovery,
                        spent,
                    ),
                );
            }

            // Check Notifications
            let notifications = notification_store
                .list(NotificationFilter::default())
                .await
                .unwrap();
            assert_eq!(notifications.len(), 2);
            for (before, raw_payload) in historical_notifications {
                let restored = notifications
                    .iter()
                    .find(|notification| {
                        notification.id == before.id
                    })
                    .unwrap();
                assert_eq!(restored.active, before.active);
                assert_eq!(restored.event_id, before.event_id);
                assert_eq!(restored.node_id, before.node_id);
                assert_eq!(
                    restored.reference_id,
                    before.reference_id,
                );
                let payload = restored.payload.as_ref().unwrap();
                assert!(payload.get("sum").is_none());
                assert_eq!(
                    payload["amount"],
                    json!({
                        "amount": 1500,
                        "unit": "sat",
                    }),
                );
                let stored_payload: String = sqlx::query_scalar(
                    "SELECT payload
                     FROM notifications
                     WHERE id = $1",
                )
                .bind(&before.id)
                .fetch_one(&pool)
                .await
                .unwrap();

                assert_eq!(
                    stored_payload,
                    raw_payload,
                );
                assert!(
                    notification_store
                        .notification_exists_for_event_id(
                            before.event_id.as_deref().unwrap(),
                            &node_id_test(),
                        )
                        .await
                        .unwrap()
                );
            }
            assert!(
                notification_store
                    .bill_notification_sent(
                        &bill_id_test(),
                        2,
                        ActionType::PayBill,
                    )
                    .await
                    .unwrap()
            );

            let bill_id = bill_id_test();
            let identity = node_id_test();
            let mut bill = cached_bill(bill_id.clone());
            bill.data.amount = Amount {
                amount: 1500,
                unit: DEFAULT_CURRENCY_UNIT,
            };
            bill_store
                .save_bill_to_cache(
                    &bill_id,
                    &identity,
                    &bill,
                )
                .await
                .unwrap();
            let cached = bill_store
                .get_bill_from_cache(
                    &bill_id,
                    &identity,
                )
                .await
                .unwrap()
                .unwrap();
            assert_eq!(
                cached.data.amount,
                bill.data.amount,
            );

            // Running migrations again does not execute cache-clearing again
            migrations.run(&pool).await.unwrap();
            let cached = bill_store
                .get_bill_from_cache(
                    &bill_id,
                    &identity,
                )
                .await
                .unwrap()
                .unwrap();
            assert_eq!(
                cached.data.amount,
                bill.data.amount,
            );
        }
    };
}

#[cfg(feature = "sqlite")]
monetary_upgrade_test!(
    monetary_upgrade_sqlite,
    sqlx::SqlitePool,
    "./migrations/sqlite",
    PRE_FIAT_SQLITE_VERSION,
    crate::sqlite::bill::SqliteBillStore,
    crate::sqlite::bill_chain::SqliteBillChainStore,
    crate::sqlite::transaction::SqliteTransactionManager,
    crate::sqlite::mint::SqliteMintStore,
    crate::sqlite::notification::SqliteNotificationStore
);

#[cfg(feature = "postgres")]
monetary_upgrade_test!(
    monetary_upgrade_postgres,
    sqlx::PgPool,
    "./migrations/postgres",
    PRE_FIAT_POSTGRES_VERSION,
    crate::postgres::bill::PostgresBillStore,
    crate::postgres::bill_chain::PostgresBillChainStore,
    crate::postgres::transaction::PostgresTransactionManager,
    crate::postgres::mint::PostgresMintStore,
    crate::postgres::notification::PostgresNotificationStore
);
