// Copyright (c) 2026 IOTA Stiftung
// SPDX-License-Identifier: Apache-2.0

use std::time::Duration;

use eyre::Context;
use iota_crypto::{IotaSigner, ed25519::Ed25519PrivateKey};
use iota_graphql_client::{
    Direction, GraphQLClient,
    faucet::{CoinInfo, FaucetClient},
    pagination::PaginationFilter,
    query_types::SubscriptionEventFilter,
};
use iota_move_types::iota_framework::iota::IOTA;
use iota_transaction_builder::{
    GasStation, HeaderValue, MoveAuthenticatorBuilder, Receiving, Shared, SharedMut,
    TransactionBuilder, TransactionBuilderExecutionClient, WaitForTransaction, assigned,
    error::TransactionBuilderError,
    header::AUTHORIZATION,
    unresolved::{Argument, Command, SplitCoins, TransferObjects},
};
use iota_types::{
    Address, ExecutionStatus, IdOperation, Input, MovePackageData, ObjectId, ObjectOut,
    ObjectReference, ObjectType, Owner, StructTag, Transaction, TransactionEffects, TypeTag, U256,
    UpgradePolicy,
};

/// This is used to read the json file that contains the modules/deps/digest generated with iota
/// move build --dump-bytecode-as-base64 on the `test_example_v1 and test_example_v2` projects in
/// the tests directory. The json files are generated automatically when running `make
/// integration-test` in the root of the iota-sdk-transaction-builder crate.
fn move_package_data(file: &str) -> MovePackageData {
    let data = std::fs::read_to_string(file)
        .with_context(|| {
            format!(
                "Failed to read {file}. \
                    Run `make integration-test` from the root of the repository that will \
                    generate the right json files with the package data and then run the tests."
            )
        })
        .unwrap();
    serde_json::from_str(&data).unwrap()
}

/// Generate a random private key and its corresponding address
fn helper_address_pk() -> (Address, Ed25519PrivateKey) {
    let pk = Ed25519PrivateKey::random();
    let address = pk.public_key().derive_address();
    (address, pk)
}

/// Helper to:
/// - generate a private key and its corresponding address
/// - set the sender for the tx to this newly created address
/// - set gas price
/// - set gas budget
/// - call faucet which returns 5 coin objects
/// - set the gas object (last coin from the list of the 5 objects returned by faucet)
/// - return the address, private key, and coins.
///
/// NB! This assumes that these tests run on a network whose faucet returns 5 coins per each faucet
/// request.
async fn helper_setup() -> (
    TransactionBuilder<GraphQLClient>,
    Address,
    Ed25519PrivateKey,
    Vec<CoinInfo>,
) {
    let (address, pk) = helper_address_pk();
    let client = GraphQLClient::new_localnet().unwrap();
    let mut tx = TransactionBuilder::new(address).with_client(client.clone());
    let coins = FaucetClient::new_localnet()
        .request_and_wait(address)
        .await
        .unwrap()
        .unwrap()
        .sent;
    let tx_digest = coins.first().unwrap().transfer_tx_digest;
    client
        .wait_for_transaction(tx_digest, WaitForTransaction::Finalized)
        .timeout(Duration::from_secs(60))
        .await
        .unwrap();

    let gas = coins.last().unwrap().id;
    tx.gas([gas]);

    (tx, address, pk, coins)
}

/// Check the effects to ensure the transaction was successfully executed.
fn check_effects_status_success(effects: Result<TransactionEffects, TransactionBuilderError>) {
    assert!(effects.is_ok(), "Execution failed. Effects: {effects:?}");

    // check that it succeeded
    match effects.unwrap() {
        TransactionEffects::V1(v1) => {
            assert_eq!(ExecutionStatus::Success, v1.status);
        }
        _ => unimplemented!(
            "a new TransactionEffects enum variant was added and needs to be handled"
        ),
    };
}

#[tokio::test]
async fn test_transfer_obj_execution() {
    let (mut tx, _, pk, coins) = helper_setup().await;

    // get the object information from the client
    let client = GraphQLClient::new_localnet().unwrap();
    let coin = coins.first().unwrap().id;
    let recipient = Address::random();
    tx.transfer_objects(recipient, [coin]);

    let effects = tx.execute(&pk, WaitForTransaction::Finalized).await;
    check_effects_status_success(effects);

    // check that recipient has 1 coin
    let recipient_coins = client.coins(recipient).await.unwrap();
    assert_eq!(recipient_coins.data().len(), 1);
}

#[tokio::test]
async fn test_dry_run() {
    let (mut tx, _, _, coins) = helper_setup().await;
    tx.transfer_objects(Address::random(), [coins.first().unwrap().id]);
    let tx = tx.finish().await.unwrap();

    let client = GraphQLClient::new_localnet().unwrap();
    let result = client.dry_run_transaction(&tx).await.unwrap();
    assert!(result.error.is_none(), "Dry run failed: {result:?}");
}

#[tokio::test]
async fn test_move_call() {
    // Check that `0x1::option::is_none` move call works when passing `1`
    // set up the sender, gas object, gas budget, and gas price and return the pk to sign
    let (mut tx, _, pk, _) = helper_setup().await;
    tx.move_call(Address::STD, "option", "is_none")
        .generics::<u64>()
        .arguments([Some(1u64)]);

    let effects = tx.execute(&pk, WaitForTransaction::Finalized).await;
    check_effects_status_success(effects);
}

/// Execute `0x1::u256::try_as_u128(value)` and unwrap its result. The second command aborts if the
/// `u256` Move read does not fit in a `u128`.
async fn execute_u256_as_u128(
    value: impl FnOnce(&mut TransactionBuilder<GraphQLClient>) -> Argument,
) -> ExecutionStatus {
    let (mut tx, _, pk, _) = helper_setup().await;
    let value = value(&mut tx);
    let as_u128 = tx
        .move_call(Address::STD, "u256", "try_as_u128")
        .arguments([value])
        .result();
    tx.move_call(Address::STD, "option", "destroy_some")
        .generics::<u128>()
        .arguments([as_u128]);

    match tx
        .execute(&pk, WaitForTransaction::Finalized)
        .await
        .unwrap()
    {
        TransactionEffects::V1(v1) => v1.status,
        _ => unimplemented!(
            "a new TransactionEffects enum variant was added and needs to be handled"
        ),
    }
}

#[tokio::test]
async fn test_u256_argument() {
    // 2^112, which fits in a `u128`.
    let mut two_pow_112 = [0; U256::LENGTH];
    two_pow_112[14] = 1;

    for value in [U256::ONE, U256::from_le_bytes(two_pow_112)] {
        assert_eq!(
            execute_u256_as_u128(|tx| tx.apply_argument(value)).await,
            ExecutionStatus::Success,
            "U256 argument {value}"
        );
        assert_eq!(
            execute_u256_as_u128(|tx| tx.pure(value)).await,
            ExecutionStatus::Success,
            "U256 through pure {value}"
        );
    }
}

#[tokio::test]
async fn test_split_transfer() {
    let client = GraphQLClient::new_localnet().unwrap();
    let (mut tx, _, pk, _) = helper_setup().await;

    // transfer 1 IOTA from Gas coin
    let gas = tx.get_gas()[0];
    tx.split_coins(gas, [1_000_000_000u64]).assign("coin");
    let recipient = Address::random();
    tx.transfer_objects(recipient, [assigned("coin")]);

    let effects = tx.execute(&pk, WaitForTransaction::Finalized).await;
    check_effects_status_success(effects);

    // check that recipient has 1 coin
    let recipient_coins = client.coins(recipient).await.unwrap();
    assert_eq!(recipient_coins.data().len(), 1);
}

#[tokio::test]
async fn test_split_without_transfer_should_fail() {
    let (mut tx, _, pk, coins) = helper_setup().await;

    let coin = coins.first().unwrap().id;

    // transfer 1 IOTA
    tx.split_coins(coin, [1_000_000_000u64]);

    match tx
        .execute(&pk, WaitForTransaction::Finalized)
        .await
        .unwrap()
    {
        TransactionEffects::V1(v1) => {
            // The tx failed, so we expect Failure instead of Success
            assert_ne!(ExecutionStatus::Success, v1.status);
        }
        _ => unimplemented!(
            "a new TransactionEffects enum variant was added and needs to be handled"
        ),
    };
}

#[tokio::test]
async fn test_merge_coins() {
    let (mut tx, address, pk, coins) = helper_setup().await;

    let coin1 = coins.first().unwrap().id;

    let mut coins_to_merge = vec![];
    // last coin is used for gas, first coin is the one we merge into
    for c in coins[1..&coins.len() - 1].iter() {
        coins_to_merge.push(c.id);
    }

    tx.merge_coins(coin1, coins_to_merge);
    let client = tx.get_client().clone();

    let effects = tx.execute(&pk, WaitForTransaction::Finalized).await;
    check_effects_status_success(effects);

    // check that there are two coins
    let coins_after = client.coins(address).await.unwrap();
    assert_eq!(coins_after.data().len(), 2);
}

/// The counterpart to `test_split_without_transfer_should_fail`: the coins `divide_coins` produces
/// are transferred to the sender by the framework, so the transaction succeeds without a transfer
/// command.
#[tokio::test]
async fn test_divide_coins() {
    const PARTS: u64 = 4;

    let (mut tx, address, pk, coins) = helper_setup().await;
    let client = tx.get_client().clone();

    let coin = coins.first().unwrap();
    let share = coin.amount / PARTS;

    tx.divide_coin(coin.id, PARTS);

    let effects = tx.execute(&pk, WaitForTransaction::Finalized).await;
    check_effects_status_success(effects);

    let owned = client.coins(address).await.unwrap();

    // PARTS - 1 coins that the sender did not have before, of an equal share each, and none of them
    // transferred by the transaction itself.
    let new_coins = owned
        .data()
        .iter()
        .filter(|c| !coins.iter().any(|faucet_coin| faucet_coin.id == *c.id()))
        .collect::<Vec<_>>();
    assert_eq!(new_coins.len(), PARTS as usize - 1);
    for new_coin in new_coins {
        assert_eq!(new_coin.balance(), share);
    }

    // The divided coin keeps its own share plus the remainder of the division.
    let divided = owned
        .data()
        .iter()
        .find(|c| *c.id() == coin.id)
        .expect("the divided coin is still owned by the sender");
    assert_eq!(divided.balance(), coin.amount - share * (PARTS - 1));
}

#[tokio::test]
async fn test_make_move_vec() {
    let (mut tx, _, pk, _) = helper_setup().await;

    tx.make_move_vec([1u64]);

    let effects = tx.execute(&pk, WaitForTransaction::Finalized).await;
    check_effects_status_success(effects);
}

#[tokio::test]
async fn test_publish() {
    let (mut tx, address, pk, _) = helper_setup().await;

    let package = move_package_data("../package_test_example_v1.json");
    tx.publish_package(package)
        .upgrade_cap("cap")
        .transfer_objects(address, [assigned("cap")]);

    let effects = tx.execute(&pk, WaitForTransaction::Finalized).await;
    check_effects_status_success(effects);
}

#[tokio::test]
async fn test_upgrade() {
    let (mut tx, address, pk, coins) = helper_setup().await;

    let package = move_package_data("../package_test_example_v2.json");
    tx.publish_package(package)
        .upgrade_cap("cap")
        .transfer_objects(address, [assigned("cap")]);

    let effects = tx.execute(&pk, WaitForTransaction::Finalized).await;
    let mut package_id: Option<ObjectId> = None;
    let mut created_objs = vec![];
    if let Ok(ref effects) = effects {
        match effects {
            TransactionEffects::V1(e) => {
                for obj in e.changed_objects.clone() {
                    if obj.id_operation == IdOperation::Created {
                        let change = obj.output_state;
                        match change {
                            iota_types::ObjectOut::PackageWrite { .. } => {
                                package_id = Some(obj.object_id);
                            }
                            iota_types::ObjectOut::ObjectWrite { .. } => {
                                created_objs.push(obj.object_id);
                            }
                            _ => {}
                        }
                    }
                }
            }
            _ => {
                unimplemented!(
                    "a new TransactionEffects enum variant was added and needs to be handled"
                )
            }
        }
    }
    check_effects_status_success(effects);

    let client = GraphQLClient::new_localnet().unwrap();
    let mut tx = client.transaction_builder(address);
    let mut upgrade_cap = None;
    for o in created_objs {
        let obj = client.object(o).await.unwrap().unwrap();
        match obj.object_type() {
            ObjectType::Struct(x) if x.name() == "UpgradeCap" => {
                upgrade_cap = Some(obj.id());
                break;
            }
            _ => {}
        };
    }

    let updated_package = move_package_data("../package_test_example_v2.json");

    // we need this ticket to authorize the upgrade
    tx.move_call(Address::FRAMEWORK, "package", "authorize_upgrade")
        .arguments((
            upgrade_cap.unwrap(),
            UpgradePolicy::Compatible as u8,
            updated_package.digest,
        ))
        .assign("ticket");
    // now we can upgrade the package
    let receipt = tx
        .upgrade(package_id.unwrap(), updated_package, assigned("ticket"))
        .result();

    // commit the upgrade
    tx.move_call(Address::FRAMEWORK, "package", "commit_upgrade")
        .arguments((upgrade_cap.unwrap(), receipt));

    tx.gas([coins.last().unwrap().id]);

    let effects = tx.execute(&pk, WaitForTransaction::Finalized).await;
    check_effects_status_success(effects);
}

/// Fund the sender with ~2044 coins (via repeated `split_coins` — each command tops out at 511
/// amounts, with one slot used by the source coin), then run a plain `send_iota` and let auto gas
/// selection deal with the resulting fleet of gas coins.
#[tokio::test]
async fn test_auto_gas_selection_with_many_coins() {
    let (mut tx, sender, pk, coins) = helper_setup().await;
    let client = tx.get_client().clone();
    let source = coins.first().unwrap().id;

    const SPLITS_PER_CMD: usize = 511;
    const NUM_SPLIT_CMDS: usize = 4;

    for round in 0..NUM_SPLIT_CMDS {
        tx.split_coins(source, vec![1u64; SPLITS_PER_CMD]);
        let split_cmd = (round * 2) as u16;
        let outputs: Vec<Argument> = (0..SPLITS_PER_CMD as u16)
            .map(|i| Argument::NestedResult(split_cmd, i))
            .collect();
        tx.transfer_objects(sender, outputs);
    }
    check_effects_status_success(tx.execute(&pk, WaitForTransaction::Finalized).await);

    let mut tx2 = TransactionBuilder::new(sender).with_client(client);
    let recipient = Address::random();
    tx2.send_iota(recipient, 1_000u64);
    check_effects_status_success(tx2.execute(&pk, WaitForTransaction::Finalized).await);
}

/// Pin all 255 gas coins (the protocol cap, `gas().len() < max_gas_payment_objects = 256`) and
/// assert the gas-smashing prologue consolidates them into a single coin during execution.
#[tokio::test]
async fn test_manual_gas_pin_consolidates_255_coins() {
    let (mut tx, sender, pk, coins) = helper_setup().await;
    let client = tx.get_client().clone();

    // helper_setup pinned coins.last() as gas; split a different faucet coin so the source isn't
    // already reserved.
    let source = coins.first().unwrap().id;

    // 255 outputs fits in a single split_coins command (511-arg cap, minus the source-coin slot).
    // PER_COIN × 255 must fit in the source coin and exceed the gas budget below.
    const NUM_GAS_COINS: usize = 255;
    const PER_COIN: u64 = 10_000_000;
    const GAS_BUDGET: u64 = 100_000_000;

    tx.split_coins(source, vec![PER_COIN; NUM_GAS_COINS]);
    tx.transfer_objects(
        sender,
        (0..NUM_GAS_COINS as u16)
            .map(|i| Argument::NestedResult(0, i))
            .collect::<Vec<_>>(),
    );
    check_effects_status_success(tx.execute(&pk, WaitForTransaction::Finalized).await);

    async fn list_coins(client: &GraphQLClient, owner: Address) -> Vec<(ObjectId, u64)> {
        let mut out = Vec::new();
        let mut cursor = None;
        loop {
            let page = client
                .coins(owner)
                .pagination(PaginationFilter {
                    direction: Direction::Forward,
                    cursor: cursor.clone(),
                    limit: None,
                })
                .await
                .unwrap();
            out.extend(page.data().iter().map(|c| (*c.id(), c.balance())));
            if !page.page_info().has_next_page {
                break;
            }
            cursor = page.page_info().end_cursor.clone();
        }
        out
    }

    let before = list_coins(&client, sender).await;
    let split_ids: Vec<ObjectId> = before
        .iter()
        .filter(|(_, b)| *b == PER_COIN)
        .take(NUM_GAS_COINS)
        .map(|(id, _)| *id)
        .collect();
    assert_eq!(
        split_ids.len(),
        NUM_GAS_COINS,
        "expected {NUM_GAS_COINS} split coins; got {}",
        split_ids.len(),
    );

    let mut tx2 = TransactionBuilder::new(sender).with_client(client.clone());
    let recipient = Address::random();
    tx2.gas(split_ids)
        .gas_budget(GAS_BUDGET)
        .send_iota(recipient, 1_000u64);
    check_effects_status_success(tx2.execute(&pk, WaitForTransaction::Finalized).await);

    // send_iota's output belongs to `recipient`, so the only delta on sender's side is the 255 → 1
    // smashing.
    let before_count = before.len();
    let after_count = list_coins(&client, sender).await.len();
    let expected_drop = NUM_GAS_COINS - 1;
    assert_eq!(
        before_count - after_count,
        expected_drop,
        "expected sender's coin count to drop by {expected_drop} after smashing; \
             went from {before_count} to {after_count}",
    );
}

/// Mint 50 coins of 1 IOTA each — any single one trivially covers the gas budget — and let auto gas
/// selection resolve a fresh tx without pinning gas. It should pin *every* coin from the first page
/// (not just the one minimally needed), so gas smashing can consolidate them into a single coin
/// during execution.
#[tokio::test]
async fn test_auto_gas_pins_full_first_page_for_consolidation() {
    let (mut tx, sender, pk, coins) = helper_setup().await;
    let client = tx.get_client().clone();
    let source = coins.first().unwrap().id;

    // 50 matches the default IOTA GraphQL `max_page_size`, so all newly minted coins land on the
    // first page even alongside the few leftover faucet coins. 1 IOTA per coin is well above any
    // realistic gas budget for a `send_iota` of 1 nano.
    const NUM_COINS: usize = 50;
    const PER_COIN: u64 = 1_000_000_000;
    const GAS_BUDGET: u64 = 50_000_000;

    tx.split_coins(source, vec![PER_COIN; NUM_COINS]);
    tx.transfer_objects(
        sender,
        (0..NUM_COINS as u16)
            .map(|i| Argument::NestedResult(0, i))
            .collect::<Vec<_>>(),
    );
    check_effects_status_success(tx.execute(&pk, WaitForTransaction::Finalized).await);

    // Build (but don't execute) a fresh tx without pinning gas. The resolved transaction reveals
    // what auto-gas picked.
    let mut tx2 = TransactionBuilder::new(sender).with_client(client.clone());
    let recipient = Address::random();
    tx2.gas_budget(GAS_BUDGET);
    tx2.send_iota(recipient, 1u64);
    let Transaction::V1(resolved) = tx2.finish().await.unwrap() else {
        panic!("expected TransactionV1");
    };
    // First page covers the budget many times over, so every gas coin from that page (capped at the
    // protocol max) is pinned, including the 50 newly minted ones.
    assert!(
        resolved.gas_payment.objects.len() >= NUM_COINS,
        "auto-gas should pin every gas coin from the first page \
             so smashing consolidates them; pinned {}, expected at least {NUM_COINS}",
        resolved.gas_payment.objects.len(),
    );
}

/// Open a live transactions subscription and assert it delivers a transaction. A transfer is
/// executed on a background task once the subscription has had a moment to connect, so the live
/// stream observes it. This exercises the WebSocket transport, payload decoding, and resume-cursor
/// tracking shared by `events_subscription`.
#[tokio::test]
async fn test_transactions_subscription() {
    use futures::StreamExt;

    let client = GraphQLClient::new_localnet().unwrap();
    let mut stream = client.transactions_subscription().subscribe();

    tokio::spawn(async move {
        // Give the subscription time to connect before generating activity.
        tokio::time::sleep(Duration::from_secs(2)).await;
        let (mut tx, _, pk, _) = helper_setup().await;
        let gas = tx.get_gas()[0];
        tx.split_coins(gas, [1_000_000_000u64]).assign("coin");
        let recipient = Address::random();
        tx.transfer_objects(recipient, [assigned("coin")]);
        let _ = tx.execute(&pk, WaitForTransaction::Finalized).await;
    });

    let item = tokio::time::timeout(Duration::from_secs(120), stream.next())
        .await
        .expect("timed out waiting for a transaction from the subscription");
    assert!(
        matches!(item, Some(Ok(_))),
        "expected a transaction from the subscription, got {item:?}"
    );
}

/// Open a live events subscription and assert it delivers the `0x3::validator::StakingRequestEvent`
/// emitted by a staking transaction that runs on a background task once the subscription has had a
/// moment to connect. The filter is set at package level, so other `0x3` events (epoch changes) are
/// skipped until the staking event arrives.
#[tokio::test]
async fn test_events_subscription() {
    use futures::StreamExt;

    let client = GraphQLClient::new_localnet().unwrap();
    let filter = SubscriptionEventFilter::EmittingModule("0x3".to_owned());
    let mut stream = client.events_subscription().filter(filter).subscribe();

    tokio::spawn(async move {
        // Give the subscription time to connect before generating activity.
        tokio::time::sleep(Duration::from_secs(2)).await;
        let validator = GraphQLClient::new_localnet()
            .unwrap()
            .active_validators()
            .await
            .unwrap()
            .data()
            .first()
            .expect("localnet runs at least one validator")
            .address
            .address;
        let (mut tx, _, pk, _) = helper_setup().await;
        tx.stake(1_000_000_000u64, validator);
        let _ = tx.execute(&pk, WaitForTransaction::Finalized).await;
    });

    let event = tokio::time::timeout(Duration::from_secs(120), async {
        while let Some(item) = stream.next().await {
            let event = item.expect("the events subscription returned an error");
            if event
                .move_type
                .repr
                .ends_with("::validator::StakingRequestEvent")
            {
                return event;
            }
        }
        panic!("the events subscription ended without a staking event");
    })
    .await
    .expect("timed out waiting for a staking event from the subscription");

    assert!(!event.bcs.0.is_empty(), "staking event carries no bcs");
}

#[tokio::test]
async fn test_move_view_call() {
    let (mut tx, address, pk, _) = helper_setup().await;

    let package = move_package_data("../package_test_example_v1.json");
    tx.publish_package(package)
        .upgrade_cap("cap")
        .transfer_objects(address, [assigned("cap")]);

    let effects = tx.execute(&pk, WaitForTransaction::Finalized).await;
    let mut package_id: Option<ObjectId> = None;
    if let Ok(ref effects) = effects {
        match effects {
            TransactionEffects::V1(e) => {
                for obj in e.changed_objects.clone() {
                    if obj.id_operation == IdOperation::Created
                        && matches!(obj.output_state, iota_types::ObjectOut::PackageWrite { .. })
                    {
                        package_id = Some(obj.object_id);
                    }
                }
            }
            _ => {
                unimplemented!(
                    "a new TransactionEffects enum variant was added and needs to be handled"
                )
            }
        }
    }
    check_effects_status_success(effects);

    let client = GraphQLClient::new_localnet().unwrap();
    let package_id = package_id.unwrap();

    let assert_doubled = |result: iota_graphql_client::query_types::MoveViewResult| {
        assert_eq!(
            result.error, None,
            "Move view call should not return an error"
        );
        let results = result
            .results
            .expect("Move view call should return results");
        assert_eq!(
            results.len(),
            1,
            "Move view call should return exactly one result"
        );
        // u64 return values are JSON-encoded as strings to avoid precision loss
        let value = results[0]
            .as_u64()
            .or_else(|| results[0].as_str().and_then(|s| s.parse().ok()))
            .expect("Result should be a u64");
        assert_eq!(value, 42);
    };

    // Typed arguments
    let result = client
        .move_view_call(package_id, "test_example", "double")
        .arguments((21u64,))
        .await
        .unwrap();
    assert_doubled(result);

    // Raw JSON arguments
    let result = client
        .move_view_call_json(package_id, "test_example", "double")
        .arguments(vec![serde_json::json!("21")])
        .await
        .unwrap();
    assert_doubled(result);

    // Appended argument
    let result = client
        .move_view_call(package_id, "test_example", "double")
        .argument(21u64)
        .await
        .unwrap();
    assert_doubled(result);
}

/// The effects of a transaction that is expected to have succeeded.
fn successful(effects: Result<TransactionEffects, TransactionBuilderError>) -> TransactionEffects {
    let effects = effects.unwrap();
    assert_eq!(
        effects.as_v1().status,
        ExecutionStatus::Success,
        "transaction failed: {effects:?}"
    );
    effects
}

/// The packages a transaction created, and the other objects it created.
fn created(effects: &TransactionEffects) -> (Vec<ObjectId>, Vec<ObjectId>) {
    let mut packages = Vec::new();
    let mut objects = Vec::new();
    for change in &effects.as_v1().changed_objects {
        if change.id_operation != IdOperation::Created {
            continue;
        }
        match change.output_state {
            ObjectOut::PackageWrite { .. } => packages.push(change.object_id),
            ObjectOut::ObjectWrite { .. } => objects.push(change.object_id),
            _ => {}
        }
    }
    (packages, objects)
}

/// The one object of type `name` among `objects`.
async fn object_named(client: &GraphQLClient, objects: &[ObjectId], name: &str) -> ObjectId {
    for id in objects {
        let object = client.object(*id).await.unwrap().unwrap();
        if matches!(object.object_type(), ObjectType::Struct(tag) if tag.name() == name) {
            return *id;
        }
    }
    panic!("no {name} among {objects:?}");
}

/// The balances of the coins `owner` holds, in ascending order.
async fn coin_balances(client: &GraphQLClient, owner: Address) -> Vec<u64> {
    let coins = client.coins(owner).await.unwrap();
    let mut balances: Vec<_> = coins.data().iter().map(|coin| coin.balance()).collect();
    balances.sort();
    balances
}

/// The owner of the coin a transaction paid its gas with.
fn gas_owner(effects: &TransactionEffects) -> Owner {
    *effects
        .as_v1()
        .gas_object()
        .expect("the transaction paid no gas")
        .owner()
}

/// Sends the first `count` coins with an amount: the amount goes to the recipient and the rest
/// of all coins stays in the first one.
async fn send_coins_with_amount(count: usize) {
    const AMOUNT: u64 = 1_000_000_000;

    let (mut tx, sender, pk, coins) = helper_setup().await;
    let client = tx.get_client().clone();
    let recipient = Address::random();
    let sent = &coins[..count];

    tx.send_coins(
        sent.iter().map(|coin| coin.id).collect::<Vec<_>>(),
        recipient,
        AMOUNT,
    );
    successful(tx.execute(&pk, WaitForTransaction::Finalized).await);

    assert_eq!(coin_balances(&client, recipient).await, [AMOUNT]);
    let owned = client.coins(sender).await.unwrap();
    let merged = owned
        .data()
        .iter()
        .find(|coin| *coin.id() == sent[0].id)
        .expect("the first coin is still owned by the sender");
    assert_eq!(
        merged.balance(),
        sent.iter().map(|coin| coin.amount).sum::<u64>() - AMOUNT
    );
    assert!(
        owned
            .data()
            .iter()
            .all(|coin| sent[1..].iter().all(|merged| *coin.id() != merged.id))
    );
}

/// Sends the first `count` coins without an amount: the recipient gets all of them.
async fn send_coins_without_amount(count: usize) {
    let (mut tx, _, pk, coins) = helper_setup().await;
    let client = tx.get_client().clone();
    let recipient = Address::random();
    let sent = &coins[..count];

    tx.send_coins::<_, u64>(
        sent.iter().map(|coin| coin.id).collect::<Vec<_>>(),
        recipient,
        None,
    );
    successful(tx.execute(&pk, WaitForTransaction::Finalized).await);

    assert_eq!(
        coin_balances(&client, recipient).await,
        [sent.iter().map(|coin| coin.amount).sum::<u64>()]
    );
}

#[tokio::test]
async fn test_send_coins() {
    send_coins_with_amount(2).await;
}

#[tokio::test]
async fn test_send_coins_without_amount() {
    send_coins_without_amount(2).await;
}

#[tokio::test]
async fn test_send_three_coins() {
    send_coins_with_amount(3).await;
}

#[tokio::test]
async fn test_send_three_coins_without_amount() {
    send_coins_without_amount(3).await;
}

/// Each payment is a coin of its own, also when two of them go to the same recipient.
#[tokio::test]
async fn test_pay() {
    let (mut tx, _, pk, coins) = helper_setup().await;
    let client = tx.get_client().clone();
    let (first, second) = (Address::random(), Address::random());

    tx.pay(
        [coins[0].id, coins[1].id],
        [(first, 100u64), (second, 200), (first, 300)],
    );
    successful(tx.execute(&pk, WaitForTransaction::Finalized).await);

    assert_eq!(coin_balances(&client, first).await, [100, 300]);
    assert_eq!(coin_balances(&client, second).await, [200]);
}

#[tokio::test]
async fn test_publish_package_id() {
    let (mut tx, address, pk, _) = helper_setup().await;

    tx.publish_package(move_package_data("../package_test_example_v1.json"))
        .assign("cap")
        .package_id("package_id");
    tx.transfer_objects(address, [assigned("cap")]);

    successful(tx.execute(&pk, WaitForTransaction::Finalized).await);
}

/// Publish `test_example_v1` with `tx` and return the package and its upgrade cap.
async fn publish_test_example(
    mut tx: TransactionBuilder<GraphQLClient>,
    address: Address,
    pk: &Ed25519PrivateKey,
) -> (ObjectId, ObjectId) {
    let client = tx.get_client().clone();
    tx.publish_package(move_package_data("../package_test_example_v1.json"))
        .upgrade_cap("cap")
        .transfer_objects(address, [assigned("cap")]);
    let effects = successful(tx.execute(pk, WaitForTransaction::Finalized).await);
    let (packages, objects) = created(&effects);
    assert_eq!(packages.len(), 1, "expected one published package");
    let upgrade_cap = object_named(&client, &objects, "UpgradeCap").await;
    (packages[0], upgrade_cap)
}

/// Check that a transaction created one package, the upgrade of `package`.
fn assert_upgraded(effects: &TransactionEffects, package: ObjectId) {
    let (upgraded, _) = created(effects);
    assert_eq!(upgraded.len(), 1, "expected one upgraded package");
    assert_ne!(upgraded[0], package);
}

#[tokio::test]
async fn test_upgrade_package() {
    let (tx, address, pk, _) = helper_setup().await;
    let client = tx.get_client().clone();
    let (package, upgrade_cap) = publish_test_example(tx, address, &pk).await;

    let mut tx = TransactionBuilder::new(address).with_client(client);
    tx.upgrade_package(
        package,
        move_package_data("../package_test_example_v2.json"),
        upgrade_cap,
        UpgradePolicy::Compatible as u8,
    );
    let effects = successful(tx.execute(&pk, WaitForTransaction::Finalized).await);

    assert_upgraded(&effects, package);
}

/// The three steps `upgrade_package` adds, each through its own method.
#[tokio::test]
async fn test_upgrade_in_steps() {
    let (tx, address, pk, _) = helper_setup().await;
    let client = tx.get_client().clone();
    let (package, upgrade_cap) = publish_test_example(tx, address, &pk).await;
    let upgraded = move_package_data("../package_test_example_v2.json");

    let mut tx = TransactionBuilder::new(address).with_client(client);
    let ticket = tx
        .authorize_upgrade(
            upgrade_cap,
            UpgradePolicy::Compatible as u8,
            upgraded.digest,
        )
        .result();
    let receipt = tx.upgrade(package, upgraded, ticket).result();
    tx.commit_upgrade(upgrade_cap, receipt);
    let effects = successful(tx.execute(&pk, WaitForTransaction::Finalized).await);

    assert_upgraded(&effects, package);
}

#[tokio::test]
async fn test_unstake() {
    let (mut tx, address, pk, _) = helper_setup().await;
    let client = tx.get_client().clone();
    let validator = client
        .active_validators()
        .await
        .unwrap()
        .data()
        .first()
        .expect("localnet runs at least one validator")
        .address
        .address;

    tx.stake(1_000_000_000u64, validator);
    let effects = successful(tx.execute(&pk, WaitForTransaction::Finalized).await);
    let (_, objects) = created(&effects);
    assert_eq!(objects.len(), 1, "expected the stake only");
    let staked = objects[0];

    let mut tx = TransactionBuilder::new(address).with_client(client);
    tx.unstake(staked);
    let effects = successful(tx.execute(&pk, WaitForTransaction::Finalized).await);

    let withdrawn = effects
        .as_v1()
        .changed_objects
        .iter()
        .any(|change| change.object_id == staked && change.output_state.is_missing());
    assert!(withdrawn, "the stake still exists: {effects:?}");
}

/// The sender owns nothing: the sponsor's coins pay the gas and fund the transfer.
#[tokio::test]
async fn test_execute_with_sponsor_signer() {
    const AMOUNT: u64 = 1_000_000_000;

    let (_, sponsor, sponsor_pk, _) = helper_setup().await;
    let (sender, pk) = helper_address_pk();
    let client = GraphQLClient::new_localnet().unwrap();
    let recipient = Address::random();

    let mut tx = TransactionBuilder::new(sender).with_client(client.clone());
    tx.sponsor(sponsor).send_iota(recipient, AMOUNT);
    let effects = successful(
        tx.execute_with_sponsor_signer(&pk, &sponsor_pk, WaitForTransaction::Finalized)
            .await,
    );

    assert_eq!(gas_owner(&effects), Owner::Address(sponsor));
    assert_eq!(coin_balances(&client, recipient).await, [AMOUNT]);
}

/// The gas station that `run_localnet.sh` starts.
fn gas_station() -> GasStation {
    GasStation::builder("http://127.0.0.1:9527".parse().unwrap())
        .header(AUTHORIZATION, HeaderValue::from_static("Bearer test"))
        .build()
}

/// The sender owns nothing, so only the gas station can have paid.
#[tokio::test]
async fn test_execute_with_gas_station() {
    let (sender, pk) = helper_address_pk();
    let client = GraphQLClient::new_localnet().unwrap();

    let mut tx = TransactionBuilder::new(sender).with_client(client);
    tx.move_call(Address::STD, "u64", "sqrt").arguments([64u64]);
    let effects = successful(tx.execute_with_gas_sponsor(&gas_station(), &pk).await);

    assert_ne!(gas_owner(&effects), Owner::Address(sender));
}

/// Without a client the builder returns the digest the gas station executed.
#[tokio::test]
async fn test_execute_with_gas_station_without_client() {
    let (sender, pk) = helper_address_pk();
    let client = GraphQLClient::new_localnet().unwrap();
    let gas_price = client
        .reference_gas_price()
        .await
        .unwrap()
        .expect("the network has a reference gas price");

    let mut tx = TransactionBuilder::new(sender);
    tx.gas_price(gas_price)
        .gas_budget(10_000_000)
        .move_call(Address::STD, "u64", "sqrt")
        .arguments([64u64]);
    let digest = tx
        .execute_with_gas_sponsor(&gas_station(), &pk)
        .await
        .unwrap();

    client
        .wait_for_transaction(digest, WaitForTransaction::Finalized)
        .timeout(Duration::from_secs(60))
        .await
        .unwrap();
    let effects = client.transaction_effects(digest).await.unwrap();
    let effects = successful(Ok(effects.expect("the transaction was not executed")));
    assert_ne!(gas_owner(&effects), Owner::Address(sender));
}

/// The `account` package of the `abstract_account` example, built with `iota move build
/// --dump-bytecode-as-base64`. Publishing it shares an `Account`, and its `authenticate` function
/// accepts the message `hello`.
const ACCOUNT_PACKAGE: &str = include_str!("fixtures/account_package.json");

#[tokio::test]
async fn test_move_authenticator() {
    const AMOUNT: u64 = 1_000_000_000;

    let (mut tx, owner, pk, _) = helper_setup().await;
    let client = tx.get_client().clone();

    tx.publish_package(serde_json::from_str(ACCOUNT_PACKAGE).unwrap())
        .upgrade_cap("cap")
        .transfer_objects(owner, [assigned("cap")]);
    let effects = successful(tx.execute(&pk, WaitForTransaction::Finalized).await);
    let (packages, objects) = created(&effects);
    let account = object_named(&client, &objects, "Account").await;
    let metadata = object_named(&client, &objects, "PackageMetadataV1").await;

    // Make the shared object an account that `authenticate` signs for.
    let mut tx = TransactionBuilder::new(owner).with_client(client.clone());
    tx.move_call(packages[0], "account", "link_auth")
        .arguments((SharedMut(account), metadata, "account", "authenticate"));
    successful(tx.execute(&pk, WaitForTransaction::Finalized).await);

    FaucetClient::new_localnet()
        .request_and_wait_for_finalized(account.into(), &client)
        .await
        .unwrap()
        .expect("the faucet sent no coins");
    let send_as_account = async |message: &str| {
        let authenticator = MoveAuthenticatorBuilder::new(account)
            .call_args((message, Shared(ObjectId::CLOCK)))
            .finish(&client)
            .await
            .unwrap();
        let recipient = Address::random();
        let mut tx = TransactionBuilder::new(account.into()).with_client(client.clone());
        tx.send_iota(recipient, AMOUNT);
        let effects = tx
            .execute(&authenticator, WaitForTransaction::Finalized)
            .await;
        (recipient, effects)
    };

    let (recipient, effects) = send_as_account("hello").await;
    successful(effects);
    assert_eq!(coin_balances(&client, recipient).await, [AMOUNT]);

    // The node runs the authenticator with the call arguments it was given.
    let (recipient, effects) = send_as_account("goodbye").await;
    assert!(effects.is_err(), "{effects:?}");
    assert!(coin_balances(&client, recipient).await.is_empty());
}

/// Sign `transaction` and execute it, as a caller does with a transaction it only built.
async fn sign_and_execute(
    client: &GraphQLClient,
    pk: &Ed25519PrivateKey,
    transaction: &Transaction,
) -> TransactionEffects {
    let signature = pk.sign_transaction(transaction).unwrap();
    let effects = TransactionBuilderExecutionClient::execute_transaction(
        client,
        &[signature],
        transaction,
        WaitForTransaction::Finalized,
    )
    .await;
    successful(effects.map_err(TransactionBuilderError::client))
}

/// The current reference to the object `id`.
async fn object_ref(client: &GraphQLClient, id: ObjectId) -> ObjectReference {
    client.object(id).await.unwrap().unwrap().object_ref()
}

#[tokio::test]
async fn test_pay_iota() {
    let (mut tx, _, pk, _) = helper_setup().await;
    let client = tx.get_client().clone();
    let (first, second) = (Address::random(), Address::random());

    tx.pay_iota([(first, 100u64), (second, 200), (first, 300)]);
    successful(tx.execute(&pk, WaitForTransaction::Finalized).await);

    assert_eq!(coin_balances(&client, first).await, [100, 300]);
    assert_eq!(coin_balances(&client, second).await, [200]);
}

#[tokio::test]
async fn test_gas_refs() {
    let (_, sender, pk, coins) = helper_setup().await;
    let client = GraphQLClient::new_localnet().unwrap();
    let gas = object_ref(&client, coins[0].id).await;

    let mut tx = TransactionBuilder::new(sender).with_client(client);
    tx.gas_refs([gas]).send_iota(Address::random(), 1_000u64);
    let effects = successful(tx.execute(&pk, WaitForTransaction::Finalized).await);

    let paid_with = effects.as_v1().gas_object().unwrap();
    assert_eq!(paid_with.reference().object_id, gas.object_id);
}

/// A transaction is accepted up to its expiration epoch and rejected after it.
#[tokio::test]
async fn test_expiration() {
    let (_, sender, pk, _) = helper_setup().await;
    let client = GraphQLClient::new_localnet().unwrap();
    // An epoch has to be over for a transaction to have expired in it.
    let epoch = tokio::time::timeout(Duration::from_secs(60), async {
        loop {
            let epoch = client.epoch().await.unwrap().unwrap().epoch_id;
            if epoch > 0 {
                return epoch;
            }
            tokio::time::sleep(Duration::from_secs(1)).await;
        }
    })
    .await
    .expect("the network stayed in its first epoch");

    let mut tx = TransactionBuilder::new(sender).with_client(client.clone());
    tx.expiration(epoch + 100)
        .send_iota(Address::random(), 1_000u64);
    successful(tx.execute(&pk, WaitForTransaction::Finalized).await);

    let recipient = Address::random();
    let mut tx = TransactionBuilder::new(sender).with_client(client.clone());
    tx.expiration(epoch - 1).send_iota(recipient, 1_000u64);
    let effects = tx.execute(&pk, WaitForTransaction::Finalized).await;
    assert!(effects.is_err(), "{effects:?}");
    assert!(coin_balances(&client, recipient).await.is_empty());
}

#[tokio::test]
async fn test_finish_with_budget() {
    const BUDGET: u64 = 20_000_000;

    let (mut tx, _, pk, _) = helper_setup().await;
    let client = tx.get_client().clone();
    let recipient = Address::random();

    tx.send_iota(recipient, 1_000u64);
    let transaction = tx.finish_with_budget(BUDGET).await.unwrap();
    assert_eq!(transaction.as_v1().gas_payment.budget, BUDGET);
    sign_and_execute(&client, &pk, &transaction).await;

    assert_eq!(coin_balances(&client, recipient).await, [1_000]);
}

/// A transaction kind has no sender and no gas: a builder made from it gets a sender, selects gas
/// and executes it.
#[tokio::test]
async fn test_finish_kind() {
    let (mut tx, sender, pk, coins) = helper_setup().await;
    let client = tx.get_client().clone();
    let recipient = Address::random();

    tx.transfer_objects(recipient, [coins[0].id]);
    let kind = tx.finish_kind().await.unwrap();

    let mut tx = TransactionBuilder::from(kind.into_programmable()).with_client(client.clone());
    tx.sender(sender);
    successful(tx.execute(&pk, WaitForTransaction::Finalized).await);

    assert_eq!(coin_balances(&client, recipient).await, [coins[0].amount]);
}

/// Without a client every object is given by reference and gas is set by hand. A builder made
/// from the finished transaction builds the same transaction again.
#[tokio::test]
async fn test_finish_without_client() {
    let (_, sender, pk, coins) = helper_setup().await;
    let client = GraphQLClient::new_localnet().unwrap();
    let gas_price = client.reference_gas_price().await.unwrap().unwrap();
    let coin = object_ref(&client, coins[0].id).await;
    let gas = object_ref(&client, coins[1].id).await;
    let recipient = Address::random();

    let mut tx = TransactionBuilder::new(sender);
    tx.gas([gas])
        .gas_price(gas_price)
        .gas_budget(20_000_000)
        .transfer_objects(recipient, [coin]);
    let transaction = tx.finish().unwrap();
    let rebuilt = TransactionBuilder::try_from(transaction.clone())
        .unwrap()
        .finish()
        .unwrap();
    assert_eq!(rebuilt, transaction);
    sign_and_execute(&client, &pk, &rebuilt).await;

    assert_eq!(coin_balances(&client, recipient).await, [coins[0].amount]);
}

/// Inputs and commands added one by one, without the helpers that assemble them.
#[tokio::test]
async fn test_manual_inputs_and_commands() {
    const AMOUNT: u64 = 1_000_000_000;

    let (mut tx, _, pk, coins) = helper_setup().await;
    let client = tx.get_client().clone();
    let recipient = Address::random();

    let coin = tx.input(Input::ImmutableOrOwned(
        object_ref(&client, coins[0].id).await,
    ));
    let amount = tx.pure_bytes(AMOUNT.to_le_bytes().to_vec());
    tx.assigned_command(
        Command::SplitCoins(SplitCoins::new(coin, vec![amount])),
        "split",
    );
    let split = tx
        .get_assigned_result("split")
        .expect("the split was named");
    let to = tx.apply_argument(recipient);
    let objects = tx.apply_arguments([split]);
    tx.command(Command::TransferObjects(TransferObjects::new(objects, to)));
    successful(tx.execute(&pk, WaitForTransaction::Finalized).await);

    assert_eq!(coin_balances(&client, recipient).await, [AMOUNT]);
}

#[tokio::test]
async fn test_type_tags_and_shared_argument() {
    let (mut tx, _, pk, _) = helper_setup().await;

    tx.move_call(Address::STD, "option", "is_none")
        .type_tags([TypeTag::U64])
        .arguments([Some(1u64)]);
    tx.move_call(Address::FRAMEWORK, "clock", "timestamp_ms")
        .arguments([Shared(ObjectId::CLOCK)]);

    successful(tx.execute(&pk, WaitForTransaction::Finalized).await);
}

#[tokio::test]
async fn test_divide_coin_with_coin_type() {
    const PARTS: u64 = 4;

    let (mut tx, address, pk, coins) = helper_setup().await;
    let client = tx.get_client().clone();
    let share = coins[0].amount / PARTS;

    tx.divide_coin(coins[0].id, PARTS).coin_type::<IOTA>();
    successful(tx.execute(&pk, WaitForTransaction::Finalized).await);

    let shares = coin_balances(&client, address)
        .await
        .into_iter()
        .filter(|balance| *balance == share)
        .count();
    assert_eq!(shares, PARTS as usize);
}

/// A coin of a type other than IOTA is divided when the type is named.
#[tokio::test]
async fn test_divide_coin_with_coin_type_tag() {
    let (tx, address, pk, _) = helper_setup().await;
    let client = tx.get_client().clone();
    let (package, _) = publish_test_example(tx, address, &pk).await;
    let token: StructTag = format!("{package}::assets::Token").parse().unwrap();

    let mut tx = TransactionBuilder::new(address).with_client(client.clone());
    tx.move_call(package, "assets", "mint")
        .arguments([100u64])
        .assign("tokens");
    tx.transfer_objects(address, [assigned("tokens")]);
    let effects = successful(tx.execute(&pk, WaitForTransaction::Finalized).await);
    let (_, objects) = created(&effects);
    let tokens = object_named(&client, &objects, "Coin").await;

    let mut tx = TransactionBuilder::new(address).with_client(client.clone());
    tx.divide_coin(tokens, 4)
        .coin_type_tag(token.clone().into());
    successful(tx.execute(&pk, WaitForTransaction::Finalized).await);

    let owned = client.coins(address).coin_type(token).await.unwrap();
    let balances: Vec<_> = owned.data().iter().map(|coin| coin.balance()).collect();
    assert_eq!(balances, [25; 4]);
}

/// A coin sent to an object is taken out of it again as a receiving argument.
#[tokio::test]
async fn test_receiving_argument() {
    let (tx, address, pk, coins) = helper_setup().await;
    let client = tx.get_client().clone();
    let (package, _) = publish_test_example(tx, address, &pk).await;
    let coin = &coins[0];
    // Paid for by hand: automatic gas selection would merge every coin of the sender, the one
    // sent to the vault included.
    let builder = || {
        let mut tx = TransactionBuilder::new(address).with_client(client.clone());
        tx.gas([coins.last().unwrap().id]);
        tx
    };

    let mut tx = builder();
    tx.move_call(package, "assets", "new_vault").assign("vault");
    tx.transfer_objects(address, [assigned("vault")]);
    let effects = successful(tx.execute(&pk, WaitForTransaction::Finalized).await);
    let (_, objects) = created(&effects);
    let vault = object_named(&client, &objects, "Vault").await;

    let mut tx = builder();
    tx.transfer_objects(vault.into(), [coin.id]);
    successful(tx.execute(&pk, WaitForTransaction::Finalized).await);

    let recipient = Address::random();
    let mut tx = builder();
    tx.move_call(package, "assets", "withdraw")
        .generics::<IOTA>()
        .arguments((vault, Receiving(coin.id)))
        .assign("coin");
    tx.transfer_objects(recipient, [assigned("coin")]);
    successful(tx.execute(&pk, WaitForTransaction::Finalized).await);

    assert_eq!(coin_balances(&client, recipient).await, [coin.amount]);
}

/// The node only accepts a transaction dependency in the epoch its transaction executed in, and
/// with that epoch as expiration. An epoch lasts a few seconds here and the indexer behind GraphQL
/// can trail the node by one, so both transactions are sent again when the epoch moved on.
///
/// The gas budget is set by hand: the node (iota v1.38) refuses to dry run a transaction with a
/// dependency, which estimating the budget needs.
#[tokio::test]
async fn test_transaction_dependency() {
    let (_, sender, pk, _) = helper_setup().await;
    let client = GraphQLClient::new_localnet().unwrap();
    let builder = || TransactionBuilder::new(sender).with_client(client.clone());

    let mut rejected = Vec::new();
    for _ in 0..5 {
        let mut tx = builder();
        tx.send_iota(Address::random(), 1_000u64);
        let first = successful(tx.execute(&pk, WaitForTransaction::Finalized).await);
        let epoch = client.epoch().await.unwrap().unwrap().epoch_id;

        for expiration in [epoch, epoch + 1] {
            let recipient = Address::random();
            let mut tx = builder();
            tx.transaction_dependency(first.as_v1().transaction_digest)
                .expiration(expiration)
                .gas_budget(20_000_000)
                .send_iota(recipient, 1_000u64);
            match tx.execute(&pk, WaitForTransaction::Finalized).await {
                Ok(effects) => {
                    successful(Ok(effects));
                    assert_eq!(coin_balances(&client, recipient).await, [1_000]);
                    return;
                }
                Err(err) => rejected.push(err),
            }
        }
    }
    panic!("no transaction with a dependency was accepted: {rejected:#?}");
}
