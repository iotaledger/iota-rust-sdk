// Copyright (c) 2026 IOTA Stiftung
// SPDX-License-Identifier: Apache-2.0

//! Calls of the gRPC client against a running network, selected by the `NETWORK` environment
//! variable: `mainnet`, `testnet`, `devnet` or `local` (the default).
//!
//! Expected values come from the GraphQL client, the faucet, or transactions built and executed
//! through the GraphQL client, so the gRPC client is never the source of what it is checked
//! against. Tests that need the faucet only run on localnet.

mod checkpoints;
mod coins;
mod dynamic_fields;
mod epochs;
mod execution;
mod network;
mod objects;
mod package;
mod staking;
mod transaction_builder;
mod transactions;

use std::time::Duration;

use iota_crypto::ed25519::Ed25519PrivateKey;
use iota_graphql_client::{
    Direction, GraphQLClient, PaginationFilter,
    faucet::{CoinInfo, FaucetClient},
};
use iota_grpc_client::{GrpcClient, read_mask_fields::ServiceInfoField};
use iota_transaction_builder::{TransactionBuilder, WaitForTransaction};
use iota_types::{
    Address, CheckpointSequenceNumber, ExecutionStatus, IdOperation, MovePackageData, ObjectId,
    ObjectOut, ObjectType, SignedTransaction, TransactionDigest, TransactionEffects,
};

fn network() -> String {
    std::env::var("NETWORK").unwrap_or_else(|_| "local".to_string())
}

fn is_localnet() -> bool {
    network() == "local"
}

/// The client under test.
fn grpc_client() -> GrpcClient {
    match network().as_str() {
        "mainnet" => GrpcClient::new_mainnet(),
        "testnet" => GrpcClient::new_testnet(),
        "devnet" => GrpcClient::new_devnet(),
        "local" => GrpcClient::new_localnet(),
        other => panic!("unsupported network {other}: these tests need a named network"),
    }
    .unwrap()
}

/// The client the expected values are read from.
fn graphql_client() -> GraphQLClient {
    match network().as_str() {
        "mainnet" => GraphQLClient::new_mainnet(),
        "testnet" => GraphQLClient::new_testnet(),
        "devnet" => GraphQLClient::new_devnet(),
        "local" => GraphQLClient::new_localnet(),
        other => panic!("unsupported network {other}: these tests need a named network"),
    }
    .unwrap()
}

/// Wait until the gRPC node has executed `checkpoint`, which GraphQL already reported.
///
/// The two clients may be served by different nodes, so the gRPC node can briefly trail GraphQL.
async fn wait_for_grpc_checkpoint(client: &GrpcClient, checkpoint: CheckpointSequenceNumber) {
    tokio::time::timeout(Duration::from_secs(30), async {
        loop {
            let executed = client
                .service_info()
                .read_mask(ServiceInfoField::EXECUTED_CHECKPOINT_HEIGHT)
                .await
                .unwrap()
                .into_inner()
                .checkpoint_executed()
                .unwrap();
            if executed >= checkpoint {
                return;
            }
            tokio::time::sleep(Duration::from_millis(200)).await;
        }
    })
    .await
    .unwrap_or_else(|_| panic!("the gRPC node did not reach checkpoint {checkpoint}"));
}

/// The `count` most recent transactions GraphQL serves, oldest first.
///
/// Recent ones, as the node under test may have pruned old transactions and their objects.
async fn recent_transactions(count: i32) -> Vec<SignedTransaction> {
    let page = graphql_client()
        .transactions()
        .pagination(PaginationFilter {
            direction: Direction::Backward,
            cursor: None,
            limit: Some(count),
        })
        .await
        .unwrap();
    assert!(!page.is_empty(), "GraphQL has no transactions");
    page.data().to_vec()
}

/// Wait until GraphQL serves `digest` as finalized.
async fn wait_for_graphql(digest: TransactionDigest) {
    graphql_client()
        .wait_for_transaction(digest, WaitForTransaction::Finalized)
        .timeout(Duration::from_secs(60))
        .await
        .unwrap();
}

/// A fresh address funded by the localnet faucet.
struct Account {
    key: Ed25519PrivateKey,
    address: Address,
    /// The coins the faucet sent, already finalized and indexed by GraphQL.
    coins: Vec<CoinInfo>,
}

impl Account {
    async fn funded() -> Self {
        let key = Ed25519PrivateKey::random();
        let address = key.public_key().derive_address();
        let coins = FaucetClient::new_localnet()
            .request_and_wait_for_finalized(address, &graphql_client())
            .await
            .unwrap()
            .expect("the faucet sent no coins")
            .sent;
        assert!(coins.len() >= 2, "expected several coins from the faucet");
        Self {
            key,
            address,
            coins,
        }
    }

    /// A builder that resolves inputs through GraphQL, paying gas with the last faucet coin.
    fn graphql_builder(&self) -> TransactionBuilder<GraphQLClient> {
        self.graphql_builder_paid_with(self.coins.len() - 1)
    }

    /// A builder that resolves inputs through GraphQL, paying gas with the faucet coin at
    /// `gas_coin`.
    fn graphql_builder_paid_with(&self, gas_coin: usize) -> TransactionBuilder<GraphQLClient> {
        let mut builder = TransactionBuilder::new(self.address).with_client(graphql_client());
        builder.gas([self.coins[gas_coin].id]);
        builder
    }

    /// Execute through GraphQL, wait until the transaction is finalized and check that it
    /// succeeded.
    async fn execute_with_graphql(
        &self,
        builder: TransactionBuilder<GraphQLClient>,
    ) -> TransactionEffects {
        let effects = builder
            .execute(&self.key, WaitForTransaction::Finalized)
            .await
            .unwrap();
        assert_success(&effects);
        effects
    }
}

fn assert_success(effects: &TransactionEffects) {
    assert_eq!(
        effects.as_v1().status,
        ExecutionStatus::Success,
        "transaction failed: {effects:?}"
    );
}

/// The objects a transaction created, packages first.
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

/// The package data that `make integration-test` builds from the Move package `name`.
fn move_package_data(name: &str) -> MovePackageData {
    let file = format!("../package_{name}.json");
    let data = std::fs::read_to_string(&file).unwrap_or_else(|e| {
        panic!("failed to read {file} ({e}); run `make integration-test` to build it")
    });
    serde_json::from_str(&data).unwrap()
}

/// A package published through GraphQL.
struct PublishedPackage {
    id: ObjectId,
    upgrade_cap: ObjectId,
}

impl PublishedPackage {
    /// Publish `test_example_v1` from `account` through GraphQL.
    async fn publish(account: &Account) -> Self {
        let mut builder = account.graphql_builder();
        builder
            .publish_package(move_package_data("test_example_v1"))
            .upgrade_cap("cap")
            .transfer_objects(account.address, [iota_transaction_builder::assigned("cap")]);
        let effects = account.execute_with_graphql(builder).await;

        let (packages, objects) = created(&effects);
        assert_eq!(packages.len(), 1, "expected one published package");
        let graphql = graphql_client();
        let mut upgrade_cap = None;
        for id in objects {
            let object = graphql.object(id).await.unwrap().unwrap();
            if matches!(object.object_type(), ObjectType::Struct(tag) if tag.name() == "UpgradeCap")
            {
                upgrade_cap = Some(id);
            }
        }
        Self {
            id: packages[0],
            upgrade_cap: upgrade_cap.expect("no upgrade cap was created"),
        }
    }

    /// Upgrade the package to `test_example_v2` through GraphQL and return the new package's id.
    async fn upgrade(&self, account: &Account) -> ObjectId {
        use iota_transaction_builder::assigned;
        use iota_types::UpgradePolicy;

        let package = move_package_data("test_example_v2");
        let mut builder = account.graphql_builder();
        builder
            .move_call(Address::FRAMEWORK, "package", "authorize_upgrade")
            .arguments((
                self.upgrade_cap,
                UpgradePolicy::Compatible as u8,
                package.digest,
            ))
            .assign("ticket");
        let receipt = builder
            .upgrade(self.id, package, assigned("ticket"))
            .result();
        builder
            .move_call(Address::FRAMEWORK, "package", "commit_upgrade")
            .arguments((self.upgrade_cap, receipt));
        let effects = account.execute_with_graphql(builder).await;

        let (packages, _) = created(&effects);
        assert_eq!(packages.len(), 1, "expected one upgraded package");
        packages[0]
    }
}
