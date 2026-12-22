// Copyright (c) 2026 IOTA Stiftung
// SPDX-License-Identifier: Apache-2.0

//! What the integration tests share: the network under test, selected by the `NETWORK` environment
//! variable, and the accounts and packages they set up on a localnet.

use iota_crypto::ed25519::Ed25519PrivateKey;
use iota_graphql_client::{
    GraphQLClient,
    faucet::{CoinInfo, FaucetClient},
};
use iota_transaction_builder::{TransactionBuilder, WaitForTransaction, assigned};
use iota_types::{
    Address, ExecutionStatus, IdOperation, MovePackageData, ObjectId, ObjectOut, ObjectType,
    TransactionEffects, UpgradePolicy,
};

/// The network under test: `mainnet`, `testnet`, `devnet`, `local` (the default) or a GraphQL URL.
pub fn network() -> String {
    std::env::var("NETWORK").unwrap_or_else(|_| "local".to_string())
}

/// Whether the network under test is a localnet, the only one with a faucet the tests can reach.
pub fn is_localnet() -> bool {
    network() == "local"
}

/// A GraphQL client for the network under test.
pub fn graphql_client() -> GraphQLClient {
    let network = network();
    match network.as_str() {
        "mainnet" => GraphQLClient::new_mainnet(),
        "testnet" => GraphQLClient::new_testnet(),
        "devnet" => GraphQLClient::new_devnet(),
        "local" => GraphQLClient::new_localnet(),
        url => GraphQLClient::new(url),
    }
    .unwrap_or_else(|e| panic!("no GraphQL client for network {network}: {e}"))
}

/// A fresh address funded by the localnet faucet.
pub struct Account {
    pub key: Ed25519PrivateKey,
    pub address: Address,
    /// The coins the faucet sent, already finalized and indexed by GraphQL.
    pub coins: Vec<CoinInfo>,
}

impl Account {
    pub async fn funded() -> Self {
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
    pub fn graphql_builder(&self) -> TransactionBuilder<GraphQLClient> {
        self.graphql_builder_paid_with(self.coins.len() - 1)
    }

    /// A builder that resolves inputs through GraphQL, paying gas with the faucet coin at
    /// `gas_coin`.
    pub fn graphql_builder_paid_with(&self, gas_coin: usize) -> TransactionBuilder<GraphQLClient> {
        let mut builder = TransactionBuilder::new(self.address).with_client(graphql_client());
        builder.gas([self.coins[gas_coin].id]);
        builder
    }

    /// Execute through GraphQL, wait until the transaction is finalized and check that it
    /// succeeded.
    pub async fn execute_with_graphql(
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

pub fn assert_success(effects: &TransactionEffects) {
    assert_eq!(
        effects.as_v1().status,
        ExecutionStatus::Success,
        "transaction failed: {effects:?}"
    );
}

/// The objects a transaction created, packages first.
pub fn created(effects: &TransactionEffects) -> (Vec<ObjectId>, Vec<ObjectId>) {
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
pub fn move_package_data(name: &str) -> MovePackageData {
    let file = format!("{}/../package_{name}.json", env!("CARGO_MANIFEST_DIR"));
    let data = std::fs::read_to_string(&file).unwrap_or_else(|e| {
        panic!("failed to read {file} ({e}); run `make integration-test` to build it")
    });
    serde_json::from_str(&data).unwrap()
}

/// A package published through GraphQL.
pub struct PublishedPackage {
    pub id: ObjectId,
    pub upgrade_cap: ObjectId,
}

impl PublishedPackage {
    /// Publish `test_example_v1` from `account` through GraphQL.
    pub async fn publish(account: &Account) -> Self {
        let mut builder = account.graphql_builder();
        builder
            .publish_package(move_package_data("test_example_v1"))
            .upgrade_cap("cap")
            .transfer_objects(account.address, [assigned("cap")]);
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
    pub async fn upgrade(&self, account: &Account) -> ObjectId {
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
