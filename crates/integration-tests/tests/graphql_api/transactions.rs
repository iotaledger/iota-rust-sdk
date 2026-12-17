// Copyright (c) Mysten Labs, Inc.
// Modifications Copyright (c) 2026 IOTA Stiftung
// SPDX-License-Identifier: Apache-2.0

use std::time::Duration;

use futures::StreamExt;
use iota_crypto::{IotaSigner, ed25519::Ed25519PrivateKey};
use iota_graphql_client::{
    GraphQLError, TransactionDataEffects, WaitForTransaction,
    query_types::{AddressTransactionRelationship, TransactionBlockKindInput, TransactionsFilter},
};
use iota_types::{
    Address, ObjectId, Owner, SignedTransaction, Transaction, TransactionDigest, TransactionEffects,
};

use crate::{
    Account, STAKE, assert_success, backward, collect, forward, forward_pages, graphql_client,
    is_localnet, stake, transfer_coin, validator,
};

fn digests(transactions: &[SignedTransaction]) -> Vec<TransactionDigest> {
    transactions
        .iter()
        .map(|tx| tx.transaction.digest())
        .collect()
}

fn effects_digests(effects: &[TransactionEffects]) -> Vec<TransactionDigest> {
    effects
        .iter()
        .map(|effects| effects.as_v1().transaction_digest)
        .collect()
}

fn both_digests(both: &[TransactionDataEffects]) -> Vec<TransactionDigest> {
    both.iter()
        .map(|both| both.signed_transaction.transaction.digest())
        .collect()
}

/// The digests in an order of their own.
///
/// The node returns the transactions of a filtered page in no reliable order (iota v1.38.1-rc),
/// so filtered listings are compared regardless of it.
fn sorted(digests: impl IntoIterator<Item = TransactionDigest>) -> Vec<TransactionDigest> {
    let mut digests: Vec<_> = digests.into_iter().collect();
    digests.sort();
    digests
}

/// A transaction that sends the first faucet coin of `account` to a fresh address, signed but not
/// executed.
async fn signed_transfer(account: &Account) -> (SignedTransaction, ObjectId, Address) {
    let coin = account.coins[0].id;
    let recipient = Address::random();
    let mut builder = account.graphql_builder();
    builder.transfer_objects(recipient, [coin]);
    let transaction = builder.finish().await.unwrap();
    (sign(&account.key, transaction), coin, recipient)
}

fn sign(key: &Ed25519PrivateKey, transaction: Transaction) -> SignedTransaction {
    let signature = key.sign_transaction(&transaction).unwrap();
    SignedTransaction {
        transaction,
        signatures: vec![signature],
    }
}

#[tokio::test]
async fn executed_transaction_is_served_by_its_digest() {
    // The faucet is only reachable on localnet.
    if !is_localnet() {
        return;
    }
    let account = Account::funded().await;
    let client = graphql_client();
    let (signed, coin, recipient) = signed_transfer(&account).await;
    let digest = signed.transaction.digest();
    assert!(!client.is_transaction_indexed_on_node(digest).await.unwrap());

    let effects = client
        .execute_transaction(&signed.signatures, &signed.transaction)
        .await
        .unwrap();
    assert_success(&effects);
    assert_eq!(effects.as_v1().transaction_digest, digest);

    // The node indexes the transaction before a checkpoint includes it.
    client
        .wait_for_transaction(digest, WaitForTransaction::IndexedOnNode)
        .await
        .unwrap();
    assert!(client.is_transaction_indexed_on_node(digest).await.unwrap());
    client
        .wait_for_transaction(digest, WaitForTransaction::Finalized)
        .await
        .unwrap();
    assert!(client.is_transaction_finalized(digest).await.unwrap());
    assert!(client.is_transaction_indexed_on_node(digest).await.unwrap());

    let transaction = client.transaction(digest).await.unwrap();
    assert_eq!(transaction.as_ref(), Some(&signed));
    let served_effects = client.transaction_effects(digest).await.unwrap();
    assert_eq!(served_effects.as_ref(), Some(&effects));
    let both = client.transaction_data_effects(digest).await.unwrap();
    let both = both.expect("the transaction was not found");
    assert_eq!(both.signed_transaction, signed);
    assert_eq!(both.effects, effects);

    let object = client.object(coin).await.unwrap().unwrap();
    assert_eq!(object.owner(), &Owner::Address(recipient));
    assert_eq!(object.previous_transaction(), digest);
}

#[tokio::test]
async fn execute_transaction_waits_until_finalized() {
    // The faucet is only reachable on localnet.
    if !is_localnet() {
        return;
    }
    let account = Account::funded().await;
    let client = graphql_client();
    let (signed, _, _) = signed_transfer(&account).await;
    let digest = signed.transaction.digest();

    let effects = client
        .execute_transaction(&signed.signatures, &signed.transaction)
        .wait_for(WaitForTransaction::Finalized)
        .await
        .unwrap();
    assert_success(&effects);
    // No retry: the transaction is in a checkpoint as soon as the call returns.
    assert!(client.is_transaction_finalized(digest).await.unwrap());

    // Executing it again changes nothing: the node answers with the effects it already has.
    let again = client
        .execute_transaction(&signed.signatures, &signed.transaction)
        .await
        .unwrap();
    assert_eq!(again, effects);
}

#[tokio::test]
async fn execute_transaction_rejects_a_signature_of_another_key() {
    // The faucet is only reachable on localnet.
    if !is_localnet() {
        return;
    }
    let account = Account::funded().await;
    let client = graphql_client();
    let (signed, coin, _) = signed_transfer(&account).await;
    let digest = signed.transaction.digest();
    let forged = sign(&Ed25519PrivateKey::random(), signed.transaction);

    let error = client
        .execute_transaction(&forged.signatures, &forged.transaction)
        .await
        .unwrap_err();
    assert!(matches!(error, GraphQLError::Query(_)), "{error}");
    assert!(!client.is_transaction_indexed_on_node(digest).await.unwrap());
    let object = client.object(coin).await.unwrap().unwrap();
    assert_eq!(object.owner(), &Owner::Address(account.address));
}

#[tokio::test]
async fn unknown_transaction_is_none() {
    let client = graphql_client();
    let unknown = TransactionDigest::random();

    assert_eq!(client.transaction(unknown).await.unwrap(), None);
    assert_eq!(client.transaction_effects(unknown).await.unwrap(), None);
    let both = client.transaction_data_effects(unknown).await.unwrap();
    assert_eq!(both, None);
    assert!(
        !client
            .is_transaction_indexed_on_node(unknown)
            .await
            .unwrap()
    );
    assert!(!client.is_transaction_finalized(unknown).await.unwrap());

    for wait_for in [
        WaitForTransaction::IndexedOnNode,
        WaitForTransaction::Finalized,
    ] {
        let error = client
            .wait_for_transaction(unknown, wait_for)
            .timeout(Duration::from_millis(500))
            .await
            .unwrap_err();
        assert!(matches!(error, GraphQLError::Timeout), "{error}");
    }
}

/// The transactions of a fresh account: the faucet funds it, then it sends a coin to a fresh
/// address, stakes and merges two coins.
struct History {
    account: Account,
    /// The latest checkpoint before the account was funded.
    checkpoint_before: u64,
    faucet: Vec<TransactionDigest>,
    transfer: TransactionDigest,
    transferred: ObjectId,
    recipient: Address,
    stake: TransactionDigest,
    merge: TransactionDigest,
    /// The coin the merge deleted.
    merged: ObjectId,
}

impl History {
    async fn create() -> Self {
        let checkpoint_before = graphql_client()
            .latest_checkpoint_sequence_number()
            .await
            .unwrap()
            .unwrap();
        let account = Account::funded().await;
        let mut faucet = sorted(account.coins.iter().map(|c| c.transfer_tx_digest));
        faucet.dedup();

        let (transfer, recipient) = transfer_coin(&account, 0).await;
        let stake = stake(&account, &validator().await, STAKE).await;
        let mut builder = account.graphql_builder();
        builder.merge_coins(account.coins[1].id, [account.coins[2].id]);
        let merge = account.execute_with_graphql(builder).await;

        Self {
            checkpoint_before,
            faucet,
            transfer: transfer.as_v1().transaction_digest,
            transferred: account.coins[0].id,
            recipient,
            stake: stake.as_v1().transaction_digest,
            merge: merge.as_v1().transaction_digest,
            merged: account.coins[2].id,
            account,
        }
    }

    /// The transactions the account sent, [`sorted`].
    fn sent(&self) -> Vec<TransactionDigest> {
        sorted([self.transfer, self.stake, self.merge])
    }

    /// The transactions that touched the account, [`sorted`].
    fn affected(&self) -> Vec<TransactionDigest> {
        sorted([self.faucet.clone(), self.sent()].concat())
    }

    fn by_sender(&self) -> TransactionsFilter {
        TransactionsFilter::default().with_sent_address(self.account.address)
    }
}

/// The transactions that match `filter`, [`sorted`].
async fn filtered(filter: TransactionsFilter) -> Vec<TransactionDigest> {
    let page = graphql_client().transactions().filter(filter).await;
    sorted(digests(page.unwrap().data()))
}

#[tokio::test]
async fn transactions_filter_by_address_function_kind_and_object() {
    // The faucet is only reachable on localnet.
    if !is_localnet() {
        return;
    }
    let history = History::create().await;
    let address = history.account.address;
    let all = TransactionsFilter::default;

    assert_eq!(filtered(history.by_sender()).await, history.sent());
    assert_eq!(
        filtered(all().with_affected_address(address)).await,
        history.affected()
    );
    // Every transaction of the account hands its gas coin back to it.
    assert_eq!(
        filtered(all().with_recv_address(address)).await,
        history.affected()
    );
    assert_eq!(
        filtered(all().with_recv_address(history.recipient)).await,
        [history.transfer]
    );
    assert_eq!(
        filtered(all().with_sent_address(history.recipient)).await,
        []
    );

    // The sender narrows a selector down.
    for function in [
        "0x3::iota_system::request_add_stake",
        "0x3::iota_system",
        "0x3",
    ] {
        let filter = history.by_sender().with_function(function.to_owned());
        assert_eq!(filtered(filter).await, [history.stake], "by {function}");
    }
    let other_function = history.by_sender().with_function("0x2::coin".to_owned());
    assert_eq!(filtered(other_function).await, []);
    assert_eq!(
        filtered(
            history
                .by_sender()
                .with_kind(TransactionBlockKindInput::ProgrammableTx)
        )
        .await,
        history.sent()
    );
    assert_eq!(
        filtered(
            history
                .by_sender()
                .with_kind(TransactionBlockKindInput::SystemTx)
        )
        .await,
        []
    );

    // The faucet created the coin, the transfer took it as input and gave it a new version.
    assert_eq!(
        filtered(all().with_input_object(history.transferred)).await,
        [history.transfer]
    );
    assert_eq!(
        filtered(all().with_changed_object(history.transferred)).await,
        sorted([history.faucet.clone(), vec![history.transfer]].concat())
    );
    assert_eq!(
        filtered(all().with_wrapped_or_deleted_object(history.merged)).await,
        [history.merge]
    );
    assert_eq!(
        filtered(all().with_wrapped_or_deleted_object(history.transferred)).await,
        []
    );

    let by_ids = all().with_transaction_ids([history.merge, history.transfer]);
    assert_eq!(
        filtered(by_ids.clone()).await,
        sorted([history.transfer, history.merge])
    );
    assert_eq!(
        filtered(by_ids.clone().with_recv_address(history.recipient)).await,
        [history.transfer]
    );
    assert_eq!(
        filtered(by_ids.with_sent_address(Address::random())).await,
        []
    );
}

#[tokio::test]
async fn transactions_filter_by_checkpoint() {
    // The faucet is only reachable on localnet.
    if !is_localnet() {
        return;
    }
    let history = History::create().await;
    let latest = graphql_client()
        .latest_checkpoint_sequence_number()
        .await
        .unwrap()
        .unwrap();
    let before = history.checkpoint_before;

    // Each transaction was finalized before the next was sent, so each is alone in a checkpoint
    // since the account was funded, in the order they were sent.
    let mut found = Vec::new();
    for checkpoint in before + 1..=latest {
        let at = filtered(history.by_sender().with_at_checkpoint(checkpoint)).await;
        found.extend(at.into_iter().map(|digest| (checkpoint, digest)));
    }
    assert_eq!(
        found.iter().map(|(_, digest)| *digest).collect::<Vec<_>>(),
        [history.transfer, history.stake, history.merge]
    );
    let (first, last) = (found[0].0, found[2].0);

    // Both bounds are exclusive.
    let after = |checkpoint| filtered(history.by_sender().with_after_checkpoint(checkpoint));
    assert_eq!(after(before).await, history.sent());
    assert_eq!(after(first - 1).await, history.sent());
    assert_eq!(after(first).await, sorted([history.stake, history.merge]));
    assert_eq!(after(last).await, []);

    let before_checkpoint =
        |checkpoint| filtered(history.by_sender().with_before_checkpoint(checkpoint));
    assert_eq!(before_checkpoint(last + 1).await, history.sent());
    assert_eq!(
        before_checkpoint(last).await,
        sorted([history.transfer, history.stake])
    );
    assert_eq!(before_checkpoint(first).await, []);

    let between = history
        .by_sender()
        .with_after_checkpoint(first)
        .with_before_checkpoint(last);
    assert_eq!(filtered(between).await, [history.stake]);
}

#[tokio::test]
async fn address_transactions_follow_the_relation() {
    // The faucet is only reachable on localnet.
    if !is_localnet() {
        return;
    }
    let history = History::create().await;
    let client = graphql_client();
    let address = history.account.address;
    let related = |address, relation| {
        let page = client.address_transactions(address).relation(relation);
        async { sorted(digests(page.await.unwrap().data())) }
    };
    use AddressTransactionRelationship::{Affected, Recv, Sent};

    assert_eq!(related(address, Sent).await, history.sent());
    // Every transaction of the account hands its gas coin back to it.
    assert_eq!(related(address, Recv).await, history.affected());
    assert_eq!(related(address, Affected).await, history.affected());
    assert_eq!(related(history.recipient, Sent).await, []);
    assert_eq!(related(history.recipient, Recv).await, [history.transfer]);
    assert_eq!(
        related(history.recipient, Affected).await,
        [history.transfer]
    );

    // Without a relation, the transactions are those the address sent.
    let sent = client.address_transactions(address).await.unwrap();
    assert_eq!(sorted(digests(sent.data())), history.sent());

    // A filter narrows the relation down.
    let staking = TransactionsFilter::default().with_function("0x3".to_owned());
    let filtered = client
        .address_transactions(address)
        .filter(staking)
        .await
        .unwrap();
    assert_eq!(digests(filtered.data()), [history.stake]);
    let two = [history.faucet[0], history.merge];
    let filtered = client
        .address_transactions(address)
        .relation(Affected)
        .filter(TransactionsFilter::default().with_transaction_ids(two))
        .await
        .unwrap();
    assert_eq!(sorted(digests(filtered.data())), sorted(two));
    let filtered = client
        .address_transactions(address)
        .relation(Sent)
        .filter(TransactionsFilter::default().with_transaction_ids(two))
        .await
        .unwrap();
    assert_eq!(digests(filtered.data()), [history.merge]);
}

#[tokio::test]
async fn transactions_effects_match_the_transactions() {
    // The faucet is only reachable on localnet.
    if !is_localnet() {
        return;
    }
    let history = History::create().await;
    let client = graphql_client();

    let transactions = client.transactions().filter(history.by_sender()).await;
    let transactions = transactions.unwrap().into_parts().1;
    assert_eq!(sorted(digests(&transactions)), history.sent());
    let effects = client
        .transactions_effects()
        .filter(history.by_sender())
        .await
        .unwrap()
        .into_parts()
        .1;
    assert_eq!(sorted(effects_digests(&effects)), history.sent());
    let both = client
        .transactions_data_effects()
        .filter(history.by_sender())
        .await
        .unwrap()
        .into_parts()
        .1;
    assert_eq!(sorted(both_digests(&both)), history.sent());

    // Each is what its digest alone serves.
    for transaction in &transactions {
        assert_eq!(
            transaction.transaction.as_v1().sender,
            history.account.address
        );
        let digest = transaction.transaction.digest();
        let by_digest = client.transaction(digest).await.unwrap();
        assert_eq!(by_digest.as_ref(), Some(transaction));
    }
    for effects in &effects {
        assert_success(effects);
        let digest = effects.as_v1().transaction_digest;
        let by_digest = client.transaction_effects(digest).await.unwrap();
        assert_eq!(by_digest.as_ref(), Some(effects));
    }
    // And each pair is a transaction with its own effects.
    for both in &both {
        let digest = both.signed_transaction.transaction.digest();
        assert!(transactions.contains(&both.signed_transaction));
        assert_eq!(both.effects.as_v1().transaction_digest, digest);
        assert!(effects.contains(&both.effects));
    }
}

/// The digests, [`sorted`] and each once.
///
/// As the node's filtered pages are in no reliable order, the cursor that ends one may repeat a
/// transaction on the next.
fn distinct(digests: impl IntoIterator<Item = TransactionDigest>) -> Vec<TransactionDigest> {
    let mut digests = sorted(digests);
    digests.dedup();
    digests
}

/// The [`distinct`] digests of `pages`, which are more than one.
fn paged<T>(
    pages: Vec<Vec<T>>,
    digests: impl Fn(&[T]) -> Vec<TransactionDigest>,
) -> Vec<TransactionDigest> {
    assert!(pages.len() > 1, "expected several pages");
    distinct(pages.iter().flat_map(|page| digests(page)))
}

#[tokio::test]
async fn filtered_transactions_paginate_and_stream() {
    // The faucet is only reachable on localnet.
    if !is_localnet() {
        return;
    }
    let history = History::create().await;
    let client = graphql_client();
    let sent = history.sent();

    // A filter stays in place from one page to the next: no page holds a transaction of another
    // sender, and together they hold every one of the account.
    let transactions = || client.transactions().filter(history.by_sender());
    let pages = forward_pages(2, |pagination| transactions().pagination(pagination)).await;
    assert_eq!(paged(pages, digests), sent);
    let streamed = collect(transactions().pagination(forward(2, None)).stream()).await;
    assert_eq!(distinct(digests(&streamed)), sent);
    let streamed = collect(transactions().pagination(backward(2, None)).stream()).await;
    assert_eq!(distinct(digests(&streamed)), sent);

    let address_transactions = || client.address_transactions(history.account.address);
    let pages = forward_pages(2, |pagination| {
        address_transactions().pagination(pagination)
    })
    .await;
    assert_eq!(paged(pages, digests), sent);
    let streamed = collect(address_transactions().pagination(forward(2, None)).stream()).await;
    assert_eq!(distinct(digests(&streamed)), sent);
    let streamed = collect(
        address_transactions()
            .pagination(backward(2, None))
            .stream(),
    )
    .await;
    assert_eq!(distinct(digests(&streamed)), sent);

    let effects = || client.transactions_effects().filter(history.by_sender());
    let pages = forward_pages(2, |pagination| effects().pagination(pagination)).await;
    assert_eq!(paged(pages, effects_digests), sent);
    let streamed = collect(effects().pagination(forward(2, None)).stream()).await;
    assert_eq!(distinct(effects_digests(&streamed)), sent);
    let streamed = collect(effects().pagination(backward(2, None)).stream()).await;
    assert_eq!(distinct(effects_digests(&streamed)), sent);

    let both = || {
        client
            .transactions_data_effects()
            .filter(history.by_sender())
    };
    let pages = forward_pages(2, |pagination| both().pagination(pagination)).await;
    assert_eq!(paged(pages, both_digests), sent);
    let streamed = collect(both().pagination(forward(2, None)).stream()).await;
    assert_eq!(distinct(both_digests(&streamed)), sent);
    let streamed = collect(both().pagination(backward(2, None)).stream()).await;
    assert_eq!(distinct(both_digests(&streamed)), sent);
}

#[tokio::test]
async fn transactions_paginate_and_stream_in_execution_order() {
    let client = graphql_client();

    // The oldest transactions the network serves: a history that no longer changes.
    let first = client.transactions().pagination(forward(2, None)).await;
    let first = first.unwrap();
    assert_eq!(first.data().len(), 2);
    assert!(first.page_info().has_next_page);
    let cursor = first.page_info().end_cursor.clone();
    let second = client.transactions().pagination(forward(2, cursor.clone()));
    let second = second.await.unwrap();
    let pages = [digests(first.data()), digests(second.data())].concat();
    assert_eq!(distinct(pages.clone()).len(), 4);

    // Paging backward from the second page leads to the first one again.
    let cursor_back = second.page_info().start_cursor.clone();
    let back = client.transactions().pagination(backward(2, cursor_back));
    assert_eq!(digests(back.await.unwrap().data()), pages[..2]);

    let streamed = collect(
        client
            .transactions()
            .pagination(forward(2, None))
            .stream()
            .take(4),
    )
    .await;
    assert_eq!(digests(&streamed), pages);

    // The effects and the pairs are listed alongside, cursor for cursor.
    let effects = collect(
        client
            .transactions_effects()
            .pagination(forward(2, None))
            .stream()
            .take(4),
    )
    .await;
    assert_eq!(effects_digests(&effects), pages);
    let effects = client
        .transactions_effects()
        .pagination(forward(2, cursor.clone()));
    assert_eq!(effects_digests(effects.await.unwrap().data()), pages[2..]);

    let both = collect(
        client
            .transactions_data_effects()
            .pagination(forward(2, None))
            .stream()
            .take(4),
    )
    .await;
    assert_eq!(both_digests(&both), pages);
    for both in &both {
        let digest = both.signed_transaction.transaction.digest();
        assert_eq!(both.effects.as_v1().transaction_digest, digest);
    }
    let both = client
        .transactions_data_effects()
        .pagination(forward(2, cursor));
    assert_eq!(both_digests(both.await.unwrap().data()), pages[2..]);
}

#[tokio::test]
async fn recent_transactions_are_served_by_their_digest() {
    let client = graphql_client();
    // Recent ones, as the network may have pruned the oldest.
    let recent = client.transactions().pagination(backward(5, None)).await;
    let recent = recent.unwrap().into_parts().1;
    assert!(!recent.is_empty(), "the network has no transactions");
    let effects = client
        .transactions_effects()
        .filter(TransactionsFilter::default().with_transaction_ids(digests(&recent)))
        .await
        .unwrap();
    assert_eq!(
        sorted(effects_digests(effects.data())),
        sorted(digests(&recent))
    );

    for transaction in &recent {
        // The digest is hashed locally from the transaction, so finding the same transaction
        // under it also checks that it was decoded faithfully.
        let digest = transaction.transaction.digest();
        let by_digest = client.transaction(digest).await.unwrap();
        assert_eq!(by_digest.as_ref(), Some(transaction));
        let effects = effects.data().iter();
        let effects = effects
            .clone()
            .find(|effects| effects.as_v1().transaction_digest == digest);
        let by_digest = client.transaction_effects(digest).await.unwrap();
        assert_eq!(by_digest.as_ref(), effects);
        let both = client.transaction_data_effects(digest).await.unwrap();
        let both = both.expect("the transaction was not found");
        assert_eq!(&both.signed_transaction, transaction);
        assert_eq!(Some(&both.effects), effects);
        assert!(client.is_transaction_finalized(digest).await.unwrap());
        assert!(client.is_transaction_indexed_on_node(digest).await.unwrap());
    }
}
