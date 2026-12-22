// Copyright (c) Mysten Labs, Inc.
// Modifications Copyright (c) 2026 IOTA Stiftung
// SPDX-License-Identifier: Apache-2.0

//! Coin API implementation.

use cynic::QueryBuilder;
use futures::Stream;
use iota_types::{Address, Identifier, StructTag, framework::Coin};

use crate::{
    GraphQLClient, ListObjectsQuery,
    api::define_query,
    error::GraphQLResult,
    pagination::{Page, PaginationFilter},
    query_types::{CoinMetadata, CoinMetadataArgs, CoinMetadataQueryFragment, ObjectFilter},
    streams::stream_paginated_query,
};

define_query! {
    /// Query for [`GraphQLClient::coins`]. Await it to send the request.
    #[derive(Clone)]
    pub struct ListCoinsQuery {
        client: GraphQLClient,
        owner: Address,
        coin_type: Option<StructTag>,
        pagination: PaginationFilter,
    }
    output: GraphQLResult<Page<Coin>>;
}

impl ListCoinsQuery {
    /// Only return coins of this type. Defaults to every type.
    pub fn coin_type(mut self, coin_type: StructTag) -> Self {
        self.coin_type = Some(coin_type);
        self
    }

    /// Set the page to fetch.
    pub fn pagination(mut self, pagination: PaginationFilter) -> Self {
        self.pagination = pagination;
        self
    }

    /// Stream every item, page by page, starting at the pagination's cursor and in its direction,
    /// with its limit as the page size.
    pub fn stream(self) -> impl Stream<Item = GraphQLResult<Coin>> + Unpin {
        let pagination = self.pagination.clone();
        stream_paginated_query(move |page| self.clone().pagination(page).send(), pagination)
    }

    fn objects_query(self) -> ListObjectsQuery {
        let type_tag = self.coin_type.map(StructTag::new_coin).unwrap_or_else(|| {
            StructTag::new(
                Address::FRAMEWORK,
                Identifier::from_static("coin"),
                Identifier::from_static("Coin"),
                Default::default(),
            )
        });
        ListObjectsQuery::new(self.client)
            .filter(ObjectFilter {
                type_tag: Some(type_tag.to_string()),
                owner: Some(self.owner),
                object_ids: None,
            })
            .pagination(self.pagination)
    }

    async fn send(self) -> GraphQLResult<Page<Coin>> {
        let response = self.objects_query().await?;

        Ok(Page::new(
            response.page_info,
            response
                .data
                .iter()
                .flat_map(Coin::try_from_object)
                .collect::<Vec<_>>(),
        ))
    }
}

define_query! {
    /// Query for [`GraphQLClient::gas_coins`]. Await it to send the request.
    #[derive(Clone)]
    pub struct ListGasCoinsQuery {
        coins: ListCoinsQuery,
    }
    output: GraphQLResult<Page<Coin>>;
}

impl ListGasCoinsQuery {
    /// Set the page to fetch.
    pub fn pagination(mut self, pagination: PaginationFilter) -> Self {
        self.coins = self.coins.pagination(pagination);
        self
    }

    /// Stream every item, page by page, starting at the pagination's cursor and in its direction,
    /// with its limit as the page size.
    pub fn stream(self) -> impl Stream<Item = GraphQLResult<Coin>> + Unpin {
        let pagination = self.coins.pagination.clone();
        stream_paginated_query(move |page| self.clone().pagination(page).send(), pagination)
    }

    async fn send(self) -> GraphQLResult<Page<Coin>> {
        self.coins.send().await
    }
}

define_query! {
    /// Query for [`GraphQLClient::coin_metadata`]. Await it to send the request.
    pub struct GetCoinMetadataQuery {
        client: GraphQLClient,
        coin_type: StructTag,
    }
    output: GraphQLResult<Option<CoinMetadata>>;
}

impl GetCoinMetadataQuery {
    async fn send(self) -> GraphQLResult<Option<CoinMetadata>> {
        let coin_type = self.coin_type.to_string();
        let operation = CoinMetadataQueryFragment::build(CoinMetadataArgs {
            coin_type: &coin_type,
        });
        let response = self.client.run_query(&operation).await?;

        Ok(response.coin_metadata)
    }
}

define_query! {
    /// Query for [`GraphQLClient::total_supply`]. Await it to send the request.
    pub struct GetTotalSupplyQuery {
        client: GraphQLClient,
        coin_type: StructTag,
    }
    output: GraphQLResult<Option<u64>>;
}

impl GetTotalSupplyQuery {
    async fn send(self) -> GraphQLResult<Option<u64>> {
        let coin_metadata = self.client.coin_metadata(self.coin_type).await?;

        coin_metadata
            .and_then(|c| c.supply)
            .map(|c| c.try_into())
            .transpose()
    }
}

impl GraphQLClient {
    /// Get the list of coins for the specified address. For IOTA coins, set the coin type to
    /// `0x2::iota::IOTA`.
    pub fn coins(&self, owner: Address) -> ListCoinsQuery {
        ListCoinsQuery {
            client: self.clone(),
            owner,
            coin_type: None,
            pagination: PaginationFilter::default(),
        }
    }

    /// Get the list of gas coins for the specified address.
    pub fn gas_coins(&self, owner: Address) -> ListGasCoinsQuery {
        ListGasCoinsQuery {
            coins: self.coins(owner).coin_type(StructTag::new_gas()),
        }
    }

    /// Get the coin metadata for the coin type.
    pub fn coin_metadata(&self, coin_type: StructTag) -> GetCoinMetadataQuery {
        GetCoinMetadataQuery {
            client: self.clone(),
            coin_type,
        }
    }

    /// Get total supply for the coin type.
    pub fn total_supply(&self, coin_type: StructTag) -> GetTotalSupplyQuery {
        GetTotalSupplyQuery {
            client: self.clone(),
            coin_type,
        }
    }
}

#[cfg(all(test, not(target_arch = "wasm32")))]
mod tests {
    use iota_types::{Address, StructTag};

    use crate::test_utils::{
        assert_backward_page, assert_forward_page, backward_page, forward_page, sent_variables,
    };

    #[tokio::test]
    async fn coin_metadata_and_total_supply_send_the_coin_type() {
        let vars = sent_variables("CoinMetadataQueryFragment", |client| async move {
            let _ = client.coin_metadata(StructTag::new_gas()).await;
        })
        .await;
        assert_eq!(vars["coinType"], "0x2::iota::IOTA");

        let vars = sent_variables("CoinMetadataQueryFragment", |client| async move {
            let _ = client.total_supply(StructTag::new_gas()).await;
        })
        .await;
        assert_eq!(vars["coinType"], "0x2::iota::IOTA");
    }

    #[tokio::test]
    async fn coins_sends_the_owner_coin_type_and_pagination() {
        let vars = sent_variables("ObjectsQueryFragment", |client| async move {
            let _ = client
                .coins(Address::STD)
                .coin_type(StructTag::new_gas())
                .pagination(backward_page())
                .await;
        })
        .await;
        assert_eq!(vars["filter"]["owner"], Address::STD.to_string());
        assert_eq!(
            vars["filter"]["type"],
            StructTag::new_coin(StructTag::new_gas()).to_string()
        );
        assert_backward_page(&vars);

        let vars = sent_variables("ObjectsQueryFragment", |client| async move {
            let _ = client
                .coins(Address::STD)
                .coin_type(StructTag::new_gas())
                .pagination(forward_page())
                .await;
        })
        .await;
        assert_forward_page(&vars);
    }

    #[tokio::test]
    async fn gas_coins_sends_the_gas_coin_type() {
        let vars = sent_variables("ObjectsQueryFragment", |client| async move {
            let _ = client
                .gas_coins(Address::STD)
                .pagination(backward_page())
                .await;
        })
        .await;
        assert_eq!(
            vars["filter"]["type"],
            StructTag::new_coin(StructTag::new_gas()).to_string()
        );
    }

    #[tokio::test]
    async fn coins_default_to_every_coin_type() {
        let vars = sent_variables("ObjectsQueryFragment", |client| async move {
            let _ = client.coins(Address::STD).pagination(backward_page()).await;
        })
        .await;
        assert_eq!(vars["filter"]["type"], "0x2::coin::Coin");
    }
}
