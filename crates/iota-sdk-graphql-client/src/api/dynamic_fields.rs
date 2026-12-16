// Copyright (c) Mysten Labs, Inc.
// Modifications Copyright (c) 2026 IOTA Stiftung
// SPDX-License-Identifier: Apache-2.0

//! Dynamic Fields API implementation.

use base64ct::Encoding;
use cynic::QueryBuilder;
use futures::Stream;
use iota_types::{Address, TypeTag};

use crate::{
    DynamicFieldOutput, GraphQLClient, NameValue,
    api::define_query,
    error::GraphQLResult,
    pagination::{Page, PaginationFilter, PaginationFilterResponse},
    query_types::{
        Base64, DynamicFieldArgs, DynamicFieldConnectionArgs, DynamicFieldName,
        DynamicFieldQueryFragment, DynamicFieldsOwnerQueryFragment,
        DynamicObjectFieldQueryFragment,
    },
    streams::stream_paginated_query,
};

define_query! {
    /// Query for [`GraphQLClient::dynamic_fields`]. Await it to send the request.
    #[derive(Clone)]
    pub struct ListDynamicFieldsQuery {
        client: GraphQLClient,
        address: Address,
        pagination: PaginationFilter,
    }
    output: GraphQLResult<Page<DynamicFieldOutput>>;
}

impl ListDynamicFieldsQuery {
    /// Set the page to fetch.
    pub fn pagination(mut self, pagination: PaginationFilter) -> Self {
        self.pagination = pagination;
        self
    }

    /// Stream every item, page by page, starting at the pagination's cursor and in its direction,
    /// with its limit as the page size.
    pub fn stream(self) -> impl Stream<Item = GraphQLResult<DynamicFieldOutput>> + Unpin {
        let pagination = self.pagination.clone();
        stream_paginated_query(move |page| self.clone().pagination(page).send(), pagination)
    }

    fn operation<'a>(
        address: Address,
        pagination: &'a PaginationFilterResponse,
    ) -> cynic::Operation<DynamicFieldsOwnerQueryFragment, DynamicFieldConnectionArgs<'a>> {
        DynamicFieldsOwnerQueryFragment::build(DynamicFieldConnectionArgs {
            address,
            after: pagination.after.as_deref(),
            before: pagination.before.as_deref(),
            first: pagination.first,
            last: pagination.last,
        })
    }

    async fn send(self) -> GraphQLResult<Page<DynamicFieldOutput>> {
        let Self {
            client,
            pagination,
            address,
        } = self;
        let pagination = client.pagination_filter(pagination).await;
        let response = client
            .run_query(&Self::operation(address, &pagination))
            .await?;

        let DynamicFieldsOwnerQueryFragment { owner: Some(dfs) } = response else {
            return Ok(Page::new_empty());
        };

        Ok(Page::new(
            dfs.dynamic_fields.page_info,
            dfs.dynamic_fields
                .nodes
                .into_iter()
                .map(TryInto::try_into)
                .collect::<GraphQLResult<Vec<_>>>()?,
        ))
    }
}

fn dynamic_field_name(type_tag: TypeTag, name: impl Into<NameValue>) -> DynamicFieldName {
    DynamicFieldName {
        type_tag: type_tag.to_string(),
        bcs: Base64(base64ct::Base64::encode_string(&name.into().0)),
    }
}

define_query! {
    /// Query for [`GraphQLClient::dynamic_field`]. Await it to send the request.
    pub struct GetDynamicFieldQuery {
        client: GraphQLClient,
        address: Address,
        name: DynamicFieldName,
    }
    output: GraphQLResult<Option<DynamicFieldOutput>>;
}

impl GetDynamicFieldQuery {
    async fn send(self) -> GraphQLResult<Option<DynamicFieldOutput>> {
        let operation = DynamicFieldQueryFragment::build(DynamicFieldArgs {
            address: self.address,
            name: self.name,
        });

        let response = self.client.run_query(&operation).await?;

        let result = response
            .owner
            .and_then(|o| o.dynamic_field)
            .map(|df| df.try_into())
            .transpose()?;

        Ok(result)
    }
}

define_query! {
    /// Query for [`GraphQLClient::dynamic_object_field`]. Await it to send the request.
    pub struct GetDynamicObjectFieldQuery {
        client: GraphQLClient,
        address: Address,
        name: DynamicFieldName,
    }
    output: GraphQLResult<Option<DynamicFieldOutput>>;
}

impl GetDynamicObjectFieldQuery {
    async fn send(self) -> GraphQLResult<Option<DynamicFieldOutput>> {
        let operation = DynamicObjectFieldQueryFragment::build(DynamicFieldArgs {
            address: self.address,
            name: self.name,
        });

        let response = self.client.run_query(&operation).await?;

        let result: Option<DynamicFieldOutput> = response
            .owner
            .and_then(|o| o.dynamic_object_field)
            .map(|df| df.try_into())
            .transpose()?;
        Ok(result)
    }
}

impl GraphQLClient {
    /// Access a dynamic field on an object using its name. Names are arbitrary Move values whose
    /// type have copy, drop, and store, and are specified using their type, and their BCS contents,
    /// Base64 encoded.
    ///
    /// The `name` argument can be either a [`BcsName`](crate::BcsName) for passing raw bcs bytes or
    /// a type that implements Serialize.
    ///
    /// This returns [`DynamicFieldOutput`] which contains the name, the value as json, and object.
    ///
    /// # Example
    /// ```rust,ignore
    /// 
    /// let client = iota_graphql_client::GraphQLClient::new_testnet().unwrap();
    /// let address = Address::SYSTEM_STATE;
    /// let df = client.dynamic_field(address, TypeTag::U64, 2u64).await.unwrap();
    ///
    /// // alternatively, pass in the bcs bytes
    /// let bcs = base64ct::Base64::decode_vec("AgAAAAAAAAA=").unwrap();
    /// let df = client.dynamic_field(address, TypeTag::U64, BcsName(bcs)).await.unwrap();
    /// ```
    pub fn dynamic_field(
        &self,
        address: Address,
        type_tag: TypeTag,
        name: impl Into<NameValue>,
    ) -> GetDynamicFieldQuery {
        GetDynamicFieldQuery {
            client: self.clone(),
            address,
            name: dynamic_field_name(type_tag, name),
        }
    }

    /// Access a dynamic object field on an object using its name. Names are arbitrary Move values
    /// whose type have copy, drop, and store, and are specified using their type, and their BCS
    /// contents, Base64 encoded.
    ///
    /// The `name` argument can be either a [`BcsName`](crate::BcsName) for passing raw bcs bytes or
    /// a type that implements Serialize.
    ///
    /// This returns [`DynamicFieldOutput`] which contains the name, the value as json, and object.
    pub fn dynamic_object_field(
        &self,
        address: Address,
        type_tag: TypeTag,
        name: impl Into<NameValue>,
    ) -> GetDynamicObjectFieldQuery {
        GetDynamicObjectFieldQuery {
            client: self.clone(),
            address,
            name: dynamic_field_name(type_tag, name),
        }
    }

    /// Get a page of dynamic fields for the provided address. Note that this will also fetch
    /// dynamic fields on wrapped objects.
    pub fn dynamic_fields(&self, address: Address) -> ListDynamicFieldsQuery {
        ListDynamicFieldsQuery {
            client: self.clone(),
            address,
            pagination: PaginationFilter::default(),
        }
    }
}

#[cfg(all(test, not(target_arch = "wasm32")))]
mod tests {
    use iota_types::{Address, ObjectId, TypeTag};
    use serde_json::json;

    use crate::{
        DynamicFieldName, DynamicFieldOutput, DynamicFieldValue,
        test_utils::{
            assert_backward_page, assert_connection_page_info, assert_forward_page, backward_page,
            base64_bcs, connection, forward_page, scripted, sent_variables, service_config_body,
        },
    };

    fn u64_field(name: u64, value: u64) -> (serde_json::Value, DynamicFieldOutput) {
        let node = json!({
            "name": { "type": { "repr": "u64" }, "bcs": base64_bcs(&name), "json": name.to_string() },
            "value": {
                "__typename": "MoveValue",
                "type": { "repr": "u64" },
                "bcs": base64_bcs(&value),
                "json": value.to_string(),
            },
        });
        let output = DynamicFieldOutput {
            name: DynamicFieldName {
                type_tag: TypeTag::U64,
                bcs: bcs::to_bytes(&name).unwrap(),
                json: Some(json!(name.to_string())),
            },
            value: Some(DynamicFieldValue {
                type_tag: TypeTag::U64,
                bcs: bcs::to_bytes(&value).unwrap(),
            }),
            value_as_json: Some(json!(value.to_string())),
        };
        (node, output)
    }

    #[tokio::test]
    async fn dynamic_fields_decodes_the_page() {
        let (first_node, first) = u64_field(1, 10);
        let (second_node, second) = u64_field(2, 20);
        let body = json!({ "data": { "owner": {
            "dynamicFields": connection(vec![first_node, second_node]),
        } } });
        let (_, page) = scripted(vec![service_config_body(50), body], |client| async move {
            client.dynamic_fields(Address::STD).await
        })
        .await;
        let page = page.unwrap();
        assert_eq!(page.data(), [first, second]);
        assert_connection_page_info(page.page_info());
    }

    #[tokio::test]
    async fn dynamic_fields_of_an_unknown_owner_is_an_empty_page() {
        let (_, page) = scripted(
            vec![
                service_config_body(50),
                json!({ "data": { "owner": null } }),
            ],
            |client| async move { client.dynamic_fields(Address::STD).await },
        )
        .await;
        assert!(page.unwrap().is_empty());
    }

    #[tokio::test]
    async fn dynamic_field_getters_send_the_address_and_name() {
        let address = ObjectId::SYSTEM_STATE.into();
        let vars = sent_variables("DynamicFieldQueryFragment", |client| async move {
            let _ = client.dynamic_field(address, TypeTag::U64, 2u64).await;
        })
        .await;
        assert_eq!(vars["address"], address.to_string());
        assert_eq!(vars["name"]["type"], "u64");
        assert_eq!(vars["name"]["bcs"], "AgAAAAAAAAA=");

        let vars = sent_variables("DynamicObjectFieldQueryFragment", |client| async move {
            let _ = client
                .dynamic_object_field(address, TypeTag::U64, 2u64)
                .await;
        })
        .await;
        assert_eq!(vars["address"], address.to_string());
        assert_eq!(vars["name"]["type"], "u64");
        assert_eq!(vars["name"]["bcs"], "AgAAAAAAAAA=");
    }

    #[tokio::test]
    async fn dynamic_fields_sends_the_address_and_pagination() {
        let address = ObjectId::SYSTEM_STATE.into();
        let vars = sent_variables("DynamicFieldsOwnerQueryFragment", |client| async move {
            let _ = client
                .dynamic_fields(address)
                .pagination(backward_page())
                .await;
        })
        .await;
        assert_eq!(vars["address"], address.to_string());
        assert_backward_page(&vars);

        let vars = sent_variables("DynamicFieldsOwnerQueryFragment", |client| async move {
            let _ = client
                .dynamic_fields(address)
                .pagination(forward_page())
                .await;
        })
        .await;
        assert_forward_page(&vars);
    }
}
