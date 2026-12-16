// Copyright (c) Mysten Labs, Inc.
// Modifications Copyright (c) 2026 IOTA Stiftung
// SPDX-License-Identifier: Apache-2.0

//! IOTA Names API implementation.

use std::str::FromStr;

use cynic::QueryBuilder;
use futures::Stream;
use iota_types::{
    Address,
    iota_names::{NameFormat, NameRegistration, name::Name},
};

use crate::{
    GraphQLClient,
    api::define_query,
    error::{GraphQLError, GraphQLResult},
    pagination::{Page, PaginationFilter, PaginationFilterResponse},
    query_types::{
        IotaNamesAddressDefaultNameQueryFragment, IotaNamesAddressRegistrationsQueryFragment,
        IotaNamesDefaultNameArgs, IotaNamesDefaultNameQueryFragment, IotaNamesRegistrationsArgs,
        IotaNamesRegistrationsQueryFragment, ResolveIotaNamesAddressArgs,
        ResolveIotaNamesAddressQueryFragment,
    },
    streams::stream_paginated_query,
};

define_query! {
    /// Query for [`GraphQLClient::iota_names_registrations`]. Await it to send the request.
    #[derive(Clone)]
    pub struct ListIotaNamesRegistrationsQuery {
        client: GraphQLClient,
        address: Address,
        pagination: PaginationFilter,
    }
    output: GraphQLResult<Page<NameRegistration>>;
}

impl ListIotaNamesRegistrationsQuery {
    /// Set the page to fetch.
    pub fn pagination(mut self, pagination: PaginationFilter) -> Self {
        self.pagination = pagination;
        self
    }

    /// Stream every item, page by page, starting at the pagination's cursor and in its direction,
    /// with its limit as the page size.
    pub fn stream(self) -> impl Stream<Item = GraphQLResult<NameRegistration>> + Unpin {
        let pagination = self.pagination.clone();
        stream_paginated_query(move |page| self.clone().pagination(page).send(), pagination)
    }

    fn operation(
        address: Address,
        pagination: PaginationFilterResponse,
    ) -> cynic::Operation<IotaNamesAddressRegistrationsQueryFragment, IotaNamesRegistrationsArgs>
    {
        IotaNamesAddressRegistrationsQueryFragment::build(IotaNamesRegistrationsArgs {
            address,
            after: pagination.after,
            before: pagination.before,
            first: pagination.first,
            last: pagination.last,
        })
    }

    async fn send(self) -> GraphQLResult<Page<NameRegistration>> {
        let Self {
            client,
            pagination,
            address,
        } = self;
        let pagination = client.pagination_filter(pagination).await;
        let response = client
            .run_query(&Self::operation(address, pagination))
            .await?;

        let IotaNamesAddressRegistrationsQueryFragment {
            address:
                Some(IotaNamesRegistrationsQueryFragment {
                    iota_names_registrations,
                }),
        } = response
        else {
            return Ok(Page::new_empty());
        };

        Ok(Page::new(
            iota_names_registrations.page_info,
            iota_names_registrations
                .nodes
                .into_iter()
                .map(TryInto::try_into)
                .collect::<GraphQLResult<Vec<_>>>()?,
        ))
    }
}

define_query! {
    /// Query for [`GraphQLClient::iota_names_default_name`]. Await it to send the request.
    pub struct GetIotaNamesDefaultNameQuery {
        client: GraphQLClient,
        address: Address,
        format: Option<NameFormat>,
    }
    output: GraphQLResult<Option<Name>>;
}

impl GetIotaNamesDefaultNameQuery {
    /// Set the format of the returned name.
    pub fn format(mut self, format: NameFormat) -> Self {
        self.format = Some(format);
        self
    }

    async fn send(self) -> GraphQLResult<Option<Name>> {
        let operation = IotaNamesAddressDefaultNameQueryFragment::build(IotaNamesDefaultNameArgs {
            address: self.address,
            format: self.format.map(Into::into),
        });
        let response = self.client.run_query(&operation).await?;

        let IotaNamesAddressDefaultNameQueryFragment {
            address:
                Some(IotaNamesDefaultNameQueryFragment {
                    iota_names_default_name: Some(name),
                }),
        } = response
        else {
            return Ok(None);
        };

        Ok(Some(Name::from_str(&name).map_err(|source| {
            GraphQLError::InvalidName { name, source }
        })?))
    }
}

define_query! {
    /// Query for [`GraphQLClient::iota_names_lookup`]. Await it to send the request.
    pub struct GetIotaNamesLookupQuery {
        client: GraphQLClient,
        name: Name,
    }
    output: GraphQLResult<Option<Address>>;
}

impl GetIotaNamesLookupQuery {
    async fn send(self) -> GraphQLResult<Option<Address>> {
        let operation = ResolveIotaNamesAddressQueryFragment::build(ResolveIotaNamesAddressArgs {
            name: self.name.to_string(),
        });
        let response = self.client.run_query(&operation).await?;

        let ResolveIotaNamesAddressQueryFragment {
            resolve_iota_names_address: Some(address),
        } = response
        else {
            return Ok(None);
        };

        Ok(Some(address.address))
    }
}

impl GraphQLClient {
    /// Return the resolved address for the given name.
    pub fn iota_names_lookup(&self, name: Name) -> GetIotaNamesLookupQuery {
        GetIotaNamesLookupQuery {
            client: self.clone(),
            name,
        }
    }

    /// Find all registration NFTs for the given address.
    pub fn iota_names_registrations(&self, address: Address) -> ListIotaNamesRegistrationsQuery {
        ListIotaNamesRegistrationsQuery {
            client: self.clone(),
            address,
            pagination: PaginationFilter::default(),
        }
    }

    /// Get the default name pointing to this address, if one exists.
    pub fn iota_names_default_name(&self, address: Address) -> GetIotaNamesDefaultNameQuery {
        GetIotaNamesDefaultNameQuery {
            client: self.clone(),
            address,
            format: None,
        }
    }
}

#[cfg(all(test, not(target_arch = "wasm32")))]
mod tests {
    use std::str::FromStr;

    use iota_types::{
        Address, MoveObjectType, MoveStruct, Object, ObjectData, ObjectId, Owner,
        TransactionDigest, Version,
        iota_names::{IotaNamesNft, Name, NameFormat, NameRegistration},
    };
    use serde_json::json;

    use crate::{
        GraphQLError,
        test_utils::{
            assert_backward_page, assert_connection_page_info, assert_forward_page, backward_page,
            base64_bcs, connection, forward_page, scripted, sent_variables, service_config_body,
        },
    };

    fn registration(name: &str) -> NameRegistration {
        NameRegistration::new(
            ObjectId::ZERO,
            Name::from_str(name).unwrap(),
            name.to_owned(),
            1234,
        )
    }

    fn registration_bcs(registration: &NameRegistration) -> String {
        base64_bcs(&Object::new(
            ObjectData::Struct(
                MoveStruct::new(
                    MoveObjectType::new(NameRegistration::type_(Address::STD)),
                    Version::from_u64(1),
                    bcs::to_bytes(registration).unwrap(),
                )
                .unwrap(),
            ),
            Owner::Address(Address::STD),
            TransactionDigest::ZERO,
            0,
        ))
    }

    #[tokio::test]
    async fn iota_names_registrations_decodes_the_page() {
        let registrations = [registration("first.iota"), registration("second.iota")];
        let body = json!({ "data": { "address": { "iotaNamesRegistrations": connection(vec![
            json!({ "bcs": registration_bcs(&registrations[0]) }),
            json!({ "bcs": registration_bcs(&registrations[1]) }),
        ]) } } });
        let (_, page) = scripted(vec![service_config_body(50), body], |client| async move {
            client.iota_names_registrations(Address::STD).await
        })
        .await;
        let page = page.unwrap();
        assert_eq!(page.data(), registrations);
        assert_connection_page_info(page.page_info());
    }

    #[tokio::test]
    async fn iota_names_registrations_rejects_a_registration_without_bcs() {
        let body = json!({ "data": { "address": { "iotaNamesRegistrations": connection(vec![
            json!({ "bcs": registration_bcs(&registration("first.iota")) }),
            json!({ "bcs": null }),
        ]) } } });
        let (_, page) = scripted(vec![service_config_body(50), body], |client| async move {
            client.iota_names_registrations(Address::STD).await
        })
        .await;
        assert!(matches!(
            page,
            Err(GraphQLError::EmptyResponseField("name registration bcs"))
        ));
    }

    #[tokio::test]
    async fn iota_names_registrations_of_an_unknown_address_is_an_empty_page() {
        let (_, page) = scripted(
            vec![
                service_config_body(50),
                json!({ "data": { "address": null } }),
            ],
            |client| async move { client.iota_names_registrations(Address::STD).await },
        )
        .await;
        assert!(page.unwrap().is_empty());
    }

    #[tokio::test]
    async fn iota_names_lookup_sends_the_name() {
        let vars = sent_variables(
            "ResolveIotaNamesAddressQueryFragment",
            |client| async move {
                let _ = client
                    .iota_names_lookup("example.iota".parse().unwrap())
                    .await;
            },
        )
        .await;
        assert_eq!(vars["name"], "example.iota");
    }

    #[tokio::test]
    async fn iota_names_default_name_sends_the_address_and_format() {
        let vars = sent_variables(
            "IotaNamesAddressDefaultNameQueryFragment",
            |client| async move {
                let _ = client
                    .iota_names_default_name(Address::FRAMEWORK)
                    .format(NameFormat::Dot)
                    .await;
            },
        )
        .await;
        assert_eq!(vars["address"], Address::FRAMEWORK.to_string());
        assert_eq!(vars["format"], "DOT");

        let vars = sent_variables(
            "IotaNamesAddressDefaultNameQueryFragment",
            |client| async move {
                let _ = client.iota_names_default_name(Address::FRAMEWORK).await;
            },
        )
        .await;
        assert!(vars["format"].is_null());
    }

    #[tokio::test]
    async fn iota_names_registrations_sends_the_address_and_pagination() {
        let vars = sent_variables(
            "IotaNamesAddressRegistrationsQueryFragment",
            |client| async move {
                let _ = client
                    .iota_names_registrations(Address::FRAMEWORK)
                    .pagination(backward_page())
                    .await;
            },
        )
        .await;
        assert_eq!(vars["address"], Address::FRAMEWORK.to_string());
        assert_backward_page(&vars);

        let vars = sent_variables(
            "IotaNamesAddressRegistrationsQueryFragment",
            |client| async move {
                let _ = client
                    .iota_names_registrations(Address::FRAMEWORK)
                    .pagination(forward_page())
                    .await;
            },
        )
        .await;
        assert_forward_page(&vars);
    }
}
