// Copyright (c) 2026 IOTA Stiftung
// SPDX-License-Identifier: Apache-2.0

use std::collections::HashSet;

use iota_grpc_client::read_mask_fields::{DynamicFieldField, DynamicFieldReadMask};
use iota_types::{Address, ObjectId, TypeTag};

use crate::{graphql_client, grpc_client};

#[tokio::test]
async fn dynamic_fields_match_graphql() {
    // The system state object keeps its contents in dynamic fields.
    let parent = ObjectId::SYSTEM_STATE;
    let expected: HashSet<_> = graphql_client()
        .dynamic_fields(Address::from(parent))
        .await
        .unwrap()
        .data()
        .iter()
        .map(|field| {
            (
                field.name.bcs.clone(),
                field.value.as_ref().unwrap().type_tag.clone(),
            )
        })
        .collect();
    assert!(!expected.is_empty());

    let fields = grpc_client()
        .dynamic_fields(parent)
        .read_mask(DynamicFieldReadMask::from([
            DynamicFieldField::PARENT,
            DynamicFieldField::NAME,
            DynamicFieldField::VALUE_TYPE,
        ]))
        .collect(None)
        .await
        .unwrap()
        .into_inner();
    let actual: HashSet<_> = fields
        .iter()
        .map(|field| {
            (
                field.name.as_ref().unwrap().as_bytes().to_vec(),
                field
                    .value_type
                    .as_deref()
                    .unwrap()
                    .parse::<TypeTag>()
                    .unwrap(),
            )
        })
        .collect();
    assert_eq!(actual, expected);

    for field in fields {
        let field_parent = ObjectId::try_from(field.parent.as_ref().unwrap()).unwrap();
        assert_eq!(field_parent, parent);
    }
}
