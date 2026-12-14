// Copyright (c) 2026 IOTA Stiftung
// SPDX-License-Identifier: Apache-2.0

use iota_grpc_client::read_mask_fields::ViewFunctionCallField;
use iota_grpc_types::v1::{
    move_package_service::PackageVersion, transaction_execution_service::ViewFunctionCallItem,
};
use iota_types::{Address, ObjectId};
use serde_json::json;

use crate::{Account, PublishedPackage, graphql_client, grpc_client, is_localnet};

/// `(original id, storage id, version)` of a package version.
fn version_parts(version: &PackageVersion) -> (ObjectId, ObjectId, u64) {
    (
        ObjectId::try_from(version.original_id.as_ref().unwrap()).unwrap(),
        ObjectId::try_from(version.storage_id.as_ref().unwrap()).unwrap(),
        version.version.unwrap(),
    )
}

#[tokio::test]
async fn package_versions_follow_an_upgrade() {
    // The faucet is only reachable on localnet.
    if !is_localnet() {
        return;
    }
    let account = Account::funded().await;
    let package = PublishedPackage::publish(&account).await;
    let upgraded = package.upgrade(&account).await;

    let expected: Vec<_> = graphql_client()
        .package_versions(Address::from(package.id))
        .await
        .unwrap()
        .data()
        .iter()
        .map(|p| (package.id, p.id, p.version.as_u64()))
        .collect();
    assert_eq!(
        expected,
        [(package.id, package.id, 1), (package.id, upgraded, 2)]
    );

    let client = grpc_client();
    for id in [package.id, upgraded] {
        let versions: Vec<_> = client
            .package_versions(id)
            .collect(None)
            .await
            .unwrap()
            .into_inner()
            .iter()
            .map(version_parts)
            .collect();
        assert_eq!(versions, expected, "versions listed from {id}");
    }

    let first_page = client
        .package_versions(package.id)
        .page_size(1)
        .await
        .unwrap()
        .into_inner();
    assert_eq!(
        first_page
            .items
            .iter()
            .map(version_parts)
            .collect::<Vec<_>>(),
        expected[..1]
    );
    let token = first_page.next_page_token.expect("no second page");
    let second_page = client
        .package_versions(package.id)
        .page_size(1)
        .page_token(token)
        .await
        .unwrap()
        .into_inner();
    assert_eq!(
        second_page
            .items
            .iter()
            .map(version_parts)
            .collect::<Vec<_>>(),
        expected[1..]
    );
}

#[tokio::test]
async fn view_function_call_runs_a_published_view_function() {
    // The faucet is only reachable on localnet.
    if !is_localnet() {
        return;
    }
    let account = Account::funded().await;
    let package = PublishedPackage::publish(&account).await;
    let double = format!("{}::test_example::double", package.id);

    let outputs = grpc_client()
        .view_function_call(&double)
        .call_args([json!(21)])
        .read_mask([
            ViewFunctionCallField::EXECUTION_RESULT_RETURN_VALUES_BCS,
            ViewFunctionCallField::EXECUTION_RESULT_RETURN_VALUES_JSON,
        ])
        .await
        .unwrap()
        .into_inner();
    let values = outputs.return_values().expect("the call aborted");
    assert_eq!(values.outputs.len(), 1);
    assert_eq!(
        values.outputs[0].bcs.as_ref().unwrap().as_bytes(),
        42u64.to_le_bytes()
    );

    // GraphQL runs the same call to the same result.
    let expected = graphql_client()
        .move_view_call_json(package.id, "test_example", "double")
        .arguments(vec![json!("21")])
        .await
        .unwrap();
    assert_eq!(expected.error, None);
    assert_eq!(
        values.outputs[0]
            .json
            .as_ref()
            .map(iota_grpc_types::proto::prost_to_json),
        expected.results.unwrap().first().cloned()
    );

    // Doubling `u64::MAX` overflows, so the call runs and aborts.
    let outputs = grpc_client()
        .view_function_call(&double)
        .call_args([json!(u64::MAX)])
        .await
        .unwrap()
        .into_inner();
    assert!(outputs.return_values().is_none());
    assert!(outputs.execution_error().is_some());
}

#[tokio::test]
async fn view_function_calls_report_a_rejected_call_in_its_slot() {
    // The faucet is only reachable on localnet.
    if !is_localnet() {
        return;
    }
    let account = Account::funded().await;
    let package = PublishedPackage::publish(&account).await;

    let call = |function: &str| {
        ViewFunctionCallItem::default()
            .with_fq_function_name(format!("{}::test_example::{function}", package.id))
    };
    let results = grpc_client()
        .view_function_calls(vec![
            call("double").with_inputs(vec![
                iota_grpc_types::v1::command::InputArgument::default().with_json(
                    iota_grpc_types::proto::json_to_prost_stringify_numbers(&json!(5)),
                ),
            ]),
            // `new` is not a view function.
            call("new"),
        ])
        .await
        .unwrap()
        .into_inner();
    assert_eq!(results.len(), 2);

    let values = results[0].as_ref().unwrap().return_values().unwrap();
    assert_eq!(
        values.outputs[0].bcs.as_ref().unwrap().as_bytes(),
        10u64.to_le_bytes()
    );
    assert!(results[1].is_err(), "a non-view function was run");
}
