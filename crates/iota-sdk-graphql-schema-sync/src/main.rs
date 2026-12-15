// Copyright (c) 2026 IOTA Stiftung
// SPDX-License-Identifier: Apache-2.0

use std::{fs, process::ExitCode};

use iota_sdk_graphql_schema_sync::sync;

const USAGE: &str = "usage: iota-sdk-graphql-schema-sync <node schema> <our schema> [--check]";

fn main() -> ExitCode {
    let args = std::env::args().skip(1).collect::<Vec<_>>();
    let (upstream, ours, check) = match args.as_slice() {
        [upstream, ours] => (upstream, ours, false),
        [upstream, ours, flag] if flag == "--check" => (upstream, ours, true),
        _ => {
            eprintln!("{USAGE}");
            return ExitCode::FAILURE;
        }
    };
    let read = |path: &str| {
        fs::read_to_string(path).unwrap_or_else(|error| panic!("cannot read {path}: {error}"))
    };
    let current = read(ours);
    let synced = sync(&read(upstream), &current);
    for change in &synced.changed {
        eprintln!("warning: {change}, which breaks the queries that use it");
    }
    if synced.schema == current {
        return ExitCode::SUCCESS;
    }
    if check {
        eprintln!("{ours} is not in sync with {upstream}: run `make graphql-schema`");
        return ExitCode::FAILURE;
    }
    fs::write(ours, synced.schema).unwrap_or_else(|error| panic!("cannot write {ours}: {error}"));
    ExitCode::SUCCESS
}
