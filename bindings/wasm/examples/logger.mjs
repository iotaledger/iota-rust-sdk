// Copyright (c) 2026 IOTA Stiftung
// SPDX-License-Identifier: Apache-2.0

import { GraphQlClient, initAsync, LogLevel, setLogger } from "@iota/sdk-wasm";

await initAsync();

function formatFields(fields) {
  return [...fields]
    .sort(([a], [b]) => (a < b ? -1 : a > b ? 1 : 0))
    .map(([key, value]) => `${key}=${value}`)
    .join(" ");
}

class PrintLogger {
  log(event) {
    const spans = event.spans
      .map((span) => `${span.name}{${formatFields(span.fields)}}`)
      .join(" ");
    console.log(
      `${LogLevel[event.level].toUpperCase()} ${event.target}: ${event.message}`,
      formatFields(event.fields),
      spans,
    );
  }
}

setLogger(new PrintLogger(), LogLevel.Debug);

const client = GraphQlClient.newTestnet();
const chainId = await client.chainId();
console.log("Chain ID:", chainId);
