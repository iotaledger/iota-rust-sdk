// Copyright (c) 2026 IOTA Stiftung
// SPDX-License-Identifier: Apache-2.0

import {
  consoleLogger,
  GraphQlClient,
  initAsync,
  LogLevel,
  setLogger,
} from "@iota/sdk-wasm";

await initAsync();

setLogger(consoleLogger(), LogLevel.Debug);

const client = GraphQlClient.newTestnet();
const chainId = await client.chainId();
console.log("Chain ID:", chainId);
