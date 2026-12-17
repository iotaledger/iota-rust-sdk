// Copyright (c) 2026 IOTA Stiftung
// SPDX-License-Identifier: Apache-2.0

import IotaSDK

@main
struct LoggerExample {
  static func main() async throws {
    setLogger(logger: consoleLogger(), maxLevel: .debug)

    let client = try GraphQlClient.newTestnet()

    let chainId = try await client.chainId()
    print("Chain ID:", chainId)
  }
}
