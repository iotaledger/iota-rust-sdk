// Copyright (c) 2026 IOTA Stiftung
// SPDX-License-Identifier: Apache-2.0

import IotaSDK

func formatFields(_ fields: [String: String]) -> String {
  fields.sorted { $0.key < $1.key }.map { "\($0.key)=\($0.value)" }.joined(separator: " ")
}

final class PrintLogger: IotaSDK.Logger {
  func log(event: LogEvent) throws {
    let spans = event.spans.map { "\($0.name){\(formatFields($0.fields))}" }.joined(separator: " ")
    print(
      "\(String(describing: event.level).uppercased()) \(event.target): \(event.message)",
      formatFields(event.fields), spans)
  }
}

@main
struct LoggerExample {
  static func main() async throws {
    setLogger(logger: PrintLogger(), maxLevel: .debug)

    let client = try GraphQlClient.newTestnet()

    let chainId = try await client.chainId()
    print("Chain ID:", chainId)
  }
}
