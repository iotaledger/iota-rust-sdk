// Copyright (c) 2026 IOTA Stiftung
// SPDX-License-Identifier: Apache-2.0

import iota_sdk.*
import kotlinx.coroutines.runBlocking

fun main() = runBlocking {
    try {
        setLogger(consoleLogger(), LogLevel.DEBUG)

        val client = GraphQlClient.newTestnet()
        val chainId = client.chainId()
        println("Chain ID: $chainId")
    } catch (e: Exception) {
        e.printStackTrace()
        kotlin.system.exitProcess(1)
    }
}
