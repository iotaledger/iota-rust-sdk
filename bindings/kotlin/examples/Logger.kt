// Copyright (c) 2026 IOTA Stiftung
// SPDX-License-Identifier: Apache-2.0

import iota_sdk.*
import kotlinx.coroutines.runBlocking

private fun formatFields(fields: Map<String, String>): String =
    fields.toSortedMap().entries.joinToString(" ") { "${it.key}=${it.value}" }

private class PrintLogger : Logger {
    override fun log(event: LogEvent) {
        val spans = event.spans.joinToString(" ") { "${it.name}{${formatFields(it.fields)}}" }
        println(
            "${event.level.name} ${event.target}: ${event.message} ${formatFields(event.fields)} $spans"
        )
    }
}

fun main() = runBlocking {
    try {
        setLogger(PrintLogger(), LogLevel.DEBUG)

        val client = GraphQlClient.newTestnet()
        val chainId = client.chainId()
        println("Chain ID: $chainId")
    } catch (e: Exception) {
        e.printStackTrace()
        kotlin.system.exitProcess(1)
    }
}
