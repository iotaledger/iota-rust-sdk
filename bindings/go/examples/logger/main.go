// Copyright (c) 2026 IOTA Stiftung
// SPDX-License-Identifier: Apache-2.0

package main

import (
	"fmt"
	"log"
	"sort"
	"strings"

	"github.com/iotaledger/iota-rust-sdk/bindings/go/iota_sdk"
)

var levelNames = map[iota_sdk.LogLevel]string{
	iota_sdk.LogLevelError: "ERROR",
	iota_sdk.LogLevelWarn:  "WARN",
	iota_sdk.LogLevelInfo:  "INFO",
	iota_sdk.LogLevelDebug: "DEBUG",
	iota_sdk.LogLevelTrace: "TRACE",
}

func formatFields(fields map[string]string) string {
	keys := make([]string, 0, len(fields))
	for key := range fields {
		keys = append(keys, key)
	}
	sort.Strings(keys)
	pairs := make([]string, len(keys))
	for i, key := range keys {
		pairs[i] = key + "=" + fields[key]
	}
	return strings.Join(pairs, " ")
}

type PrintLogger struct{}

func (PrintLogger) Log(event iota_sdk.LogEvent) error {
	spans := make([]string, len(event.Spans))
	for i, span := range event.Spans {
		spans[i] = span.Name + "{" + formatFields(span.Fields) + "}"
	}
	fmt.Printf("%s %s: %s %s %s\n", levelNames[event.Level], event.Target, event.Message,
		formatFields(event.Fields), strings.Join(spans, " "))
	return nil
}

func main() {
	var logger iota_sdk.Logger = PrintLogger{}
	iota_sdk.SetLogger(&logger, iota_sdk.LogLevelDebug)

	client, err := iota_sdk.GraphQlClientNewTestnet()
	if err != nil {
		log.Fatalf("Failed to create GraphQL client: %v", err)
	}

	chainID, err := client.ChainId()
	if err != nil {
		log.Fatalf("Failed to get chain ID: %v", err)
	}
	fmt.Println("Chain ID:", chainID)
}
