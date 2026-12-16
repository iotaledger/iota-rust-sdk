# Copyright (c) 2026 IOTA Stiftung
# SPDX-License-Identifier: Apache-2.0

from lib.iota_sdk import *

import asyncio


def format_fields(fields):
    return " ".join(f"{key}={value}" for key, value in sorted(fields.items()))


class PrintLogger(Logger):

    def log(self, event):
        spans = " ".join(f"{span.name}{{{format_fields(span.fields)}}}"
                         for span in event.spans)
        print(f"{event.level.name} {event.target}: {event.message}",
              format_fields(event.fields), spans)


async def main():
    set_logger(PrintLogger(), LogLevel.DEBUG)

    client = GraphQlClient.new_testnet()
    chain_id = await client.chain_id()
    print("Chain ID:", chain_id)


if __name__ == "__main__":
    asyncio.run(main())
