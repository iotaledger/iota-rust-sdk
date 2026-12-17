# Copyright (c) 2026 IOTA Stiftung
# SPDX-License-Identifier: Apache-2.0

from lib.iota_sdk import *

import asyncio


async def main():
    set_logger(console_logger(), LogLevel.DEBUG)

    client = GraphQlClient.new_testnet()
    chain_id = await client.chain_id()
    print("Chain ID:", chain_id)


if __name__ == "__main__":
    asyncio.run(main())
