/// Objects the SDK integration tests need and the framework does not hand out by itself.
module test_example::assets {
    use iota::balance::{Self, Supply};
    use iota::coin::{Self, Coin};
    use iota::transfer::Receiving;

    /// An object that coins can be sent to.
    public struct Vault has key, store {
        id: UID,
    }

    /// The type of a coin other than IOTA.
    public struct Token has drop {}

    /// Holds the supply of the tokens minted by one call.
    public struct Minted has key {
        id: UID,
        supply: Supply<Token>,
    }

    public fun new_vault(ctx: &mut TxContext): Vault {
        Vault { id: object::new(ctx) }
    }

    /// Takes a coin that was sent to the vault out of it.
    public fun withdraw<T>(vault: &mut Vault, coin: Receiving<Coin<T>>): Coin<T> {
        transfer::public_receive(&mut vault.id, coin)
    }

    /// Mints `value` tokens.
    public fun mint(value: u64, ctx: &mut TxContext): Coin<Token> {
        let mut supply = balance::create_supply(Token {});
        let coin = coin::from_balance(supply.increase_supply(value), ctx);
        transfer::freeze_object(Minted { id: object::new(ctx), supply });
        coin
    }
}
