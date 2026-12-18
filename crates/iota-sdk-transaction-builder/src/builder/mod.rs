// Copyright (c) 2025 IOTA Stiftung
// SPDX-License-Identifier: Apache-2.0

//! Builder for Programmable Transactions.

use std::{
    collections::{BTreeMap, BTreeSet, HashMap, HashSet},
    marker::PhantomData,
};

use iota_types::{
    Address, Coin, GasPayment, Identifier, MovePackageData, Object, ObjectId, ObjectReference,
    Owner, ProgrammableTransaction, SharedObjectReference, StructTag, Transaction,
    TransactionDigest, TransactionEffects, TransactionExpiration, TransactionKind, TransactionV1,
    TypeTag,
};
use serde::Serialize;
use tracing::Instrument;

use crate::{
    PTBArgument, ProtocolConfig, SharedMut, TransactionBuilderClient,
    TransactionBuilderLedgerClient, TransactionBuilderSimulationClient, WaitForTransaction,
    builder::{
        assigned_results::{AssignedResult, AssignedResults},
        client::check_object_identity,
        gas_sponsor::{GasSponsor, SponsoredGas},
        ptb_arguments::PTBArgumentList,
        signer::TransactionSigner,
        span::in_span,
    },
    error::{LookupError, TransactionBuilderError},
    types::{MoveType, MoveTypes},
    unresolved::{
        Argument, Command, DivideCoin, Input, InputId, InputKind, MakeMoveVector, MergeCoins,
        MoveCall, Publish, SplitCoins, TransferObjects, Upgrade,
    },
};

pub(crate) mod assigned_results;
pub(crate) mod client;
pub(crate) mod gas_sponsor;
#[cfg(feature = "gas-station")]
pub(crate) mod gas_station;
pub(crate) mod move_authenticator;
/// Argument types for PTBs
pub(crate) mod ptb_arguments;
pub(crate) mod signer;
pub(crate) mod span;
#[cfg(feature = "gas-station")]
pub(crate) mod tls;

/// A DEBUG span around a whole builder call, carrying what it builds from `$data`, the builder's
/// [`TransactionBuildData`]. It logs nothing when it ends; the steps under it do.
macro_rules! call_span {
    ($name:literal, $data:expr) => {
        tracing::debug_span!(
            $name,
            sender = %$data.sender,
            sponsor = $data.sponsor.map(tracing::field::display),
            inputs = $data.inputs.values().filter(|input| !input.is_gas).count(),
            commands = $data.commands.len(),
        )
    };
}

/// A DEBUG span named `$name` for the built V1 transaction `$txn`, carrying its gas budget and gas
/// price, and the fields that follow.
macro_rules! transaction_span {
    ($name:literal, $txn:expr, $($fields:tt)*) => {{
        let Transaction::V1(txn) = $txn else {
            unimplemented!("a new Transaction enum variant was added and needs to be handled")
        };
        tracing::debug_span!(
            $name,
            gas_budget = txn.gas_payment.budget,
            gas_price = txn.gas_payment.price,
            $($fields)*
        )
    }};
}

const REQUEST_ADD_STAKE_FN: &str = "request_add_stake";
const REQUEST_WITHDRAW_STAKE_FN: &str = "request_withdraw_stake";

/// Protocol-config key for the (exclusive) cap on `gas_payment.objects.len()`.
const MAX_GAS_PAYMENT_OBJECTS_KEY: &str = "max_gas_payment_objects";

/// Protocol-config key for the fixed base transaction cost.
const BASE_TX_COST_FIXED_KEY: &str = "base_tx_cost_fixed";

/// Protocol-config key for the highest gas price a transaction may set.
const MAX_GAS_PRICE_KEY: &str = "max_gas_price";

/// Protocol-config key for the highest gas budget a transaction may set.
const MAX_TX_GAS_KEY: &str = "max_tx_gas";

/// A transaction builder which can be used to construct [`Transaction`]s.
#[derive(Clone, Debug)]
#[repr(C)]
pub struct TransactionBuilder<C = (), L = ()> {
    data: TransactionBuildData,
    client: C,
    protocol_config: Option<ProtocolConfig>,
    last_command: PhantomData<L>,
}

/// Transaction data used to build a [`Transaction`].
#[derive(Clone, Debug)]
#[repr(C)]
pub struct TransactionBuildData {
    /// The inputs to the transaction.
    inputs: BTreeMap<InputId, Input>,
    /// The list of commands in the transaction. A command is a single operation in a programmable
    /// transaction.
    commands: Vec<Command>,
    /// The gas budget for the transaction.
    gas_budget: Option<u64>,
    /// The gas price for the transaction.
    gas_price: Option<u64>,
    /// The sender of the transaction.
    sender: Address,
    /// The sponsor of the transaction. If None, the sender is also the sponsor.
    sponsor: Option<Address>,
    /// The expiration of the transaction. The default value of this type is no expiration.
    expiration: TransactionExpiration,
    /// The map of user-defined names that map to a particular command's result.
    assigned_results: HashMap<String, Argument>,
    /// The index of the command the builder's type state refers to. Set when a command is entered,
    /// and left alone by any command added afterwards, so that the state's methods keep addressing
    /// their own command.
    state_command: Option<u16>,
    /// Objects fetched while resolving, for signers that use them.
    objects: HashMap<ObjectId, Object>,
}

impl TransactionBuildData {
    fn sender(&mut self, sender: Address) -> &mut Self {
        self.sender = sender;
        self
    }

    fn set_input(&mut self, kind: InputKind, is_gas: bool) -> Argument {
        if let Some((i, input)) = self.inputs.iter_mut().find(|(_, input)| {
            match (kind.object_id(), input.kind.object_id()) {
                (Some(id1), Some(id2)) => id1 == id2,
                (None, None) => kind == input.kind,
                _ => false,
            }
        }) {
            if is_gas {
                input.is_gas = true;
            }
            // If the new input is already resolved, replace the old one in case it was unresolved
            if let new_kind @ InputKind::Input(_) = kind {
                input.kind = new_kind;
            }
            return Argument::Input(*i as _);
        }
        let idx = self
            .inputs
            .last_entry()
            .map(|e| *e.key() + 1)
            .unwrap_or_default();
        self.inputs.insert(idx, Input { kind, is_gas });
        Argument::Input(idx as _)
    }

    /// Get the current set gas coins.
    pub fn get_gas(&self) -> Vec<ObjectId> {
        self.inputs
            .values()
            .filter_map(|i| {
                if i.is_gas {
                    i.object_id().copied()
                } else {
                    None
                }
            })
            .collect()
    }

    /// Settle the command arguments that name a gas coin, before the gas coins are taken out of the
    /// inputs and paid as gas.
    fn resolve_gas_arguments(&mut self) -> Result<(), TransactionBuilderError> {
        // Keyed by input id so the coin named in an error is stable.
        let gas_coins: BTreeMap<InputId, ObjectId> = self
            .inputs
            .iter()
            .filter(|(_, input)| input.is_gas)
            .filter_map(|(id, input)| input.object_id().map(|coin| (*id, *coin)))
            .collect();
        if gas_coins.is_empty() {
            return Ok(());
        }

        // The one `TransferObjects` allowed to take the gas coin, and the gas inputs it names.
        let mut transfer: Option<(usize, BTreeSet<InputId>)> = None;
        for (index, command) in self.commands.iter().enumerate() {
            let Command::TransferObjects(TransferObjects { objects, .. }) = command else {
                for argument in command.arguments_that_cannot_be_gas() {
                    if let Argument::Input(id) = argument
                        && let Some(coin) = gas_coins.get(id)
                    {
                        return Err(TransactionBuilderError::GasCoinAsArgument {
                            object_id: *coin,
                        });
                    }
                }
                continue;
            };

            let mut takes_gas = false;
            let mut transferred = BTreeSet::new();
            for argument in objects {
                match argument {
                    Argument::Gas => takes_gas = true,
                    Argument::Input(id) if gas_coins.contains_key(id) => {
                        takes_gas = true;
                        transferred.insert(*id);
                    }
                    _ => {}
                }
            }
            if !takes_gas {
                continue;
            }
            if transfer.is_some() {
                return Err(TransactionBuilderError::GasCoinTransferredMoreThanOnce);
            }
            // An explicit `Argument::Gas` already asks for the whole gas payment; only a transfer
            // naming individual coins has to name all of them.
            if let Some(first) = transferred.first()
                && let Some((_, missing)) =
                    gas_coins.iter().find(|(id, _)| !transferred.contains(id))
            {
                return Err(TransactionBuilderError::IncompleteGasTransfer {
                    transferred: gas_coins[first],
                    missing: *missing,
                });
            }
            transfer = Some((index, transferred));
        }

        // Every gas coin goes to the same recipient, so the smashed coin holds exactly what was
        // asked for: collapse the coins into the single `Argument::Gas` that stands for it.
        if let Some((index, transferred)) = transfer
            && !transferred.is_empty()
            && let Command::TransferObjects(TransferObjects { objects, .. }) =
                &mut self.commands[index]
        {
            let mut kept_gas = false;
            objects.retain_mut(|argument| {
                match argument {
                    Argument::Gas => {}
                    Argument::Input(id) if transferred.contains(id) => *argument = Argument::Gas,
                    _ => return true,
                }
                !std::mem::replace(&mut kept_gas, true)
            });
        }

        Ok(())
    }

    /// Check that there is at most one transaction dependency input and that no command uses it.
    #[cfg(feature = "unstable")]
    fn check_transaction_dependency(&self) -> Result<(), TransactionBuilderError> {
        let mut dependencies = self
            .inputs
            .iter()
            .filter(|(_, input)| input.is_transaction_dependency())
            .map(|(id, _)| *id);
        let Some(dependency) = dependencies.next() else {
            return Ok(());
        };
        if dependencies.next().is_some() {
            return Err(TransactionBuilderError::MultipleTransactionDependencies);
        }
        for (command, mut arguments) in self.commands.iter().map(Command::arguments).enumerate() {
            if let Some(argument_index) = arguments
                .position(|argument| matches!(argument, Argument::Input(id) if *id == dependency))
            {
                return Err(TransactionBuilderError::TransactionDependencyInputUsed {
                    command,
                    argument_index,
                });
            }
        }
        Ok(())
    }

    /// Check that a transaction with a transaction dependency input has an epoch expiration.
    #[cfg(feature = "unstable")]
    fn check_transaction_dependency_expiration(&self) -> Result<(), TransactionBuilderError> {
        if !matches!(self.expiration, TransactionExpiration::Epoch(_))
            && self.inputs.values().any(Input::is_transaction_dependency)
        {
            return Err(TransactionBuilderError::TransactionDependencyRequiresExpiration);
        }
        Ok(())
    }

    /// Set the gas budget. Optional.
    pub fn gas_budget(&mut self, gas_budget: u64) -> &mut Self {
        self.gas_budget = Some(gas_budget);
        self
    }

    /// Set the gas price. Optional.
    pub fn gas_price(&mut self, gas_price: u64) -> &mut Self {
        self.gas_price = Some(gas_price);
        self
    }

    /// Set the sponsor. Optional.
    pub fn sponsor(&mut self, sponsor: Address) -> &mut Self {
        self.sponsor = Some(sponsor);
        self
    }

    /// Set the expiration. Optional.
    pub fn expiration(&mut self, expiration: u64) -> &mut Self {
        self.expiration = TransactionExpiration::Epoch(expiration);
        self
    }

    /// Make the transaction depend on the transaction `digest`: it executes only after `digest`
    /// executed successfully in the current epoch.
    ///
    /// The transaction must also have an epoch expiration, set with
    /// [`expiration`](Self::expiration). Calling this again replaces the digest.
    #[cfg(feature = "unstable")]
    pub fn transaction_dependency(&mut self, digest: TransactionDigest) -> &mut Self {
        let dependency = InputKind::Input(iota_types::Input::TransactionDependency(digest));
        if let Some(input) = self
            .inputs
            .values_mut()
            .find(|input| input.is_transaction_dependency())
        {
            input.kind = dependency;
        } else {
            self.set_input(dependency, false);
        }
        self
    }

    /// Make a value available to the transaction as an input.
    pub fn input(&mut self, input: iota_types::Input) -> Argument {
        self.set_input(InputKind::Input(input), false)
    }

    /// Add a pure input using the BCS serialized bytes
    pub fn pure_bytes(&mut self, bytes: Vec<u8>) -> Argument {
        self.set_input(InputKind::Input(iota_types::Input::Pure(bytes)), false)
    }

    /// Add a pure input
    pub fn pure<T: Serialize>(&mut self, value: T) -> Argument {
        // This serialization should never fail, so we will forego error propagation here for
        // convenience
        self.pure_bytes(bcs::to_bytes(&value).expect("bcs serialization failed"))
    }

    /// Add a new command to the PTB
    pub fn command(&mut self, command: Command) -> Argument {
        let i = self.commands.len();
        self.commands.push(command);
        Argument::Result(i as u16)
    }

    /// Add a new command and make it the one the builder state refers to.
    fn enter_command(&mut self, command: Command) -> Argument {
        self.state_command = Some(self.commands.len() as u16);
        self.command(command)
    }

    /// The index of the command the builder state refers to.
    fn state_command(&self) -> u16 {
        self.state_command
            .expect("a command state is only reachable once a command was added")
    }

    /// Manually set a command with an optional name
    pub fn assigned_command(&mut self, cmd: Command, name: impl AssignedResults) {
        self.enter_command(cmd);
        name.push_assigned_results(self);
    }

    /// Get the value for the given string in the assigned results map
    pub fn get_assigned_result(&self, name: &str) -> Option<Argument> {
        self.assigned_results.get(name).copied()
    }
}

impl TransactionBuilder {
    /// Instantiate a new PTB.
    pub fn new(sender: Address) -> Self {
        TransactionBuilder {
            data: TransactionBuildData {
                inputs: Default::default(),
                commands: Default::default(),
                gas_budget: Default::default(),
                gas_price: Default::default(),
                sender,
                sponsor: Default::default(),
                expiration: Default::default(),
                assigned_results: Default::default(),
                state_command: Default::default(),
                objects: Default::default(),
            },
            client: (),
            protocol_config: None,
            last_command: PhantomData,
        }
    }

    /// Set the client to enable automatic object resolution.
    ///
    /// Without a set gas price or budget, the client's values are used, checked only against the
    /// protocol limits the client reports. With an untrusted client, set
    /// [`gas_price`](TransactionBuilder::gas_price) yourself, or build with `finish` and check the
    /// gas price and budget before signing.
    pub fn with_client<C>(self, client: C) -> TransactionBuilder<C> {
        TransactionBuilder {
            data: self.data,
            client,
            protocol_config: self.protocol_config,
            last_command: self.last_command,
        }
    }

    /// Create a [`TransactionBuilder`] from a [`ProgrammableTransaction`], returning an error if a
    /// command refers to an input the transaction does not have or to the result of a command that
    /// does not come before it.
    ///
    /// The returned builder has the original inputs and commands but no sender, gas payment,
    /// sponsor, or expiration; the sender defaults to [`Address::ZERO`] and must be set with
    /// [`sender`](TransactionBuilder::sender) before [`finish`](TransactionBuilder::finish) is
    /// called.
    pub fn try_from_programmable_transaction(
        ptb: ProgrammableTransaction,
    ) -> Result<Self, TransactionBuilderError> {
        let ProgrammableTransaction {
            inputs: tx_inputs,
            commands: tx_commands,
        } = ptb;

        let commands: Vec<Command> = tx_commands.into_iter().map(Command::from).collect();
        for (index, command) in commands.iter().enumerate() {
            for argument in command.arguments() {
                let refers_to_existing = match *argument {
                    Argument::Gas => true,
                    Argument::Input(position) => position < tx_inputs.len(),
                    Argument::Result(command) | Argument::NestedResult(command, _) => {
                        usize::from(command) < index
                    }
                };
                if !refers_to_existing {
                    return Err(TransactionBuilderError::InvalidArgument {
                        command: index,
                        argument: *argument,
                    });
                }
            }
        }

        // Inputs are inserted with keys 0..n preserving their original index, so that
        // `Argument::Input(i)` referenced from the commands remains valid without remapping.
        let inputs = tx_inputs
            .into_iter()
            .enumerate()
            .map(|(i, input)| {
                (
                    i,
                    Input {
                        kind: InputKind::Input(input),
                        is_gas: false,
                    },
                )
            })
            .collect();

        Ok(TransactionBuilder {
            data: TransactionBuildData {
                inputs,
                commands,
                gas_budget: Default::default(),
                gas_price: Default::default(),
                sender: Address::ZERO,
                sponsor: Default::default(),
                expiration: Default::default(),
                assigned_results: Default::default(),
                state_command: Default::default(),
                objects: Default::default(),
            },
            client: (),
            protocol_config: None,
            last_command: PhantomData,
        })
    }
}

impl From<ProgrammableTransaction> for TransactionBuilder {
    /// Create a [`TransactionBuilder`] from a [`ProgrammableTransaction`].
    ///
    /// The returned builder has the original inputs and commands but no sender, gas payment,
    /// sponsor, or expiration; the sender defaults to [`Address::ZERO`] and must be set with
    /// [`sender`](TransactionBuilder::sender) before [`finish`](TransactionBuilder::finish) is
    /// called.
    ///
    /// # Panics
    ///
    /// Panics if a command refers to an input the transaction does not have or to the result of a
    /// command that does not come before it. Use
    /// [`try_from_programmable_transaction`](TransactionBuilder::try_from_programmable_transaction)
    /// to get an error instead.
    fn from(ptb: ProgrammableTransaction) -> Self {
        Self::try_from_programmable_transaction(ptb)
            .expect("programmable transaction refers to an input or result it does not have")
    }
}

impl TryFrom<Transaction> for TransactionBuilder {
    type Error = TransactionBuilderError;

    /// Reconstruct a [`TransactionBuilder`] from a finalized [`Transaction`].
    ///
    /// Calling [`finish`](TransactionBuilder::finish) on the returned builder produces a
    /// [`Transaction`] equal to the input.
    ///
    /// Only [`TransactionKind::Programmable`]s are supported; any other variant returns an error,
    /// as does a transaction whose commands refer to an input it does not have or to the result of
    /// a command that does not come before them.
    fn try_from(tx: Transaction) -> Result<Self, Self::Error> {
        let Transaction::V1(TransactionV1 {
            kind,
            sender,
            gas_payment,
            expiration,
        }) = tx
        else {
            unimplemented!("a new Transaction enum variant was added and needs to be handled")
        };
        let TransactionKind::Programmable(ptb) = kind else {
            return Err(TransactionBuilderError::UnsupportedTransactionKind);
        };

        let mut builder = TransactionBuilder::try_from_programmable_transaction(ptb)?;

        // Gas inputs follow the programmable inputs with subsequent keys; BTreeMap ordering ensures
        // `finish` re-emits the inputs and gas vectors in the original order.
        let gas_offset = builder.data.inputs.len();
        for (i, obj_ref) in gas_payment.objects.into_iter().enumerate() {
            builder.data.inputs.insert(
                gas_offset + i,
                Input {
                    kind: InputKind::Input(iota_types::Input::ImmutableOrOwned(obj_ref)),
                    is_gas: true,
                },
            );
        }

        builder.data.sender = sender;
        builder.data.sponsor = (gas_payment.owner != sender).then_some(gas_payment.owner);
        builder.data.gas_budget = Some(gas_payment.budget);
        builder.data.gas_price = Some(gas_payment.price);
        builder.data.expiration = expiration;

        Ok(builder)
    }
}

impl<C, L> TransactionBuilder<C, L> {
    /// Set the sender address.
    pub fn sender(&mut self, sender: Address) -> &mut Self {
        self.data.sender(sender);
        self
    }

    /// Apply the given parameter and return the generated argument
    pub fn apply_argument<P: PTBArgument>(&mut self, param: P) -> Argument {
        param.arg(&mut self.data)
    }

    /// Apply the given parameters and return the generated arguments
    pub fn apply_arguments<P: PTBArgumentList>(&mut self, param: P) -> Vec<Argument> {
        param.args(&mut self.data)
    }

    fn set_input(&mut self, kind: InputKind, is_gas: bool) -> Argument {
        self.data.set_input(kind, is_gas)
    }

    fn reset(&mut self) -> &mut TransactionBuilder<C> {
        // Safe to transmute because the generic type is contained in PhantomData and the struct is
        // repr(C)
        unsafe { core::mem::transmute(self) }
    }

    fn state_change<U>(&mut self) -> &mut TransactionBuilder<C, U> {
        // Safe to transmute because the generic type is contained in PhantomData and the struct is
        // repr(C)
        unsafe { core::mem::transmute(self) }
    }

    fn cmd_state_change<U: Into<Command>>(&mut self, command: U) -> &mut TransactionBuilder<C, U> {
        self.data.enter_command(command.into());
        self.state_change()
    }

    /// Get the current set gas coins.
    pub fn get_gas(&self) -> Vec<ObjectId> {
        self.data.get_gas()
    }

    /// Set the gas budget. Optional.
    ///
    /// Without it, `finish` and the `execute` methods of a builder with a client use the client's
    /// estimate, checked only against the `max_tx_gas` the client reports.
    pub fn gas_budget(&mut self, gas_budget: u64) -> &mut Self {
        self.data.gas_budget(gas_budget);
        self
    }

    /// Set the gas price. Optional.
    ///
    /// Without it, a builder with a client uses the client's reference gas price, checked only
    /// against the `max_gas_price` the client reports. Set it yourself when the client is
    /// untrusted.
    pub fn gas_price(&mut self, gas_price: u64) -> &mut Self {
        self.data.gas_price(gas_price);
        self
    }

    /// Set the sponsor. Optional.
    pub fn sponsor(&mut self, sponsor: Address) -> &mut Self {
        self.data.sponsor(sponsor);
        self
    }

    /// Set the expiration. Optional.
    pub fn expiration(&mut self, expiration: u64) -> &mut Self {
        self.data.expiration(expiration);
        self
    }

    /// Make the transaction depend on the transaction `digest`: it executes only after `digest`
    /// executed successfully in the current epoch.
    ///
    /// The transaction must also have an epoch expiration, set with
    /// [`expiration`](Self::expiration). Calling this again replaces the digest.
    #[cfg(feature = "unstable")]
    pub fn transaction_dependency(&mut self, digest: TransactionDigest) -> &mut Self {
        self.data.transaction_dependency(digest);
        self
    }

    /// Make a value available to the transaction as an input.
    pub fn input(&mut self, input: iota_types::Input) -> Argument {
        self.data.input(input)
    }

    /// Add a pure input using the BCS serialized bytes
    pub fn pure_bytes(&mut self, bytes: Vec<u8>) -> Argument {
        self.data.pure_bytes(bytes)
    }

    /// Add a pure input
    pub fn pure<T: Serialize>(&mut self, value: T) -> Argument {
        self.data.pure(value)
    }

    /// Add a new command to the PTB
    pub fn command(&mut self, command: Command) -> Argument {
        self.data.command(command)
    }

    /// Manually set a command with an optional name
    pub fn assigned_command(&mut self, cmd: Command, name: impl AssignedResults) {
        self.data.assigned_command(cmd, name);
    }

    /// Get the value for the given string in the assigned results map
    pub fn get_assigned_result(&self, name: &str) -> Option<Argument> {
        self.data.get_assigned_result(name)
    }

    /// Begin building a move call.
    pub fn move_call(
        &mut self,
        package_id: impl Into<ObjectId>,
        module: &str,
        function: &str,
    ) -> &mut TransactionBuilder<C, MoveCall> {
        self.cmd_state_change(MoveCall {
            package: package_id.into(),
            module: Identifier::new(module)
                .unwrap_or_else(|_| panic!("invalid identifier: {module}")),
            function: Identifier::new(function)
                .unwrap_or_else(|_| panic!("invalid identifier: {function}")),
            type_arguments: Default::default(),
            arguments: Default::default(),
        })
    }

    /// Transfer objects to a recipient address.
    ///
    /// # Example
    ///
    /// ```
    /// # use iota_sdk_transaction_builder::TestClient;
    /// use std::str::FromStr;
    ///
    /// use iota_sdk_transaction_builder::{TransactionBuilder, assigned};
    /// use iota_types::{Address, ObjectDigest, ObjectId, ObjectReference, Transaction, Version};
    ///
    /// # #[tokio::main(flavor = "current_thread")]
    /// # async fn main() -> eyre::Result<()> {
    ///
    /// # let client = TestClient;
    /// let sender =
    ///     Address::from_str("0xda1820edf693ee32b5729907b9b2ec8e64980ee8c008c17e89cfb4e5ecd72151")?;
    ///
    /// let mut builder = TransactionBuilder::new(sender).with_client(client);
    ///
    /// # builder
    /// #     .split_coins(
    /// #         ObjectId::from_str(
    /// #             "0xdc956de89b914e6a7fbd83caebefc8ec91be1207667ea5576386391aa82449cc",
    /// #         )?,
    /// #         [1000u64],
    /// #     )
    /// #     .assign(("coin"));
    ///
    /// builder.transfer_objects(
    ///     Address::from_str("0x0000a4984bd495d4346fa208ddff4f5d5e5ad48c21dec631ddebc99809f16900")?,
    ///     (
    ///         // ObjectIds can be passed when a client is provided
    ///         ObjectId::from_str(
    ///             "0x65beb18e282d1f33a39bffa84ff92ec4d2fec0350ba6f7e5a568afff72d651db",
    ///         )?,
    ///         // ObjectReferences are always allowed, though they must be correct
    ///         ObjectReference {
    ///             object_id: ObjectId::from_str(
    ///                 "0xe0e45ecb12ddca5f0d5192d2ee9e7f711959aa98614f9905e1e25c612ffd99a2",
    ///             )?,
    ///             digest: ObjectDigest::from_str("hSAGU3ZwDwxptd17ZK1QPDdJLhvPMfpSxe1p892GFVn")?,
    ///             version: Version::from_u64(545110774),
    ///         },
    ///         // The result of a previous command can also be used
    ///         assigned("coin"),
    ///     ),
    /// );
    ///
    /// let txn: Transaction = builder.finish().await?;
    /// # Ok(())
    /// # }
    /// ```
    pub fn transfer_objects<U: PTBArgumentList>(
        &mut self,
        recipient: Address,
        objects: U,
    ) -> &mut TransactionBuilder<C> {
        let objects = self.apply_arguments(objects);
        let cmd = Command::TransferObjects(TransferObjects {
            objects,
            address: self.pure(recipient),
        });
        self.command(cmd);
        self.reset()
    }

    /// Send IOTA to a recipient address.
    ///
    /// The `amount` parameter specifies the quantity in NANOS, where 1 IOTA equals 1_000_000_000
    /// NANOS. That amount is split from the gas coin and sent.
    ///
    /// # Example
    ///
    /// ```
    /// # use iota_sdk_transaction_builder::TestClient;
    /// use iota_sdk_transaction_builder::TransactionBuilder;
    /// use iota_types::Address;
    ///
    /// # #[tokio::main(flavor = "current_thread")]
    /// # async fn main() -> eyre::Result<()> {
    /// # let client = TestClient;
    /// let from_address =
    ///     Address::from_hex("0xda1820edf693ee32b5729907b9b2ec8e64980ee8c008c17e89cfb4e5ecd72151")?;
    /// let to_address =
    ///     Address::from_hex("0x0000a4984bd495d4346fa208ddff4f5d5e5ad48c21dec631ddebc99809f16900")?;
    ///
    /// let mut builder = TransactionBuilder::new(from_address).with_client(client);
    /// builder.send_iota(to_address, 5000000000u64);
    /// let txn = builder.finish().await?;
    /// # Ok(())
    /// # }
    /// ```
    pub fn send_iota<T: PTBArgument>(
        &mut self,
        recipient: Address,
        amount: T,
    ) -> &mut TransactionBuilder<C> {
        let rec_arg = self.pure(recipient);
        let amt_arg = self.apply_argument(amount);
        let coin_arg = self.command(Command::SplitCoins(SplitCoins {
            coin: Argument::Gas,
            amounts: vec![amt_arg],
        }));
        self.command(Command::TransferObjects(TransferObjects {
            objects: vec![coin_arg],
            address: rec_arg,
        }));
        self.reset()
    }

    /// Transfer coins to a recipient address.
    ///
    /// The selected coins are merged into the first one, and the `amount` is then split off that
    /// merged coin and sent to the recipient. The remainder stays in the first coin.
    /// If `amount` is `None`, the merged coin is transferred whole. A bare `None` leaves the
    /// amount's type unknown, so name it: `send_coins::<_, u64>(coins, recipient, None)`.
    ///
    /// The `amount` parameter specifies the quantity in NANOS, where 1 IOTA equals 1_000_000_000
    /// NANOS.
    ///
    /// All provided coins must have the same coin type. Mixing coins of different types will result
    /// in an error.
    ///
    /// If you intend to transfer all provided coins to another address in a single transaction,
    /// consider using [`TransactionBuilder::transfer_objects()`] instead.
    ///
    /// # Example
    ///
    /// ```
    /// # use iota_sdk_transaction_builder::TestClient;
    /// use iota_sdk_transaction_builder::TransactionBuilder;
    /// use iota_types::{Address, ObjectId};
    ///
    /// # #[tokio::main(flavor = "current_thread")]
    /// # async fn main() -> eyre::Result<()> {
    /// # let client = TestClient;
    /// let from_address =
    ///     Address::from_hex("0xda1820edf693ee32b5729907b9b2ec8e64980ee8c008c17e89cfb4e5ecd72151")?;
    /// let to_address =
    ///     Address::from_hex("0x0000a4984bd495d4346fa208ddff4f5d5e5ad48c21dec631ddebc99809f16900")?;
    ///
    /// // This is a coin of type
    /// // 0xfce9c14e5f0c2b65787debb8145a33a4a2fc83152e8939000b862e174bc86bb8::cert::CERT
    /// let coin =
    ///     ObjectId::from_hex("0xe0e45ecb12ddca5f0d5192d2ee9e7f711959aa98614f9905e1e25c612ffd99a2")?;
    ///
    /// let mut builder = TransactionBuilder::new(from_address).with_client(client);
    /// builder.send_coins([coin], to_address, 50000000000u64);
    /// let txn = builder.finish().await?;
    /// #   Ok(())
    /// # }
    /// ```
    pub fn send_coins<T: PTBArgumentList, U: PTBArgument>(
        &mut self,
        coins: T,
        recipient: Address,
        amount: impl Into<Option<U>>,
    ) -> &mut TransactionBuilder<C> {
        let mut coin_args = self.apply_arguments(coins);
        let coin_arg = if coin_args.is_empty() {
            return self.reset();
        } else if let [coin] = coin_args[..] {
            if let Some(amount) = amount.into() {
                let amt_arg = self.apply_argument(amount);
                self.command(Command::SplitCoins(SplitCoins {
                    coin,
                    amounts: vec![amt_arg],
                }))
            } else {
                coin
            }
        } else {
            let primary_coin = coin_args.remove(0);
            self.command(Command::MergeCoins(MergeCoins {
                coin: primary_coin,
                coins_to_merge: coin_args,
            }));
            if let Some(amount) = amount.into() {
                let amt_arg = self.apply_argument(amount);
                self.command(Command::SplitCoins(SplitCoins {
                    coin: primary_coin,
                    amounts: vec![amt_arg],
                }))
            } else {
                primary_coin
            }
        };
        let rec_arg = self.pure(recipient);
        self.command(Command::TransferObjects(TransferObjects {
            objects: vec![coin_arg],
            address: rec_arg,
        }));
        self.reset()
    }

    /// Send coins to multiple recipients, each paired with the amount to send.
    ///
    /// The amounts specify quantities in the coins' smallest unit (NANOS for IOTA coins, where 1
    /// IOTA equals 1_000_000_000 NANOS).
    ///
    /// The coins are merged into the first one, the amounts are split off it in a single command,
    /// and each split coin is transferred to its corresponding recipient, with one transfer command
    /// per unique recipient. The remainder stays in the first coin.
    ///
    /// All provided coins must have the same coin type. Mixing coins of different types will result
    /// in an error.
    ///
    /// Adds no commands if either list is empty.
    ///
    /// To pay IOTA directly from the gas coin, use [`TransactionBuilder::pay_iota()`], or pass
    /// [`unresolved::Argument::Gas`](Argument::Gas) as the only coin.
    ///
    /// For a single recipient, consider using [`TransactionBuilder::send_coins()`] or
    /// [`TransactionBuilder::send_iota()`] instead.
    ///
    /// # Example
    ///
    /// ```
    /// # use iota_sdk_transaction_builder::TestClient;
    /// use iota_sdk_transaction_builder::TransactionBuilder;
    /// use iota_types::{Address, ObjectId};
    ///
    /// # #[tokio::main(flavor = "current_thread")]
    /// # async fn main() -> eyre::Result<()> {
    /// # let client = TestClient;
    /// let from_address =
    ///     Address::from_hex("0xda1820edf693ee32b5729907b9b2ec8e64980ee8c008c17e89cfb4e5ecd72151")?;
    /// let payments = [
    ///     (
    ///         Address::from_hex(
    ///             "0x0000a4984bd495d4346fa208ddff4f5d5e5ad48c21dec631ddebc99809f16900",
    ///         )?,
    ///         50000000000u64,
    ///     ),
    ///     (
    ///         Address::from_hex(
    ///             "0x111ff11c96e2c9b19d2c47ab973012483b136dfbfee55f79b32ed4980e6ef11c",
    ///         )?,
    ///         25000000000,
    ///     ),
    /// ];
    ///
    /// // This is a coin of type
    /// // 0xfce9c14e5f0c2b65787debb8145a33a4a2fc83152e8939000b862e174bc86bb8::cert::CERT
    /// let coin =
    ///     ObjectId::from_hex("0xe0e45ecb12ddca5f0d5192d2ee9e7f711959aa98614f9905e1e25c612ffd99a2")?;
    ///
    /// let mut builder = TransactionBuilder::new(from_address).with_client(client);
    /// builder.pay([coin], payments);
    /// let txn = builder.finish().await?;
    /// #   Ok(())
    /// # }
    /// ```
    pub fn pay<T: PTBArgumentList, U: PTBArgument>(
        &mut self,
        coins: T,
        payments: impl IntoIterator<Item = (Address, U)>,
    ) -> &mut TransactionBuilder<C> {
        // Collected before the coins are applied so that an empty list adds nothing at all, rather
        // than a merge and an empty split.
        let payments: Vec<_> = payments.into_iter().collect();
        if payments.is_empty() {
            return self.reset();
        }
        let mut coin_args = self.apply_arguments(coins);
        let coin = match coin_args[..] {
            [] => return self.reset(),
            [coin] => coin,
            _ => {
                let primary_coin = coin_args.remove(0);
                self.command(Command::MergeCoins(MergeCoins {
                    coin: primary_coin,
                    coins_to_merge: coin_args,
                }));
                primary_coin
            }
        };
        let (recipients, amount_args): (Vec<_>, Vec<_>) = payments
            .into_iter()
            .map(|(recipient, amount)| (recipient, self.apply_argument(amount)))
            .unzip();
        let Argument::Result(split) = self.command(Command::SplitCoins(SplitCoins {
            coin,
            amounts: amount_args,
        })) else {
            unreachable!("command() always returns a result argument");
        };
        // Group repeated recipients to minimize the number of transfer commands.
        let mut transfers: Vec<(Address, Vec<Argument>)> = Vec::new();
        for (i, recipient) in recipients.into_iter().enumerate() {
            let arg = Argument::NestedResult(split, i as u16);
            match transfers.iter_mut().find(|(r, _)| *r == recipient) {
                Some((_, objects)) => objects.push(arg),
                None => transfers.push((recipient, vec![arg])),
            }
        }
        for (recipient, objects) in transfers {
            let address = self.pure(recipient);
            self.command(Command::TransferObjects(TransferObjects {
                objects,
                address,
            }));
        }
        self.reset()
    }

    /// Send IOTA to multiple recipients, each paired with the amount to send.
    ///
    /// The amounts specify quantities in NANOS, where 1 IOTA equals 1_000_000_000 NANOS. They are
    /// split off the gas coin in a single command, and each split coin is transferred to its
    /// corresponding recipient, with one transfer command per unique recipient.
    ///
    /// To pay with specific coins, or with a coin type other than IOTA, use
    /// [`TransactionBuilder::pay()`]. For a single recipient, consider using
    /// [`TransactionBuilder::send_iota()`] instead.
    ///
    /// # Example
    ///
    /// ```
    /// # use iota_sdk_transaction_builder::TestClient;
    /// use iota_sdk_transaction_builder::TransactionBuilder;
    /// use iota_types::Address;
    ///
    /// # #[tokio::main(flavor = "current_thread")]
    /// # async fn main() -> eyre::Result<()> {
    /// # let client = TestClient;
    /// let from_address =
    ///     Address::from_hex("0xda1820edf693ee32b5729907b9b2ec8e64980ee8c008c17e89cfb4e5ecd72151")?;
    /// let payments = [
    ///     (
    ///         Address::from_hex(
    ///             "0x0000a4984bd495d4346fa208ddff4f5d5e5ad48c21dec631ddebc99809f16900",
    ///         )?,
    ///         50000000000u64,
    ///     ),
    ///     (
    ///         Address::from_hex(
    ///             "0x111ff11c96e2c9b19d2c47ab973012483b136dfbfee55f79b32ed4980e6ef11c",
    ///         )?,
    ///         25000000000,
    ///     ),
    /// ];
    ///
    /// let mut builder = TransactionBuilder::new(from_address).with_client(client);
    /// builder.pay_iota(payments);
    /// let txn = builder.finish().await?;
    /// #   Ok(())
    /// # }
    /// ```
    pub fn pay_iota<U: PTBArgument>(
        &mut self,
        payments: impl IntoIterator<Item = (Address, U)>,
    ) -> &mut TransactionBuilder<C> {
        self.pay([Argument::Gas], payments)
    }

    /// Merge multiple coins into one.
    ///
    /// This method combines the balances of multiple coins of the same coin type into a single
    /// coin. The `primary_coin` will receive the balances from all `consumed_coins`. After merging,
    /// the `consumed_coins` will be consumed and no longer exist.
    ///
    /// # Example
    ///
    /// ```
    /// # use iota_sdk_transaction_builder::TestClient;
    /// use iota_sdk_transaction_builder::TransactionBuilder;
    /// use iota_types::{Address, ObjectId};
    ///
    /// # #[tokio::main(flavor = "current_thread")]
    /// # async fn main() -> eyre::Result<()> {
    /// # let client = TestClient;
    /// let sender =
    ///     Address::from_hex("0xda1820edf693ee32b5729907b9b2ec8e64980ee8c008c17e89cfb4e5ecd72151")?;
    ///
    /// let coin_0 =
    ///     ObjectId::from_hex("0xdc956de89b914e6a7fbd83caebefc8ec91be1207667ea5576386391aa82449cc")?;
    /// let coin_1 =
    ///     ObjectId::from_hex("0x65beb18e282d1f33a39bffa84ff92ec4d2fec0350ba6f7e5a568afff72d651db")?;
    ///
    /// let mut builder = TransactionBuilder::new(sender).with_client(client);
    /// builder.merge_coins(coin_0, [coin_1]);
    /// let txn = builder.finish().await?;
    /// # Ok(())
    /// # }
    /// ```
    pub fn merge_coins<T: PTBArgument, U: PTBArgumentList>(
        &mut self,
        primary_coin: T,
        consumed_coins: U,
    ) -> &mut TransactionBuilder<C> {
        let coin = self.apply_argument(primary_coin);
        let coins_to_merge = self.apply_arguments(consumed_coins);
        self.command(Command::MergeCoins(MergeCoins {
            coin,
            coins_to_merge,
        }));
        self.reset()
    }

    /// Split a coin into many.
    ///
    /// # Example
    ///
    /// ```
    /// # use iota_sdk_transaction_builder::TestClient;
    /// use iota_sdk_transaction_builder::{TransactionBuilder, assigned};
    /// use iota_types::{Address, ObjectId};
    ///
    /// # #[tokio::main(flavor = "current_thread")]
    /// # async fn main() -> eyre::Result<()> {
    /// # let client = TestClient;
    /// let sender =
    ///     Address::from_hex("0xda1820edf693ee32b5729907b9b2ec8e64980ee8c008c17e89cfb4e5ecd72151")?;
    /// let coin =
    ///     ObjectId::from_hex("0xdc956de89b914e6a7fbd83caebefc8ec91be1207667ea5576386391aa82449cc")?;
    ///
    /// let mut builder = TransactionBuilder::new(sender).with_client(client);
    /// builder
    ///     .split_coins(coin, [1000u64, 2000, 3000])
    ///     .assign(("coin1", "coin2", "coin3"))
    ///     .transfer_objects(
    ///         sender,
    ///         (assigned("coin1"), assigned("coin2"), assigned("coin3")),
    ///     );
    /// let txn = builder.finish().await?;
    /// #    Ok(())
    /// # }
    /// ```
    pub fn split_coins<T: PTBArgument, U: PTBArgumentList>(
        &mut self,
        coin: T,
        split_amounts: U,
    ) -> &mut TransactionBuilder<C, SplitCoins> {
        let coin = self.apply_argument(coin);
        let amounts = self.apply_arguments(split_amounts);
        self.cmd_state_change(SplitCoins { coin, amounts })
    }

    /// Divide a coin into `count` coins of equal value, all kept by the sender.
    ///
    /// Unlike [`split_coins`](Self::split_coins), the new coins are transferred to the sender by
    /// `0x2::pay::divide_and_keep` itself, so no transfer command is needed for them. In exchange
    /// they are not available as command results and cannot be used by later commands in the same
    /// transaction.
    ///
    /// The coin is taken to be an IOTA coin. For any other coin type, set it on the returned
    /// builder with [`coin_type`](TransactionBuilder::coin_type) or
    /// [`coin_type_tag`](TransactionBuilder::coin_type_tag).
    ///
    /// `count - 1` new coins are created, each holding `value / count`, and the divided coin keeps
    /// its own share plus the remainder of the division. The transaction aborts if `count` is zero
    /// or larger than the coin's value.
    ///
    /// The coin is passed by reference, so the gas coin
    /// ([`unresolved::Argument::Gas`](Argument::Gas)) can be divided as well, as long as it retains
    /// enough balance to pay for the transaction.
    ///
    /// # Example
    ///
    /// ```
    /// # use iota_sdk_transaction_builder::TestClient;
    /// use iota_sdk_transaction_builder::TransactionBuilder;
    /// use iota_types::{Address, ObjectId};
    ///
    /// # #[tokio::main(flavor = "current_thread")]
    /// # async fn main() -> eyre::Result<()> {
    /// # let client = TestClient;
    /// let sender =
    ///     Address::from_hex("0xda1820edf693ee32b5729907b9b2ec8e64980ee8c008c17e89cfb4e5ecd72151")?;
    /// let coin =
    ///     ObjectId::from_hex("0xdc956de89b914e6a7fbd83caebefc8ec91be1207667ea5576386391aa82449cc")?;
    ///
    /// let mut builder = TransactionBuilder::new(sender).with_client(client);
    /// // Two new coins of a third of the balance each, plus the remainder
    /// // left in `coin` — all owned by the sender once executed.
    /// builder.divide_coin(coin, 3);
    /// let txn = builder.finish().await?;
    /// #    Ok(())
    /// # }
    /// ```
    pub fn divide_coin<T: PTBArgument>(
        &mut self,
        coin: T,
        count: u64,
    ) -> &mut TransactionBuilder<C, DivideCoin> {
        self.move_call(Address::FRAMEWORK, "pay", "divide_and_keep")
            .arguments((coin, count))
            .type_tags([StructTag::new_gas().into()])
            .state_change()
    }

    /// Publish a move package.
    pub fn publish_package(
        &mut self,
        package_data: MovePackageData,
    ) -> &mut TransactionBuilder<C, Publish> {
        self.cmd_state_change(Publish {
            modules: package_data.modules,
            dependencies: package_data.dependencies,
        })
    }

    /// Authorize a package upgrade by calling `0x2::package::authorize_upgrade`.
    ///
    /// The command's result is the `UpgradeTicket` expected by [`upgrade`](Self::upgrade). The
    /// policy is one of the [`UpgradePolicy`](iota_types::UpgradePolicy) constants and the digest
    /// is the digest of the package being upgraded to ([`MovePackageData::digest`]).
    ///
    /// # Example
    ///
    /// ```
    /// # use iota_sdk_transaction_builder::TestClient;
    /// use iota_sdk_transaction_builder::TransactionBuilder;
    /// use iota_types::{Address, MovePackageData, ObjectId, UpgradePolicy};
    ///
    /// # #[tokio::main(flavor = "current_thread")]
    /// # async fn main() -> eyre::Result<()> {
    /// # let client = TestClient;
    /// let sender =
    ///     Address::from_hex("0xda1820edf693ee32b5729907b9b2ec8e64980ee8c008c17e89cfb4e5ecd72151")?;
    /// let package_id =
    ///     ObjectId::from_hex("0xdc956de89b914e6a7fbd83caebefc8ec91be1207667ea5576386391aa82449cc")?;
    /// let upgrade_cap =
    ///     ObjectId::from_hex("0x13e8d0b5cdec156e44c0834274a431505954eb27a8f774a7f9044c2908c1c494")?;
    /// # let modules = vec![vec![0u8]];
    /// # let dependencies = vec![];
    /// let package_data = MovePackageData::new(modules, dependencies);
    ///
    /// let mut builder = TransactionBuilder::new(sender).with_client(client);
    /// let upgrade_ticket = builder
    ///     .authorize_upgrade(upgrade_cap, UpgradePolicy::COMPATIBLE, package_data.digest)
    ///     .result();
    /// let upgrade_receipt = builder
    ///     .upgrade(package_id, package_data, upgrade_ticket)
    ///     .result();
    /// builder.commit_upgrade(upgrade_cap, upgrade_receipt);
    /// let txn = builder.finish().await?;
    /// # Ok(())
    /// # }
    /// ```
    pub fn authorize_upgrade<Cap: PTBArgument, P: PTBArgument, D: PTBArgument>(
        &mut self,
        upgrade_capability: Cap,
        upgrade_policy: P,
        digest: D,
    ) -> &mut TransactionBuilder<C, MoveCall> {
        self.move_call(Address::FRAMEWORK, "package", "authorize_upgrade")
            .arguments((upgrade_capability, upgrade_policy, digest))
    }

    /// Add the raw `Upgrade` command, consuming the `UpgradeTicket` returned by
    /// [`authorize_upgrade`](Self::authorize_upgrade) and producing the `UpgradeReceipt` expected
    /// by [`commit_upgrade`](Self::commit_upgrade).
    ///
    /// For the standard upgrade flow, use [`upgrade_package`](Self::upgrade_package) instead.
    pub fn upgrade<U: PTBArgument>(
        &mut self,
        package_id: ObjectId,
        package_data: MovePackageData,
        upgrade_ticket: U,
    ) -> &mut TransactionBuilder<C, Upgrade> {
        let ticket = self.apply_argument(upgrade_ticket);
        self.cmd_state_change(Upgrade {
            modules: package_data.modules,
            dependencies: package_data.dependencies,
            package: package_id,
            ticket,
        })
    }

    /// Commit a package upgrade by calling `0x2::package::commit_upgrade`, consuming the
    /// `UpgradeReceipt` returned by [`upgrade`](Self::upgrade).
    ///
    /// See [`authorize_upgrade`](Self::authorize_upgrade) for an example of the full upgrade flow.
    pub fn commit_upgrade<Cap: PTBArgument, R: PTBArgument>(
        &mut self,
        upgrade_capability: Cap,
        upgrade_receipt: R,
    ) -> &mut TransactionBuilder<C, MoveCall> {
        self.move_call(Address::FRAMEWORK, "package", "commit_upgrade")
            .arguments((upgrade_capability, upgrade_receipt))
    }

    /// Upgrade a move package.
    ///
    /// This is a high-level function which chains [`authorize_upgrade`](Self::authorize_upgrade),
    /// [`upgrade`](Self::upgrade) and [`commit_upgrade`](Self::commit_upgrade) using the digest
    /// from the provided [`MovePackageData`]. Use the individual functions for custom upgrade
    /// flows.
    ///
    /// # Example
    ///
    /// ```
    /// # use iota_sdk_transaction_builder::TestClient;
    /// use iota_sdk_transaction_builder::TransactionBuilder;
    /// use iota_types::{Address, MovePackageData, ObjectId, UpgradePolicy};
    ///
    /// # #[tokio::main(flavor = "current_thread")]
    /// # async fn main() -> eyre::Result<()> {
    /// # let client = TestClient;
    /// let sender =
    ///     Address::from_hex("0xda1820edf693ee32b5729907b9b2ec8e64980ee8c008c17e89cfb4e5ecd72151")?;
    /// let package_id =
    ///     ObjectId::from_hex("0xdc956de89b914e6a7fbd83caebefc8ec91be1207667ea5576386391aa82449cc")?;
    /// let upgrade_cap =
    ///     ObjectId::from_hex("0x13e8d0b5cdec156e44c0834274a431505954eb27a8f774a7f9044c2908c1c494")?;
    /// # let modules = vec![vec![0u8]];
    /// # let dependencies = vec![];
    /// let package_data = MovePackageData::new(modules, dependencies);
    ///
    /// let mut builder = TransactionBuilder::new(sender).with_client(client);
    /// builder.upgrade_package(
    ///     package_id,
    ///     package_data,
    ///     upgrade_cap,
    ///     UpgradePolicy::COMPATIBLE,
    /// );
    /// let txn = builder.finish().await?;
    /// # Ok(())
    /// # }
    /// ```
    pub fn upgrade_package<Cap: PTBArgument, P: PTBArgument>(
        &mut self,
        package_id: ObjectId,
        package_data: MovePackageData,
        upgrade_capability: Cap,
        upgrade_policy: P,
    ) -> &mut TransactionBuilder<C, MoveCall> {
        let upgrade_cap = self.apply_argument(upgrade_capability);
        let upgrade_ticket = self
            .authorize_upgrade(upgrade_cap, upgrade_policy, package_data.digest)
            .result();
        let upgrade_receipt = self
            .upgrade(package_id, package_data, upgrade_ticket)
            .result();
        self.commit_upgrade(upgrade_cap, upgrade_receipt)
    }

    /// Add stake to a validator's staking pool.
    ///
    /// This is a high-level function which will split the provided stake amount from the gas coin
    /// and then stake using the resulting coin.
    ///
    /// # Example
    ///
    /// ```
    /// # use iota_sdk_transaction_builder::TestClient;
    /// use iota_sdk_transaction_builder::TransactionBuilder;
    /// use iota_types::{Address, ObjectId};
    ///
    /// # #[tokio::main(flavor = "current_thread")]
    /// # async fn main() -> eyre::Result<()> {
    /// # let client = TestClient;
    /// let sender =
    ///     Address::from_hex("0xda1820edf693ee32b5729907b9b2ec8e64980ee8c008c17e89cfb4e5ecd72151")?;
    /// # let validator_address = Address::ZERO;
    ///
    /// let mut builder = TransactionBuilder::new(sender).with_client(client);
    /// builder.stake(1000000000u64, validator_address);
    /// let txn = builder.finish().await?;
    /// # Ok(())
    /// # }
    /// ```
    pub fn stake<S: PTBArgument>(
        &mut self,
        stake_amount: S,
        validator_address: Address,
    ) -> &mut Self {
        let coin = self.split_coins(Argument::Gas, [stake_amount]).result();
        self.move_call(
            Address::SYSTEM,
            Identifier::IOTA_SYSTEM_MODULE.as_str(),
            REQUEST_ADD_STAKE_FN,
        )
        .arguments((SharedMut(ObjectId::SYSTEM_STATE), coin, validator_address))
        .state_change()
    }

    /// Withdraw stake from a validator's staking pool.
    ///
    /// # Example
    ///
    /// ```
    /// # use iota_sdk_transaction_builder::TestClient;
    /// use iota_sdk_transaction_builder::TransactionBuilder;
    /// use iota_types::{Address, ObjectId};
    ///
    /// # #[tokio::main(flavor = "current_thread")]
    /// # async fn main() -> eyre::Result<()> {
    /// # let client = TestClient;
    /// let sender =
    ///     Address::from_hex("0xda1820edf693ee32b5729907b9b2ec8e64980ee8c008c17e89cfb4e5ecd72151")?;
    /// // This is a 0x3::staking_pool::StakedIota owned by the sender
    /// let staked_iota =
    ///     ObjectId::from_hex("0x13e8d0b5cdec156e44c0834274a431505954eb27a8f774a7f9044c2908c1c494")?;
    ///
    /// let mut builder = TransactionBuilder::new(sender).with_client(client);
    /// builder.unstake(staked_iota);
    /// let txn = builder.finish().await?;
    /// # Ok(())
    /// # }
    /// ```
    pub fn unstake<S: PTBArgument>(&mut self, staked_iota: S) -> &mut Self {
        self.move_call(
            Address::SYSTEM,
            Identifier::IOTA_SYSTEM_MODULE.as_str(),
            REQUEST_WITHDRAW_STAKE_FN,
        )
        .arguments((SharedMut(ObjectId::SYSTEM_STATE), staked_iota))
        .state_change()
    }

    /// Make a move vector from a list of elements.
    ///
    /// Often it is possible (and more efficient) to pass a rust slice or `Vec` instead of calling
    /// this function, which will serialize the bytes into a move vector pure argument.
    ///
    /// # Example
    ///
    /// ```
    /// # use iota_sdk_transaction_builder::TestClient;
    /// use std::str::FromStr;
    ///
    /// use iota_sdk_transaction_builder::{TransactionBuilder, assigned};
    /// use iota_types::{Address, Transaction};
    ///
    /// # #[tokio::main(flavor = "current_thread")]
    /// # async fn main() -> eyre::Result<()> {
    /// # let client = TestClient;
    /// let sender = "0x71b4b4f171b4355ff691b7c470579cf1a926f96f724e5f9a30efc4b5f75d085e".parse()?;
    ///
    /// let mut builder = TransactionBuilder::new(sender).with_client(client);
    ///
    /// let address1 =
    ///     Address::from_str("0xde49ea53fbadee67d3e35a097cdbea210b659676fc680a0b0c5f11d0763d375e")?;
    /// let address2 =
    ///     Address::from_str("0xe512234aa4ef6184c52663f09612b68f040dd0c45de037d96190a071ca5525b3")?;
    ///
    /// builder
    ///     .make_move_vec([address1, address2])
    ///     .assign("addresses")
    ///     .move_call(Address::FRAMEWORK, "vec_map", "from_keys_values")
    ///     .generics::<(Address, u64)>()
    ///     .arguments((assigned("addresses"), [10000000u64, 20000000u64]));
    ///
    /// let txn: Transaction = builder.finish().await?;
    /// # Ok(())
    /// # }
    /// ```
    pub fn make_move_vec<T: PTBArgument + MoveType>(
        &mut self,
        elements: impl IntoIterator<Item = T>,
    ) -> &mut TransactionBuilder<C, MakeMoveVector> {
        let elements = elements
            .into_iter()
            .map(|e| self.apply_argument(e))
            .collect();
        self.cmd_state_change(MakeMoveVector {
            type_tag: Some(T::type_tag()),
            elements,
        })
    }
}

impl<L> TransactionBuilder<(), L> {
    /// Add gas coins that will be consumed. Optional.
    ///
    /// A gas coin is paid as gas instead of being passed as an input, so it cannot also be passed
    /// to a command — building the transaction fails if one is. The exception is transferring every
    /// gas coin to the same recipient in a single [`transfer_objects`](Self::transfer_objects): the
    /// coins are smashed into one before the commands run, and that coin is transferred with
    /// whatever balance is left after gas.
    ///
    /// # Example
    ///
    /// ```
    /// use std::str::FromStr;
    ///
    /// use iota_sdk_transaction_builder::{TransactionBuilder, assigned, unresolved};
    /// use iota_types::{Address, ObjectDigest, ObjectId, ObjectReference, Transaction, Version};
    ///
    /// let sender =
    ///     Address::from_str("0xda1820edf693ee32b5729907b9b2ec8e64980ee8c008c17e89cfb4e5ecd72151")?;
    ///
    /// let mut builder = TransactionBuilder::new(sender);
    ///
    /// let gas_coin1 = ObjectReference {
    ///     object_id: ObjectId::from_str(
    ///         "0xdc956de89b914e6a7fbd83caebefc8ec91be1207667ea5576386391aa82449cc",
    ///     )?,
    ///     digest: ObjectDigest::from_str("CPpQZqyHZcG2Pb9gZyikbc8dEuyipXHR6ihnfe9iYiMt")?,
    ///     version: Version::from_u64(473053811),
    /// };
    /// let gas_coin2 = ObjectReference {
    ///     object_id: ObjectId::from_str(
    ///         "0x65beb18e282d1f33a39bffa84ff92ec4d2fec0350ba6f7e5a568afff72d651db",
    ///     )?,
    ///     digest: ObjectDigest::from_str("8ahH5RXFnK1jttQEWTypYX7MRzLuQDEXk7fhMHCyZekX")?,
    ///     version: Version::from_u64(473053810),
    /// };
    ///
    /// builder
    ///     .split_coins(unresolved::Argument::Gas, [1000u64])
    ///     .gas([gas_coin1, gas_coin2])
    ///     .gas_budget(1000000000)
    ///     .gas_price(100);
    ///
    /// let txn: Transaction = builder.finish()?;
    /// # Result::<_, eyre::Error>::Ok(())
    /// ```
    pub fn gas(&mut self, obj_refs: impl IntoIterator<Item = ObjectReference>) -> &mut Self {
        for obj_ref in obj_refs {
            self.set_input(
                InputKind::Input(iota_types::Input::ImmutableOrOwned(obj_ref)),
                true,
            );
        }
        self
    }

    /// Convert this builder into a transaction.
    pub fn finish(mut self) -> Result<Transaction, TransactionBuilderError> {
        #[cfg(feature = "unstable")]
        self.data.check_transaction_dependency()?;
        #[cfg(feature = "unstable")]
        self.data.check_transaction_dependency_expiration()?;
        let Some(price) = self.data.gas_price else {
            return Err(TransactionBuilderError::MissingGasPrice);
        };
        self.data.resolve_gas_arguments()?;
        let mut inputs = Vec::new();
        let mut gas = Vec::new();
        let mut input_map = HashMap::new();
        for (id, input) in std::mem::take(&mut self.data.inputs) {
            match input.kind {
                InputKind::Input(inp) => {
                    if input.is_gas {
                        match inp {
                            iota_types::Input::ImmutableOrOwned(obj_ref) => gas.push(obj_ref),
                            _ => return Err(TransactionBuilderError::WrongGasObject),
                        }
                    } else {
                        let idx = inputs.len();
                        inputs.push(inp);
                        input_map.insert(id, idx as u16);
                    }
                }
                InputKind::ImmutableOrOwned(object_id)
                | InputKind::Shared { object_id, .. }
                | InputKind::Receiving(object_id) => {
                    return Err(TransactionBuilderError::Input(format!(
                        "object {object_id} cannot be resolved without a client"
                    )));
                }
            };
        }
        let commands = self
            .data
            .commands
            .clone()
            .into_iter()
            .map(|c| c.resolve(&input_map))
            .collect();
        Ok(TransactionV1 {
            kind: iota_types::TransactionKind::Programmable(ProgrammableTransaction {
                inputs,
                commands,
            }),
            sender: self.data.sender,
            gas_payment: GasPayment {
                objects: gas,
                owner: self.data.sponsor.unwrap_or(self.data.sender),
                price,
                budget: self.data.gas_budget.unwrap_or(0),
            },
            expiration: self.data.expiration,
        }
        .into())
    }

    /// Execute the transaction with its gas paid by `sponsor`, returning the transaction digest.
    ///
    /// A reservation that names the sender as the gas owner is rejected before the transaction is
    /// signed.
    pub async fn execute_with_gas_sponsor(
        self,
        sponsor: &impl GasSponsor,
        signer: &impl TransactionSigner,
    ) -> Result<TransactionDigest, TransactionBuilderError> {
        let span = call_span!("execute_with_gas_sponsor", self.data);
        async move {
            if let Some(sponsor_address) = self.data.sponsor {
                return Err(TransactionBuilderError::SponsorAddressConflict {
                    sponsor: sponsor_address,
                });
            }

            let txn = self.finish()?;
            match &txn {
                Transaction::V1(txn_v1) => {
                    if !txn_v1.gas_payment.objects.is_empty() {
                        return Err(TransactionBuilderError::SponsorGasConflict);
                    }
                    if txn_v1.gas_payment.budget == 0 {
                        return Err(TransactionBuilderError::MissingGasBudget);
                    }

                    let span = transaction_span!(
                        "execute_transaction",
                        &txn,
                        digest = tracing::field::Empty
                    );
                    in_span(
                        span.clone(),
                        execute_sponsored_v1(txn, sponsor, signer, &span, async |_| Ok(Vec::new())),
                    )
                    .await
                }
                _ => unimplemented!(
                    "a new Transaction enum variant was added and needs to be handled"
                ),
            }
        }
        .instrument(span)
        .await
    }
}

impl<C, L> TransactionBuilder<C, L> {
    /// Get the client used by the builder.
    pub fn get_client(&self) -> &C {
        &self.client
    }
}

impl<C: TransactionBuilderLedgerClient, L> TransactionBuilder<C, L> {
    /// Add gas coins that will be consumed. If no gas coins are provided, the client will set a
    /// default list owned by the sender.
    ///
    /// A gas coin is paid as gas instead of being passed as an input, so it cannot also be passed
    /// to a command — building the transaction fails if one is. The exception is transferring every
    /// gas coin to the same recipient in a single [`transfer_objects`](Self::transfer_objects): the
    /// coins are smashed into one before the commands run, and that coin is transferred with
    /// whatever balance is left after gas.
    ///
    /// # Example
    ///
    /// ```
    /// # use iota_sdk_transaction_builder::TestClient;
    /// use std::str::FromStr;
    ///
    /// use iota_sdk_transaction_builder::{TransactionBuilder, assigned, unresolved};
    /// use iota_types::{Address, ObjectDigest, ObjectId, ObjectReference, Transaction};
    ///
    /// # #[tokio::main(flavor = "current_thread")]
    /// # async fn main() -> eyre::Result<()> {
    /// # let client = TestClient;
    /// let sender =
    ///     Address::from_str("0xda1820edf693ee32b5729907b9b2ec8e64980ee8c008c17e89cfb4e5ecd72151")?;
    ///
    /// let mut builder = TransactionBuilder::new(sender).with_client(client);
    ///
    /// let gas_coin1 =
    ///     ObjectId::from_str("0xdc956de89b914e6a7fbd83caebefc8ec91be1207667ea5576386391aa82449cc")?;
    /// let gas_coin2 =
    ///     ObjectId::from_str("0x65beb18e282d1f33a39bffa84ff92ec4d2fec0350ba6f7e5a568afff72d651db")?;
    ///
    /// builder
    ///     .split_coins(unresolved::Argument::Gas, [1000u64])
    ///     .gas([gas_coin1, gas_coin2]);
    ///
    /// let txn: Transaction = builder.finish().await?;
    /// # Ok(())
    /// # }
    /// ```
    pub fn gas(&mut self, obj_ids: impl IntoIterator<Item = ObjectId>) -> &mut Self {
        for id in obj_ids {
            self.set_input(InputKind::ImmutableOrOwned(id), true);
        }
        self
    }

    /// Add gas coins that will be consumed, by reference. Optional.
    ///
    /// Same as [`gas`](Self::gas), but for coins the caller has already resolved: the builder takes
    /// the references as given instead of looking the objects up. Setting either one stops the
    /// builder from picking gas coins on its own.
    ///
    /// # Example
    ///
    /// ```
    /// # use iota_sdk_transaction_builder::TestClient;
    /// use std::str::FromStr;
    ///
    /// use iota_sdk_transaction_builder::{TransactionBuilder, unresolved};
    /// use iota_types::{Address, ObjectDigest, ObjectId, ObjectReference, Transaction, Version};
    ///
    /// # #[tokio::main(flavor = "current_thread")]
    /// # async fn main() -> eyre::Result<()> {
    /// # let client = TestClient;
    /// let sender =
    ///     Address::from_str("0xda1820edf693ee32b5729907b9b2ec8e64980ee8c008c17e89cfb4e5ecd72151")?;
    ///
    /// let mut builder = TransactionBuilder::new(sender).with_client(client);
    ///
    /// let gas_coin1 = ObjectReference {
    ///     object_id: ObjectId::from_str(
    ///         "0xdc956de89b914e6a7fbd83caebefc8ec91be1207667ea5576386391aa82449cc",
    ///     )?,
    ///     digest: ObjectDigest::from_str("CPpQZqyHZcG2Pb9gZyikbc8dEuyipXHR6ihnfe9iYiMt")?,
    ///     version: Version::from_u64(473053811),
    /// };
    /// let gas_coin2 = ObjectReference {
    ///     object_id: ObjectId::from_str(
    ///         "0x65beb18e282d1f33a39bffa84ff92ec4d2fec0350ba6f7e5a568afff72d651db",
    ///     )?,
    ///     digest: ObjectDigest::from_str("8ahH5RXFnK1jttQEWTypYX7MRzLuQDEXk7fhMHCyZekX")?,
    ///     version: Version::from_u64(473053810),
    /// };
    ///
    /// builder
    ///     .split_coins(unresolved::Argument::Gas, [1000u64])
    ///     .gas_refs([gas_coin1, gas_coin2])
    ///     .gas_budget(1000000000)
    ///     .gas_price(100);
    ///
    /// let txn: Transaction = builder.finish().await?;
    /// # Ok(())
    /// # }
    /// ```
    pub fn gas_refs(&mut self, obj_refs: impl IntoIterator<Item = ObjectReference>) -> &mut Self {
        for obj_ref in obj_refs {
            self.set_input(
                InputKind::Input(iota_types::Input::ImmutableOrOwned(obj_ref)),
                true,
            );
        }
        self
    }

    /// Pick gas coins owned by the sponsor (or the sender) unless the caller already set some with
    /// [`gas`](Self::gas) or [`gas_refs`](Self::gas_refs).
    async fn select_default_gas(&mut self) -> Result<(), TransactionBuilderError> {
        if self.data.inputs.values().any(|i| i.is_gas) {
            return Ok(());
        }
        let span = tracing::debug_span!(
            "select_gas",
            gas_budget = self.data.gas_budget,
            gas_objects = tracing::field::Empty,
        );
        in_span(span.clone(), async {
            // Some commands have arguments which cannot safely be replaced by `Argument::Gas`, so
            // we need to find any instances of these and ensure that we don't use those coins as
            // gas.
            let mut unusable_object_ids = HashSet::new();
            for cmd in &self.data.commands {
                for arg in cmd.arguments_that_cannot_be_gas() {
                    if let Argument::Input(idx) = arg
                        && let Some(obj_id) = self.data.inputs[idx].object_id()
                    {
                        unusable_object_ids.insert(*obj_id);
                    }
                }
            }
            // Auto gas selection: page through the owner's gas coins, keeping a running top-K by
            // balance (K = the protocol cap). Stop as soon as the selected coins cover the
            // requested budget, or the pages run out; with no budget set, walk every page. This
            // deliberately over-includes — in the common case a wallet owns fewer coins than the
            // cap, so the whole set is pinned — and gas smashing during execution consolidates the
            // balances into a single coin.
            let max_gas_payment_objects = self
                .protocol_config_attribute::<usize>(MAX_GAS_PAYMENT_OBJECTS_KEY)
                .await?
                .checked_sub(1)
                .ok_or_else(|| TransactionBuilderError::InvalidProtocolValue {
                    name: MAX_GAS_PAYMENT_OBJECTS_KEY.to_owned(),
                    value: "0".to_owned(),
                })?;
            let owner = self.data.sponsor.unwrap_or(self.data.sender);
            let target_budget = self.data.gas_budget;
            let mut selected: Vec<(u64, Object)> = Vec::new();
            let mut cursor: Option<Vec<u8>> = None;
            loop {
                let page = self
                    .client
                    .objects(Some(StructTag::new_gas_coin()), owner, cursor, None)
                    .await
                    .map_err(TransactionBuilderError::client)?;
                for obj in page.data {
                    if *obj.owner() != Owner::Address(owner) {
                        return Err(LookupError::GasCoinOwnerMismatch {
                            object_id: obj.id(),
                            requested: owner,
                            returned: *obj.owner(),
                        }
                        .into());
                    }
                    if unusable_object_ids.contains(&obj.id()) {
                        continue;
                    }
                    let Ok(coin) = Coin::try_from_object(&obj) else {
                        continue;
                    };
                    let entry = (coin.balance(), obj);
                    // A coin that changed between pages can be served again at a newer version;
                    // keep only the newest one.
                    match selected.iter_mut().find(|(_, o)| o.id() == entry.1.id()) {
                        Some(existing) if existing.1.version() < entry.1.version() => {
                            *existing = entry
                        }
                        Some(_) => {}
                        None => selected.push(entry),
                    }
                }
                selected.sort_by_key(|c| std::cmp::Reverse(c.0));
                selected.truncate(max_gas_payment_objects);

                let covers_budget = target_budget.is_some_and(|budget| {
                    selected
                        .iter()
                        .map(|(b, _)| *b)
                        .fold(0u64, u64::saturating_add)
                        >= budget
                });
                if covers_budget || page.next_cursor.is_none() {
                    break;
                }
                cursor = page.next_cursor;
            }

            // Add all selected coins as gas inputs (without early break): the extra balance gets
            // consolidated by gas smashing during execution.
            span.record("gas_objects", selected.len());
            for (_, obj) in selected {
                self.set_input(
                    InputKind::Input(iota_types::Input::ImmutableOrOwned(obj.object_ref())),
                    true,
                );
                self.data.objects.insert(obj.id(), obj);
            }
            Ok(())
        })
        .await
    }

    /// Fetch every object that `inputs` refers to by id, in a single request.
    ///
    /// Inputs are de-duplicated by object id, so each id is fetched once.
    async fn fetch_input_objects(
        &self,
        inputs: &[(InputId, Input)],
    ) -> Result<HashMap<ObjectId, Object>, TransactionBuilderError> {
        let mut requests = Vec::new();
        for (_, input) in inputs {
            if let InputKind::ImmutableOrOwned(object_id)
            | InputKind::Receiving(object_id)
            | InputKind::Shared { object_id, .. } = &input.kind
            {
                requests.push((*object_id, None));
            }
        }
        if requests.is_empty() {
            return Ok(HashMap::new());
        }
        // Pairs answers with requests by position, which `objects_by_id` is documented to allow,
        // and checks that each one is the object requested in its position.
        let fetched = self
            .client
            .objects_by_id(&requests)
            .await
            .map_err(TransactionBuilderError::client)?;
        if fetched.len() > requests.len() {
            return Err(LookupError::ExtraObjects {
                requested: requests.len(),
                returned: fetched.len(),
            }
            .into());
        }
        let mut fetched = fetched.into_iter();
        requests
            .into_iter()
            .map(|(object_id, _)| {
                let object = fetched
                    .next()
                    .ok_or(LookupError::MissingObject { object_id })?
                    .ok_or_else(|| {
                        TransactionBuilderError::Input(format!("missing object {object_id}"))
                    })?;
                check_object_identity(object_id, &object)?;
                Ok((object_id, object))
            })
            .collect()
    }

    /// Resolve the inputs and commands into a [`TransactionKind`], returning it together with the
    /// gas coins currently set on the builder.
    async fn resolve_kind(
        &mut self,
    ) -> Result<(TransactionKind, Vec<ObjectReference>), TransactionBuilderError> {
        let span = tracing::debug_span!(
            "resolve_inputs",
            gas_objects = self
                .data
                .inputs
                .values()
                .filter(|input| input.is_gas)
                .count(),
        );
        in_span(span, self.resolve_inputs_and_commands()).await
    }

    async fn resolve_inputs_and_commands(
        &mut self,
    ) -> Result<(TransactionKind, Vec<ObjectReference>), TransactionBuilderError> {
        self.data.resolve_gas_arguments()?;
        let taken_inputs: Vec<_> = std::mem::take(&mut self.data.inputs).into_iter().collect();
        let objects = self.fetch_input_objects(&taken_inputs).await?;
        let object = |object_id: ObjectId| {
            objects.get(&object_id).ok_or_else(|| {
                TransactionBuilderError::Input(format!("missing object {object_id}"))
            })
        };

        let mut inputs = Vec::new();
        let mut gas = Vec::new();
        let mut input_map = HashMap::new();
        for (id, input) in taken_inputs {
            match input.kind {
                InputKind::ImmutableOrOwned(object_id) => {
                    let obj = object(object_id)?;

                    if input.is_gas {
                        let obj_ref = match obj.owner() {
                            Owner::Address(_) => obj.object_ref(),
                            _ => {
                                return Err(TransactionBuilderError::WrongGasObject);
                            }
                        };

                        gas.push(obj_ref);
                    } else {
                        let input = match obj.owner() {
                            Owner::Address(_) | Owner::Immutable => {
                                iota_types::Input::ImmutableOrOwned(obj.object_ref())
                            }
                            Owner::Object(parent) => {
                                return Err(TransactionBuilderError::Input(format!(
                                    "object {object_id} is owned by object {parent} and can't be \
                                     used as a transaction input; access it through its parent \
                                     instead"
                                )));
                            }
                            Owner::Shared(v) => iota_types::Input::Shared(SharedObjectReference {
                                object_id,
                                initial_shared_version: *v,
                                mutable: false,
                            }),
                            _ => unimplemented!(
                                "a new Owner enum variant was added and needs to be handled"
                            ),
                        };
                        let idx = inputs.len();
                        inputs.push(input);
                        input_map.insert(id, idx as u16);
                    }
                }
                InputKind::Receiving(object_id) => {
                    if input.is_gas {
                        return Err(TransactionBuilderError::WrongGasObject);
                    }
                    let obj = object(object_id)?;

                    let Owner::Address(_) = obj.owner() else {
                        return Err(TransactionBuilderError::Input(format!(
                            "object {object_id} was passed as receiving, but is not address-owned"
                        )));
                    };
                    let idx = inputs.len();
                    inputs.push(iota_types::Input::Receiving(obj.object_ref()));
                    input_map.insert(id, idx as u16);
                }
                InputKind::Shared { object_id, mutable } => {
                    let obj = object(object_id)?;

                    let input = match obj.owner() {
                        Owner::Shared(version) => {
                            iota_types::Input::Shared(SharedObjectReference {
                                object_id,
                                initial_shared_version: *version,
                                mutable,
                            })
                        }
                        _ => {
                            return Err(TransactionBuilderError::Input(format!(
                                "object {object_id} was passed as shared, but is not"
                            )));
                        }
                    };
                    let idx = inputs.len();
                    inputs.push(input);
                    input_map.insert(id, idx as u16);
                }
                InputKind::Input(inp) => {
                    if input.is_gas {
                        match inp {
                            iota_types::Input::ImmutableOrOwned(obj_ref) => gas.push(obj_ref),
                            _ => return Err(TransactionBuilderError::WrongGasObject),
                        }
                    } else {
                        let idx = inputs.len();
                        inputs.push(inp);
                        input_map.insert(id, idx as u16);
                    }
                }
            };
        }
        let commands = self
            .data
            .commands
            .clone()
            .into_iter()
            .map(|c| c.resolve(&input_map))
            .collect();
        let kind =
            iota_types::TransactionKind::Programmable(ProgrammableTransaction { inputs, commands });
        self.data.objects.extend(objects);
        Ok((kind, gas))
    }

    /// The objects `transaction` reads that a signer can show the user: its gas coins and
    /// immutable, owned or receiving inputs at the versions it references, and its shared inputs,
    /// whose version the transaction leaves to consensus.
    ///
    /// Objects fetched while building are reused, as the transaction references them at the
    /// versions they were fetched at, and the rest are fetched, shared ones at their latest
    /// version. Fails if any object cannot be fetched.
    async fn signing_objects(
        &self,
        transaction: &Transaction,
    ) -> Result<Vec<Object>, TransactionBuilderError> {
        let Transaction::V1(transaction) = transaction else {
            unimplemented!("a new Transaction enum variant was added and needs to be handled")
        };
        let mut requests = transaction
            .gas_payment
            .objects
            .iter()
            .map(|reference| (reference.object_id, Some(reference.version)))
            .collect::<Vec<_>>();
        if let TransactionKind::Programmable(programmable) = &transaction.kind {
            for input in &programmable.inputs {
                match input {
                    iota_types::Input::ImmutableOrOwned(reference)
                    | iota_types::Input::Receiving(reference) => {
                        requests.push((reference.object_id, Some(reference.version)))
                    }
                    iota_types::Input::Shared(shared) => requests.push((shared.object_id, None)),
                    iota_types::Input::Pure(_) => {}
                    _ => {
                        unimplemented!("a new Input enum variant was added and needs to be handled")
                    }
                }
            }
        }

        let missing = requests
            .iter()
            .filter(|(object_id, _)| !self.data.objects.contains_key(object_id))
            .copied()
            .collect::<Vec<_>>();
        let mut fetched = HashMap::new();
        if !missing.is_empty() {
            let objects = self
                .client
                .objects_by_id(&missing)
                .await
                .map_err(TransactionBuilderError::client)?;
            for ((object_id, _), object) in missing.into_iter().zip(objects) {
                if let Some(object) = object {
                    fetched.insert(object_id, object);
                }
            }
        }

        requests
            .iter()
            .map(|(object_id, _)| {
                self.data
                    .objects
                    .get(object_id)
                    .cloned()
                    .or_else(|| fetched.remove(object_id))
                    .ok_or_else(|| {
                        TransactionBuilderError::Input(format!("missing object {object_id}"))
                    })
            })
            .collect()
    }

    async fn resolve_ptb(
        &mut self,
        default_gas: bool,
    ) -> Result<Transaction, TransactionBuilderError> {
        #[cfg(feature = "unstable")]
        self.data.check_transaction_dependency()?;
        #[cfg(feature = "unstable")]
        self.data.check_transaction_dependency_expiration()?;
        if default_gas {
            self.select_default_gas().await?;
        }
        let (kind, gas) = self.resolve_kind().await?;
        let price = match self.data.gas_price {
            Some(price) => price,
            None => self.fetch_gas_price().await?,
        };
        Ok(TransactionV1 {
            kind,
            sender: self.data.sender,
            gas_payment: GasPayment {
                objects: gas,
                owner: self.data.sponsor.unwrap_or(self.data.sender),
                price,
                budget: self.data.gas_budget.unwrap_or(0),
            },
            expiration: self.data.expiration,
        }
        .into())
    }

    /// Fetch the reference gas price, checked against the protocol's maximum.
    async fn fetch_gas_price(&mut self) -> Result<u64, TransactionBuilderError> {
        let span = tracing::debug_span!("fetch_gas_price", gas_price = tracing::field::Empty);
        in_span(span.clone(), async {
            let price = self
                .client
                .reference_gas_price(None)
                .await
                .map_err(TransactionBuilderError::client)?
                .ok_or_else(|| TransactionBuilderError::MissingGasPrice)?;
            span.record("gas_price", price);
            self.check_protocol_limit(MAX_GAS_PRICE_KEY, price).await?;
            Ok(price)
        })
        .await
    }

    /// Convert this builder into a transaction with the given gas budget, used as-is (no estimation
    /// or minimum clamp) and overriding any budget set via [`gas_budget`](Self::gas_budget).
    pub async fn finish_with_budget(
        mut self,
        gas_budget: u64,
    ) -> Result<Transaction, TransactionBuilderError> {
        let span = call_span!("finish_with_budget", self.data);
        async move {
            self.data.gas_budget = Some(gas_budget);
            self.resolve_ptb(true).await
        }
        .instrument(span)
        .await
    }

    /// Convert this builder into a [`TransactionKind`], resolving the inputs with the client but
    /// leaving the gas alone.
    ///
    /// Use this when the gas payment is decided elsewhere — a wallet that picks the gas coins
    /// itself, or a caller that needs the kind to estimate a budget before it can pick them. Unlike
    /// [`finish`](Self::finish), no gas coins are selected, no budget is estimated and no gas price
    /// is fetched, so this costs nothing beyond resolving the inputs. Any gas set with
    /// [`gas`](Self::gas) or [`gas_refs`](Self::gas_refs), and the sponsor, price, budget and
    /// expiration, are not part of a [`TransactionKind`] and are dropped.
    #[cfg_attr(
        feature = "unstable",
        doc = "If a [`transaction_dependency`](Self::transaction_dependency) is set, the",
        doc = "transaction made from the kind needs an epoch expiration."
    )]
    /// # Example
    ///
    /// ```
    /// # use iota_sdk_transaction_builder::TestClient;
    /// use std::str::FromStr;
    ///
    /// use iota_sdk_transaction_builder::TransactionBuilder;
    /// use iota_types::{Address, ObjectId, TransactionKind};
    ///
    /// # #[tokio::main(flavor = "current_thread")]
    /// # async fn main() -> eyre::Result<()> {
    /// # let client = TestClient;
    /// let sender =
    ///     Address::from_str("0xda1820edf693ee32b5729907b9b2ec8e64980ee8c008c17e89cfb4e5ecd72151")?;
    /// let to_address =
    ///     Address::from_str("0x0000a4984bd495d4346fa208ddff4f5d5e5ad48c21dec631ddebc99809f16900")?;
    /// let coin =
    ///     ObjectId::from_str("0xe0e45ecb12ddca5f0d5192d2ee9e7f711959aa98614f9905e1e25c612ffd99a2")?;
    ///
    /// let mut builder = TransactionBuilder::new(sender).with_client(client);
    /// builder.transfer_objects(to_address, [coin]);
    ///
    /// let kind: TransactionKind = builder.finish_kind().await?;
    /// # Ok(())
    /// # }
    /// ```
    pub async fn finish_kind(mut self) -> Result<TransactionKind, TransactionBuilderError> {
        let span = call_span!("finish_kind", self.data);
        async move {
            #[cfg(feature = "unstable")]
            self.data.check_transaction_dependency()?;
            let (kind, _gas) = self.resolve_kind().await?;
            Ok(kind)
        }
        .instrument(span)
        .await
    }

    async fn check_protocol_limit(
        &mut self,
        key: &str,
        value: u64,
    ) -> Result<(), TransactionBuilderError> {
        let limit = match self.protocol_config_attribute::<u64>(key).await {
            Ok(limit) => limit,
            Err(TransactionBuilderError::MissingProtocolValue { .. }) => return Ok(()),
            Err(e) => return Err(e),
        };
        if value > limit {
            return Err(TransactionBuilderError::GasAboveProtocolLimit {
                name: key.to_owned(),
                value,
                limit,
            });
        }
        Ok(())
    }

    /// Read one protocol-config attribute, fetching the config from the client on first use and
    /// reusing it for the rest of the build.
    async fn protocol_config_attribute<T: std::str::FromStr>(
        &mut self,
        key: &str,
    ) -> Result<T, TransactionBuilderError> {
        if self.protocol_config.is_none() {
            self.protocol_config = Some(
                self.client
                    .protocol_config()
                    .await
                    .map_err(TransactionBuilderError::client)?,
            );
        }
        self.protocol_config
            .as_ref()
            .unwrap()
            .attribute(key)
            .ok_or_else(|| TransactionBuilderError::MissingProtocolValue {
                name: key.to_owned(),
            })
            .and_then(|value| {
                value
                    .parse::<T>()
                    .map_err(|_| TransactionBuilderError::InvalidProtocolValue {
                        name: key.to_owned(),
                        value: value.to_owned(),
                    })
            })
    }
}

impl<C: TransactionBuilderLedgerClient + TransactionBuilderSimulationClient, L>
    TransactionBuilder<C, L>
{
    async fn finish_internal(&mut self) -> Result<Transaction, TransactionBuilderError> {
        let mut txn = self.resolve_ptb(true).await?;
        if self.data.gas_budget.is_none() {
            let budget = self.estimate_budget(&txn).await?;
            let Transaction::V1(txn) = &mut txn else {
                unimplemented!("a new Transaction enum variant was added and needs to be handled")
            };
            txn.gas_payment.budget = budget;
        }

        Ok(txn)
    }

    /// Estimate the gas budget of `txn` by simulating it, raised to the network's minimum.
    async fn estimate_budget(&mut self, txn: &Transaction) -> Result<u64, TransactionBuilderError> {
        let Transaction::V1(txn_v1) = txn else {
            unimplemented!("a new Transaction enum variant was added and needs to be handled")
        };
        let span = tracing::debug_span!(
            "estimate_budget",
            gas_price = txn_v1.gas_payment.price,
            gas_budget = tracing::field::Empty,
        );
        in_span(span.clone(), async {
            let estimate = self
                .client
                .estimate_transaction_budget(txn)
                .await
                .map_err(TransactionBuilderError::client)?
                .ok_or(TransactionBuilderError::MissingGasBudget)?;
            // The network enforces a minimum gas budget of base_tx_cost_fixed * gas_price. The
            // dry-run estimate can return a value below this minimum, so we clamp it.
            let min_gas_budget = self
                .protocol_config_attribute::<u64>(BASE_TX_COST_FIXED_KEY)
                .await?;
            let budget = estimate.max(txn_v1.gas_payment.price.saturating_mul(min_gas_budget));
            span.record("gas_budget", budget);
            self.check_protocol_limit(MAX_TX_GAS_KEY, budget).await?;
            Ok(budget)
        })
        .await
    }

    /// Convert this builder into a transaction.
    ///
    /// When no gas budget was set, it is estimated by simulating the transaction via the client
    /// ([`estimate_transaction_budget`](TransactionBuilderSimulationClient::estimate_transaction_budget)).
    /// To build with an explicit budget on a client without simulation support, use
    /// [`finish_with_budget`](TransactionBuilder::finish_with_budget).
    pub async fn finish(mut self) -> Result<Transaction, TransactionBuilderError> {
        let span = call_span!("finish", self.data);
        self.finish_internal().instrument(span).await
    }

    /// Dry run the transaction.
    pub async fn dry_run(
        mut self,
        skip_checks: bool,
    ) -> Result<C::DryRunResult, TransactionBuilderError> {
        let span = call_span!("dry_run", self.data);
        async move {
            let txn = self.resolve_ptb(false).await?;
            let gas_price = {
                let Transaction::V1(txn) = &txn else {
                    unimplemented!(
                        "a new Transaction enum variant was added and needs to be handled"
                    )
                };
                if !txn.gas_payment.objects.is_empty() && txn.gas_payment.budget == 0 {
                    return Err(TransactionBuilderError::DryRun(
                        "gas coins were provided without a gas budget".to_owned(),
                    ));
                }
                txn.gas_payment.price
            };
            // The budget the caller set, as the transaction holds 0 for none.
            let span = tracing::debug_span!(
                "dry_run_transaction",
                gas_budget = self.data.gas_budget,
                gas_price,
                digest = %txn.digest(),
            );
            in_span(span, async {
                self.client
                    .dry_run_transaction(&txn, skip_checks)
                    .await
                    .map_err(TransactionBuilderError::client)
            })
            .await
        }
        .instrument(span)
        .await
    }
}

impl<C: TransactionBuilderClient, L> TransactionBuilder<C, L> {
    /// Execute the transaction and optionally wait for finalization.
    ///
    /// If the wait fails, the error is returned although the transaction was executed, and its
    /// effects are lost. To keep them, pass `None` and call the client's
    /// [`wait_for_transaction`](crate::TransactionBuilderExecutionClient::wait_for_transaction)
    /// afterwards.
    pub async fn execute(
        mut self,
        signer: &impl TransactionSigner,
        wait_for: impl Into<Option<WaitForTransaction>>,
    ) -> Result<TransactionEffects, TransactionBuilderError> {
        let span = call_span!("execute", self.data);
        async move {
            let wait_for = wait_for.into();
            let txn = self.finish_internal().await?;
            let span = transaction_span!("execute_transaction", &txn, digest = %txn.digest());
            in_span(span, async {
                let objects = if signer.uses_objects() {
                    self.signing_objects(&txn).await?
                } else {
                    Vec::new()
                };
                let signature = signer
                    .sign_with_objects(&txn, &objects)
                    .await
                    .map_err(TransactionBuilderError::signature)?;

                self.client
                    .execute_transaction(&[signature], &txn, wait_for)
                    .await
                    .map_err(TransactionBuilderError::client)
            })
            .await
        }
        .instrument(span)
        .await
    }

    /// Execute the transaction with its gas paid by `sponsor`, and wait for finalization.
    ///
    /// The sponsor keeps its own key and submits the transaction itself; when you hold the
    /// sponsor's key instead, use
    /// [`execute_with_sponsor_signer`](Self::execute_with_sponsor_signer).
    ///
    /// The sponsor supplies the whole gas payment, so the builder does not look up the sender's
    /// coins; setting gas coins with [`gas`](Self::gas) or an address with
    /// [`sponsor`](Self::sponsor) conflicts with that and is rejected. When no budget was set with
    /// [`gas_budget`](Self::gas_budget) it is estimated by simulating the transaction before the
    /// gas is reserved. A reservation that names the sender as the gas owner is rejected before the
    /// transaction is signed.
    ///
    /// # Example
    ///
    /// ```no_run
    /// # use iota_sdk_transaction_builder::{GasStation, TestClient, TransactionBuilder};
    /// # use iota_crypto::ed25519::Ed25519PrivateKey;
    /// # use iota_types::Address;
    /// # #[tokio::main(flavor = "current_thread")]
    /// # async fn main() -> eyre::Result<()> {
    /// # let client = TestClient;
    /// # let keypair = Ed25519PrivateKey::new([9; 32]);
    /// let station = GasStation::new("http://0.0.0.0:9527".parse()?);
    ///
    /// let mut builder =
    ///     TransactionBuilder::new(keypair.public_key().derive_address()).with_client(client);
    /// builder
    ///     .move_call(Address::STD, "u64", "sqrt")
    ///     .arguments([64u64]);
    ///
    /// let effects = builder.execute_with_gas_sponsor(&station, &keypair).await?;
    /// # Ok(())
    /// # }
    /// ```
    pub async fn execute_with_gas_sponsor(
        mut self,
        sponsor: &impl GasSponsor,
        signer: &impl TransactionSigner,
    ) -> Result<TransactionEffects, TransactionBuilderError> {
        let span = call_span!("execute_with_gas_sponsor", self.data);
        async move {
            if let Some(sponsor_address) = self.data.sponsor {
                return Err(TransactionBuilderError::SponsorAddressConflict {
                    sponsor: sponsor_address,
                });
            }

            // Build without picking the sender's gas coins; the sponsor pays.
            let mut txn = self.resolve_ptb(false).await?;
            match &txn {
                Transaction::V1(txn_v1) => {
                    if !txn_v1.gas_payment.objects.is_empty() {
                        return Err(TransactionBuilderError::SponsorGasConflict);
                    }

                    if self.data.gas_budget.is_none() {
                        txn.as_mut_v1().gas_payment.budget = self.estimate_budget(&txn).await?;
                    };

                    let span = transaction_span!(
                        "execute_transaction",
                        &txn,
                        digest = tracing::field::Empty
                    );
                    in_span(span.clone(), async {
                        let digest =
                            execute_sponsored_v1(txn, sponsor, signer, &span, async |txn| {
                                if signer.uses_objects() {
                                    self.signing_objects(txn).await
                                } else {
                                    Ok(Vec::new())
                                }
                            })
                            .await?;

                        self.client
                            .wait_for_transaction(digest, WaitForTransaction::Finalized)
                            .await
                            .map_err(TransactionBuilderError::client)?;
                        self.client
                            .transaction_effects(digest)
                            .await
                            .map_err(TransactionBuilderError::client)?
                            .ok_or(TransactionBuilderError::MissingTransaction(digest))
                    })
                    .await
                }
                _ => unimplemented!(
                    "a new Transaction enum variant was added and needs to be handled"
                ),
            }
        }
        .instrument(span)
        .await
    }

    /// Execute the transaction with both the sender's and the sponsor's signature, and optionally
    /// wait for finalization.
    ///
    /// If the wait fails, the error is returned although the transaction was executed, and its
    /// effects are lost. To keep them, pass `None` and call the client's
    /// [`wait_for_transaction`](crate::TransactionBuilderExecutionClient::wait_for_transaction)
    /// afterwards.
    ///
    /// Use this when you hold the sponsor's key: both signatures are produced here and the
    /// transaction goes out through the client. The sponsor's address must be set with
    /// [`sponsor`](Self::sponsor), which is also where the gas coins are drawn from. When the
    /// sponsor is a service that keeps its own key and submits for you, use
    /// [`execute_with_gas_sponsor`](Self::execute_with_gas_sponsor) instead.
    pub async fn execute_with_sponsor_signer(
        mut self,
        signer: &impl TransactionSigner,
        sponsor_signer: &impl TransactionSigner,
        wait_for: impl Into<Option<WaitForTransaction>>,
    ) -> Result<TransactionEffects, TransactionBuilderError> {
        let span = call_span!("execute_with_sponsor_signer", self.data);
        async move {
            let wait_for = wait_for.into();
            let txn = self.finish_internal().await?;
            let span = transaction_span!("execute_transaction", &txn, digest = %txn.digest());
            in_span(span, async {
                let objects = if signer.uses_objects() || sponsor_signer.uses_objects() {
                    self.signing_objects(&txn).await?
                } else {
                    Vec::new()
                };

                let signatures = vec![
                    signer
                        .sign_with_objects(&txn, &objects)
                        .await
                        .map_err(TransactionBuilderError::signature)?,
                    sponsor_signer
                        .sign_with_objects(&txn, &objects)
                        .await
                        .map_err(TransactionBuilderError::signature)?,
                ];

                self.client
                    .execute_transaction(&signatures, &txn, wait_for)
                    .await
                    .map_err(TransactionBuilderError::client)
            })
            .await
        }
        .instrument(span)
        .await
    }
}

impl<C> TransactionBuilder<C, MoveCall> {
    /// The move call this builder state refers to.
    fn move_call_mut(&mut self) -> &mut MoveCall {
        let command = self.data.state_command() as usize;
        let Command::MoveCall(move_call) = &mut self.data.commands[command] else {
            unreachable!("the move call state is only reachable through a move call command");
        };
        move_call
    }

    /// Set the call params. Optional.
    pub fn arguments<U: PTBArgumentList>(&mut self, params: U) -> &mut Self {
        let args = self.apply_arguments(params);
        self.move_call_mut().arguments = args;
        self
    }
}

impl<C> TransactionBuilder<C, MoveCall> {
    /// Set the generic type arguments. Optional.
    pub fn generics<G: MoveTypes>(&mut self) -> &mut Self {
        self.move_call_mut().type_arguments = G::type_tags();
        self
    }

    /// Set the type arguments manually. Optional.
    pub fn type_tags(&mut self, tags: impl IntoIterator<Item = TypeTag>) -> &mut Self {
        self.move_call_mut().type_arguments = tags.into_iter().collect();
        self
    }
}

impl<C> TransactionBuilder<C, Publish> {
    /// Get the package ID from the UpgradeCap so that it can be used for future commands.
    pub fn package_id(&mut self, name: impl AssignedResult) -> &mut TransactionBuilder<C> {
        let cap = self.result();
        self.move_call(Address::FRAMEWORK, "package", "upgrade_package")
            .arguments([cap])
            .assign(name)
            .reset()
    }

    /// Finish the publish call and return the UpgradeCap.
    pub fn upgrade_cap(&mut self, name: impl AssignedResult) -> &mut TransactionBuilder<C> {
        name.push_assigned_results(&mut self.data);

        self.reset()
    }
}

impl<C, L: Into<Command>> TransactionBuilder<C, L> {
    /// Assign a name to the result of the command this builder state refers to.
    pub fn assign(&mut self, name: impl AssignedResults) -> &mut Self {
        name.push_assigned_results(&mut self.data);
        self
    }

    /// Get the argument representing the command this builder state refers to.
    pub fn result(&mut self) -> Argument {
        Argument::Result(self.data.state_command())
    }
}

impl<C> TransactionBuilder<C, DivideCoin> {
    /// Set the type of the coin being divided: the `T` of `0x2::coin::Coin<T>`, not the coin type
    /// itself.
    ///
    /// Use [`coin_type_tag`](Self::coin_type_tag) for a type only known at runtime.
    pub fn coin_type<G: MoveType>(&mut self) -> &mut TransactionBuilder<C> {
        self.state_change::<MoveCall>().generics::<G>().reset()
    }

    /// Set the type of the coin being divided from a [`TypeTag`]: the `T` of `0x2::coin::Coin<T>`,
    /// not the coin type itself.
    pub fn coin_type_tag(&mut self, type_tag: TypeTag) -> &mut TransactionBuilder<C> {
        self.state_change::<MoveCall>()
            .type_tags([type_tag])
            .reset()
    }
}

/// Reserve gas for a V1 `txn` from `sponsor`, sign it with the objects `signing_objects` returns
/// for the transaction with its gas set, and have the sponsor execute it, returning the digest of
/// the signed transaction, which is also recorded on `span`.
async fn execute_sponsored_v1(
    mut txn: Transaction,
    sponsor: &impl GasSponsor,
    signer: &impl TransactionSigner,
    span: &tracing::Span,
    signing_objects: impl AsyncFnOnce(&Transaction) -> Result<Vec<Object>, TransactionBuilderError>,
) -> Result<TransactionDigest, TransactionBuilderError> {
    let (reservation, SponsoredGas { owner, objects }) = sponsor
        .reserve_gas(&txn)
        .await
        .map_err(TransactionBuilderError::gas_sponsor)?;
    if owner == txn.as_v1().sender {
        return Err(TransactionBuilderError::SponsorIsSender { sender: owner });
    }
    {
        txn.as_mut_v1().gas_payment.owner = owner;
        txn.as_mut_v1().gas_payment.objects = objects;
    }

    let objects = signing_objects(&txn).await?;
    let signature = signer
        .sign_with_objects(&txn, &objects)
        .await
        .map_err(TransactionBuilderError::signature)?;

    let digest = txn.digest();
    span.record("digest", tracing::field::display(digest));
    let sponsor_digest = sponsor
        .execute_reserved(reservation, &txn, &signature)
        .await
        .map_err(TransactionBuilderError::gas_sponsor)?;
    if sponsor_digest != digest {
        return Err(TransactionBuilderError::SponsorDigestMismatch {
            expected: digest,
            got: sponsor_digest,
        });
    }
    Ok(digest)
}

#[cfg(test)]
mod tests {
    use iota_types::{ObjectDigest, Version};

    use super::*;

    /// `divide_coin` calls for IOTA unless a coin type is set on it.
    #[test]
    fn divide_coin_defaults_to_iota() {
        let sender: Address = "0xc574ea804d9c1a27c886312e96c0e2c9cfd71923ebaeb3000d04b5e65fca2793"
            .parse()
            .unwrap();
        let coin = ObjectId::new([1; 32]);
        let other_coin_type = StructTag::new(
            Address::FRAMEWORK,
            Identifier::new("cert").unwrap(),
            Identifier::new("CERT").unwrap(),
            Vec::new(),
        );

        let mut builder = TransactionBuilder::new(sender);
        builder.divide_coin(coin, 3);
        builder
            .divide_coin(coin, 3)
            .coin_type_tag(other_coin_type.clone().into());

        let [iota_call, overridden] = builder
            .data
            .commands
            .iter()
            .map(|command| match command {
                Command::MoveCall(move_call) => move_call.type_arguments.as_slice(),
                _ => panic!("expected two move calls"),
            })
            .collect::<Vec<_>>()[..]
        else {
            panic!("expected two commands");
        };
        assert_eq!(iota_call, [TypeTag::Struct(Box::new(StructTag::new_gas()))]);
        assert_eq!(overridden, [TypeTag::Struct(Box::new(other_coin_type))]);
    }

    /// A command state addresses the command it was entered with, even when another command is
    /// added before the state's setters are called.
    #[test]
    fn state_setters_target_their_own_command() {
        let sender: Address = "0xc574ea804d9c1a27c886312e96c0e2c9cfd71923ebaeb3000d04b5e65fca2793"
            .parse()
            .unwrap();

        let mut builder = TransactionBuilder::new(sender);
        let call = builder.move_call(Address::FRAMEWORK, "pay", "divide_and_keep");
        // Added while the move call state is still held, so it, not the move call, is the last
        // command from here on.
        call.transfer_objects(sender, [ObjectId::new([1; 32])]);
        call.generics::<u64>().assign("divided");

        let [Command::MoveCall(move_call), Command::TransferObjects(_)] =
            &builder.data.commands[..]
        else {
            panic!("expected a move call followed by a transfer");
        };
        assert_eq!(move_call.type_arguments, vec![TypeTag::U64]);
        assert!(matches!(
            builder.data.assigned_results.get("divided"),
            Some(Argument::Result(0))
        ));
    }

    /// Gas selection finds the coins that commands name by the object id of each input.
    #[test]
    fn resolved_inputs_report_their_object_id() {
        let object_ref = ObjectReference::new(
            ObjectId::new([1; ObjectId::LENGTH]),
            Version::from_u64(2),
            ObjectDigest::new([3; 32]),
        );
        let shared = SharedObjectReference {
            object_id: ObjectId::CLOCK,
            initial_shared_version: Version::from_u64(1),
            mutable: false,
        };
        let object_id = |input| {
            Input::new(InputKind::Input(input), false)
                .object_id()
                .copied()
        };

        assert_eq!(object_id(iota_types::Input::Pure(vec![1])), None);
        assert_eq!(
            object_id(iota_types::Input::ImmutableOrOwned(object_ref)),
            Some(object_ref.object_id)
        );
        assert_eq!(
            object_id(iota_types::Input::Receiving(object_ref)),
            Some(object_ref.object_id)
        );
        assert_eq!(
            object_id(iota_types::Input::Shared(shared)),
            Some(ObjectId::CLOCK)
        );
    }

    /// Verify that `TryFrom<Transaction>` preserves input ordering: non-gas inputs occupy
    /// `BTreeMap` keys `0..n` matching their original positions, gas inputs follow with keys
    /// `n..n+m`, and `Argument::Input(i)` indices in commands continue to point at the same input.
    #[test]
    fn try_from_preserves_input_indices() {
        let sender: Address = "0xc574ea804d9c1a27c886312e96c0e2c9cfd71923ebaeb3000d04b5e65fca2793"
            .parse()
            .unwrap();
        let object_ref = |seed: u8| {
            let mut id_bytes = [0u8; 32];
            id_bytes[0] = seed;
            ObjectReference::new(
                ObjectId::new(id_bytes),
                Version::from_u64(seed as u64 + 1),
                ObjectDigest::new([seed; 32]),
            )
        };

        // Three distinct inputs; commands deliberately reference them out of order so a
        // re-numbering bug would surface.
        let original_inputs = vec![
            iota_types::Input::Pure(bcs::to_bytes(&42u64).unwrap()),
            iota_types::Input::ImmutableOrOwned(object_ref(1)),
            iota_types::Input::Pure(bcs::to_bytes(&7u64).unwrap()),
        ];
        let original_commands = vec![iota_types::Command::SplitCoins(iota_types::SplitCoins {
            coin: iota_types::Argument::Input(1),
            amounts: vec![
                iota_types::Argument::Input(2),
                iota_types::Argument::Input(0),
            ],
        })];
        let gas_coins = vec![object_ref(98), object_ref(99)];

        let txn = Transaction::V1(TransactionV1 {
            kind: TransactionKind::Programmable(ProgrammableTransaction {
                inputs: original_inputs.clone(),
                commands: original_commands,
            }),
            sender,
            gas_payment: GasPayment {
                objects: gas_coins.clone(),
                owner: sender,
                price: 1000,
                budget: 5_000_000,
            },
            expiration: TransactionExpiration::None,
        });

        let rebuilt = TransactionBuilder::try_from(txn).unwrap();

        // Keys are 0..n+m in order; non-gas first, gas appended.
        let keys: Vec<_> = rebuilt.data.inputs.keys().copied().collect();
        let n = original_inputs.len();
        let m = gas_coins.len();
        assert_eq!(keys, (0..n + m).collect::<Vec<_>>());

        // Non-gas inputs at keys 0..n match the originals byte-for-byte.
        for (i, expected) in original_inputs.iter().enumerate() {
            let stored = &rebuilt.data.inputs[&i];
            assert!(!stored.is_gas, "input {i} should not be flagged as gas");
            let InputKind::Input(actual) = &stored.kind else {
                panic!("input {i}: expected InputKind::Input");
            };
            assert_eq!(actual, expected);
        }

        // Gas inputs at keys n..n+m are flagged is_gas and round-trip through
        // InputKind::Input(ImmutableOrOwned).
        for (offset, expected) in gas_coins.iter().enumerate() {
            let key = n + offset;
            let stored = &rebuilt.data.inputs[&key];
            assert!(stored.is_gas, "input {key} should be flagged as gas");
            let InputKind::Input(iota_types::Input::ImmutableOrOwned(actual)) = &stored.kind else {
                panic!("gas input {key}: expected ImmutableOrOwned");
            };
            assert_eq!(actual, expected);
        }

        // Argument::Input indices in commands are untouched.
        let Command::SplitCoins(split) = &rebuilt.data.commands[0] else {
            panic!("expected SplitCoins command");
        };
        assert!(matches!(split.coin, Argument::Input(1)));
        assert!(matches!(split.amounts[0], Argument::Input(2)));
        assert!(matches!(split.amounts[1], Argument::Input(0)));
    }

    /// `pay` merges all coins into the first one, splits all amounts off it in a single command,
    /// and groups repeated recipients into one transfer command each.
    #[test]
    fn pay_merges_into_first_coin_and_groups_recipients() {
        let sender: Address = "0xc574ea804d9c1a27c886312e96c0e2c9cfd71923ebaeb3000d04b5e65fca2793"
            .parse()
            .unwrap();
        let recipient_a: Address =
            "0x0000a4984bd495d4346fa208ddff4f5d5e5ad48c21dec631ddebc99809f16900"
                .parse()
                .unwrap();
        let recipient_b: Address =
            "0x111ff11c96e2c9b19d2c47ab973012483b136dfbfee55f79b32ed4980e6ef11c"
                .parse()
                .unwrap();
        let coin_id = |seed: u8| {
            let mut id_bytes = [0u8; 32];
            id_bytes[0] = seed;
            ObjectId::new(id_bytes)
        };
        let coins = [coin_id(0), coin_id(1), coin_id(2)];

        let mut builder = TransactionBuilder::new(sender);
        builder.pay(
            coins,
            [
                (recipient_a, 100u64),
                (recipient_b, 200),
                (recipient_a, 300),
            ],
        );

        let commands = &builder.data.commands;
        assert_eq!(commands.len(), 4);

        // The remaining coins are merged into the first one.
        let Command::MergeCoins(merge) = &commands[0] else {
            panic!("expected MergeCoins command");
        };
        let Argument::Input(primary) = merge.coin else {
            panic!("expected the primary coin to be an input");
        };
        assert_eq!(
            builder.data.inputs[&primary].kind.object_id(),
            Some(coins[0])
        );
        assert_eq!(merge.coins_to_merge.len(), 2);

        // All amounts are split off the merged coin in a single command.
        let Command::SplitCoins(split) = &commands[1] else {
            panic!("expected SplitCoins command");
        };
        assert!(matches!(split.coin, Argument::Input(i) if i == primary));
        assert_eq!(split.amounts.len(), 3);

        // The repeated recipient gets a single transfer command with both of its split coins.
        let Command::TransferObjects(transfer_a) = &commands[2] else {
            panic!("expected TransferObjects command");
        };
        assert!(matches!(
            transfer_a.objects[..],
            [Argument::NestedResult(1, 0), Argument::NestedResult(1, 2)]
        ));
        let Command::TransferObjects(transfer_b) = &commands[3] else {
            panic!("expected TransferObjects command");
        };
        assert!(matches!(
            transfer_b.objects[..],
            [Argument::NestedResult(1, 1)]
        ));
    }

    #[test]
    fn send_coins_merges_into_first_coin_and_splits_from_it() {
        let sender: Address = "0xc574ea804d9c1a27c886312e96c0e2c9cfd71923ebaeb3000d04b5e65fca2793"
            .parse()
            .unwrap();
        let recipient: Address =
            "0x0000a4984bd495d4346fa208ddff4f5d5e5ad48c21dec631ddebc99809f16900"
                .parse()
                .unwrap();
        let coin_id = |seed: u8| {
            let mut id_bytes = [0u8; 32];
            id_bytes[0] = seed;
            ObjectId::new(id_bytes)
        };
        let coins = [coin_id(0), coin_id(1), coin_id(2)];

        let mut builder = TransactionBuilder::new(sender);
        builder.send_coins(coins, recipient, 100u64);

        let commands = &builder.data.commands;
        assert_eq!(commands.len(), 3);
        let Command::MergeCoins(merge) = &commands[0] else {
            panic!("expected MergeCoins command");
        };
        let Argument::Input(primary) = merge.coin else {
            panic!("expected the primary coin to be an input");
        };
        assert_eq!(
            builder.data.inputs[&primary].kind.object_id(),
            Some(coins[0])
        );
        assert_eq!(
            merged_object_ids(&builder.data, merge),
            [Some(coins[1]), Some(coins[2])]
        );
        let Command::SplitCoins(split) = &commands[1] else {
            panic!("expected SplitCoins command");
        };
        assert!(matches!(split.coin, Argument::Input(i) if i == primary));
        assert!(
            matches!(split.amounts[..], [amount] if input_kind(&builder.data, amount) == pure(&100u64))
        );
        let Command::TransferObjects(transfer) = &commands[2] else {
            panic!("expected TransferObjects command");
        };
        assert!(matches!(transfer.objects[..], [Argument::Result(1)]));
        assert_eq!(
            input_kind(&builder.data, transfer.address),
            pure(&recipient)
        );
    }

    #[test]
    fn send_coins_without_an_amount_transfers_the_merged_coin() {
        let sender: Address = "0xc574ea804d9c1a27c886312e96c0e2c9cfd71923ebaeb3000d04b5e65fca2793"
            .parse()
            .unwrap();
        let recipient: Address =
            "0x0000a4984bd495d4346fa208ddff4f5d5e5ad48c21dec631ddebc99809f16900"
                .parse()
                .unwrap();
        let coin_id = |seed: u8| {
            let mut id_bytes = [0u8; 32];
            id_bytes[0] = seed;
            ObjectId::new(id_bytes)
        };
        let coins = [coin_id(0), coin_id(1)];

        let mut builder = TransactionBuilder::new(sender);
        builder.send_coins::<_, u64>(coins, recipient, None);

        let commands = &builder.data.commands;
        assert_eq!(commands.len(), 2);
        let Command::MergeCoins(merge) = &commands[0] else {
            panic!("expected MergeCoins command");
        };
        let Argument::Input(primary) = merge.coin else {
            panic!("expected the primary coin to be an input");
        };
        assert_eq!(
            builder.data.inputs[&primary].kind.object_id(),
            Some(coins[0])
        );
        assert_eq!(merged_object_ids(&builder.data, merge), [Some(coins[1])]);
        let Command::TransferObjects(transfer) = &commands[1] else {
            panic!("expected TransferObjects command");
        };
        assert!(matches!(transfer.objects[..], [Argument::Input(i)] if i == primary));
        assert_eq!(
            input_kind(&builder.data, transfer.address),
            pure(&recipient)
        );
    }

    fn input_kind(data: &TransactionBuildData, argument: Argument) -> InputKind {
        let Argument::Input(i) = argument else {
            panic!("expected an input argument");
        };
        data.inputs[&i].kind.clone()
    }

    fn pure<T: Serialize>(value: &T) -> InputKind {
        InputKind::Input(iota_types::Input::pure(value))
    }

    fn merged_object_ids(data: &TransactionBuildData, merge: &MergeCoins) -> Vec<Option<ObjectId>> {
        merge
            .coins_to_merge
            .iter()
            .map(|&coin| input_kind(data, coin).object_id())
            .collect()
    }

    /// `pay_iota` splits the amounts off the gas coin without a merge command.
    #[test]
    fn pay_iota_from_gas_coin() {
        let sender: Address = "0xc574ea804d9c1a27c886312e96c0e2c9cfd71923ebaeb3000d04b5e65fca2793"
            .parse()
            .unwrap();
        let recipient: Address =
            "0x0000a4984bd495d4346fa208ddff4f5d5e5ad48c21dec631ddebc99809f16900"
                .parse()
                .unwrap();

        let mut builder = TransactionBuilder::new(sender);
        builder.pay_iota([(recipient, 100u64), (recipient, 200)]);

        let commands = &builder.data.commands;
        assert_eq!(commands.len(), 2);
        let Command::SplitCoins(split) = &commands[0] else {
            panic!("expected SplitCoins command");
        };
        assert!(matches!(split.coin, Argument::Gas));
        assert_eq!(split.amounts.len(), 2);
        let Command::TransferObjects(transfer) = &commands[1] else {
            panic!("expected TransferObjects command");
        };
        assert!(matches!(
            transfer.objects[..],
            [Argument::NestedResult(0, 0), Argument::NestedResult(0, 1)]
        ));
    }

    /// `pay` with [`Argument::Gas`] as the only coin splits the amounts off the gas coin without a
    /// merge command.
    #[test]
    fn pay_from_gas_coin() {
        let sender: Address = "0xc574ea804d9c1a27c886312e96c0e2c9cfd71923ebaeb3000d04b5e65fca2793"
            .parse()
            .unwrap();
        let recipient: Address =
            "0x0000a4984bd495d4346fa208ddff4f5d5e5ad48c21dec631ddebc99809f16900"
                .parse()
                .unwrap();

        let mut builder = TransactionBuilder::new(sender);
        builder.pay([Argument::Gas], [(recipient, 100u64), (recipient, 200)]);

        let commands = &builder.data.commands;
        assert_eq!(commands.len(), 2);
        let Command::SplitCoins(split) = &commands[0] else {
            panic!("expected SplitCoins command");
        };
        assert!(matches!(split.coin, Argument::Gas));
        assert_eq!(split.amounts.len(), 2);
        let Command::TransferObjects(transfer) = &commands[1] else {
            panic!("expected TransferObjects command");
        };
        assert!(matches!(
            transfer.objects[..],
            [Argument::NestedResult(0, 0), Argument::NestedResult(0, 1)]
        ));
    }

    /// `pay_iota` splits the amounts off the gas coin, matching `pay` with [`Argument::Gas`] as the
    /// only coin.
    #[test]
    fn pay_iota_splits_off_gas_coin() {
        let sender: Address = "0xc574ea804d9c1a27c886312e96c0e2c9cfd71923ebaeb3000d04b5e65fca2793"
            .parse()
            .unwrap();
        let recipient: Address =
            "0x0000a4984bd495d4346fa208ddff4f5d5e5ad48c21dec631ddebc99809f16900"
                .parse()
                .unwrap();

        let mut builder = TransactionBuilder::new(sender);
        builder.pay_iota([(recipient, 100u64)]);

        let commands = &builder.data.commands;
        assert_eq!(commands.len(), 2);
        let Command::SplitCoins(split) = &commands[0] else {
            panic!("expected SplitCoins command");
        };
        assert!(matches!(split.coin, Argument::Gas));
        assert_eq!(split.amounts.len(), 1);
        assert!(matches!(commands[1], Command::TransferObjects(_)));
    }

    /// With nothing to pay there is nothing to merge or split either, so no commands and no inputs
    /// are added.
    #[test]
    fn pay_without_payments_adds_nothing() {
        let sender = Address::random();
        let coin_id = |seed: u8| ObjectId::new([seed; ObjectId::LENGTH]);

        let mut builder = TransactionBuilder::new(sender);
        builder.pay([coin_id(1), coin_id(2)], [] as [(Address, u64); 0]);

        assert!(builder.data.commands.is_empty());
        assert!(builder.data.inputs.is_empty());
    }

    /// A gas coin is paid as gas rather than passed as an input, so a command argument naming one
    /// can only resolve to [`Argument::Gas`] — which stands for every gas coin smashed together,
    /// not the one coin that was named.
    mod gas_arguments {
        use super::*;

        fn sender() -> Address {
            "0xc574ea804d9c1a27c886312e96c0e2c9cfd71923ebaeb3000d04b5e65fca2793"
                .parse()
                .unwrap()
        }

        fn recipient(seed: u8) -> Address {
            Address::new([seed; 32])
        }

        fn coin(seed: u8) -> ObjectReference {
            ObjectReference::new(
                ObjectId::new([seed; ObjectId::LENGTH]),
                Version::from_u64(seed as u64 + 1),
                ObjectDigest::new([seed; 32]),
            )
        }

        fn programmable(txn: Transaction) -> (ProgrammableTransaction, GasPayment) {
            let Transaction::V1(txn) = txn else {
                panic!("expected a V1 transaction");
            };
            let TransactionKind::Programmable(ptb) = txn.kind else {
                panic!("expected a programmable transaction");
            };
            (ptb, txn.gas_payment)
        }

        fn transfer_command(ptb: &ProgrammableTransaction) -> &iota_types::TransferObjects {
            let [iota_types::Command::TransferObjects(transfer)] = &ptb.commands[..] else {
                panic!("expected a single TransferObjects command");
            };
            transfer
        }

        /// Transferring one of two gas coins would transfer both, because they are smashed into a
        /// single coin first. Report that instead of widening the transfer.
        #[test]
        fn transferring_only_some_gas_coins_is_rejected() {
            let mut builder = TransactionBuilder::new(sender());
            builder.transfer_objects(recipient(1), [coin(10)]);
            builder.gas([coin(10), coin(11)]);
            builder.gas_price(1000);

            let error = builder.finish().unwrap_err();
            let TransactionBuilderError::IncompleteGasTransfer {
                transferred,
                missing,
            } = error
            else {
                panic!("expected IncompleteGasTransfer, got {error}");
            };
            assert_eq!(transferred, coin(10).object_id);
            assert_eq!(missing, coin(11).object_id);
        }

        /// Transferring every gas coin is what the caller asked for: the arguments collapse into
        /// the single [`Argument::Gas`] that stands for the smashed coin, and the coins stay in the
        /// gas payment.
        #[test]
        fn transferring_every_gas_coin_collapses_to_one_gas_argument() {
            let mut builder = TransactionBuilder::new(sender());
            builder.transfer_objects(recipient(1), [coin(10), coin(11)]);
            builder.gas([coin(10), coin(11)]);
            builder.gas_price(1000);

            let (ptb, gas_payment) = programmable(builder.finish().unwrap());
            assert_eq!(transfer_command(&ptb).objects, [iota_types::Argument::Gas]);
            // Only the recipient address is left as an input.
            assert_eq!(ptb.inputs.len(), 1);
            assert_eq!(gas_payment.objects, [coin(10), coin(11)]);
        }

        /// Objects transferred alongside the gas coins keep their own inputs, and the gas coins
        /// collapse in place.
        #[test]
        fn transferring_every_gas_coin_alongside_other_objects() {
            let mut builder = TransactionBuilder::new(sender());
            builder.transfer_objects(recipient(1), [coin(10), coin(12), coin(11)]);
            builder.gas([coin(10), coin(11)]);
            builder.gas_price(1000);

            let (ptb, _) = programmable(builder.finish().unwrap());
            assert_eq!(
                transfer_command(&ptb).objects,
                [iota_types::Argument::Gas, iota_types::Argument::Input(0)]
            );
            assert_eq!(ptb.inputs[0], iota_types::Input::ImmutableOrOwned(coin(12)));
        }

        /// A caller that writes [`Argument::Gas`] itself has already asked for the whole gas
        /// payment, so the transfer is left as it is.
        #[test]
        fn explicit_gas_argument_transfers_the_whole_payment() {
            let mut builder = TransactionBuilder::new(sender());
            builder.transfer_objects(recipient(1), [Argument::Gas]);
            builder.gas([coin(10), coin(11)]);
            builder.gas_price(1000);

            let (ptb, gas_payment) = programmable(builder.finish().unwrap());
            assert_eq!(transfer_command(&ptb).objects, [iota_types::Argument::Gas]);
            assert_eq!(gas_payment.objects, [coin(10), coin(11)]);
        }

        /// The smashed coin can only be transferred once, so two commands cannot both transfer it.
        #[test]
        fn two_commands_transferring_the_gas_coin_are_rejected() {
            let mut builder = TransactionBuilder::new(sender());
            builder.transfer_objects(recipient(1), [coin(10)]);
            builder.transfer_objects(recipient(2), [coin(10)]);
            builder.gas([coin(10)]);
            builder.gas_price(1000);

            assert!(matches!(
                builder.finish(),
                Err(TransactionBuilderError::GasCoinTransferredMoreThanOnce)
            ));
        }

        /// A move call takes the coin it is given, so it cannot be handed the whole gas payment in
        /// its place.
        #[test]
        fn gas_coin_as_move_call_argument_is_rejected() {
            let mut builder = TransactionBuilder::new(sender());
            let arguments = builder.apply_arguments([coin(10)]);
            builder.command(Command::MoveCall(MoveCall {
                package: ObjectId::new([9; ObjectId::LENGTH]),
                module: Identifier::new("module").unwrap(),
                function: Identifier::new("function").unwrap(),
                type_arguments: Vec::new(),
                arguments,
            }));
            builder.gas([coin(10)]);
            builder.gas_price(1000);

            let error = builder.finish().unwrap_err();
            let TransactionBuilderError::GasCoinAsArgument { object_id } = error else {
                panic!("expected GasCoinAsArgument, got {error}");
            };
            assert_eq!(object_id, coin(10).object_id);
        }

        /// Merging a gas coin into another coin destroys it, so the whole gas payment cannot stand
        /// in for it.
        #[test]
        fn gas_coin_merged_into_another_coin_is_rejected() {
            let mut builder = TransactionBuilder::new(sender());
            let arguments = builder.apply_arguments([coin(12), coin(10)]);
            builder.command(Command::MergeCoins(MergeCoins {
                coin: arguments[0],
                coins_to_merge: vec![arguments[1]],
            }));
            builder.gas([coin(10)]);
            builder.gas_price(1000);

            assert!(matches!(
                builder.finish(),
                Err(TransactionBuilderError::GasCoinAsArgument { .. })
            ));
        }

        /// Splitting off a gas coin leaves it in place, so it still resolves to the gas argument.
        #[test]
        fn splitting_a_gas_coin_resolves_to_the_gas_argument() {
            let mut builder = TransactionBuilder::new(sender());
            builder.split_coins(coin(10), [1000u64]);
            builder.gas([coin(10)]);
            builder.gas_price(1000);

            let (ptb, _) = programmable(builder.finish().unwrap());
            let [iota_types::Command::SplitCoins(split)] = &ptb.commands[..] else {
                panic!("expected a single SplitCoins command");
            };
            assert_eq!(split.coin, iota_types::Argument::Gas);
        }

        /// Gas coins that no command names are the ordinary case and stay untouched.
        #[test]
        fn gas_coins_kept_out_of_the_commands_are_untouched() {
            let mut builder = TransactionBuilder::new(sender());
            builder.transfer_objects(recipient(1), [coin(12)]);
            builder.gas([coin(10), coin(11)]);
            builder.gas_price(1000);

            let (ptb, gas_payment) = programmable(builder.finish().unwrap());
            assert_eq!(
                transfer_command(&ptb).objects,
                [iota_types::Argument::Input(0)]
            );
            assert_eq!(ptb.inputs[0], iota_types::Input::ImmutableOrOwned(coin(12)));
            assert_eq!(gas_payment.objects, [coin(10), coin(11)]);
        }
    }

    #[cfg(feature = "test-client")]
    mod input_resolution {
        use iota_types::Version;

        use super::*;
        use crate::RecordingClient;

        fn object_id(seed: u8) -> ObjectId {
            ObjectId::new([seed; ObjectId::LENGTH])
        }

        /// Every object input is fetched in one batch, and none of them fall back to a
        /// single-object request.
        #[tokio::test]
        async fn all_inputs_are_fetched_in_one_request() {
            let sender = Address::random();
            let client = RecordingClient::default();

            let mut builder = TransactionBuilder::new(sender).with_client(client.clone());
            builder.transfer_objects(sender, [object_id(1), object_id(2), object_id(3)]);
            builder
                .move_call(Address::FRAMEWORK, "clock", "timestamp_ms")
                .arguments([crate::Shared(ObjectId::CLOCK)]);
            builder.gas_refs([ObjectReference::new(
                object_id(9),
                Version::from_u64(1),
                iota_types::ObjectDigest::new([9; 32]),
            )]);

            builder.finish_kind().await.unwrap();

            assert_eq!(
                client.batches(),
                vec![vec![
                    object_id(1),
                    object_id(2),
                    object_id(3),
                    ObjectId::CLOCK,
                ]],
                "expected a single batch holding every object input"
            );
            assert!(
                client.singles().is_empty(),
                "no input should need a single-object request"
            );
        }

        /// Batched objects are matched back to the input that asked for them, so the shared object
        /// keeps its shared kind.
        #[tokio::test]
        async fn batched_objects_are_matched_to_their_inputs() {
            let sender = Address::random();
            let coin = object_id(1);

            let mut builder =
                TransactionBuilder::new(sender).with_client(RecordingClient::default());
            builder
                .move_call(Address::FRAMEWORK, "clock", "timestamp_ms")
                .arguments((crate::Shared(ObjectId::CLOCK), coin));

            let TransactionKind::Programmable(ptb) = builder.finish_kind().await.unwrap() else {
                panic!("expected a programmable transaction");
            };
            let iota_types::Input::Shared(shared) = &ptb.inputs[0] else {
                panic!("expected the clock to resolve as a shared input");
            };
            assert_eq!(shared.object_id, ObjectId::CLOCK);
            let iota_types::Input::ImmutableOrOwned(owned) = &ptb.inputs[1] else {
                panic!("expected the coin to resolve as an owned input");
            };
            assert_eq!(owned.object_id, coin);
        }

        /// A receiving input given by id reaches the transaction as a receiving input, not as an
        /// owned one.
        #[tokio::test]
        async fn a_receiving_id_resolves_to_a_receiving_input() {
            let sender = Address::random();
            let receivable = object_id(3);

            let mut builder =
                TransactionBuilder::new(sender).with_client(RecordingClient::default());
            builder
                .move_call(Address::FRAMEWORK, "transfer", "public_receive")
                .arguments((object_id(1), crate::Receiving(receivable)));

            let TransactionKind::Programmable(ptb) = builder.finish_kind().await.unwrap() else {
                panic!("expected a programmable transaction");
            };
            let iota_types::Input::Receiving(reference) = &ptb.inputs[1] else {
                panic!("expected the receivable to resolve as a receiving input");
            };
            assert_eq!(reference.object_id, receivable);
            assert_eq!(reference.version, Version::from_u64(1));
        }

        /// Only an address-owned object can be received.
        #[tokio::test]
        async fn a_receiving_id_that_is_not_address_owned_is_rejected() {
            let sender = Address::random();

            let mut builder =
                TransactionBuilder::new(sender).with_client(RecordingClient::default());
            builder
                .move_call(Address::FRAMEWORK, "transfer", "public_receive")
                .arguments((object_id(1), crate::Receiving(ObjectId::CLOCK)));

            let err = builder.finish_kind().await.unwrap_err();
            let TransactionBuilderError::Input(message) = &err else {
                panic!("expected an input error, got {err}");
            };
            assert!(
                message.contains("passed as receiving, but is not address-owned"),
                "unexpected message: {message}"
            );
        }

        /// An object cannot be received and spent as gas in the same transaction. A move call with
        /// a gas coin as argument is rejected earlier by `resolve_gas_arguments`; the transfer of a
        /// gas coin is the one command allowed to consume it, so that is the path on which a
        /// receiving input can still carry the gas flag.
        #[tokio::test]
        async fn a_receiving_id_flagged_as_gas_is_rejected() {
            let sender = Address::random();
            let receivable = object_id(3);

            let mut builder =
                TransactionBuilder::new(sender).with_client(RecordingClient::default());
            builder.transfer_objects(sender, [crate::Receiving(receivable)]);
            builder.gas([receivable]);

            let err = builder.finish_kind().await.unwrap_err();
            assert!(
                matches!(err, TransactionBuilderError::WrongGasObject),
                "expected WrongGasObject, got {err}"
            );
        }

        /// Forwards to [`crate::TestClient`], but reports one id as owned by another object.
        struct ChildObjectClient {
            child: ObjectId,
            parent: ObjectId,
        }

        impl crate::TransactionBuilderClientBase for ChildObjectClient {
            type Error = crate::TestClientError;
        }

        impl TransactionBuilderLedgerClient for ChildObjectClient {
            async fn object(
                &self,
                object_id: ObjectId,
                version: impl Into<Option<Version>>,
            ) -> Result<Option<Object>, Self::Error> {
                let object = crate::TestClient.object(object_id, version).await?;
                Ok(object.map(|object| {
                    if object_id == self.child {
                        Object::new(
                            object.data().clone(),
                            Owner::Object(self.parent),
                            object.previous_transaction(),
                            object.storage_rebate(),
                        )
                    } else {
                        object
                    }
                }))
            }

            async fn objects(
                &self,
                struct_tag: Option<StructTag>,
                owner: Address,
                cursor: Option<Vec<u8>>,
                limit: Option<usize>,
            ) -> Result<crate::ObjectsPage, Self::Error> {
                crate::TestClient
                    .objects(struct_tag, owner, cursor, limit)
                    .await
            }

            async fn reference_gas_price(
                &self,
                epoch: impl Into<Option<u64>>,
            ) -> Result<Option<u64>, Self::Error> {
                crate::TestClient.reference_gas_price(epoch).await
            }

            async fn protocol_config(&self) -> Result<ProtocolConfig, Self::Error> {
                crate::TestClient.protocol_config().await
            }
        }

        /// Forwards to [`crate::TestClient`], but answers gas selection with coins owned by `owner`
        /// instead of the requested owner.
        struct ForeignGasClient {
            owner: Address,
        }

        impl crate::TransactionBuilderClientBase for ForeignGasClient {
            type Error = crate::TestClientError;
        }

        impl TransactionBuilderLedgerClient for ForeignGasClient {
            async fn object(
                &self,
                object_id: ObjectId,
                version: impl Into<Option<Version>>,
            ) -> Result<Option<Object>, Self::Error> {
                crate::TestClient.object(object_id, version).await
            }

            async fn objects(
                &self,
                struct_tag: Option<StructTag>,
                _owner: Address,
                cursor: Option<Vec<u8>>,
                limit: Option<usize>,
            ) -> Result<crate::ObjectsPage, Self::Error> {
                crate::TestClient
                    .objects(struct_tag, self.owner, cursor, limit)
                    .await
            }

            async fn reference_gas_price(
                &self,
                epoch: impl Into<Option<u64>>,
            ) -> Result<Option<u64>, Self::Error> {
                crate::TestClient.reference_gas_price(epoch).await
            }

            async fn protocol_config(&self) -> Result<ProtocolConfig, Self::Error> {
                crate::TestClient.protocol_config().await
            }
        }

        /// Gas selection rejects a coin owned by someone other than the gas owner it asked for.
        #[tokio::test]
        async fn a_gas_coin_with_another_owner_is_rejected() {
            let sender = Address::random();
            let other = Address::random();

            let mut builder =
                TransactionBuilder::new(sender).with_client(ForeignGasClient { owner: other });
            builder.transfer_objects(sender, [object_id(5)]);

            let err = builder.finish_with_budget(1_000_000).await.unwrap_err();
            assert!(
                matches!(
                    err,
                    TransactionBuilderError::Lookup(LookupError::GasCoinOwnerMismatch {
                        requested,
                        returned: Owner::Address(returned),
                        ..
                    }) if requested == sender && returned == other
                ),
                "expected GasCoinOwnerMismatch, got {err}"
            );
        }

        /// An object owned by another object cannot be an owned input.
        #[tokio::test]
        async fn an_object_owned_id_is_rejected() {
            let sender = Address::random();
            let child = object_id(3);

            let mut builder = TransactionBuilder::new(sender).with_client(ChildObjectClient {
                child,
                parent: object_id(4),
            });
            builder.transfer_objects(sender, [child]);

            let err = builder.finish_kind().await.unwrap_err();
            let TransactionBuilderError::Input(message) = &err else {
                panic!("expected an input error, got {err}");
            };
            assert!(
                message.contains(&format!("object {child} is owned by object")),
                "unexpected message: {message}"
            );
        }

        /// A missing object is still reported by its own id.
        #[tokio::test]
        async fn a_missing_object_is_named_in_the_error() {
            let sender = Address::random();
            let absent = object_id(2);
            let client = RecordingClient {
                missing: vec![absent],
                ..Default::default()
            };

            let mut builder = TransactionBuilder::new(sender).with_client(client);
            builder.transfer_objects(sender, [object_id(1), absent]);

            let err = builder.finish_kind().await.unwrap_err();
            assert!(
                err.to_string().contains(&absent.to_string()),
                "error should name the missing object, got: {err}"
            );
        }

        /// Forwards to [`crate::TestClient`], but answers a request for one id with a different
        /// object.
        struct SwappedObjectClient {
            requested: ObjectId,
            answered: ObjectId,
        }

        impl crate::TransactionBuilderClientBase for SwappedObjectClient {
            type Error = crate::TestClientError;
        }

        impl TransactionBuilderLedgerClient for SwappedObjectClient {
            async fn object(
                &self,
                object_id: ObjectId,
                version: impl Into<Option<Version>>,
            ) -> Result<Option<Object>, Self::Error> {
                let object_id = if object_id == self.requested {
                    self.answered
                } else {
                    object_id
                };
                crate::TestClient.object(object_id, version).await
            }

            async fn objects(
                &self,
                struct_tag: Option<StructTag>,
                owner: Address,
                cursor: Option<Vec<u8>>,
                limit: Option<usize>,
            ) -> Result<crate::ObjectsPage, Self::Error> {
                crate::TestClient
                    .objects(struct_tag, owner, cursor, limit)
                    .await
            }

            async fn reference_gas_price(
                &self,
                epoch: impl Into<Option<u64>>,
            ) -> Result<Option<u64>, Self::Error> {
                crate::TestClient.reference_gas_price(epoch).await
            }

            async fn protocol_config(&self) -> Result<ProtocolConfig, Self::Error> {
                crate::TestClient.protocol_config().await
            }
        }

        /// An answer carrying a different object than the one requested does not become the input.
        #[tokio::test]
        async fn an_answer_for_another_object_is_rejected() {
            let sender = Address::random();
            let requested = object_id(5);
            let answered = object_id(6);

            let mut builder = TransactionBuilder::new(sender).with_client(SwappedObjectClient {
                requested,
                answered,
            });
            builder.transfer_objects(sender, [requested]);

            let err = builder.finish_kind().await.unwrap_err();
            assert!(matches!(
                err,
                TransactionBuilderError::Lookup(LookupError::ObjectIdMismatch {
                    requested: r,
                    returned: a
                }) if r == requested && a == answered
            ));
        }

        /// A Move authenticator's account is the object requested, not another shared object the
        /// client answered with.
        #[tokio::test]
        async fn an_answer_for_another_account_is_rejected() {
            let client = SwappedObjectClient {
                requested: ObjectId::CLOCK,
                answered: ObjectId::SYSTEM_STATE,
            };

            let err = crate::MoveAuthenticatorBuilder::new(ObjectId::CLOCK)
                .finish(client)
                .await
                .unwrap_err();
            assert!(matches!(
                err,
                TransactionBuilderError::Lookup(LookupError::ObjectIdMismatch {
                    requested,
                    returned
                }) if requested == ObjectId::CLOCK && returned == ObjectId::SYSTEM_STATE
            ));
        }

        /// Forwards to [`crate::TestClient`], but edits the answers to `objects_by_id` so they no
        /// longer line up with the requests.
        struct EditedAnswerClient(fn(&mut Vec<Option<Object>>));

        impl crate::TransactionBuilderClientBase for EditedAnswerClient {
            type Error = crate::TestClientError;
        }

        impl TransactionBuilderLedgerClient for EditedAnswerClient {
            async fn object(
                &self,
                object_id: ObjectId,
                version: impl Into<Option<Version>>,
            ) -> Result<Option<Object>, Self::Error> {
                crate::TestClient.object(object_id, version).await
            }

            async fn objects_by_id(
                &self,
                object_ids: &[(ObjectId, Option<Version>)],
            ) -> Result<Vec<Option<Object>>, Self::Error> {
                let mut objects = crate::TestClient.objects_by_id(object_ids).await?;
                (self.0)(&mut objects);
                Ok(objects)
            }

            async fn objects(
                &self,
                struct_tag: Option<StructTag>,
                owner: Address,
                cursor: Option<Vec<u8>>,
                limit: Option<usize>,
            ) -> Result<crate::ObjectsPage, Self::Error> {
                crate::TestClient
                    .objects(struct_tag, owner, cursor, limit)
                    .await
            }

            async fn reference_gas_price(
                &self,
                epoch: impl Into<Option<u64>>,
            ) -> Result<Option<u64>, Self::Error> {
                crate::TestClient.reference_gas_price(epoch).await
            }

            async fn protocol_config(&self) -> Result<ProtocolConfig, Self::Error> {
                crate::TestClient.protocol_config().await
            }
        }

        /// A request the client leaves without an answer is reported by its own id.
        #[tokio::test]
        async fn an_answer_short_of_the_requests_is_rejected() {
            let sender = Address::random();
            let unanswered = object_id(2);

            let client = EditedAnswerClient(|objects| {
                objects.pop();
            });
            let mut builder = TransactionBuilder::new(sender).with_client(client);
            builder.transfer_objects(sender, [object_id(1), unanswered]);

            let err = builder.finish_kind().await.unwrap_err();
            assert!(matches!(
                err,
                TransactionBuilderError::Lookup(LookupError::MissingObject {
                    object_id: id
                }) if id == unanswered
            ));
        }

        /// More answers than requests are rejected.
        #[tokio::test]
        async fn an_answer_beyond_the_requests_is_rejected() {
            let sender = Address::random();

            let client = EditedAnswerClient(|objects| objects.push(None));
            let mut builder = TransactionBuilder::new(sender).with_client(client);
            builder.transfer_objects(sender, [object_id(1)]);

            let err = builder.finish_kind().await.unwrap_err();
            assert!(matches!(
                err,
                TransactionBuilderError::Lookup(LookupError::ExtraObjects {
                    requested: 1,
                    returned: 2
                })
            ));
        }
    }

    #[cfg(feature = "test-client")]
    mod finish_kind {
        use iota_types::{ObjectDigest, Version};

        use super::super::*;
        use crate::TestClient;

        /// The gas coin id [`TestClient`] hands out to gas selection.
        const SELECTABLE_GAS_COIN: ObjectId = ObjectId::new([0xee; ObjectId::LENGTH]);

        fn object_ref(seed: u8, version: u64) -> ObjectReference {
            ObjectReference::new(
                ObjectId::new([seed; ObjectId::LENGTH]),
                Version::from_u64(version),
                ObjectDigest::new([seed; 32]),
            )
        }

        fn split_coin_arg(kind: &TransactionKind) -> iota_types::Argument {
            let TransactionKind::Programmable(ptb) = kind else {
                panic!("expected a programmable transaction");
            };
            let [iota_types::Command::SplitCoins(split)] = &ptb.commands[..] else {
                panic!("expected a single SplitCoins command");
            };
            split.coin
        }

        /// Automatic gas selection may claim a coin the caller named, which turns the command's
        /// `Argument::Input` into `Argument::Gas`. `finish_kind` selects no gas, so the command
        /// keeps pointing at the coin.
        #[tokio::test]
        async fn keeps_the_coin_that_gas_selection_would_claim() {
            let sender = Address::random();

            let mut builder = TransactionBuilder::new(sender).with_client(TestClient);
            builder.split_coins(SELECTABLE_GAS_COIN, [1_000u64]);
            let kind = builder.finish_kind().await.unwrap();
            assert_eq!(split_coin_arg(&kind), iota_types::Argument::Input(0));

            let mut builder = TransactionBuilder::new(sender).with_client(TestClient);
            builder.split_coins(SELECTABLE_GAS_COIN, [1_000u64]);
            builder.gas_budget(5_000_000).gas_price(1000);
            let Transaction::V1(txn) = builder.finish().await.unwrap() else {
                panic!("expected a V1 transaction");
            };
            assert_eq!(split_coin_arg(&txn.kind), iota_types::Argument::Gas);
        }

        /// Gas coins, sponsor, price, budget and expiration are not part of a [`TransactionKind`],
        /// so setting them makes no difference.
        #[tokio::test]
        async fn ignores_gas_and_transaction_metadata() {
            let sender = Address::random();
            let recipient = Address::random();
            let coin = ObjectId::new([7; ObjectId::LENGTH]);

            let mut plain = TransactionBuilder::new(sender).with_client(TestClient);
            plain.transfer_objects(recipient, [coin]);
            let expected = plain.finish_kind().await.unwrap();

            let mut decorated = TransactionBuilder::new(sender).with_client(TestClient);
            decorated.transfer_objects(recipient, [coin]);
            decorated
                .gas_refs([object_ref(99, 7)])
                .gas_budget(5_000_000)
                .gas_price(1000)
                .sponsor(Address::random())
                .expiration(42);

            assert_eq!(decorated.finish_kind().await.unwrap(), expected);
        }

        /// `gas_refs` takes the references as given — no object lookup — and stops the builder from
        /// picking gas coins of its own.
        #[tokio::test]
        async fn gas_refs_are_used_as_given() {
            let sender = Address::random();
            // A version the test client never fabricates, so a lookup that overwrote the reference
            // would be visible.
            let gas_coin = object_ref(3, 4242);

            let mut builder = TransactionBuilder::new(sender).with_client(TestClient);
            builder.split_coins(Argument::Gas, [1_000u64]);
            builder
                .gas_refs([gas_coin])
                .gas_budget(5_000_000)
                .gas_price(1000);

            let Transaction::V1(txn) = builder.finish().await.unwrap() else {
                panic!("expected a V1 transaction");
            };
            assert_eq!(txn.gas_payment.objects, vec![gas_coin]);
        }
    }

    /// The network rejects a transaction with more than one transaction dependency input, with a
    /// command that uses one, or with one but no epoch expiration.
    #[cfg(feature = "unstable")]
    mod transaction_dependency {
        use super::*;

        const EPOCH: u64 = 7;

        fn sender() -> Address {
            Address::new([1; 32])
        }

        fn digest(seed: u8) -> TransactionDigest {
            TransactionDigest::new([seed; 32])
        }

        fn gas_coin() -> ObjectReference {
            ObjectReference::new(
                ObjectId::new([9; ObjectId::LENGTH]),
                Version::from_u64(1),
                ObjectDigest::new([9; 32]),
            )
        }

        /// An offline builder with the gas set, ready to finish.
        fn offline_builder() -> TransactionBuilder {
            let mut builder = TransactionBuilder::new(sender());
            builder.gas([gas_coin()]).gas_price(1000);
            builder
        }

        fn programmable(kind: &TransactionKind) -> &ProgrammableTransaction {
            let TransactionKind::Programmable(ptb) = kind else {
                panic!("expected a programmable transaction");
            };
            ptb
        }

        fn dependencies(ptb: &ProgrammableTransaction) -> Vec<TransactionDigest> {
            ptb.inputs
                .iter()
                .filter_map(|input| match input {
                    iota_types::Input::TransactionDependency(digest) => Some(*digest),
                    _ => None,
                })
                .collect()
        }

        #[test]
        fn dependency_is_an_input_no_command_uses() {
            let mut builder = offline_builder();
            builder.split_coins(Argument::Gas, [1_000u64]);
            builder.transaction_dependency(digest(1)).expiration(EPOCH);

            let Transaction::V1(txn) = builder.finish().unwrap() else {
                panic!("expected a V1 transaction");
            };
            let ptb = programmable(&txn.kind);
            assert_eq!(dependencies(ptb), [digest(1)]);
            let position = ptb
                .inputs
                .iter()
                .position(|input| matches!(input, iota_types::Input::TransactionDependency(_)))
                .unwrap();
            for command in ptb.commands.iter().cloned().map(Command::from) {
                assert!(
                    !command
                        .arguments()
                        .any(|argument| matches!(argument, Argument::Input(i) if *i == position)),
                    "a command uses the dependency input"
                );
            }
            assert_eq!(txn.expiration, TransactionExpiration::Epoch(EPOCH));
        }

        #[test]
        fn calling_it_again_replaces_the_digest() {
            let mut builder = offline_builder();
            builder
                .transaction_dependency(digest(1))
                .transaction_dependency(digest(2))
                .expiration(EPOCH);

            let Transaction::V1(txn) = builder.finish().unwrap() else {
                panic!("expected a V1 transaction");
            };
            assert_eq!(dependencies(programmable(&txn.kind)), [digest(2)]);
        }

        #[test]
        fn two_dependencies_are_rejected() {
            let mut builder = offline_builder();
            builder.input(iota_types::Input::TransactionDependency(digest(1)));
            builder.input(iota_types::Input::TransactionDependency(digest(2)));
            builder.expiration(EPOCH);

            let err = builder.finish().unwrap_err();
            assert!(
                matches!(
                    err,
                    TransactionBuilderError::MultipleTransactionDependencies
                ),
                "got {err}"
            );
        }

        /// The argument index counts a transfer's objects before its address, as the node does.
        #[test]
        fn dependency_used_by_a_command_is_rejected() {
            let mut builder = offline_builder();
            builder.split_coins(Argument::Gas, [1_000u64]);
            let dependency = builder.input(iota_types::Input::TransactionDependency(digest(1)));
            builder.transfer_objects(sender(), [dependency]);
            builder.expiration(EPOCH);

            let err = builder.finish().unwrap_err();
            assert!(
                matches!(
                    err,
                    TransactionBuilderError::TransactionDependencyInputUsed {
                        command: 1,
                        argument_index: 0
                    }
                ),
                "got {err}"
            );
        }

        /// A dependency input names a transaction, not an object.
        #[test]
        fn dependency_input_has_no_object_id() {
            let input = Input::new(
                InputKind::Input(iota_types::Input::TransactionDependency(digest(1))),
                false,
            );
            assert_eq!(input.object_id(), None);
        }

        #[test]
        fn dependency_without_expiration_is_rejected() {
            let mut builder = offline_builder();
            builder.transaction_dependency(digest(1));

            let err = builder.finish().unwrap_err();
            assert!(
                matches!(
                    err,
                    TransactionBuilderError::TransactionDependencyRequiresExpiration
                ),
                "got {err}"
            );
        }

        #[test]
        fn try_from_transaction_round_trips() {
            let coin = ObjectReference::new(
                ObjectId::new([3; ObjectId::LENGTH]),
                Version::from_u64(4),
                ObjectDigest::new([3; 32]),
            );
            let txn = Transaction::V1(TransactionV1 {
                kind: TransactionKind::Programmable(ProgrammableTransaction {
                    inputs: vec![
                        iota_types::Input::Pure(bcs::to_bytes(&1_000u64).unwrap()),
                        iota_types::Input::TransactionDependency(digest(1)),
                        iota_types::Input::ImmutableOrOwned(coin),
                    ],
                    commands: vec![iota_types::Command::SplitCoins(iota_types::SplitCoins {
                        coin: iota_types::Argument::Input(2),
                        amounts: vec![iota_types::Argument::Input(0)],
                    })],
                }),
                sender: sender(),
                gas_payment: GasPayment {
                    objects: vec![gas_coin()],
                    owner: sender(),
                    price: 1000,
                    budget: 5_000_000,
                },
                expiration: TransactionExpiration::Epoch(EPOCH),
            });

            let rebuilt = TransactionBuilder::try_from(txn.clone())
                .unwrap()
                .finish()
                .unwrap();
            assert_eq!(rebuilt, txn);
        }

        /// Fails every request, so a check that runs after a client request reports a client error
        /// instead of its own.
        #[cfg(feature = "test-client")]
        #[derive(Clone, Debug)]
        struct NoRequestsClient;

        #[cfg(feature = "test-client")]
        impl NoRequestsClient {
            fn refused() -> crate::TestClientError {
                crate::TestClientError("no client request expected".to_owned())
            }
        }

        #[cfg(feature = "test-client")]
        impl crate::TransactionBuilderClientBase for NoRequestsClient {
            type Error = crate::TestClientError;
        }

        #[cfg(feature = "test-client")]
        impl TransactionBuilderLedgerClient for NoRequestsClient {
            async fn object(
                &self,
                _object_id: ObjectId,
                _version: impl Into<Option<Version>>,
            ) -> Result<Option<Object>, Self::Error> {
                Err(Self::refused())
            }

            async fn objects(
                &self,
                _struct_tag: Option<StructTag>,
                _owner: Address,
                _cursor: Option<Vec<u8>>,
                _limit: Option<usize>,
            ) -> Result<crate::ObjectsPage, Self::Error> {
                Err(Self::refused())
            }

            async fn reference_gas_price(
                &self,
                _epoch: impl Into<Option<u64>>,
            ) -> Result<Option<u64>, Self::Error> {
                Err(Self::refused())
            }

            async fn protocol_config(&self) -> Result<ProtocolConfig, Self::Error> {
                Err(Self::refused())
            }
        }

        #[cfg(feature = "test-client")]
        #[tokio::test]
        async fn checks_run_before_any_client_request() {
            let mut used = TransactionBuilder::new(sender()).with_client(NoRequestsClient);
            let dependency = used.input(iota_types::Input::TransactionDependency(digest(1)));
            used.transfer_objects(sender(), [dependency]);
            used.expiration(EPOCH);
            for err in [
                used.clone().finish_kind().await.unwrap_err(),
                used.finish_with_budget(5_000_000).await.unwrap_err(),
            ] {
                assert!(
                    matches!(
                        err,
                        TransactionBuilderError::TransactionDependencyInputUsed {
                            command: 0,
                            argument_index: 0
                        }
                    ),
                    "got {err}"
                );
            }

            let mut unexpiring = TransactionBuilder::new(sender()).with_client(NoRequestsClient);
            unexpiring.transaction_dependency(digest(1));
            let err = unexpiring.finish_with_budget(5_000_000).await.unwrap_err();
            assert!(
                matches!(
                    err,
                    TransactionBuilderError::TransactionDependencyRequiresExpiration
                ),
                "got {err}"
            );
        }

        #[cfg(feature = "test-client")]
        #[tokio::test]
        async fn client_builder_requires_an_expiration() {
            let builder = || {
                let mut builder = TransactionBuilder::new(sender()).with_client(crate::TestClient);
                builder.split_coins(Argument::Gas, [1_000u64]);
                builder.transaction_dependency(digest(1));
                builder
            };

            let err = builder().finish().await.unwrap_err();
            assert!(
                matches!(
                    err,
                    TransactionBuilderError::TransactionDependencyRequiresExpiration
                ),
                "got {err}"
            );

            let mut with_expiration = builder();
            with_expiration.expiration(EPOCH);
            let Transaction::V1(txn) = with_expiration.finish().await.unwrap() else {
                panic!("expected a V1 transaction");
            };
            assert_eq!(dependencies(programmable(&txn.kind)), [digest(1)]);
            assert_eq!(txn.expiration, TransactionExpiration::Epoch(EPOCH));
        }

        /// A [`TransactionKind`] has no expiration to check.
        #[cfg(feature = "test-client")]
        #[tokio::test]
        async fn finish_kind_does_not_require_an_expiration() {
            let mut builder = TransactionBuilder::new(sender()).with_client(crate::TestClient);
            builder.split_coins(Argument::Gas, [1_000u64]);
            builder.transaction_dependency(digest(1));

            let kind = builder.finish_kind().await.unwrap();
            assert_eq!(dependencies(programmable(&kind)), [digest(1)]);
        }

        #[cfg(feature = "test-client")]
        #[tokio::test]
        async fn move_authenticator_rejects_a_dependency_call_argument() {
            let err = crate::MoveAuthenticatorBuilder::new(ObjectId::CLOCK)
                .call_args([iota_types::Input::TransactionDependency(digest(1))])
                .finish(crate::TestClient)
                .await
                .unwrap_err();
            assert!(
                matches!(err, TransactionBuilderError::InvalidMoveAuthArg(_)),
                "got {err}"
            );
        }
    }

    /// The transactions the builder's helpers add up to.
    mod commands {
        use iota_types::Input as ResolvedInput;

        use super::*;

        const OBJECT: ObjectId = ObjectId::new([1; ObjectId::LENGTH]);

        fn object_ref() -> ObjectReference {
            ObjectReference::new(OBJECT, Version::from_u64(2), ObjectDigest::new([3; 32]))
        }

        fn package_data() -> MovePackageData {
            MovePackageData::new(
                vec![vec![1, 2, 3]],
                vec![ObjectId::new([4; ObjectId::LENGTH])],
            )
        }

        fn framework_call(
            module: &str,
            function: &str,
            type_arguments: Vec<TypeTag>,
            arguments: Vec<iota_types::Argument>,
        ) -> iota_types::Command {
            iota_types::Command::new_move_call(
                Address::FRAMEWORK.into(),
                Identifier::new(module).unwrap(),
                Identifier::new(function).unwrap(),
                type_arguments,
                arguments,
            )
        }

        /// The inputs and commands of the transaction `builder` finishes to.
        fn finished(mut builder: TransactionBuilder) -> ProgrammableTransaction {
            builder.gas_price(1000);
            builder
                .finish()
                .unwrap()
                .as_v1()
                .kind
                .as_programmable()
                .clone()
        }

        #[test]
        fn sender_replaces_the_sender() {
            let sender = Address::new([1; Address::LENGTH]);
            let mut builder = TransactionBuilder::new(Address::ZERO);
            builder.sender(sender).gas_price(1000);

            assert_eq!(builder.finish().unwrap().as_v1().sender, sender);
        }

        #[test]
        fn pure_bytes_are_an_input_as_given() {
            let mut builder = TransactionBuilder::new(Address::ZERO);
            let argument = builder.pure_bytes(vec![1, 2, 3]);

            assert!(matches!(argument, Argument::Input(0)));
            assert_eq!(
                finished(builder).inputs,
                [ResolvedInput::Pure(vec![1, 2, 3])]
            );
        }

        #[test]
        fn get_gas_lists_only_the_gas_coins() {
            let gas = ObjectReference::new(
                ObjectId::new([7; ObjectId::LENGTH]),
                Version::from_u64(1),
                ObjectDigest::new([7; 32]),
            );
            let mut builder = TransactionBuilder::new(Address::ZERO);
            builder.transfer_objects(Address::ZERO, [object_ref()]);
            builder.gas([gas]);

            assert_eq!(builder.get_gas(), [gas.object_id]);
        }

        /// The gas argument already stands for every gas coin, so a gas coin named next to it adds
        /// nothing to the transfer.
        #[test]
        fn a_gas_coin_transferred_next_to_the_gas_argument_is_transferred_once() {
            let recipient = Address::new([5; Address::LENGTH]);
            let mut builder = TransactionBuilder::new(Address::ZERO);
            builder.transfer_objects(recipient, (Argument::Gas, object_ref()));
            builder.gas([object_ref()]);

            assert_eq!(
                finished(builder),
                ProgrammableTransaction {
                    inputs: vec![ResolvedInput::pure(&recipient)],
                    commands: vec![iota_types::Command::new_transfer_objects(
                        vec![iota_types::Argument::Gas],
                        iota_types::Argument::Input(0),
                    )],
                }
            );
        }

        #[test]
        fn send_coins_without_coins_adds_nothing() {
            let mut builder = TransactionBuilder::new(Address::ZERO);
            builder.send_coins(Vec::<ObjectReference>::new(), Address::ZERO, 100u64);

            assert!(builder.data.inputs.is_empty());
            assert!(builder.data.commands.is_empty());
        }

        #[test]
        fn send_coins_without_an_amount_transfers_the_whole_coin() {
            let recipient = Address::new([5; Address::LENGTH]);
            let mut builder = TransactionBuilder::new(Address::ZERO);
            builder.send_coins::<_, u64>([object_ref()], recipient, None);

            assert_eq!(
                finished(builder),
                ProgrammableTransaction {
                    inputs: vec![
                        ResolvedInput::ImmutableOrOwned(object_ref()),
                        ResolvedInput::pure(&recipient),
                    ],
                    commands: vec![iota_types::Command::new_transfer_objects(
                        vec![iota_types::Argument::Input(0)],
                        iota_types::Argument::Input(1),
                    )],
                }
            );
        }

        /// The ticket authorizing the upgrade is consumed by it, and its receipt by the commit.
        #[test]
        fn upgrade_package_authorizes_upgrades_and_commits() {
            let package = ObjectId::new([6; ObjectId::LENGTH]);
            let data = package_data();
            let mut builder = TransactionBuilder::new(Address::ZERO);
            builder.upgrade_package(package, data.clone(), object_ref(), 0u8);

            assert_eq!(
                finished(builder),
                ProgrammableTransaction {
                    inputs: vec![
                        ResolvedInput::ImmutableOrOwned(object_ref()),
                        ResolvedInput::pure(&0u8),
                        ResolvedInput::pure(&data.digest),
                    ],
                    commands: vec![
                        framework_call(
                            "package",
                            "authorize_upgrade",
                            Vec::new(),
                            vec![
                                iota_types::Argument::Input(0),
                                iota_types::Argument::Input(1),
                                iota_types::Argument::Input(2),
                            ],
                        ),
                        iota_types::Command::new_upgrade(
                            data.modules,
                            data.dependencies,
                            package,
                            iota_types::Argument::Result(0),
                        ),
                        framework_call(
                            "package",
                            "commit_upgrade",
                            Vec::new(),
                            vec![
                                iota_types::Argument::Input(0),
                                iota_types::Argument::Result(1),
                            ],
                        ),
                    ],
                }
            );
        }

        #[test]
        fn package_id_is_read_from_the_upgrade_cap_of_a_publish() {
            let data = package_data();
            let mut builder = TransactionBuilder::new(Address::ZERO);
            builder.publish_package(data.clone()).package_id("package");

            assert!(matches!(
                builder.get_assigned_result("package"),
                Some(Argument::Result(1))
            ));
            assert_eq!(
                finished(builder).commands,
                [
                    iota_types::Command::new_publish(data.modules, data.dependencies),
                    framework_call(
                        "package",
                        "upgrade_package",
                        Vec::new(),
                        vec![iota_types::Argument::Result(0)],
                    ),
                ]
            );
        }

        #[test]
        fn divide_coin_takes_its_coin_type_from_a_move_type() {
            struct Cert;

            impl MoveType for Cert {
                fn type_tag() -> TypeTag {
                    "0x2::cert::CERT".parse().unwrap()
                }
            }

            let mut builder = TransactionBuilder::new(Address::ZERO);
            builder.divide_coin(object_ref(), 3).coin_type::<Cert>();

            assert_eq!(
                finished(builder).commands,
                [framework_call(
                    "pay",
                    "divide_and_keep",
                    vec![Cert::type_tag()],
                    vec![
                        iota_types::Argument::Input(0),
                        iota_types::Argument::Input(1),
                    ],
                )]
            );
        }

        #[cfg(feature = "test-client")]
        #[tokio::test]
        async fn unstake_withdraws_through_the_system_state() {
            let mut builder = TransactionBuilder::new(Address::ZERO).with_client(crate::TestClient);
            builder.unstake(object_ref());

            assert_eq!(
                *builder.finish_kind().await.unwrap().as_programmable(),
                ProgrammableTransaction {
                    inputs: vec![
                        ResolvedInput::Shared(SharedObjectReference {
                            object_id: ObjectId::SYSTEM_STATE,
                            initial_shared_version: Version::from_u64(1),
                            mutable: true,
                        }),
                        ResolvedInput::ImmutableOrOwned(object_ref()),
                    ],
                    commands: vec![iota_types::Command::new_move_call(
                        Address::SYSTEM.into(),
                        Identifier::IOTA_SYSTEM_MODULE,
                        Identifier::new("request_withdraw_stake").unwrap(),
                        Vec::new(),
                        vec![
                            iota_types::Argument::Input(0),
                            iota_types::Argument::Input(1),
                        ],
                    )],
                }
            );
        }

        fn error_without_a_client(argument: impl PTBArgument) -> TransactionBuilderError {
            let mut builder = TransactionBuilder::new(Address::ZERO);
            builder
                .move_call(Address::FRAMEWORK, "object", "id")
                .arguments([argument]);
            builder.gas_price(1000);
            builder.finish().unwrap_err()
        }

        #[test]
        fn an_object_given_by_id_needs_a_client() {
            for err in [
                error_without_a_client(OBJECT),
                error_without_a_client(crate::Shared(OBJECT)),
                error_without_a_client(crate::Receiving(OBJECT)),
            ] {
                assert!(
                    matches!(&err, TransactionBuilderError::Input(message)
                        if *message == format!("object {OBJECT} cannot be resolved without a client")),
                    "{err}"
                );
            }
        }

        #[test]
        fn a_gas_coin_given_again_as_a_shared_object_is_rejected() {
            let mut builder = TransactionBuilder::new(Address::ZERO);
            builder.gas([object_ref()]).gas_price(1000);
            builder.input(ResolvedInput::Shared(SharedObjectReference {
                object_id: OBJECT,
                initial_shared_version: Version::from_u64(1),
                mutable: false,
            }));

            assert!(matches!(
                builder.finish(),
                Err(TransactionBuilderError::WrongGasObject)
            ));
        }
    }

    /// How the owner the client reports for an object decides the input it becomes.
    #[cfg(feature = "test-client")]
    mod input_ownership {
        use super::*;
        use crate::TestClient;

        const OWNED: ObjectId = ObjectId::new([1; ObjectId::LENGTH]);

        fn clock(mutable: bool) -> SharedObjectReference {
            SharedObjectReference {
                object_id: ObjectId::CLOCK,
                initial_shared_version: Version::from_u64(1),
                mutable,
            }
        }

        fn builder_with(argument: impl PTBArgument) -> TransactionBuilder<TestClient> {
            let mut builder = TransactionBuilder::new(Address::ZERO).with_client(TestClient);
            builder
                .move_call(Address::FRAMEWORK, "clock", "timestamp_ms")
                .arguments([argument]);
            builder
        }

        #[tokio::test]
        async fn an_id_naming_a_shared_object_is_a_read_only_shared_input() {
            let kind = builder_with(ObjectId::CLOCK).finish_kind().await.unwrap();
            assert_eq!(
                kind.as_programmable().inputs,
                [iota_types::Input::Shared(clock(false))]
            );
        }

        #[tokio::test]
        async fn a_shared_argument_naming_an_owned_object_is_rejected() {
            let err = builder_with(crate::Shared(OWNED))
                .finish_kind()
                .await
                .unwrap_err();
            assert!(
                matches!(&err, TransactionBuilderError::Input(message)
                    if *message == format!("object {OWNED} was passed as shared, but is not")),
                "{err}"
            );
        }

        #[tokio::test]
        async fn a_shared_object_is_rejected_as_gas() {
            let mut builder = builder_with(OWNED);
            builder.gas([ObjectId::CLOCK]);

            assert!(matches!(
                builder.finish_kind().await,
                Err(TransactionBuilderError::WrongGasObject)
            ));
        }

        #[tokio::test]
        async fn a_gas_reference_given_again_as_a_shared_object_is_rejected() {
            let mut builder = builder_with(OWNED);
            builder.gas_refs([ObjectReference::new(
                ObjectId::CLOCK,
                Version::from_u64(1),
                ObjectDigest::ZERO,
            )]);
            builder.input(iota_types::Input::Shared(clock(false)));

            assert!(matches!(
                builder.finish_kind().await,
                Err(TransactionBuilderError::WrongGasObject)
            ));
        }
    }

    #[cfg(feature = "test-client")]
    mod gas_selection {
        use iota_types::{MoveStruct, ObjectData};

        use super::*;
        use crate::{TestClient, test_utils::ScriptedClient};

        const SENDER: Address = Address::new([0xaa; Address::LENGTH]);

        /// The gas coin id [`TestClient`] hands out to gas selection.
        const SELECTABLE_GAS_COIN: ObjectId = ObjectId::new([0xee; ObjectId::LENGTH]);

        /// A gas coin owned by [`SENDER`].
        async fn coin(seed: u8) -> Object {
            let mut coin = TestClient
                .object(ObjectId::new([seed; ObjectId::LENGTH]), None)
                .await
                .unwrap()
                .unwrap();
            coin.owner = Owner::Address(SENDER);
            coin
        }

        /// The gas coins selected for a transaction of [`SENDER`] built with `client`.
        async fn selected_gas(
            client: ScriptedClient,
        ) -> Result<Vec<ObjectReference>, TransactionBuilderError> {
            let mut builder = TransactionBuilder::new(SENDER).with_client(client);
            builder.split_coins(Argument::Gas, [1_000u64]);
            let transaction = builder.finish_with_budget(5_000_000).await?;
            Ok(transaction.as_v1().gas_payment.objects.clone())
        }

        /// A transferred coin cannot be replaced by the gas coin, which holds every gas coin
        /// smashed together.
        #[tokio::test]
        async fn a_coin_a_command_transfers_is_not_selected() {
            let mut builder = TransactionBuilder::new(SENDER).with_client(TestClient);
            builder.transfer_objects(Address::ZERO, [SELECTABLE_GAS_COIN]);

            let transaction = builder.finish_with_budget(5_000_000).await.unwrap();
            assert!(transaction.as_v1().gas_payment.objects.is_empty());
        }

        #[tokio::test]
        async fn an_object_that_is_not_a_coin_is_not_selected() {
            let gas = coin(1).await;
            let clock_type = StructTag::new(
                Address::FRAMEWORK,
                Identifier::new("clock").unwrap(),
                Identifier::new("Clock").unwrap(),
                Vec::new(),
            );
            let contents = [[2; ObjectId::LENGTH].as_slice(), &0u64.to_le_bytes()].concat();
            let not_a_coin = Object::new(
                ObjectData::Struct(
                    MoveStruct::new(clock_type.into(), Version::from_u64(1), contents).unwrap(),
                ),
                Owner::Address(SENDER),
                TransactionDigest::ZERO,
                0,
            );

            let selected = selected_gas(ScriptedClient {
                gas_coins: Some(vec![not_a_coin, gas.clone()]),
                ..Default::default()
            })
            .await
            .unwrap();
            assert_eq!(selected, [gas.object_ref()]);
        }

        #[tokio::test]
        async fn a_coin_served_twice_at_the_same_version_is_selected_once() {
            let gas = coin(1).await;

            let selected = selected_gas(ScriptedClient {
                gas_coins: Some(vec![gas.clone(), gas.clone()]),
                ..Default::default()
            })
            .await
            .unwrap();
            assert_eq!(selected, [gas.object_ref()]);
        }

        /// The limit is exclusive, so zero leaves no room for a gas coin.
        #[tokio::test]
        async fn a_gas_payment_limit_of_zero_is_rejected() {
            let err = selected_gas(ScriptedClient {
                protocol_config: vec![(MAX_GAS_PAYMENT_OBJECTS_KEY, "0")],
                ..Default::default()
            })
            .await
            .unwrap_err();
            assert!(
                matches!(&err, TransactionBuilderError::InvalidProtocolValue { name, value }
                    if name == MAX_GAS_PAYMENT_OBJECTS_KEY && value == "0"),
                "{err}"
            );
        }

        #[tokio::test]
        async fn a_protocol_limit_that_is_not_a_number_is_rejected() {
            for key in [MAX_GAS_PAYMENT_OBJECTS_KEY, MAX_GAS_PRICE_KEY] {
                let err = selected_gas(ScriptedClient {
                    protocol_config: vec![(key, "many")],
                    ..Default::default()
                })
                .await
                .unwrap_err();
                assert!(
                    matches!(&err, TransactionBuilderError::InvalidProtocolValue { name, value }
                        if name == key && value == "many"),
                    "{err}"
                );
            }
        }
    }

    #[cfg(feature = "test-client")]
    mod simulation_and_execution {
        use iota_crypto::{IotaSigner, ed25519::Ed25519PrivateKey};

        use super::*;
        use crate::test_utils::{ScriptedClient, effects_of};

        fn key(seed: u8) -> Ed25519PrivateKey {
            Ed25519PrivateKey::new([seed; 32])
        }

        fn builder(
            client: &ScriptedClient,
            sender: Address,
        ) -> TransactionBuilder<&ScriptedClient> {
            let mut builder = TransactionBuilder::new(sender).with_client(client);
            builder.split_coins(Argument::Gas, [1_000u64]);
            builder
        }

        /// Without gas coins the node picks the gas of a dry run, so the builder selects none.
        #[tokio::test]
        async fn a_dry_run_selects_no_gas_coins() {
            let client = ScriptedClient::default();
            builder(&client, Address::ZERO).dry_run(true).await.unwrap();

            let (transaction, skip_checks) = client.dry_run.lock().unwrap().take().unwrap();
            assert!(skip_checks);
            assert!(transaction.as_v1().gas_payment.objects.is_empty());
            assert_eq!(transaction.as_v1().gas_payment.price, 1000);
        }

        #[tokio::test]
        async fn a_dry_run_with_gas_coins_needs_a_gas_budget() {
            let client = ScriptedClient::default();
            let mut builder = builder(&client, Address::ZERO);
            builder.gas([ObjectId::new([1; ObjectId::LENGTH])]);

            let err = builder.dry_run(false).await.unwrap_err();
            assert!(matches!(err, TransactionBuilderError::DryRun(_)), "{err}");
            assert!(client.dry_run.lock().unwrap().is_none());
        }

        #[tokio::test]
        async fn execute_signs_the_built_transaction_and_returns_its_effects() {
            let client = ScriptedClient::default();
            let signer = key(9);
            let sender = signer.public_key().derive_address();

            let effects = builder(&client, sender)
                .execute(&signer, None)
                .await
                .unwrap();

            let (signatures, transaction) = client.executed.lock().unwrap().take().unwrap();
            assert_eq!(effects, effects_of(transaction.digest()));
            assert_eq!(signatures, [signer.sign_transaction(&transaction).unwrap()]);
        }

        /// The sponsor's coins pay for the transaction, signed by the sender first and then by the
        /// sponsor.
        #[tokio::test]
        async fn execute_with_sponsor_signer_signs_as_sender_and_sponsor() {
            let client = ScriptedClient::default();
            let (signer, sponsor_signer) = (key(9), key(8));
            let sponsor = sponsor_signer.public_key().derive_address();
            let mut builder = builder(&client, signer.public_key().derive_address());
            builder.sponsor(sponsor);

            let effects = builder
                .execute_with_sponsor_signer(&signer, &sponsor_signer, None)
                .await
                .unwrap();

            let (signatures, transaction) = client.executed.lock().unwrap().take().unwrap();
            assert_eq!(effects, effects_of(transaction.digest()));
            assert_eq!(transaction.as_v1().gas_payment.owner, sponsor);
            assert_eq!(
                signatures,
                [
                    signer.sign_transaction(&transaction).unwrap(),
                    sponsor_signer.sign_transaction(&transaction).unwrap(),
                ]
            );
        }
    }
}
