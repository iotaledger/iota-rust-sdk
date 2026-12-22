// Copyright (c) Mysten Labs, Inc.
// Modifications Copyright (c) 2025 IOTA Stiftung
// SPDX-License-Identifier: Apache-2.0

use thiserror::Error;

#[cfg(feature = "unstable")]
use super::TransactionDigest;
use super::{Address, Digest, Identifier, ObjectId};

/// The status of an executed Transaction
///
/// # BCS
///
/// The BCS serialized form of this type is specified in
/// [`bcs-schema.abnf`](https://github.com/iotaledger/iota-rust-sdk/blob/develop/crates/iota-sdk-types/bcs-schema.abnf).
#[derive(Clone, Debug, Eq, PartialEq)]
#[cfg_attr(feature = "proptest", derive(test_strategy::Arbitrary))]
#[cfg_attr(feature = "bcs-schema", derive(iota_bcs_schema::BcsSchema))]
#[non_exhaustive]
pub enum ExecutionStatus {
    /// The Transaction successfully executed.
    Success,
    /// The Transaction didn't execute successfully.
    ///
    /// Failed transactions are still committed to the blockchain but any intended effects are
    /// rolled back to prior to this transaction executing with the caveat that gas objects are
    /// still smashed and gas usage is still charged.
    Failure {
        /// The error encountered during execution.
        error: ExecutionError,
        /// The command, if any, during which the error occurred.
        #[cfg_attr(feature = "proptest", map(|x: Option<u16>| x.map(Into::into)))]
        command: Option<u64>,
    },
}

impl ExecutionStatus {
    crate::def_is!(Success, Failure);

    pub fn new_failure(error: ExecutionError, command: Option<u64>) -> Self {
        Self::Failure { error, command }
    }

    pub fn unwrap(&self) {
        match self {
            Self::Success => {}
            Self::Failure { .. } => {
                panic!("Unable to unwrap() on {self:?}");
            }
        }
    }

    pub fn unwrap_err(self) -> (ExecutionError, Option<u64>) {
        match self {
            Self::Success => {
                panic!("Unable to unwrap_err() on {self:?}");
            }
            Self::Failure { error, command } => (error, command),
        }
    }

    /// The error encountered during execution.
    pub fn error(&self) -> Option<&ExecutionError> {
        if let Self::Failure { error, .. } = self {
            Some(error)
        } else {
            None
        }
    }

    /// The command, if any, during which the error occurred.
    pub fn error_command(&self) -> Option<u64> {
        if let Self::Failure { command, .. } = self {
            *command
        } else {
            None
        }
    }
}

impl crate::TreeDisplay for ExecutionStatus {
    fn fmt_tree(&self, w: &mut crate::TreeWriter<'_, '_>) -> std::fmt::Result {
        w.enum_name("Execution Status");
        match self {
            ExecutionStatus::Success => w.header("Success"),
            ExecutionStatus::Failure { error, command } => {
                w.header("Failure")?;
                w.leaf("Error", error, false)?;
                w.option_leaf("Command", command, true)
            }
        }
    }
}

crate::impl_tree_display!(ExecutionStatus);

fn display_move_location_opt(location: &Option<MoveLocation>) -> impl core::fmt::Display + '_ {
    struct W<'a>(&'a Option<MoveLocation>);
    impl core::fmt::Display for W<'_> {
        fn fmt(&self, f: &mut core::fmt::Formatter<'_>) -> core::fmt::Result {
            match &self.0 {
                None => write!(f, "UNKNOWN"),
                Some(l) => write!(f, "{l}"),
            }
        }
    }
    W(location)
}

#[cfg(feature = "serde")]
fn deserialize_move_authentication_error<'de, D>(
    deserializer: D,
) -> Result<Box<ExecutionError>, D::Error>
where
    D: serde::Deserializer<'de>,
{
    use serde::de::{self, EnumAccess, IntoDeserializer, value::EnumAccessDeserializer};
    use strum::VariantNames;

    // Hands the variant that was already read, and the rest of the input, to the derived decoder.
    struct Decoded<A> {
        variant: ExecutionErrorVariant,
        contents: A,
    }

    impl<'de, A: de::VariantAccess<'de>> EnumAccess<'de> for Decoded<A> {
        type Error = A::Error;
        type Variant = A;

        fn variant_seed<S: de::DeserializeSeed<'de>>(
            self,
            seed: S,
        ) -> Result<(S::Value, A), A::Error> {
            let variant = seed.deserialize((self.variant as u32).into_deserializer())?;
            Ok((variant, self.contents))
        }
    }

    struct Visitor;

    impl<'de> de::Visitor<'de> for Visitor {
        type Value = ExecutionError;

        fn expecting(&self, formatter: &mut core::fmt::Formatter) -> core::fmt::Result {
            formatter.write_str("enum ExecutionError")
        }

        // Reject a nested error before decoding its contents, so that formats without a depth
        // limit don't recurse through a long chain of wrapped errors. If a new variant is added
        // later which also contains a nested Move authentication error, this will need to be
        // adapted so that it is not possible to alternate between them.
        fn visit_enum<A: EnumAccess<'de>>(self, data: A) -> Result<ExecutionError, A::Error> {
            let (variant, contents) = data.variant()?;
            if variant == ExecutionErrorVariant::MoveAuthentication {
                return Err(de::Error::custom(
                    "a Move authentication error cannot wrap another Move authentication error",
                ));
            }
            <ExecutionError as serde::Deserialize>::deserialize(EnumAccessDeserializer::new(
                Decoded { variant, contents },
            ))
        }
    }

    deserializer
        .deserialize_enum("ExecutionError", ExecutionErrorVariant::VARIANTS, Visitor)
        .map(Box::new)
}

fn display_congested_objects(objects: &[ObjectId]) -> impl core::fmt::Display + '_ {
    struct W<'a>(&'a [ObjectId]);
    impl core::fmt::Display for W<'_> {
        fn fmt(&self, f: &mut core::fmt::Formatter<'_>) -> core::fmt::Result {
            let mut iter = self.0.iter();
            if let Some(first) = iter.next() {
                write!(f, "{first}")?;
                for obj in iter {
                    write!(f, ", {obj}")?;
                }
            }
            Ok(())
        }
    }
    W(objects)
}

/// An error that can occur during the execution of a transaction
// WARNING: The variant order of this enum is protocol-significant. Each variant's position
// determines its BCS discriminant (the integer sent over the wire).
// Reordering or inserting variants will break protocol compatibility.
// New variants MUST be added at the end.
// CI enforces this through `bcs-schema.abnf`: `make bcs-schema` regenerates it, and a changed
// discriminant fails the dirty check. Variants behind `unstable` are not in the schema.
/// # BCS
///
/// The BCS serialized form of this type is specified in
/// [`bcs-schema.abnf`](https://github.com/iotaledger/iota-rust-sdk/blob/develop/crates/iota-sdk-types/bcs-schema.abnf).
#[derive(Clone, Debug, Eq, Error, PartialEq, strum::AsRefStr)]
#[cfg_attr(feature = "serde", derive(serde::Deserialize, serde::Serialize))]
#[cfg_attr(
    feature = "serde",
    derive(strum::EnumDiscriminants),
    strum_discriminants(
        name(ExecutionErrorVariant),
        vis(pub(crate)),
        derive(serde::Deserialize, strum::VariantNames),
        serde(variant_identifier)
    )
)]
#[cfg_attr(feature = "proptest", derive(test_strategy::Arbitrary))]
#[cfg_attr(feature = "bcs-schema", derive(iota_bcs_schema::BcsSchema))]
#[non_exhaustive]
pub enum ExecutionError {
    /// Insufficient Gas
    #[error("Insufficient Gas")]
    InsufficientGas,
    /// Invalid Gas Object.
    #[error("Invalid Gas Object. Possibly not address-owned or possibly not an IOTA coin")]
    InvalidGasObject,
    /// Invariant Violation
    #[error("INVARIANT VIOLATION")]
    InvariantViolation,
    /// Attempted to use feature that is not supported yet
    #[error("Attempted to use feature that is not supported yet")]
    FeatureNotYetSupported,
    /// Move object is larger than the maximum allowed size
    #[error(
        "Move object with size {object_size} is larger than the maximum object size {max_object_size}"
    )]
    ObjectTooBig {
        #[cfg_attr(feature = "serde", serde(with = "crate::_serde::ReadableDisplay"))]
        object_size: u64,
        #[cfg_attr(feature = "serde", serde(with = "crate::_serde::ReadableDisplay"))]
        max_object_size: u64,
    },
    /// Package is larger than the maximum allowed size
    #[error(
        "Move package with size {object_size} is larger than the maximum object size {max_object_size}"
    )]
    PackageTooBig {
        #[cfg_attr(feature = "serde", serde(with = "crate::_serde::ReadableDisplay"))]
        object_size: u64,
        #[cfg_attr(feature = "serde", serde(with = "crate::_serde::ReadableDisplay"))]
        max_object_size: u64,
    },
    /// Circular Object Ownership
    #[error("Circular Object Ownership, including object {object}")]
    CircularObjectOwnership { object: ObjectId },
    /// Insufficient coin balance for requested operation
    #[error("Insufficient coin balance for operation")]
    InsufficientCoinBalance,
    /// Coin balance overflowed an u64
    #[error("The coin balance overflows u64")]
    CoinBalanceOverflow,
    /// Publish Error, Non-zero Address.
    /// The modules in the package must have their self-addresses set to zero.
    #[error(
        "Publish Error, Non-zero Address. The modules in the package must have their self-addresses set to zero."
    )]
    PublishErrorNonZeroAddress,
    /// IOTA Move Bytecode Verification Error.
    #[error(
        "IOTA Move Bytecode Verification Error. Please run the IOTA Move Verifier for more information."
    )]
    IotaMoveVerificationError,
    /// Error from a non-abort instruction.
    /// Possible causes:
    ///     Arithmetic error, stack overflow, max value depth, etc."
    #[error(
        "Move Primitive Runtime Error. Location: {}. Arithmetic error, stack overflow, max value depth, etc.",
        display_move_location_opt(.location)
    )]
    MovePrimitiveRuntimeError { location: Option<MoveLocation> },
    /// Move runtime abort
    #[error("Move Runtime Abort. Location: {location}, Abort Code: {code}")]
    MoveAbort {
        location: MoveLocation,
        #[cfg_attr(feature = "serde", serde(with = "crate::_serde::ReadableDisplay"))]
        code: u64,
    },
    /// Bytecode verification error.
    #[error(
        "Move Bytecode Verification Error. Please run the Bytecode Verifier for more information."
    )]
    VmVerificationOrDeserializationError,
    /// MoveVm invariant violation
    #[error("MOVE VM INVARIANT VIOLATION")]
    VmInvariantViolation,
    /// Function not found
    #[error("Function Not Found")]
    FunctionNotFound,
    /// Arity mismatch for Move function.
    /// The number of arguments does not match the number of parameters
    #[error(
        "Arity mismatch for Move function. The number of arguments does not match the number of parameters"
    )]
    ArityMismatch,
    /// Type arity mismatch for Move function.
    /// Mismatch between the number of actual versus expected type arguments.
    #[error(
        "Type arity mismatch for Move function. Mismatch between the number of actual versus expected type arguments."
    )]
    TypeArityMismatch,
    /// Non Entry Function Invoked. Move Call must start with an entry function.
    #[error("Non Entry Function Invoked. Move Call must start with an entry function")]
    NonEntryFunctionInvoked,
    /// Invalid command argument
    #[error("Invalid command argument at {argument}. {kind}")]
    CommandArgumentError {
        argument: u16,
        kind: CommandArgumentError,
    },
    /// Type argument error
    #[error("Error for type argument at index {type_argument}: {kind}")]
    TypeArgumentError {
        /// Index of the problematic type argument
        type_argument: u16,
        kind: TypeArgumentError,
    },
    /// Unused result without the drop ability.
    #[error(
        "Unused result without the drop ability. Command result {result}, return value {subresult}"
    )]
    UnusedValueWithoutDrop { result: u16, subresult: u16 },
    /// Invalid public Move function signature.
    /// Unsupported return type for return value
    #[error(
        "Invalid public Move function signature. Unsupported return type for return value {index}"
    )]
    InvalidPublicFunctionReturnType { index: u16 },
    /// Invalid Transfer Object, object does not have public transfer.
    #[error("Invalid Transfer Object, object does not have public transfer")]
    InvalidTransferObject,
    /// Effects from the transaction are too large
    #[error("Effects of size {current_size} bytes too large. Limit is {max_size} bytes")]
    EffectsTooLarge {
        #[cfg_attr(feature = "serde", serde(with = "crate::_serde::ReadableDisplay"))]
        current_size: u64,
        #[cfg_attr(feature = "serde", serde(with = "crate::_serde::ReadableDisplay"))]
        max_size: u64,
    },
    /// Publish or Upgrade is missing dependency
    #[error(
        "Publish/Upgrade Error, Missing dependency. A dependency of a published or upgraded package has not been assigned an on-chain address."
    )]
    PublishUpgradeMissingDependency,
    /// Publish or Upgrade dependency downgrade.
    ///
    /// Indirect (transitive) dependency of published or upgraded package has been assigned an
    /// on-chain version that is less than the version required by one of the package's transitive
    /// dependencies.
    #[error(
        "Publish/Upgrade Error, Dependency downgrade. Indirect (transitive) dependency of published or upgraded package has been assigned an on-chain version that is less than the version required by one of the package's transitive dependencies."
    )]
    PublishUpgradeDependencyDowngrade,
    /// Invalid package upgrade
    #[error("Invalid package upgrade. {kind}")]
    PackageUpgradeError { kind: PackageUpgradeError },
    /// Indicates the transaction tried to write objects too large to storage
    #[error("Written objects of {object_size} bytes too large. Limit is {max_object_size} bytes")]
    WrittenObjectsTooLarge {
        #[cfg_attr(feature = "serde", serde(with = "crate::_serde::ReadableDisplay"))]
        object_size: u64,
        #[cfg_attr(feature = "serde", serde(with = "crate::_serde::ReadableDisplay"))]
        max_object_size: u64,
    },
    /// Certificate is on the deny list
    #[error("Certificate is on the deny list")]
    CertificateDenied,
    /// IOTA Move Bytecode verification timed out.
    #[error(
        "IOTA Move Bytecode Verification Timeout. Please run the IOTA Move Verifier for more information."
    )]
    IotaMoveVerificationTimeout,
    /// The requested shared object operation is not allowed
    #[error("The shared object operation is not allowed")]
    SharedObjectOperationNotAllowed,
    /// Requested shared object has been deleted
    #[error("Certificate cannot be executed due to a dependency on a deleted shared object")]
    InputObjectDeleted,
    /// Certificate is canceled due to congestion on shared objects
    #[error("Certificate is canceled due to congestion on shared objects: {}.", display_congested_objects(.congested_objects))]
    ExecutionCanceledDueToSharedObjectCongestion { congested_objects: Vec<ObjectId> },
    /// Address is denied for this coin type
    #[error("Address {address:?} is denied for coin {coin_type}")]
    AddressDeniedForCoin { address: Address, coin_type: String },
    /// Coin type is globally paused for use
    #[error("Coin type is globally paused for use: {coin_type}")]
    CoinTypeGlobalPause { coin_type: String },
    /// Certificate is canceled because randomness could not be generated this epoch
    #[error("Certificate is canceled because randomness could not be generated this epoch")]
    ExecutionCanceledDueToRandomnessUnavailable,
    /// Certificate is canceled due to congestion on shared objects;
    /// suggested gas price can be used to give this certificate more priority.
    #[error(
        "Certificate is canceled due to congestion on shared objects: {}. To give this certificate more priority to be executed, its gas price can be increased to at least {suggested_gas_price}.",
        display_congested_objects(.congested_objects)
    )]
    ExecutionCanceledDueToSharedObjectCongestionV2 {
        congested_objects: Vec<ObjectId>,
        #[cfg_attr(feature = "serde", serde(with = "crate::_serde::ReadableDisplay"))]
        suggested_gas_price: u64,
    },
    /// A valid linkage was unable to be determined for the transaction or one of its commands.
    #[error("A valid linkage was unable to be determined for the transaction")]
    InvalidLinkage,
    /// The transaction's Move-based authentication failed while executing an authenticator, before
    /// the programmable transaction was run. The wrapped error is the failure produced by the
    /// authenticator's execution.
    ///
    /// The wrapped error is never itself a `MoveAuthentication` error, and deserializing one that
    /// is fails.
    #[error("Move authentication failed: {error}")]
    #[cfg_attr(feature = "proptest", weight(0))]
    MoveAuthentication {
        #[cfg_attr(
            feature = "serde",
            serde(deserialize_with = "deserialize_move_authentication_error")
        )]
        error: Box<ExecutionError>,
    },
    /// Certificate is canceled because the execution workers are congested; suggested gas price can
    /// be used to give this certificate more priority. No individual object is responsible, so none
    /// is reported.
    #[error(
        "Certificate is canceled due to execution-worker congestion. To give this certificate more priority to be executed, its gas price can be increased to at least {suggested_gas_price}."
    )]
    ExecutionCanceledDueToExecutionWorkerCongestion {
        #[cfg_attr(feature = "serde", serde(with = "crate::_serde::ReadableDisplay"))]
        suggested_gas_price: u64,
    },
    /// Move vector element (passed to MakeMoveVec) is larger than the maximum size. The maximum is
    /// scaled based on the type of the vector element.
    #[error(
        "Move vector element (passed to MakeMoveVec) with size {value_size} is larger than the maximum size {max_scaled_size}. Note that this maximum is scaled based on the type of the vector element."
    )]
    MoveVectorElemTooBig {
        #[cfg_attr(feature = "serde", serde(with = "crate::_serde::ReadableDisplay"))]
        value_size: u64,
        #[cfg_attr(feature = "serde", serde(with = "crate::_serde::ReadableDisplay"))]
        max_scaled_size: u64,
    },
    /// Move value (possibly an upgrade ticket or a dev-inspect value) is larger than the maximum
    /// size. The maximum is scaled based on the type of the value.
    #[error(
        "Move value (possibly an upgrade ticket or a dev-inspect value) with size {value_size} is larger than the maximum size {max_scaled_size}. Note that this maximum is scaled based on the type of the value."
    )]
    MoveRawValueTooBig {
        #[cfg_attr(feature = "serde", serde(with = "crate::_serde::ReadableDisplay"))]
        value_size: u64,
        #[cfg_attr(feature = "serde", serde(with = "crate::_serde::ReadableDisplay"))]
        max_scaled_size: u64,
    },
    /// The account object named by a Move authenticator has no authenticator function: the object
    /// has no authenticator function field, or the field cannot be read. Nothing can authenticate
    /// the transaction.
    #[error("Account object {object_id} has no authenticator function")]
    AuthenticatorFunctionNotFound { object_id: ObjectId },
    /// The account object named by a Move authenticator is not a shared object: it is immutable, or
    /// owned by an address or by another object. An account must be shared so that a transaction
    /// carrying a Move authenticator is ordered by consensus.
    #[error("Account {object_id} is not a shared object")]
    AccountNotSharedObject { object_id: ObjectId },
    // Keep the gated variants last while they are gated: BCS tags follow variant order, so a
    // variant after them would get another tag without `unstable`.
    /// The transaction named as a dependency did not execute successfully, so this transaction
    /// failed without running its commands.
    #[cfg(feature = "unstable")]
    #[error(
        "Transaction {dependency} that this transaction depends on did not execute successfully"
    )]
    TransactionDependencyFailed { dependency: TransactionDigest },
    /// Transaction is canceled because the transaction named as its dependency was still pending
    /// when this transaction could not be deferred any longer. A higher gas price does not make
    /// the dependency execute sooner; the transaction can be submitted again.
    #[cfg(feature = "unstable")]
    #[error(
        "Transaction is canceled because the transaction it depends on was still pending. It can be submitted again."
    )]
    ExecutionCanceledDueToPendingTransactionDependency,
}

impl ExecutionError {
    crate::def_is!(
        InsufficientGas,
        InvalidGasObject,
        InvariantViolation,
        FeatureNotYetSupported,
        ObjectTooBig,
        PackageTooBig,
        CircularObjectOwnership,
        InsufficientCoinBalance,
        CoinBalanceOverflow,
        PublishErrorNonZeroAddress,
        IotaMoveVerificationError,
        MovePrimitiveRuntimeError,
        MoveAbort,
        VmVerificationOrDeserializationError,
        VmInvariantViolation,
        FunctionNotFound,
        ArityMismatch,
        TypeArityMismatch,
        NonEntryFunctionInvoked,
        CommandArgumentError,
        TypeArgumentError,
        UnusedValueWithoutDrop,
        InvalidPublicFunctionReturnType,
        InvalidTransferObject,
        EffectsTooLarge,
        PublishUpgradeMissingDependency,
        PublishUpgradeDependencyDowngrade,
        PackageUpgradeError,
        WrittenObjectsTooLarge,
        CertificateDenied,
        IotaMoveVerificationTimeout,
        SharedObjectOperationNotAllowed,
        InputObjectDeleted,
        ExecutionCanceledDueToSharedObjectCongestion,
        AddressDeniedForCoin,
        CoinTypeGlobalPause,
        ExecutionCanceledDueToRandomnessUnavailable,
        ExecutionCanceledDueToSharedObjectCongestionV2,
        InvalidLinkage,
        MoveAuthentication,
        ExecutionCanceledDueToExecutionWorkerCongestion,
        MoveVectorElemTooBig,
        MoveRawValueTooBig,
        AuthenticatorFunctionNotFound,
        AccountNotSharedObject,
    );

    pub fn command_argument_error(kind: CommandArgumentError, argument: u16) -> Self {
        Self::CommandArgumentError { argument, kind }
    }
}

#[cfg(feature = "unstable")]
impl ExecutionError {
    crate::def_is!(
        TransactionDependencyFailed,
        ExecutionCanceledDueToPendingTransactionDependency,
    );
}

/// Location in move bytecode where an error occurred
///
/// # BCS
///
/// The BCS serialized form of this type is specified in
/// [`bcs-schema.abnf`](https://github.com/iotaledger/iota-rust-sdk/blob/develop/crates/iota-sdk-types/bcs-schema.abnf).
#[derive(Clone, Debug, Eq, Hash, PartialEq)]
#[cfg_attr(feature = "serde", derive(serde::Deserialize, serde::Serialize))]
#[cfg_attr(feature = "proptest", derive(test_strategy::Arbitrary))]
#[cfg_attr(feature = "bcs-schema", derive(iota_bcs_schema::BcsSchema))]
pub struct MoveLocation {
    /// The package id
    pub package: ObjectId,
    /// The module name
    pub module: Identifier,
    /// The function index
    pub function: u16,
    /// Index into the code stream for a jump. The offset is relative to the beginning of the
    /// instruction stream.
    pub instruction: u16,
    /// The name of the function if available
    pub function_name: Option<Identifier>,
}

impl core::fmt::Display for MoveLocation {
    fn fmt(&self, f: &mut core::fmt::Formatter<'_>) -> std::fmt::Result {
        let Self {
            package,
            module,
            function,
            instruction,
            function_name,
        } = self;
        if let Some(fname) = function_name {
            write!(
                f,
                "{package}::{module}::{fname} (function index {function}) at offset {instruction}"
            )
        } else {
            write!(
                f,
                "{package}::{module} in function definition {function} at offset {instruction}"
            )
        }
    }
}

/// An error with an argument to a command
///
/// # BCS
///
/// The BCS serialized form of this type is specified in
/// [`bcs-schema.abnf`](https://github.com/iotaledger/iota-rust-sdk/blob/develop/crates/iota-sdk-types/bcs-schema.abnf).
#[derive(Clone, Debug, Eq, Error, Hash, PartialEq)]
#[cfg_attr(feature = "serde", derive(serde::Deserialize, serde::Serialize))]
#[cfg_attr(feature = "proptest", derive(test_strategy::Arbitrary))]
#[cfg_attr(feature = "bcs-schema", derive(iota_bcs_schema::BcsSchema))]
#[non_exhaustive]
pub enum CommandArgumentError {
    /// The type of the value does not match the expected type
    #[error("The type of the value does not match the expected type")]
    TypeMismatch,
    /// The argument cannot be deserialized into a value of the specified type
    #[error("The argument cannot be deserialized into a value of the specified type")]
    InvalidBcsBytes,
    /// The argument cannot be instantiated from raw bytes
    #[error("The argument cannot be instantiated from raw bytes")]
    InvalidUsageOfPureArgument,
    /// Invalid argument to private entry function.
    /// Private entry functions cannot take arguments from other Move functions.
    #[error(
        "Invalid argument to private entry function. \
        These functions cannot take arguments from other Move functions"
    )]
    InvalidArgumentToPrivateEntryFunction,
    /// Out of bounds access to input or results
    #[error("Out of bounds access to input or result vector {index}")]
    IndexOutOfBounds { index: u16 },
    /// Out of bounds access to subresult
    #[error(
        "Out of bounds secondary access to result vector \
        {result} at secondary index {subresult}"
    )]
    SecondaryIndexOutOfBounds { result: u16, subresult: u16 },
    /// Invalid usage of result.
    /// Expected a single result but found either no return value or multiple.
    #[error(
        "Invalid usage of result {result}, \
        expected a single result but found either no return values or multiple."
    )]
    InvalidResultArity { result: u16 },
    /// Invalid usage of Gas coin.
    /// The Gas coin can only be used by-value with a TransferObjects command.
    #[error(
        "Invalid taking of the Gas coin. \
        It can only be used by-value with TransferObjects"
    )]
    InvalidGasCoinUsage,
    /// Invalid usage of move value.
    //     Mutably borrowed values require unique usage.
    //     Immutably borrowed values cannot be taken or borrowed mutably.
    //     Taken values cannot be used again.
    #[error(
        "Invalid usage of value. \
        Mutably borrowed values require unique usage. \
        Immutably borrowed values cannot be taken or borrowed mutably. \
        Taken values cannot be used again."
    )]
    InvalidValueUsage,
    /// Immutable objects cannot be passed by-value.
    #[error("Immutable objects cannot be passed by-value")]
    InvalidObjectByValue,
    /// Immutable objects cannot be passed by mutable reference, &mut.
    #[error("Immutable objects cannot be passed by mutable reference, &mut")]
    InvalidObjectByMutRef,
    /// Shared object operations such a wrapping, freezing, or converting to owned are not allowed.
    #[error(
        "Shared object operations such a wrapping, freezing, or converting to owned are not \
        allowed."
    )]
    SharedObjectOperationNotAllowed,
    /// Invalid argument arity. Expected a single argument but found a result that expanded to
    /// multiple arguments.
    #[error(
        "Invalid argument arity. Expected a single argument but found a result that expanded to \
        multiple arguments."
    )]
    InvalidArgumentArity,
}

impl CommandArgumentError {
    crate::def_is!(
        TypeMismatch,
        InvalidBcsBytes,
        InvalidUsageOfPureArgument,
        InvalidArgumentToPrivateEntryFunction,
        IndexOutOfBounds,
        SecondaryIndexOutOfBounds,
        InvalidResultArity,
        InvalidGasCoinUsage,
        InvalidValueUsage,
        InvalidObjectByValue,
        InvalidObjectByMutRef,
        SharedObjectOperationNotAllowed,
        InvalidArgumentArity,
    );
}

/// An error with a upgrading a package
///
/// # BCS
///
/// The BCS serialized form of this type is specified in
/// [`bcs-schema.abnf`](https://github.com/iotaledger/iota-rust-sdk/blob/develop/crates/iota-sdk-types/bcs-schema.abnf).
#[derive(Clone, Debug, Eq, Error, Hash, PartialEq)]
#[cfg_attr(feature = "serde", derive(serde::Deserialize, serde::Serialize))]
#[cfg_attr(feature = "proptest", derive(test_strategy::Arbitrary))]
#[cfg_attr(feature = "bcs-schema", derive(iota_bcs_schema::BcsSchema))]
#[non_exhaustive]
pub enum PackageUpgradeError {
    /// Unable to fetch package
    #[error("Unable to fetch package at {package_id}")]
    UnableToFetchPackage { package_id: ObjectId },
    /// Object is not a package
    #[error("Object {object_id} is not a package")]
    NotAPackage { object_id: ObjectId },
    /// Package upgrade is incompatible with previous version
    #[error("New package is incompatible with previous version")]
    IncompatibleUpgrade,
    /// Digest in upgrade ticket and computed digest differ
    #[error("Digest in upgrade ticket and computed digest disagree")]
    DigestDoesNotMatch { digest: Digest },
    /// Upgrade policy is not valid
    #[error("Upgrade policy {policy} is not a valid upgrade policy")]
    UnknownUpgradePolicy { policy: u8 },
    /// PackageId does not match PackageId in upgrade ticket
    #[error("Package ID {package_id} does not match package ID in upgrade ticket {ticket_id}")]
    PackageIdDoesNotMatch {
        package_id: ObjectId,
        ticket_id: ObjectId,
    },
}

impl PackageUpgradeError {
    crate::def_is!(
        UnableToFetchPackage,
        NotAPackage,
        IncompatibleUpgrade,
        DigestDoesNotMatch,
        UnknownUpgradePolicy,
        PackageIdDoesNotMatch,
    );
}

/// An error with a type argument
///
/// # BCS
///
/// The BCS serialized form of this type is specified in
/// [`bcs-schema.abnf`](https://github.com/iotaledger/iota-rust-sdk/blob/develop/crates/iota-sdk-types/bcs-schema.abnf).
#[derive(Clone, Copy, Debug, Eq, Error, Hash, PartialEq)]
#[cfg_attr(
    feature = "serde",
    derive(serde::Deserialize, serde::Serialize),
    serde(rename_all = "snake_case")
)]
#[cfg_attr(feature = "proptest", derive(test_strategy::Arbitrary))]
#[cfg_attr(feature = "bcs-schema", derive(iota_bcs_schema::BcsSchema))]
#[non_exhaustive]
pub enum TypeArgumentError {
    /// A type was not found in the module specified
    #[error("A type was not found in the module specified")]
    TypeNotFound,
    /// A type provided did not match the specified constraint
    #[error("A type provided did not match the specified constraints")]
    ConstraintNotSatisfied,
}

impl TypeArgumentError {
    crate::def_is!(TypeNotFound, ConstraintNotSatisfied);
}

#[cfg(feature = "serde")]
mod serialization {
    use serde::{Deserialize, Deserializer, Serialize, Serializer};

    use super::*;

    #[derive(serde::Deserialize, serde::Serialize)]
    #[serde(rename = "ExecutionStatus")]
    struct ReadableExecutionStatus {
        success: bool,
        #[serde(skip_serializing_if = "Option::is_none")]
        status: Option<FailureStatus>,
    }

    #[derive(serde::Deserialize, serde::Serialize)]
    struct FailureStatus {
        error: ExecutionError,
        #[serde(skip_serializing_if = "Option::is_none")]
        command: Option<u16>,
    }

    #[derive(serde::Deserialize, serde::Serialize)]
    #[serde(rename = "ExecutionStatus")]
    enum BinaryExecutionStatus {
        Success,
        Failure {
            error: ExecutionError,
            command: Option<u64>,
        },
    }

    impl Serialize for ExecutionStatus {
        fn serialize<S>(&self, serializer: S) -> Result<S::Ok, S::Error>
        where
            S: Serializer,
        {
            if serializer.is_human_readable() {
                let readable = match self.clone() {
                    ExecutionStatus::Success => ReadableExecutionStatus {
                        success: true,
                        status: None,
                    },
                    ExecutionStatus::Failure { error, command } => ReadableExecutionStatus {
                        success: false,
                        status: Some(FailureStatus {
                            error,
                            command: command.map(|c| c as u16),
                        }),
                    },
                };
                readable.serialize(serializer)
            } else {
                let binary = match self.clone() {
                    ExecutionStatus::Success => BinaryExecutionStatus::Success,
                    ExecutionStatus::Failure { error, command } => {
                        BinaryExecutionStatus::Failure { error, command }
                    }
                };
                binary.serialize(serializer)
            }
        }
    }

    impl<'de> Deserialize<'de> for ExecutionStatus {
        fn deserialize<D>(deserializer: D) -> Result<Self, D::Error>
        where
            D: Deserializer<'de>,
        {
            if deserializer.is_human_readable() {
                let ReadableExecutionStatus { success, status } =
                    Deserialize::deserialize(deserializer)?;
                match (success, status) {
                    (true, None) => Ok(ExecutionStatus::Success),
                    (false, Some(FailureStatus { error, command })) => {
                        Ok(ExecutionStatus::Failure {
                            error,
                            command: command.map(Into::into),
                        })
                    }
                    // invalid cases
                    (true, Some(_)) | (false, None) => {
                        Err(serde::de::Error::custom("invalid execution status"))
                    }
                }
            } else {
                BinaryExecutionStatus::deserialize(deserializer).map(|readable| match readable {
                    BinaryExecutionStatus::Success => Self::Success,
                    BinaryExecutionStatus::Failure { error, command } => {
                        Self::Failure { error, command }
                    }
                })
            }
        }
    }
}

#[cfg(all(test, feature = "serde"))]
mod tests {
    #[cfg(feature = "proptest")]
    mod proptests {
        use test_strategy::proptest;

        use super::{super::ExecutionError, move_authentication};

        #[cfg_attr(target_arch = "wasm32", proptest(cases = 50))]
        #[cfg_attr(not(target_arch = "wasm32"), proptest)]
        fn roundtrip_wrapped_error(error: ExecutionError) {
            let error = move_authentication(error);
            let bytes = bcs::to_bytes(&error).unwrap();
            assert_eq!(bcs::from_bytes::<ExecutionError>(&bytes).unwrap(), error);
            let json = serde_json::to_string(&error).unwrap();
            assert_eq!(
                serde_json::from_str::<ExecutionError>(&json).unwrap(),
                error
            );
        }
    }

    #[cfg(target_arch = "wasm32")]
    use wasm_bindgen_test::wasm_bindgen_test as test;

    use super::*;

    fn move_authentication(error: ExecutionError) -> ExecutionError {
        ExecutionError::MoveAuthentication {
            error: Box::new(error),
        }
    }

    #[test]
    fn move_authentication_error_does_not_nest() {
        let error = move_authentication(ExecutionError::InsufficientGas);
        let bytes = bcs::to_bytes(&error).unwrap();
        assert_eq!(bcs::from_bytes::<ExecutionError>(&bytes).unwrap(), error);
        let json = serde_json::to_string(&error).unwrap();
        assert_eq!(
            serde_json::from_str::<ExecutionError>(&json).unwrap(),
            error
        );

        let nested = move_authentication(error);
        let bytes = bcs::to_bytes(&nested).unwrap();
        assert!(bcs::from_bytes::<ExecutionError>(&bytes).is_err());
        let json = serde_json::to_string(&nested).unwrap();
        assert!(serde_json::from_str::<ExecutionError>(&json).is_err());
    }

    #[test]
    fn nested_move_authentication_error_is_rejected_before_its_contents() {
        let variant =
            bcs::to_bytes(&move_authentication(ExecutionError::InsufficientGas)).unwrap()[0];
        // The input ends right after the second variant tag, so decoding any further would fail
        // with an end-of-input error instead.
        let error = bcs::from_bytes::<ExecutionError>(&[variant, variant]).unwrap_err();
        assert!(
            error.to_string().contains("cannot wrap"),
            "unexpected error: {error}"
        );

        // A rejected input doesn't affect decoding the next one.
        let error = move_authentication(ExecutionError::InsufficientGas);
        let bytes = bcs::to_bytes(&error).unwrap();
        assert_eq!(bcs::from_bytes::<ExecutionError>(&bytes).unwrap(), error);
    }

    struct DecodesAnotherValue<'a> {
        data: &'a [u8],
        position: usize,
        results: Vec<bool>,
    }

    impl std::io::Read for DecodesAnotherValue<'_> {
        fn read(&mut self, buf: &mut [u8]) -> std::io::Result<usize> {
            if self.position == self.data.len() || buf.is_empty() {
                return Ok(0);
            }
            self.results
                .push(bcs::from_bytes::<ExecutionError>(self.data).is_ok());
            buf[0] = self.data[self.position];
            self.position += 1;
            Ok(1)
        }
    }

    #[test]
    fn decode_started_inside_a_wrapped_error_is_unaffected() {
        let bytes = bcs::to_bytes(&move_authentication(ExecutionError::InsufficientGas)).unwrap();
        let mut source = DecodesAnotherValue {
            data: &bytes,
            position: 0,
            results: Vec::new(),
        };
        bcs::from_reader::<ExecutionError>(&mut source).unwrap();
        assert_eq!(source.results, [true, true]);
    }

    #[cfg(not(target_arch = "wasm32"))]
    #[test]
    fn long_chain_of_wrapped_errors_is_rejected_on_a_small_stack() {
        let variant =
            bcs::to_bytes(&move_authentication(ExecutionError::InsufficientGas)).unwrap()[0];
        let mut bytes = vec![variant; 600];
        bytes.push(0);
        std::thread::Builder::new()
            .stack_size(128 * 1024)
            .spawn(move || {
                let error = bcs::from_bytes::<ExecutionError>(&bytes).unwrap_err();
                assert!(
                    error.to_string().contains("cannot wrap"),
                    "unexpected error: {error}"
                );
            })
            .unwrap()
            .join()
            .unwrap();
    }
}
