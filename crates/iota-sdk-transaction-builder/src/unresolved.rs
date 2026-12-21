// Copyright (c) 2025 IOTA Stiftung
// SPDX-License-Identifier: Apache-2.0

//! Types representing unresolved data in a PTB.

use std::collections::HashMap;

use iota_types::{Identifier, ObjectId, ObjectReference, SharedObjectReference, TypeTag};

/// An identifier indicating the unresolved index of an input.
pub type InputId = usize;

#[derive(Clone, Debug, Eq, PartialEq)]
pub struct Input {
    pub(crate) kind: InputKind,
    pub(crate) is_gas: bool,
}

impl Input {
    /// Construct an input of the given kind.
    pub fn new(kind: InputKind, is_gas: bool) -> Self {
        Self { kind, is_gas }
    }

    /// What this input refers to.
    pub fn kind(&self) -> &InputKind {
        &self.kind
    }

    /// Whether this input is part of the gas payment.
    pub fn is_gas(&self) -> bool {
        self.is_gas
    }

    pub fn object_id(&self) -> Option<&ObjectId> {
        match &self.kind {
            InputKind::ImmutableOrOwned(object_id)
            | InputKind::Shared { object_id, .. }
            | InputKind::Receiving(object_id) => Some(object_id),
            InputKind::Input(input) => input.opt_object_id(),
        }
    }

    #[cfg(feature = "unstable")]
    pub(crate) fn is_transaction_dependency(&self) -> bool {
        matches!(
            self.kind,
            InputKind::Input(iota_types::Input::TransactionDependency(_))
        )
    }
}

#[derive(Clone, Debug, Eq, PartialEq)]
#[non_exhaustive]
pub enum InputKind {
    ImmutableOrOwned(ObjectId),
    Shared { object_id: ObjectId, mutable: bool },
    Receiving(ObjectId),
    Input(iota_types::Input),
}

impl InputKind {
    pub fn object_id(&self) -> Option<ObjectId> {
        if let Self::ImmutableOrOwned(object_id)
        | Self::Receiving(object_id)
        | Self::Shared { object_id, .. }
        | Self::Input(
            iota_types::Input::ImmutableOrOwned(ObjectReference { object_id, .. })
            | iota_types::Input::Receiving(ObjectReference { object_id, .. })
            | iota_types::Input::Shared(SharedObjectReference { object_id, .. }),
        ) = self
        {
            Some(*object_id)
        } else {
            None
        }
    }
}

#[derive(Clone, Debug, derive_more::From)]
#[non_exhaustive]
pub enum Command {
    MoveCall(MoveCall),
    TransferObjects(TransferObjects),
    SplitCoins(SplitCoins),
    MergeCoins(MergeCoins),
    Publish(Publish),
    MakeMoveVector(MakeMoveVector),
    Upgrade(Upgrade),
}

impl Command {
    pub fn resolve(self, input_map: &HashMap<InputId, u16>) -> iota_types::Command {
        match self {
            Command::MoveCall(move_call) => {
                iota_types::Command::MoveCall(move_call.resolve(input_map))
            }
            Command::TransferObjects(transfer_objects) => {
                iota_types::Command::TransferObjects(transfer_objects.resolve(input_map))
            }
            Command::SplitCoins(split_coins) => {
                iota_types::Command::SplitCoins(split_coins.resolve(input_map))
            }
            Command::MergeCoins(merge_coins) => {
                iota_types::Command::MergeCoins(merge_coins.resolve(input_map))
            }
            Command::Publish(publish) => iota_types::Command::Publish(publish.resolve()),
            Command::MakeMoveVector(make_move_vector) => {
                iota_types::Command::MakeMoveVector(make_move_vector.resolve(input_map))
            }
            Command::Upgrade(upgrade) => iota_types::Command::Upgrade(upgrade.resolve(input_map)),
        }
    }

    /// The arguments of this command that cannot be replaced by [`Argument::Gas`].
    ///
    /// [`Argument::Gas`] stands for the whole gas payment — every gas coin smashed into one — so
    /// substituting it for an argument that names a single coin changes what the command operates
    /// on. The positions left out take a coin without consuming it: a coin split from or merged
    /// into is still there afterwards.
    pub(crate) fn arguments_that_cannot_be_gas(&self) -> &[Argument] {
        match self {
            Command::MoveCall(MoveCall { arguments, .. }) => arguments,
            Command::TransferObjects(TransferObjects { objects, .. }) => objects,
            Command::MergeCoins(MergeCoins { coins_to_merge, .. }) => coins_to_merge,
            _ => &[],
        }
    }

    /// Every argument of this command, in the order the node numbers them in its errors.
    pub(crate) fn arguments(&self) -> impl Iterator<Item = &Argument> {
        let (first, list, last): (Option<&Argument>, &[Argument], Option<&Argument>) = match self {
            Command::MoveCall(MoveCall { arguments, .. }) => (None, arguments, None),
            Command::TransferObjects(TransferObjects { objects, address }) => {
                (None, objects, Some(address))
            }
            Command::SplitCoins(SplitCoins { coin, amounts }) => (Some(coin), amounts, None),
            Command::MergeCoins(MergeCoins {
                coin,
                coins_to_merge,
            }) => (Some(coin), coins_to_merge, None),
            Command::Publish(_) => (None, &[], None),
            Command::MakeMoveVector(MakeMoveVector { elements, .. }) => (None, elements, None),
            Command::Upgrade(Upgrade { ticket, .. }) => (Some(ticket), &[], None),
        };
        first.into_iter().chain(list).chain(last)
    }
}

impl From<iota_types::Command> for Command {
    fn from(cmd: iota_types::Command) -> Self {
        match cmd {
            iota_types::Command::MoveCall(c) => Self::MoveCall(MoveCall {
                package: c.package,
                module: c.module,
                function: c.function,
                type_arguments: c.type_arguments,
                arguments: c.arguments.into_iter().map(Into::into).collect(),
            }),
            iota_types::Command::TransferObjects(c) => Self::TransferObjects(TransferObjects {
                objects: c.objects.into_iter().map(Into::into).collect(),
                address: c.address.into(),
            }),
            iota_types::Command::SplitCoins(c) => Self::SplitCoins(SplitCoins {
                coin: c.coin.into(),
                amounts: c.amounts.into_iter().map(Into::into).collect(),
            }),
            iota_types::Command::MergeCoins(c) => Self::MergeCoins(MergeCoins {
                coin: c.coin.into(),
                coins_to_merge: c.coins_to_merge.into_iter().map(Into::into).collect(),
            }),
            iota_types::Command::Publish(c) => Self::Publish(Publish {
                modules: c.modules,
                dependencies: c.dependencies,
            }),
            iota_types::Command::MakeMoveVector(c) => Self::MakeMoveVector(MakeMoveVector {
                type_tag: c.type_tag,
                elements: c.elements.into_iter().map(Into::into).collect(),
            }),
            iota_types::Command::Upgrade(c) => Self::Upgrade(Upgrade {
                modules: c.modules,
                dependencies: c.dependencies,
                package: c.package,
                ticket: c.ticket.into(),
            }),
            _ => unimplemented!("a new Command enum variant was added and needs to be handled"),
        }
    }
}

#[derive(Clone, Debug)]
pub struct MoveCall {
    pub(crate) package: ObjectId,
    pub(crate) module: Identifier,
    pub(crate) function: Identifier,
    pub(crate) type_arguments: Vec<TypeTag>,
    pub(crate) arguments: Vec<Argument>,
}

impl MoveCall {
    /// Construct a call to `package::module::function`.
    pub fn new(
        package: ObjectId,
        module: Identifier,
        function: Identifier,
        type_arguments: Vec<TypeTag>,
        arguments: Vec<Argument>,
    ) -> Self {
        Self {
            package,
            module,
            function,
            type_arguments,
            arguments,
        }
    }

    /// The package holding the function being called.
    pub fn package(&self) -> &ObjectId {
        &self.package
    }

    /// The module holding the function being called.
    pub fn module(&self) -> &Identifier {
        &self.module
    }

    /// The function being called.
    pub fn function(&self) -> &Identifier {
        &self.function
    }

    /// The type arguments the call is instantiated with.
    pub fn type_arguments(&self) -> &[TypeTag] {
        &self.type_arguments
    }

    /// The arguments passed to the call.
    pub fn arguments(&self) -> &[Argument] {
        &self.arguments
    }

    fn resolve(self, input_map: &HashMap<InputId, u16>) -> iota_types::MoveCall {
        iota_types::MoveCall {
            package: self.package,
            module: self.module,
            function: self.function,
            type_arguments: self.type_arguments,
            arguments: self
                .arguments
                .into_iter()
                .map(|c| c.resolve(input_map))
                .collect(),
        }
    }
}

#[derive(Clone, Debug)]
pub struct Upgrade {
    pub(crate) modules: Vec<Vec<u8>>,
    pub(crate) dependencies: Vec<ObjectId>,
    pub(crate) package: ObjectId,
    pub(crate) ticket: Argument,
}

impl Upgrade {
    /// Construct an upgrade of `package` authorized by `ticket`.
    pub fn new(
        modules: Vec<Vec<u8>>,
        dependencies: Vec<ObjectId>,
        package: ObjectId,
        ticket: Argument,
    ) -> Self {
        Self {
            modules,
            dependencies,
            package,
            ticket,
        }
    }

    /// The bytecode modules of the new package version.
    pub fn modules(&self) -> &[Vec<u8>] {
        &self.modules
    }

    /// The packages the new version depends on.
    pub fn dependencies(&self) -> &[ObjectId] {
        &self.dependencies
    }

    /// The package being upgraded.
    pub fn package(&self) -> &ObjectId {
        &self.package
    }

    /// The `UpgradeTicket` authorizing the upgrade.
    pub fn ticket(&self) -> Argument {
        self.ticket
    }

    fn resolve(self, input_map: &HashMap<InputId, u16>) -> iota_types::Upgrade {
        iota_types::Upgrade {
            modules: self.modules,
            dependencies: self.dependencies,
            package: self.package,
            ticket: self.ticket.resolve(input_map),
        }
    }
}

#[derive(Clone, Debug)]
pub struct MakeMoveVector {
    pub(crate) type_tag: Option<TypeTag>,
    pub(crate) elements: Vec<Argument>,
}

impl MakeMoveVector {
    /// Construct a Move vector of `elements`.
    ///
    /// `type_tag` names the element type; it may be omitted when the type can be inferred from the
    /// elements.
    pub fn new(type_tag: Option<TypeTag>, elements: Vec<Argument>) -> Self {
        Self { type_tag, elements }
    }

    /// The element type, if it was given explicitly.
    pub fn type_tag(&self) -> Option<&TypeTag> {
        self.type_tag.as_ref()
    }

    /// The elements of the vector.
    pub fn elements(&self) -> &[Argument] {
        &self.elements
    }

    fn resolve(self, input_map: &HashMap<InputId, u16>) -> iota_types::MakeMoveVector {
        iota_types::MakeMoveVector {
            type_tag: self.type_tag,
            elements: self
                .elements
                .into_iter()
                .map(|c| c.resolve(input_map))
                .collect(),
        }
    }
}

#[derive(Clone, Debug)]
pub struct TransferObjects {
    pub(crate) objects: Vec<Argument>,
    pub(crate) address: Argument,
}

impl TransferObjects {
    /// Construct a transfer of `objects` to `address`.
    pub fn new(objects: Vec<Argument>, address: Argument) -> Self {
        Self { objects, address }
    }

    /// The objects being transferred.
    pub fn objects(&self) -> &[Argument] {
        &self.objects
    }

    /// The recipient.
    pub fn address(&self) -> Argument {
        self.address
    }

    fn resolve(self, input_map: &HashMap<InputId, u16>) -> iota_types::TransferObjects {
        iota_types::TransferObjects {
            objects: self
                .objects
                .into_iter()
                .map(|c| c.resolve(input_map))
                .collect(),
            address: self.address.resolve(input_map),
        }
    }
}

#[derive(Clone, Debug)]
pub struct SplitCoins {
    pub(crate) coin: Argument,
    pub(crate) amounts: Vec<Argument>,
}

impl SplitCoins {
    /// Construct a split of `coin` into `amounts`.
    pub fn new(coin: Argument, amounts: Vec<Argument>) -> Self {
        Self { coin, amounts }
    }

    /// The coin being split.
    pub fn coin(&self) -> Argument {
        self.coin
    }

    /// The amount to put in each new coin.
    pub fn amounts(&self) -> &[Argument] {
        &self.amounts
    }

    fn resolve(self, input_map: &HashMap<InputId, u16>) -> iota_types::SplitCoins {
        iota_types::SplitCoins {
            coin: self.coin.resolve(input_map),
            amounts: self
                .amounts
                .into_iter()
                .map(|c| c.resolve(input_map))
                .collect(),
        }
    }
}

#[derive(Clone, Debug)]
pub struct MergeCoins {
    pub(crate) coin: Argument,
    pub(crate) coins_to_merge: Vec<Argument>,
}

impl MergeCoins {
    /// Construct a merge of `coins_to_merge` into `coin`.
    pub fn new(coin: Argument, coins_to_merge: Vec<Argument>) -> Self {
        Self {
            coin,
            coins_to_merge,
        }
    }

    /// The coin the others are merged into.
    pub fn coin(&self) -> Argument {
        self.coin
    }

    /// The coins being merged in and consumed.
    pub fn coins_to_merge(&self) -> &[Argument] {
        &self.coins_to_merge
    }

    fn resolve(self, input_map: &HashMap<InputId, u16>) -> iota_types::MergeCoins {
        iota_types::MergeCoins {
            coin: self.coin.resolve(input_map),
            coins_to_merge: self
                .coins_to_merge
                .into_iter()
                .map(|c| c.resolve(input_map))
                .collect(),
        }
    }
}

#[derive(Clone, Debug)]
pub struct Publish {
    pub(crate) modules: Vec<Vec<u8>>,
    pub(crate) dependencies: Vec<ObjectId>,
}

impl Publish {
    /// Construct a publish of `modules`.
    pub fn new(modules: Vec<Vec<u8>>, dependencies: Vec<ObjectId>) -> Self {
        Self {
            modules,
            dependencies,
        }
    }

    /// The bytecode modules of the package.
    pub fn modules(&self) -> &[Vec<u8>] {
        &self.modules
    }

    /// The packages this one depends on.
    pub fn dependencies(&self) -> &[ObjectId] {
        &self.dependencies
    }

    fn resolve(self) -> iota_types::Publish {
        iota_types::Publish {
            modules: self.modules,
            dependencies: self.dependencies,
        }
    }
}

/// Builder state for a coin division, which is carried out by a [`Command::MoveCall`] and has no
/// command of its own.
#[derive(Clone, Debug)]
pub struct DivideCoin;

#[derive(Clone, Copy, Debug)]
#[non_exhaustive]
pub enum Argument {
    Gas,
    Input(InputId),
    Result(u16),
    NestedResult(u16, u16),
}

impl Argument {
    fn resolve(self, input_map: &HashMap<InputId, u16>) -> iota_types::Argument {
        match self {
            Argument::Gas => iota_types::Argument::Gas,
            Argument::Input(i) => input_map
                .get(&i)
                .map(|i| iota_types::Argument::Input(*i))
                .unwrap_or(iota_types::Argument::Gas),
            Argument::Result(i) => iota_types::Argument::Result(i),
            Argument::NestedResult(i1, i2) => iota_types::Argument::NestedResult(i1, i2),
        }
    }
}

impl From<iota_types::Argument> for Argument {
    fn from(arg: iota_types::Argument) -> Self {
        match arg {
            iota_types::Argument::Gas => Self::Gas,
            iota_types::Argument::Input(i) => Self::Input(i as InputId),
            iota_types::Argument::Result(i) => Self::Result(i),
            iota_types::Argument::NestedResult(i1, i2) => Self::NestedResult(i1, i2),
            _ => unimplemented!("a new Argument enum variant was added and needs to be handled"),
        }
    }
}

#[cfg(test)]
mod tests {
    use iota_types::{Address, ObjectDigest, ProgrammableTransaction, TransactionKind, Version};

    use super::*;
    use crate::TransactionBuilder;

    fn object_id(seed: u8) -> ObjectId {
        ObjectId::new([seed; ObjectId::LENGTH])
    }

    fn identifier(name: &str) -> Identifier {
        Identifier::new(name).unwrap()
    }

    /// A transaction holding a command of every kind is unchanged by converting it to a builder
    /// and back.
    #[test]
    fn every_command_kind_round_trips_through_the_builder() {
        use iota_types::{Argument as Arg, Command as Cmd};

        let ptb = ProgrammableTransaction {
            inputs: vec![
                iota_types::Input::pure(&1u64),
                iota_types::Input::pure(&Address::new([7; Address::LENGTH])),
            ],
            commands: vec![
                Cmd::new_split_coins(Arg::Gas, vec![Arg::Input(0)]),
                Cmd::new_move_call(
                    object_id(2),
                    identifier("coin"),
                    identifier("value"),
                    vec![TypeTag::U64],
                    vec![Arg::Result(0)],
                ),
                Cmd::new_make_move_vector(Some(TypeTag::U64), vec![Arg::Input(0), Arg::Result(1)]),
                Cmd::new_publish(vec![vec![1, 2]], vec![object_id(3)]),
                Cmd::new_upgrade(
                    vec![vec![3]],
                    vec![object_id(3)],
                    object_id(4),
                    Arg::Result(1),
                ),
                Cmd::new_merge_coins(Arg::Gas, vec![Arg::NestedResult(0, 0)]),
                Cmd::new_transfer_objects(vec![Arg::Result(3)], Arg::Input(1)),
            ],
        };

        let mut builder =
            TransactionBuilder::try_from_programmable_transaction(ptb.clone()).unwrap();
        builder.gas_price(1000);
        let transaction = builder.finish().unwrap();

        assert_eq!(transaction.as_v1().kind, TransactionKind::Programmable(ptb));
    }

    #[test]
    fn commands_give_back_what_they_were_constructed_from() {
        let move_call = MoveCall::new(
            object_id(1),
            identifier("coin"),
            identifier("value"),
            vec![TypeTag::U64],
            vec![Argument::Gas],
        );
        assert_eq!(*move_call.package(), object_id(1));
        assert_eq!(move_call.module().as_str(), "coin");
        assert_eq!(move_call.function().as_str(), "value");
        assert_eq!(move_call.type_arguments(), [TypeTag::U64]);
        assert!(matches!(move_call.arguments(), [Argument::Gas]));

        let upgrade = Upgrade::new(
            vec![vec![1]],
            vec![object_id(2)],
            object_id(3),
            Argument::Result(4),
        );
        assert_eq!(upgrade.modules(), [vec![1]]);
        assert_eq!(upgrade.dependencies(), [object_id(2)]);
        assert_eq!(*upgrade.package(), object_id(3));
        assert!(matches!(upgrade.ticket(), Argument::Result(4)));

        let vector = MakeMoveVector::new(Some(TypeTag::Bool), vec![Argument::Input(5)]);
        assert_eq!(vector.type_tag(), Some(&TypeTag::Bool));
        assert!(matches!(vector.elements(), [Argument::Input(5)]));

        let transfer = TransferObjects::new(vec![Argument::NestedResult(6, 7)], Argument::Input(8));
        assert!(matches!(transfer.objects(), [Argument::NestedResult(6, 7)]));
        assert!(matches!(transfer.address(), Argument::Input(8)));

        let split = SplitCoins::new(Argument::Gas, vec![Argument::Input(9)]);
        assert!(matches!(split.coin(), Argument::Gas));
        assert!(matches!(split.amounts(), [Argument::Input(9)]));

        let merge = MergeCoins::new(Argument::Input(10), vec![Argument::Input(11)]);
        assert!(matches!(merge.coin(), Argument::Input(10)));
        assert!(matches!(merge.coins_to_merge(), [Argument::Input(11)]));

        let publish = Publish::new(vec![vec![12]], vec![object_id(13)]);
        assert_eq!(publish.modules(), [vec![12]]);
        assert_eq!(publish.dependencies(), [object_id(13)]);
    }

    /// An input names its object whether it still holds an id or already a reference.
    #[test]
    fn inputs_report_their_kind_gas_flag_and_object() {
        let reference = ObjectReference::new(
            object_id(1),
            Version::from_u64(2),
            ObjectDigest::new([3; 32]),
        );
        let shared = SharedObjectReference {
            object_id: object_id(1),
            initial_shared_version: Version::from_u64(2),
            mutable: true,
        };
        for kind in [
            InputKind::ImmutableOrOwned(object_id(1)),
            InputKind::Shared {
                object_id: object_id(1),
                mutable: false,
            },
            InputKind::Receiving(object_id(1)),
            InputKind::Input(iota_types::Input::ImmutableOrOwned(reference)),
            InputKind::Input(iota_types::Input::Receiving(reference)),
            InputKind::Input(iota_types::Input::Shared(shared)),
        ] {
            let input = Input::new(kind.clone(), true);
            assert_eq!(input.kind(), &kind);
            assert!(input.is_gas());
            assert_eq!(input.object_id(), Some(&object_id(1)), "{kind:?}");
            assert_eq!(kind.object_id(), Some(object_id(1)), "{kind:?}");
        }

        let pure = Input::new(InputKind::Input(iota_types::Input::pure(&1u64)), false);
        assert!(!pure.is_gas());
        assert_eq!(pure.object_id(), None);
        assert_eq!(pure.kind().object_id(), None);
    }
}
