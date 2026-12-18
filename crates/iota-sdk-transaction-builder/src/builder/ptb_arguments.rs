// Copyright (c) 2025 IOTA Stiftung
// SPDX-License-Identifier: Apache-2.0

use iota_types::{ObjectId, ObjectReference};

use crate::{
    builder::TransactionBuildData,
    types::MoveArg,
    unresolved::{Argument, InputKind},
};

/// A trait which defines a single argument for a [`TransactionBuilder`](crate::TransactionBuilder).
#[diagnostic::on_unimplemented(message = "Provided value is not a valid move argument.")]
pub trait PTBArgument: Sized {
    /// Get the argument.
    fn arg(self, ptb: &mut TransactionBuildData) -> Argument {
        ptb.set_input(self.input(), false)
    }

    /// Get the input kind.
    fn input(self) -> InputKind;
}

impl PTBArgument for Argument {
    fn arg(self, _ptb: &mut TransactionBuildData) -> Argument {
        self
    }

    fn input(self) -> InputKind {
        panic!("Transaction inputs cannot be derived from command arguments")
    }
}

impl PTBArgument for iota_types::Input {
    fn input(self) -> InputKind {
        InputKind::Input(self)
    }
}

impl PTBArgument for ObjectId {
    fn input(self) -> InputKind {
        InputKind::ImmutableOrOwned(self)
    }
}

impl PTBArgument for &ObjectId {
    fn arg(self, ptb: &mut TransactionBuildData) -> Argument {
        (*self).arg(ptb)
    }

    fn input(self) -> InputKind {
        (*self).input()
    }
}

impl PTBArgument for ObjectReference {
    fn input(self) -> InputKind {
        InputKind::Input(iota_types::Input::ImmutableOrOwned(self))
    }
}

impl<T: MoveArg> PTBArgument for T {
    fn input(self) -> InputKind {
        InputKind::Input(iota_types::Input::Pure(self.pure_bytes().0))
    }
}

impl<T> PTBArgument for std::sync::Arc<T>
where
    for<'a> &'a T: PTBArgument,
{
    fn arg(self, ptb: &mut TransactionBuildData) -> Argument {
        self.as_ref().arg(ptb)
    }

    fn input(self) -> InputKind {
        self.as_ref().input()
    }
}

/// A trait which defines a list of arguments for a
/// [`TransactionBuilder`](crate::TransactionBuilder).
#[diagnostic::on_unimplemented(
    message = "Provided value is not a valid list of arguments.",
    note = "Expected a tuple, vector, array, or slice of types that implement `PTBArgument`."
)]
pub trait PTBArgumentList {
    /// Get the arguments.
    fn args(self, ptb: &mut TransactionBuildData) -> Vec<Argument>;

    /// Get the inputs.
    fn inputs(self) -> Vec<InputKind>;
}

macro_rules! impl_ptb_args_tuple {
    ($(($n:tt, $T:ident)),*) => {
        impl<$($T),+> PTBArgumentList for ($($T),+)
        where $($T: PTBArgument),+
        {
            fn args(self, ptb: &mut TransactionBuildData) -> Vec<Argument> {
                vec![$(self.$n.arg(ptb)),+]
            }

            fn inputs(self) -> Vec<InputKind> {
                vec![$(self.$n.input()),+]
            }
        }
    };
}

variadics_please::all_tuples_enumerated!(impl_ptb_args_tuple, 2, 15, T);

impl<T: PTBArgument> PTBArgumentList for Vec<T> {
    fn args(self, ptb: &mut TransactionBuildData) -> Vec<Argument> {
        self.into_iter().map(|input| input.arg(ptb)).collect()
    }

    fn inputs(self) -> Vec<InputKind> {
        self.into_iter().map(PTBArgument::input).collect()
    }
}

impl<const N: usize, T: PTBArgument> PTBArgumentList for [T; N] {
    fn args(self, ptb: &mut TransactionBuildData) -> Vec<Argument> {
        self.into_iter().map(|input| input.arg(ptb)).collect()
    }

    fn inputs(self) -> Vec<InputKind> {
        self.into_iter().map(PTBArgument::input).collect()
    }
}

impl<T> PTBArgumentList for &[T]
where
    for<'a> &'a T: PTBArgument,
{
    fn args(self, ptb: &mut TransactionBuildData) -> Vec<Argument> {
        self.iter().map(|input| input.arg(ptb)).collect()
    }

    fn inputs(self) -> Vec<InputKind> {
        self.iter().map(PTBArgument::input).collect()
    }
}

/// Allows specifying shared parameters.
pub struct Shared<T>(pub T);

impl<T: MoveArg> PTBArgument for Shared<T> {
    fn arg(self, ptb: &mut TransactionBuildData) -> Argument {
        self.0.arg(ptb)
    }

    fn input(self) -> InputKind {
        self.0.input()
    }
}

impl PTBArgument for Shared<ObjectId> {
    fn arg(self, ptb: &mut TransactionBuildData) -> Argument {
        (&self).arg(ptb)
    }

    fn input(self) -> InputKind {
        (&self).input()
    }
}

impl PTBArgument for &Shared<ObjectId> {
    fn input(self) -> InputKind {
        InputKind::Shared {
            object_id: self.0,
            mutable: false,
        }
    }
}

impl PTBArgument for Shared<ObjectReference> {
    fn arg(self, ptb: &mut TransactionBuildData) -> Argument {
        (&self).arg(ptb)
    }

    fn input(self) -> InputKind {
        (&self).input()
    }
}

impl PTBArgument for &Shared<ObjectReference> {
    fn input(self) -> InputKind {
        InputKind::Input(iota_types::Input::Shared(
            iota_types::SharedObjectReference {
                object_id: self.0.object_id,
                mutable: false,
                initial_shared_version: self.0.version,
            },
        ))
    }
}

/// Allows specifying shared mutable parameters.
pub struct SharedMut<T>(pub T);

impl<T: MoveArg> PTBArgument for SharedMut<T> {
    fn arg(self, ptb: &mut TransactionBuildData) -> Argument {
        self.0.arg(ptb)
    }

    fn input(self) -> InputKind {
        self.0.input()
    }
}

impl PTBArgument for SharedMut<ObjectId> {
    fn arg(self, ptb: &mut TransactionBuildData) -> Argument {
        (&self).arg(ptb)
    }

    fn input(self) -> InputKind {
        (&self).input()
    }
}

impl PTBArgument for &SharedMut<ObjectId> {
    fn input(self) -> InputKind {
        InputKind::Shared {
            object_id: self.0,
            mutable: true,
        }
    }
}

impl PTBArgument for SharedMut<ObjectReference> {
    fn arg(self, ptb: &mut TransactionBuildData) -> Argument {
        (&self).arg(ptb)
    }

    fn input(self) -> InputKind {
        (&self).input()
    }
}

impl PTBArgument for &SharedMut<ObjectReference> {
    fn input(self) -> InputKind {
        InputKind::Input(iota_types::Input::Shared(
            iota_types::SharedObjectReference {
                object_id: self.0.object_id,
                mutable: true,
                initial_shared_version: self.0.version,
            },
        ))
    }
}

/// Allows specifying receiving parameters.
pub struct Receiving<T>(pub T);

impl<T: MoveArg> PTBArgument for Receiving<T> {
    fn arg(self, ptb: &mut TransactionBuildData) -> Argument {
        self.0.arg(ptb)
    }

    fn input(self) -> InputKind {
        self.0.input()
    }
}

impl PTBArgument for Receiving<ObjectId> {
    fn arg(self, ptb: &mut TransactionBuildData) -> Argument {
        (&self).arg(ptb)
    }

    fn input(self) -> InputKind {
        (&self).input()
    }
}

impl PTBArgument for &Receiving<ObjectId> {
    fn input(self) -> InputKind {
        InputKind::Receiving(self.0)
    }
}

impl PTBArgument for Receiving<ObjectReference> {
    fn arg(self, ptb: &mut TransactionBuildData) -> Argument {
        (&self).arg(ptb)
    }

    fn input(self) -> InputKind {
        (&self).input()
    }
}

impl PTBArgument for &Receiving<ObjectReference> {
    fn input(self) -> InputKind {
        InputKind::Input(iota_types::Input::Receiving(self.0))
    }
}

/// A result of a previous command to which a name was assigned.
#[derive(Clone, Debug)]
pub struct Assigned(String);

/// Get the result of a previous command by its assigned name.
pub fn assigned(name: impl Into<String>) -> Assigned {
    Assigned(name.into())
}

impl PTBArgument for Assigned {
    fn arg(self, ptb: &mut TransactionBuildData) -> Argument {
        (&self).arg(ptb)
    }

    fn input(self) -> InputKind {
        (&self).input()
    }
}

impl PTBArgument for &Assigned {
    fn arg(self, ptb: &mut TransactionBuildData) -> Argument {
        if let Some(arg) = ptb.assigned_results.get(&self.0) {
            *arg
        } else {
            panic!("no command result assigned to `{}` exists", self.0)
        }
    }

    fn input(self) -> InputKind {
        panic!("Transaction inputs cannot be derived from command results")
    }
}

#[cfg(test)]
mod tests {
    use std::sync::Arc;

    use iota_types::{Address, Input, ObjectDigest, SharedObjectReference, Version};

    use super::*;
    use crate::{TransactionBuilder, types::PureBytes};

    const ID: ObjectId = ObjectId::new([1; ObjectId::LENGTH]);
    const OTHER_ID: ObjectId = ObjectId::new([2; ObjectId::LENGTH]);

    fn reference() -> ObjectReference {
        ObjectReference::new(ID, Version::from_u64(2), ObjectDigest::new([3; 32]))
    }

    fn pure(value: u64) -> InputKind {
        InputKind::Input(Input::Pure(value.to_le_bytes().to_vec()))
    }

    fn shared_reference(mutable: bool) -> InputKind {
        InputKind::Input(Input::Shared(SharedObjectReference {
            object_id: ID,
            initial_shared_version: Version::from_u64(2),
            mutable,
        }))
    }

    /// The kind of the input that passing `argument` to a command adds to the transaction.
    fn added_input(argument: impl PTBArgument) -> InputKind {
        let mut builder = TransactionBuilder::new(Address::ZERO);
        builder.apply_argument(argument);
        builder.data.inputs.into_values().next().unwrap().kind
    }

    /// Check that `argument` stands for `expected`, both on its own and as a command argument.
    fn check<A: PTBArgument>(argument: impl Fn() -> A, expected: InputKind) {
        assert_eq!(argument().input(), expected);
        assert_eq!(added_input(argument()), expected);
    }

    #[test]
    fn object_ids_stay_unresolved_and_references_are_used_as_given() {
        check(|| ID, InputKind::ImmutableOrOwned(ID));
        check(|| &ID, InputKind::ImmutableOrOwned(ID));
        check(|| Arc::new(ID), InputKind::ImmutableOrOwned(ID));
        check(
            reference,
            InputKind::Input(Input::ImmutableOrOwned(reference())),
        );
        check(
            || Input::Receiving(reference()),
            InputKind::Input(Input::Receiving(reference())),
        );
    }

    #[test]
    fn shared_objects_carry_their_mutability() {
        let shared = |mutable| InputKind::Shared {
            object_id: ID,
            mutable,
        };
        check(|| Shared(ID), shared(false));
        check(|| &Shared(ID), shared(false));
        check(|| SharedMut(ID), shared(true));
        check(|| &SharedMut(ID), shared(true));
        // The version of a reference to a shared object is the one it was first shared at.
        check(|| Shared(reference()), shared_reference(false));
        check(|| Arc::new(Shared(reference())), shared_reference(false));
        check(|| SharedMut(reference()), shared_reference(true));
        check(|| Arc::new(SharedMut(reference())), shared_reference(true));
    }

    #[test]
    fn receiving_objects() {
        check(|| Receiving(ID), InputKind::Receiving(ID));
        check(|| &Receiving(ID), InputKind::Receiving(ID));
        let received = InputKind::Input(Input::Receiving(reference()));
        check(|| Receiving(reference()), received.clone());
        check(|| Arc::new(Receiving(reference())), received);
    }

    /// A pure value has no ownership, so the object wrappers leave it as it is.
    #[test]
    fn pure_values_are_bcs_bytes() {
        check(|| 5u64, pure(5));
        check(|| Shared(5u64), pure(5));
        check(|| SharedMut(5u64), pure(5));
        check(|| Receiving(5u64), pure(5));
        check(
            || PureBytes(vec![1, 2]),
            InputKind::Input(Input::Pure(vec![1, 2])),
        );
    }

    #[test]
    fn lists_name_one_input_per_element() {
        let ids = vec![ID, OTHER_ID];
        let expected = [
            InputKind::ImmutableOrOwned(ID),
            InputKind::ImmutableOrOwned(OTHER_ID),
        ];
        assert_eq!(ids.clone().inputs(), expected);
        assert_eq!(ids.as_slice().inputs(), expected);
        assert_eq!([ID, OTHER_ID].inputs(), expected);
        assert_eq!(
            (ID, 5u64).inputs(),
            [InputKind::ImmutableOrOwned(ID), pure(5)]
        );
    }

    /// An object named again by a later list is the input it already is.
    #[test]
    fn lists_reuse_the_inputs_of_objects_already_named() {
        let ids = vec![ID, OTHER_ID];
        let mut builder = TransactionBuilder::new(Address::ZERO);

        let arguments = builder.apply_arguments(ids.as_slice());
        assert!(matches!(
            arguments[..],
            [Argument::Input(0), Argument::Input(1)]
        ));
        let arguments = builder.apply_arguments(vec![OTHER_ID, ID]);
        assert!(matches!(
            arguments[..],
            [Argument::Input(1), Argument::Input(0)]
        ));
        let arguments = builder.apply_arguments((ID, 5u64, Argument::Gas));
        assert!(matches!(
            arguments[..],
            [Argument::Input(0), Argument::Input(2), Argument::Gas]
        ));
        assert_eq!(builder.data.inputs.len(), 3);
    }

    #[test]
    fn an_assigned_name_is_the_result_it_was_given_to() {
        let mut builder = TransactionBuilder::new(Address::ZERO);
        builder.split_coins(Argument::Gas, [1u64]).assign("coin");

        let coin = assigned("coin");
        assert!(matches!(builder.apply_argument(&coin), Argument::Result(0)));
        assert!(matches!(builder.apply_argument(coin), Argument::Result(0)));
    }

    #[test]
    #[should_panic(expected = "no command result assigned to `coin` exists")]
    fn an_unknown_assigned_name_panics() {
        TransactionBuilder::new(Address::ZERO).apply_argument(assigned("coin"));
    }

    #[test]
    #[should_panic(expected = "Transaction inputs cannot be derived from command results")]
    fn an_assigned_name_is_not_an_input() {
        assigned("coin").input();
    }

    #[test]
    #[should_panic(expected = "Transaction inputs cannot be derived from command arguments")]
    fn a_command_argument_is_not_an_input() {
        Argument::Gas.input();
    }
}
