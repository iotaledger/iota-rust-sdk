// Copyright (c) 2025 IOTA Stiftung
// SPDX-License-Identifier: Apache-2.0

use crate::{builder::TransactionBuildData, unresolved::Argument};

/// A trait that defines an assigned result, either a string or nothing.
pub trait AssignedResult: sealed::Sealed {
    /// Get the assigned result argument.
    fn assigned_result(&self, ptb: &mut TransactionBuildData) -> Argument {
        Argument::Result(ptb.state_command())
    }

    /// Push the assigned result to the PTB.
    fn push_assigned_result(self, arg: Argument, ptb: &mut TransactionBuildData);
}

impl AssignedResult for () {
    fn push_assigned_result(self, _: Argument, _: &mut TransactionBuildData) {}
}

impl AssignedResult for &str {
    fn push_assigned_result(self, arg: Argument, ptb: &mut TransactionBuildData) {
        ptb.assigned_results.insert(self.to_owned(), arg);
    }
}

impl AssignedResult for String {
    fn push_assigned_result(self, arg: Argument, ptb: &mut TransactionBuildData) {
        ptb.assigned_results.insert(self, arg);
    }
}

impl<T: AssignedResult> AssignedResult for Option<T> {
    fn push_assigned_result(self, arg: Argument, ptb: &mut TransactionBuildData) {
        if let Some(s) = self {
            s.push_assigned_result(arg, ptb)
        }
    }
}

/// A trait that allows tuples to be used to bind nested assigned results.
pub trait AssignedResults: sealed::Sealed {
    /// Push the assigned results to the PTB.
    fn push_assigned_results(self, ptb: &mut TransactionBuildData);
}

impl<T: AssignedResult> AssignedResults for T {
    fn push_assigned_results(self, ptb: &mut TransactionBuildData) {
        let arg = Argument::Result(ptb.state_command());
        self.push_assigned_result(arg, ptb)
    }
}

impl<T: AssignedResult> AssignedResults for Vec<T> {
    fn push_assigned_results(self, ptb: &mut TransactionBuildData) {
        for (i, v) in self.into_iter().enumerate() {
            let arg = Argument::NestedResult(ptb.state_command(), i as _);
            v.push_assigned_result(arg, ptb);
        }
    }
}

macro_rules! impl_assigned_result_tuple {
    ($(($n:tt, $T:ident)),*) => {
        impl<$($T),+> sealed::Sealed for ($($T),+) {}

        impl<$($T),+> AssignedResults for ($($T),+)
        where $($T: AssignedResult),+
        {
            fn push_assigned_results(self, ptb: &mut TransactionBuildData) {
                $(
                    let arg = Argument::NestedResult(ptb.state_command(), $n);
                    self.$n.push_assigned_result(arg, ptb);
                )+
            }
        }
    };
}

variadics_please::all_tuples_enumerated!(impl_assigned_result_tuple, 2, 10, T);

mod sealed {
    pub trait Sealed {}

    impl Sealed for () {}
    impl Sealed for &str {}
    impl Sealed for String {}
    impl<T> Sealed for Option<T> {}
    impl<T> Sealed for Vec<T> {}
}

#[cfg(test)]
mod tests {
    use iota_types::Address;

    use super::*;
    use crate::{
        TransactionBuilder,
        unresolved::{Command, SplitCoins},
    };

    /// A builder whose only command splits two coins off the gas coin, with its results named
    /// `names`.
    fn split_named(names: impl AssignedResults) -> TransactionBuilder {
        let mut builder = TransactionBuilder::new(Address::ZERO);
        builder.split_coins(Argument::Gas, [1u64, 2]).assign(names);
        builder
    }

    #[test]
    fn a_single_name_is_the_whole_result() {
        for builder in [
            split_named("coins"),
            split_named("coins".to_owned()),
            split_named(Some("coins")),
        ] {
            assert!(matches!(
                builder.get_assigned_result("coins"),
                Some(Argument::Result(0))
            ));
        }
    }

    #[test]
    fn no_name_assigns_nothing() {
        assert!(split_named(()).data.assigned_results.is_empty());
        assert!(split_named(None::<&str>).data.assigned_results.is_empty());
    }

    #[test]
    fn several_names_are_the_nested_results_in_order() {
        for builder in [
            split_named(vec!["first", "second"]),
            split_named(("first", "second")),
        ] {
            assert!(matches!(
                builder.get_assigned_result("first"),
                Some(Argument::NestedResult(0, 0))
            ));
            assert!(matches!(
                builder.get_assigned_result("second"),
                Some(Argument::NestedResult(0, 1))
            ));
        }
    }

    /// A tuple can leave a result without a name and still name the ones after it.
    #[test]
    fn a_tuple_can_skip_a_result() {
        let builder = split_named(((), Some("second".to_owned())));
        assert_eq!(builder.data.assigned_results.len(), 1);
        assert!(matches!(
            builder.get_assigned_result("second"),
            Some(Argument::NestedResult(0, 1))
        ));
    }

    #[test]
    fn a_name_refers_to_the_command_it_was_given_to() {
        let mut builder = split_named(());
        builder.split_coins(Argument::Gas, [3u64]);
        assert!(matches!(
            "coin".assigned_result(&mut builder.data),
            Argument::Result(1)
        ));
    }

    #[test]
    fn a_manually_added_command_can_be_named() {
        let mut builder = TransactionBuilder::new(Address::ZERO);
        let amount = builder.pure(1u64);
        builder.assigned_command(
            Command::SplitCoins(SplitCoins::new(Argument::Gas, vec![amount])),
            "coin",
        );
        assert!(matches!(
            builder.get_assigned_result("coin"),
            Some(Argument::Result(0))
        ));
        assert!(builder.get_assigned_result("other").is_none());
    }
}
