// Copyright (c) Mysten Labs, Inc.
// Modifications Copyright (c) 2026 IOTA Stiftung
// SPDX-License-Identifier: Apache-2.0

include!("../../../generated/iota.grpc.v1.transaction_execution_service.rs");
include!("../../../generated/iota.grpc.v1.transaction_execution_service.field_info.rs");
include!("../../../generated/iota.grpc.v1.transaction_execution_service.accessors.rs");

use crate::proto::TryFromProtoError;

// ExecuteTransactionResult

impl ExecuteTransactionResult {
    /// Get the executed transaction from the result, if it succeeded.
    ///
    /// The read mask paths in the request apply directly to
    /// [`ExecutedTransaction`](crate::v1::transaction::ExecutedTransaction) fields (e.g.
    /// `"effects"`, not `"executed_transaction.effects"`).
    pub fn executed_transaction(&self) -> Option<&crate::v1::transaction::ExecutedTransaction> {
        match &self.result {
            Some(execute_transaction_result::Result::ExecutedTransaction(tx)) => Some(tx),
            _ => None,
        }
    }

    /// Get the error from the result, if execution failed.
    pub fn error(&self) -> Option<&crate::google::rpc::Status> {
        match &self.result {
            Some(execute_transaction_result::Result::Error(e)) => Some(e),
            _ => None,
        }
    }
}

// ExecutionError

impl ExecutionError {
    /// Deserialize the execution error kind from BCS.
    ///
    /// **Read mask:** `"execution_result.execution_error.bcs_kind"` (see
    /// [`EXECUTION_ERROR_BCS_KIND`]).
    ///
    /// [`EXECUTION_ERROR_BCS_KIND`]: crate::read_masks::EXECUTION_ERROR_BCS_KIND
    pub fn error_kind(&self) -> Result<iota_types::ExecutionError, TryFromProtoError> {
        self.bcs_kind
            .as_ref()
            .ok_or_else(|| TryFromProtoError::missing(Self::BCS_KIND_FIELD.name))
            .and_then(|bcs| {
                bcs.deserialize()
                    .map_err(|e| TryFromProtoError::invalid(Self::BCS_KIND_FIELD.name, e))
            })
    }

    /// Get the error source (human-readable description).
    ///
    /// **Read mask:** `"execution_result.execution_error.source"` (see [`EXECUTION_ERROR_SOURCE`]).
    ///
    /// [`EXECUTION_ERROR_SOURCE`]: crate::read_masks::EXECUTION_ERROR_SOURCE
    pub fn error_source(&self) -> Result<String, TryFromProtoError> {
        self.source
            .clone()
            .ok_or_else(|| TryFromProtoError::missing(Self::SOURCE_FIELD.name))
    }

    /// Get the index of the command that caused the error.
    ///
    /// **Read mask:** `"execution_result.execution_error.command_index"` (see
    /// [`EXECUTION_ERROR_COMMAND_INDEX`]).
    ///
    /// [`EXECUTION_ERROR_COMMAND_INDEX`]: crate::read_masks::EXECUTION_ERROR_COMMAND_INDEX
    pub fn error_command_index(&self) -> Result<u64, TryFromProtoError> {
        self.command_index
            .ok_or_else(|| TryFromProtoError::missing(Self::COMMAND_INDEX_FIELD.name))
    }
}

/// Shows the source, or the error kind if there is no source, followed by the index of the command
/// that failed. Fields left out by the read mask are skipped.
impl std::fmt::Display for ExecutionError {
    fn fmt(&self, f: &mut std::fmt::Formatter<'_>) -> std::fmt::Result {
        if let Some(source) = &self.source {
            f.write_str(source)?;
        } else if let Ok(kind) = self.error_kind() {
            write!(f, "{kind:?}")?;
        } else {
            f.write_str("unknown execution error")?;
        }
        if let Some(index) = self.command_index {
            write!(f, " (command {index})")?;
        }
        Ok(())
    }
}

// SimulatedTransaction

impl SimulatedTransaction {
    /// Get the simulated executed transaction.
    ///
    /// Returns the [`ExecutedTransaction`](crate::v1::transaction::ExecutedTransaction) with
    /// sub-fields populated according to the read mask. Use paths like
    /// `"executed_transaction.effects"` to request specific sub-fields.
    ///
    /// **Read mask:** `"executed_transaction"` (see
    /// [`SIMULATED_TRANSACTION_EXECUTED_TRANSACTION`]).
    ///
    /// [`SIMULATED_TRANSACTION_EXECUTED_TRANSACTION`]: crate::read_masks::SIMULATED_TRANSACTION_EXECUTED_TRANSACTION
    pub fn executed_transaction(
        &self,
    ) -> Result<&crate::v1::transaction::ExecutedTransaction, TryFromProtoError> {
        self.executed_transaction
            .as_ref()
            .ok_or_else(|| TryFromProtoError::missing(Self::EXECUTED_TRANSACTION_FIELD.name))
    }

    /// Get the suggested gas price (in NANOS).
    ///
    /// **Read mask:** `"suggested_gas_price"` (see [`SIMULATED_TRANSACTION_SUGGESTED_GAS_PRICE`]).
    ///
    /// [`SIMULATED_TRANSACTION_SUGGESTED_GAS_PRICE`]: crate::read_masks::SIMULATED_TRANSACTION_SUGGESTED_GAS_PRICE
    pub fn gas_price_suggested(&self) -> Result<u64, TryFromProtoError> {
        self.suggested_gas_price
            .ok_or_else(|| TryFromProtoError::missing(Self::SUGGESTED_GAS_PRICE_FIELD.name))
    }

    /// Get the execution result (command results on success, execution error on failure).
    ///
    /// **Read mask:** `"execution_result"` (see [`SIMULATED_TRANSACTION_EXECUTION_RESULT`]).
    ///
    /// [`SIMULATED_TRANSACTION_EXECUTION_RESULT`]: crate::read_masks::SIMULATED_TRANSACTION_EXECUTION_RESULT
    pub fn execution_result(
        &self,
    ) -> Result<
        &crate::v1::transaction_execution_service::simulated_transaction::ExecutionResult,
        TryFromProtoError,
    > {
        self.execution_result
            .as_ref()
            .ok_or_else(|| TryFromProtoError::missing(Self::EXECUTION_RESULT_ONEOF))
    }

    /// Returns `Some` if the simulation succeeded with command results, `None` otherwise.
    ///
    /// **Read mask:** `"execution_result"` (see [`SIMULATED_TRANSACTION_EXECUTION_RESULT`]).
    ///
    /// [`SIMULATED_TRANSACTION_EXECUTION_RESULT`]: crate::read_masks::SIMULATED_TRANSACTION_EXECUTION_RESULT
    pub fn command_results(&self) -> Option<&crate::v1::command::CommandResults> {
        match &self.execution_result {
            Some(crate::v1::transaction_execution_service::simulated_transaction::ExecutionResult::CommandResults(r)) => Some(r),
            _ => None,
        }
    }

    /// Returns `Some` if the simulation failed with an execution error, `None` otherwise.
    ///
    /// **Read mask:** `"execution_result"` (see [`SIMULATED_TRANSACTION_EXECUTION_RESULT`]).
    ///
    /// [`SIMULATED_TRANSACTION_EXECUTION_RESULT`]: crate::read_masks::SIMULATED_TRANSACTION_EXECUTION_RESULT
    pub fn execution_error(
        &self,
    ) -> Option<&crate::v1::transaction_execution_service::ExecutionError> {
        match &self.execution_result {
            Some(crate::v1::transaction_execution_service::simulated_transaction::ExecutionResult::ExecutionError(e)) => Some(e),
            _ => None,
        }
    }
}

// SimulateTransactionResult

impl SimulateTransactionResult {
    /// Get the simulated transaction from the result, if it succeeded.
    pub fn simulated_transaction(&self) -> Option<&SimulatedTransaction> {
        match &self.result {
            Some(simulate_transaction_result::Result::SimulatedTransaction(tx)) => Some(tx),
            _ => None,
        }
    }

    /// Get the error from the result, if simulation failed.
    pub fn error(&self) -> Option<&crate::google::rpc::Status> {
        match &self.result {
            Some(simulate_transaction_result::Result::Error(e)) => Some(e),
            _ => None,
        }
    }
}

// ViewFunctionCallOutputs

impl ViewFunctionCallOutputs {
    /// Get the return values, or the execution error if the call aborted.
    ///
    /// The outer error means that the response has neither, because the read mask left out the one
    /// that applies to this call.
    ///
    /// **Read mask:** `"execution_result"` (see [`VIEW_FUNCTION_CALL_OUTPUTS_EXECUTION_RESULT`]).
    ///
    /// [`VIEW_FUNCTION_CALL_OUTPUTS_EXECUTION_RESULT`]: crate::read_masks::VIEW_FUNCTION_CALL_OUTPUTS_EXECUTION_RESULT
    pub fn result(
        &self,
    ) -> Result<Result<&crate::v1::command::CommandOutputs, &ExecutionError>, TryFromProtoError>
    {
        use view_function_call_outputs::ExecutionResult;

        Ok(match self.execution_result()? {
            ExecutionResult::ReturnValues(values) => Ok(values),
            ExecutionResult::ExecutionError(error) => Err(error),
        })
    }

    /// Get the execution result (return values on success, execution error on failure).
    ///
    /// **Read mask:** `"execution_result"` (see [`VIEW_FUNCTION_CALL_OUTPUTS_EXECUTION_RESULT`]).
    ///
    /// [`VIEW_FUNCTION_CALL_OUTPUTS_EXECUTION_RESULT`]: crate::read_masks::VIEW_FUNCTION_CALL_OUTPUTS_EXECUTION_RESULT
    pub fn execution_result(
        &self,
    ) -> Result<
        &crate::v1::transaction_execution_service::view_function_call_outputs::ExecutionResult,
        TryFromProtoError,
    > {
        self.execution_result
            .as_ref()
            .ok_or_else(|| TryFromProtoError::missing(Self::EXECUTION_RESULT_ONEOF))
    }

    /// Returns `Some` if the call returned, `None` if it aborted.
    ///
    /// **Read mask:** `"execution_result"` (see [`VIEW_FUNCTION_CALL_OUTPUTS_EXECUTION_RESULT`]).
    ///
    /// [`VIEW_FUNCTION_CALL_OUTPUTS_EXECUTION_RESULT`]: crate::read_masks::VIEW_FUNCTION_CALL_OUTPUTS_EXECUTION_RESULT
    pub fn return_values(&self) -> Option<&crate::v1::command::CommandOutputs> {
        match &self.execution_result {
            Some(crate::v1::transaction_execution_service::view_function_call_outputs::ExecutionResult::ReturnValues(r)) => Some(r),
            _ => None,
        }
    }

    /// Returns `Some` if the call aborted, `None` if it returned.
    ///
    /// **Read mask:** `"execution_result"` (see [`VIEW_FUNCTION_CALL_OUTPUTS_EXECUTION_RESULT`]).
    ///
    /// [`VIEW_FUNCTION_CALL_OUTPUTS_EXECUTION_RESULT`]: crate::read_masks::VIEW_FUNCTION_CALL_OUTPUTS_EXECUTION_RESULT
    pub fn execution_error(
        &self,
    ) -> Option<&crate::v1::transaction_execution_service::ExecutionError> {
        match &self.execution_result {
            Some(crate::v1::transaction_execution_service::view_function_call_outputs::ExecutionResult::ExecutionError(e)) => Some(e),
            _ => None,
        }
    }
}

// ViewFunctionCallResult

impl ViewFunctionCallResult {
    /// Get the outputs of this call, if the server ran it.
    ///
    /// A call that ran and aborted still has outputs — the abort is reported through
    /// [`ViewFunctionCallOutputs::execution_error`]. `None` here means the server rejected the call
    /// outright; see [`Self::error`].
    pub fn outputs(&self) -> Option<&ViewFunctionCallOutputs> {
        match &self.result {
            Some(view_function_call_result::Result::CallOutputs(outputs)) => Some(outputs),
            _ => None,
        }
    }

    /// Get the error from the result, if the server rejected this call.
    pub fn error(&self) -> Option<&crate::google::rpc::Status> {
        match &self.result {
            Some(view_function_call_result::Result::Error(e)) => Some(e),
            _ => None,
        }
    }
}

#[cfg(test)]
mod tests {
    use super::{ExecutionError, ViewFunctionCallOutputs};
    use crate::v1::{bcs::BcsData, command::CommandOutputs};

    #[test]
    fn result_tells_a_return_from_an_abort_and_a_masked_out_result() {
        let values = CommandOutputs::default();
        let returned = ViewFunctionCallOutputs::default().with_return_values(values.clone());
        assert_eq!(returned.result().unwrap(), Ok(&values));

        let error = ExecutionError::default().with_source("aborted");
        let aborted = ViewFunctionCallOutputs::default().with_execution_error(error.clone());
        assert_eq!(aborted.result().unwrap(), Err(&error));

        let masked_out = ViewFunctionCallOutputs::default().result().unwrap_err();
        assert_eq!(masked_out.field_violation().field, "execution_result");
    }

    #[test]
    fn execution_error_display_uses_what_the_response_has() {
        let kind = BcsData::serialize(&iota_types::ExecutionError::InsufficientGas).unwrap();
        let error = ExecutionError::default().with_bcs_kind(kind);
        assert_eq!(error.to_string(), "InsufficientGas");

        let error = error.with_source("out of gas").with_command_index(2u64);
        assert_eq!(error.to_string(), "out of gas (command 2)");

        assert_eq!(
            ExecutionError::default().to_string(),
            "unknown execution error"
        );
    }
}
