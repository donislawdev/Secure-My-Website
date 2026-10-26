use crate::{InputGateState, InputStart};

pub(crate) fn stdout_admitted(start: InputStart, through: usize, input_accepted: usize) -> bool {
    match start {
        InputStart::AfterStdoutSteps {
            first_stdout_bytes,
            first_input_bytes,
        } => through <= first_stdout_bytes || input_accepted >= first_input_bytes,
        _ => true,
    }
}

/// Project admission from verified observations; this owns no I/O or byte copies.
pub(crate) fn input_gate(
    start: InputStart,
    stdout_bytes: usize,
    stdout_complete: bool,
    first_flushed: bool,
) -> InputGateState {
    match start {
        InputStart::Immediate => InputGateState::Immediate,
        InputStart::AfterExpectedStdout if stdout_complete => InputGateState::Opened,
        InputStart::AfterExpectedStdout => InputGateState::Waiting,
        InputStart::AfterStdoutSteps {
            first_stdout_bytes, ..
        } => {
            if stdout_bytes < first_stdout_bytes {
                InputGateState::Waiting
            } else if !first_flushed {
                InputGateState::FirstOpened
            } else {
                let second_ready = stdout_complete;
                if second_ready {
                    InputGateState::SecondOpened
                } else {
                    InputGateState::WaitingSecond
                }
            }
        }
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    const STEPS: InputStart = InputStart::AfterStdoutSteps {
        first_stdout_bytes: 4,
        first_input_bytes: 2,
    };

    #[test]
    fn coalesced_second_output_cannot_precede_first_input() {
        assert!(stdout_admitted(STEPS, 4, 0));
        assert!(!stdout_admitted(STEPS, 8, 0));
        assert!(!stdout_admitted(STEPS, 5, 1));
        assert!(stdout_admitted(STEPS, 8, 2));
    }

    #[test]
    fn second_prefix_is_required_after_first_flush() {
        assert_eq!(
            input_gate(STEPS, 4, false, true),
            InputGateState::WaitingSecond
        );
        assert_eq!(
            input_gate(STEPS, 8, true, true),
            InputGateState::SecondOpened
        );
    }

    #[test]
    fn early_second_prefix_does_not_confirm_first_flush() {
        assert_eq!(
            input_gate(STEPS, 8, true, false),
            InputGateState::FirstOpened
        );
        assert_eq!(input_gate(STEPS, 3, false, false), InputGateState::Waiting);
    }
}
