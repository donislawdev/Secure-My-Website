use crate::{ChannelEnd, ChannelReport, DiagnosticWitnessState};

pub(crate) struct ExactMatch {
    expected: Box<[u8]>,
    rejected: bool,
}

impl ExactMatch {
    pub(crate) fn new(expected: &[u8]) -> Self {
        Self {
            expected: expected.into(),
            rejected: false,
        }
    }

    pub(crate) fn observe(&mut self, start: usize, bytes: &[u8]) -> bool {
        let matches = start
            .checked_add(bytes.len())
            .and_then(|end| self.expected.get(start..end))
            == Some(bytes);
        self.rejected |= !matches;
        !self.rejected
    }

    pub(crate) fn matches(&self, report: ChannelReport) -> bool {
        report.end == ChannelEnd::Eof && self.prefix_complete(report)
    }

    pub(crate) fn prefix_complete(&self, report: ChannelReport) -> bool {
        !self.rejected && report.observed_bytes == self.expected.len()
    }

    pub(crate) fn state(&self, report: ChannelReport) -> DiagnosticWitnessState {
        if self.matches(report) {
            DiagnosticWitnessState::Matched
        } else if self.rejected || report.end != ChannelEnd::Open {
            DiagnosticWitnessState::Rejected
        } else {
            DiagnosticWitnessState::Pending
        }
    }
}
