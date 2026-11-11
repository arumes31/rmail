use super::{HeaderDecodeError, HeaderDecodeLimits};

/// Cumulative session work. Raw cost, scans and codec requests share one ledger.
pub(super) struct DecodeBudget {
    limits: HeaderDecodeLimits,
    remaining: u64,
    codec_calls: u32,
    deadline: Option<tokio::time::Instant>,
    #[cfg(test)]
    expire_after_admission: bool,
}

impl DecodeBudget {
    pub(super) fn new(limits: HeaderDecodeLimits) -> Result<Self, HeaderDecodeError> {
        limits.validate()?;
        Ok(Self {
            limits,
            remaining: limits.work_units,
            codec_calls: 0,
            deadline: None,
            #[cfg(test)]
            expire_after_admission: false,
        })
    }

    pub(super) fn charge(&mut self, units: u64) -> Result<(), HeaderDecodeError> {
        self.check_deadline()?;
        self.remaining = self
            .remaining
            .checked_sub(units)
            .ok_or(HeaderDecodeError::LimitExceeded)?;
        #[cfg(test)]
        if std::mem::take(&mut self.expire_after_admission) {
            // Model expiry during synchronous work after an admitted scan.
            // Production builds contain neither this field nor this seam.
            self.deadline = Some(tokio::time::Instant::now() - std::time::Duration::from_secs(1));
        }
        Ok(())
    }

    #[cfg(test)]
    pub(super) fn expire_after_next_admission(&mut self) {
        self.expire_after_admission = true;
    }

    pub(super) fn checked_value_len(
        &self,
        current: usize,
        additional: usize,
    ) -> Result<usize, HeaderDecodeError> {
        self.check_deadline()?;
        current
            .checked_add(additional)
            .filter(|&len| len <= self.limits.max_value_units)
            .ok_or(HeaderDecodeError::LimitExceeded)
    }

    pub(super) fn start_parse(&mut self, timeout: std::time::Duration) {
        self.deadline = Some(tokio::time::Instant::now() + timeout);
    }

    fn check_deadline(&self) -> Result<(), HeaderDecodeError> {
        if self
            .deadline
            .is_some_and(|deadline| tokio::time::Instant::now() >= deadline)
        {
            return Err(HeaderDecodeError::CodecTimeout);
        }
        Ok(())
    }

    pub(super) fn remaining(&self) -> u64 {
        self.remaining
    }

    pub(super) fn codec_calls(&self) -> u32 {
        self.codec_calls
    }

    pub(super) fn codec(&mut self, input: usize) -> Result<(), HeaderDecodeError> {
        if self.codec_calls >= self.limits.max_codec_calls {
            return Err(HeaderDecodeError::LimitExceeded);
        }
        self.charge(32 * input as u64 + 128)?;
        self.codec_calls += 1;
        Ok(())
    }
}
