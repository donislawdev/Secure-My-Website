use super::{
    HstsDirectiveSlot, HstsDirectives, HstsMaxAge, HstsParseLimit, HstsParseLimits,
    HstsParseResult, HstsSyntaxError, HstsValue,
};
use crate::headers::is_token_byte;

/// Parses a qualified first field using caller-owned, reusable scratch.
///
/// The profile follows RFC 6797 with ASCII whitespace and quoted-pair
/// unescaping. Backslash always starts a pair within quotes, as described
/// in RFC 2616 erratum 3407. This does not emulate a browser's policy store.
///
/// Limits count original bytes, all directives, and duplicate comparison
/// work. Scratch capacity can further restrict the directive count.
/// Previous names are compared in input order, with bytes compared from
/// the beginning. No allocation, clock, recursion, or I/O is used.
///
/// Scratch may be overwritten on every outcome. Its old contents are never
/// used by a subsequent call. Results borrow neither input nor scratch.
pub fn parse_hsts(
    value: &HstsValue<'_>,
    limits: HstsParseLimits,
    scratch: &mut [HstsDirectiveSlot],
) -> HstsParseResult {
    let bytes = value.as_bytes();
    if bytes.len() > limits.max_value_bytes {
        return HstsParseResult::Limited(HstsParseLimit::ValueBytes);
    }
    let capacity = limits.max_directives.min(scratch.len());
    let mut parser = Parser {
        bytes,
        position: 0,
        scratch,
        capacity,
        used: 0,
        duplicate_work: limits.max_duplicate_work,
        max_age: None,
        include_subdomains: false,
        preload_flag: false,
        unknown_directives: 0,
    };
    match parser.run() {
        Ok(directives) => HstsParseResult::Valid(directives),
        Err(Failure::Syntax(error)) => HstsParseResult::Invalid(error),
        Err(Failure::Limit(limit)) => HstsParseResult::Limited(limit),
    }
}

enum Failure {
    Syntax(HstsSyntaxError),
    Limit(HstsParseLimit),
}

impl From<HstsSyntaxError> for Failure {
    fn from(error: HstsSyntaxError) -> Self {
        Self::Syntax(error)
    }
}

impl From<HstsParseLimit> for Failure {
    fn from(limit: HstsParseLimit) -> Self {
        Self::Limit(limit)
    }
}

struct Parser<'input, 'scratch> {
    bytes: &'input [u8],
    position: usize,
    scratch: &'scratch mut [HstsDirectiveSlot],
    capacity: usize,
    used: usize,
    duplicate_work: usize,
    max_age: Option<HstsMaxAge>,
    include_subdomains: bool,
    preload_flag: bool,
    unknown_directives: usize,
}

impl Parser<'_, '_> {
    fn run(&mut self) -> Result<HstsDirectives, Failure> {
        loop {
            while matches!(self.peek(), Some(b' ' | b'\t' | b';')) {
                self.position += 1;
            }
            if self.peek().is_none() {
                let max_age = self.max_age.ok_or(HstsSyntaxError::MissingMaxAge)?;
                return Ok(HstsDirectives {
                    max_age,
                    include_subdomains: self.include_subdomains,
                    preload_flag: self.preload_flag,
                    unknown_directives: self.unknown_directives,
                });
            }

            let name = self.read_name()?;
            self.skip_whitespace();
            if !matches!(self.peek(), None | Some(b'=' | b';')) {
                return Err(HstsSyntaxError::MalformedDirective.into());
            }
            self.check_name(name)?;
            let name_bytes = &self.bytes[name.start..name.end];
            let is_max_age = name_bytes.eq_ignore_ascii_case(b"max-age");
            let is_subdomains = name_bytes.eq_ignore_ascii_case(b"includeSubDomains");
            let has_value = self.peek() == Some(b'=');
            let decimal = if has_value {
                self.position += 1;
                self.skip_whitespace();
                let decimal = self.read_value(is_max_age)?;
                self.skip_whitespace();
                if !matches!(self.peek(), None | Some(b';')) {
                    return Err(HstsSyntaxError::MalformedDirective.into());
                }
                Some(decimal)
            } else {
                None
            };

            if is_max_age {
                self.max_age = Some(decimal.ok_or(HstsSyntaxError::InvalidMaxAge)?.finish()?);
            } else if is_subdomains {
                if has_value {
                    return Err(HstsSyntaxError::InvalidIncludeSubDomains.into());
                }
                self.include_subdomains = true;
            } else {
                self.preload_flag |= !has_value && name_bytes.eq_ignore_ascii_case(b"preload");
                // unknown_directives <= used < capacity <= scratch.len().
                self.unknown_directives += 1;
            }
            // check_name proved a free slot, so this increment cannot wrap.
            self.scratch[self.used] = name;
            self.used += 1;
        }
    }

    fn peek(&self) -> Option<u8> {
        self.bytes.get(self.position).copied()
    }

    fn skip_whitespace(&mut self) {
        while matches!(self.peek(), Some(b' ' | b'\t')) {
            self.position += 1;
        }
    }

    fn read_name(&mut self) -> Result<HstsDirectiveSlot, HstsSyntaxError> {
        let start = self.position;
        while self.peek().is_some_and(is_token_byte) {
            self.position += 1;
        }
        if start == self.position {
            return Err(HstsSyntaxError::MalformedDirective);
        }
        Ok(HstsDirectiveSlot {
            start,
            end: self.position,
        })
    }

    fn check_name(&mut self, name: HstsDirectiveSlot) -> Result<(), Failure> {
        if self.used >= self.capacity {
            return Err(HstsParseLimit::DirectiveCapacity.into());
        }
        let current = &self.bytes[name.start..name.end];
        for slot in &self.scratch[..self.used] {
            self.duplicate_work = self
                .duplicate_work
                .checked_sub(1)
                .ok_or(HstsParseLimit::DuplicateWork)?;
            let previous = &self.bytes[slot.start..slot.end];
            if current.len() != previous.len() {
                continue;
            }
            let mut equal = true;
            for index in 0..current.len() {
                self.duplicate_work = self
                    .duplicate_work
                    .checked_sub(1)
                    .ok_or(HstsParseLimit::DuplicateWork)?;
                if !current[index].eq_ignore_ascii_case(&previous[index]) {
                    equal = false;
                    break;
                }
            }
            if equal {
                return Err(HstsSyntaxError::DuplicateDirective.into());
            }
        }
        Ok(())
    }

    fn read_value(&mut self, numeric: bool) -> Result<Decimal, HstsSyntaxError> {
        let mut decimal = Decimal::new();
        if self.peek() == Some(b'"') {
            self.position += 1;
            loop {
                let byte = self.peek().ok_or(HstsSyntaxError::MalformedDirective)?;
                self.position += 1;
                if byte == b'"' {
                    return Ok(decimal);
                }
                let decoded = if byte == b'\\' {
                    let escaped = self.peek().ok_or(HstsSyntaxError::MalformedDirective)?;
                    if !escaped.is_ascii() || (escaped.is_ascii_control() && escaped != b'\t') {
                        return Err(HstsSyntaxError::MalformedDirective);
                    }
                    self.position += 1;
                    escaped
                } else {
                    if byte.is_ascii_control() && byte != b'\t' {
                        return Err(HstsSyntaxError::MalformedDirective);
                    }
                    byte
                };
                if numeric {
                    decimal.push(decoded);
                }
            }
        }

        let start = self.position;
        while let Some(byte) = self.peek().filter(|byte| is_token_byte(*byte)) {
            self.position += 1;
            if numeric {
                decimal.push(byte);
            }
        }
        if start == self.position {
            Err(HstsSyntaxError::MalformedDirective)
        } else {
            Ok(decimal)
        }
    }
}

struct Decimal {
    value: Option<u64>,
    has_digit: bool,
    invalid: bool,
}

impl Decimal {
    const fn new() -> Self {
        Self {
            value: Some(0),
            has_digit: false,
            invalid: false,
        }
    }

    fn push(&mut self, byte: u8) {
        if !byte.is_ascii_digit() {
            self.invalid = true;
            return;
        }
        self.has_digit = true;
        if let Some(current) = self.value {
            self.value = current
                .checked_mul(10)
                .and_then(|value| value.checked_add(u64::from(byte - b'0')));
        }
    }

    fn finish(self) -> Result<HstsMaxAge, HstsSyntaxError> {
        if self.invalid || !self.has_digit {
            return Err(HstsSyntaxError::InvalidMaxAge);
        }
        Ok(match self.value {
            Some(value) => HstsMaxAge::Seconds(value),
            None => HstsMaxAge::ExceedsU64,
        })
    }
}
