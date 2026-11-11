//! Concrete whole-input Body charset/Base64 codecs. Rust owns Body decisions;
//! the worker contains only byte/string conversion and bounded transport state.
use super::{HeaderDecodeError, codec::CodecFactory};
use serde::{Deserialize, Serialize};
use std::{marker::PhantomData, time::Duration};
use tokio::time::Instant;

const BODY_MAX: usize = 64 * 1024 * 1024;
const CHUNK: usize = 8192;

#[derive(Clone, Copy, Debug, PartialEq, Eq, Deserialize)]
#[serde(rename_all = "kebab-case")]
pub(crate) enum CharsetBranch {
    Lite,
    Native,
    Utf8Fallback,
}

#[derive(Clone, Copy, Debug)]
pub(crate) struct BodyCodecLimits {
    pub max_input_bytes: usize,
    pub max_input_units: usize,
    pub max_output_bytes: usize,
    pub max_output_units: usize,
    pub work_units: u64,
    pub max_operations: u32,
}
impl Default for BodyCodecLimits {
    fn default() -> Self {
        Self {
            max_input_bytes: BODY_MAX,
            max_input_units: BODY_MAX,
            max_output_bytes: BODY_MAX,
            max_output_units: BODY_MAX,
            work_units: 16 * 1024 * 1024 * 1024,
            max_operations: 1_048_576,
        }
    }
}
impl BodyCodecLimits {
    fn validate(&self) -> Result<(), HeaderDecodeError> {
        if [
            self.max_input_bytes,
            self.max_input_units,
            self.max_output_bytes,
            self.max_output_units,
        ]
        .iter()
        .any(|&n| n == 0 || n > BODY_MAX)
            || self.work_units == 0
            || self.max_operations == 0
            || self.max_operations > 1_048_576
        {
            return Err(HeaderDecodeError::InvalidLimits);
        }
        Ok(())
    }
}
pub(crate) struct DecodedCharset {
    pub units: Vec<u16>,
    pub branch: CharsetBranch,
}
pub(crate) struct EncodedCharset {
    pub bytes: Vec<u8>,
    pub branch: CharsetBranch,
}
pub(crate) struct BodyCodecs {
    factory: CodecFactory,
    limits: BodyCodecLimits,
    remaining_work: u64,
    operations: u32,
    poisoned: bool,
}
impl BodyCodecs {
    pub(super) fn new(
        factory: CodecFactory,
        limits: BodyCodecLimits,
    ) -> Result<Self, HeaderDecodeError> {
        limits.validate()?;
        Ok(Self {
            factory,
            limits,
            remaining_work: limits.work_units,
            operations: 0,
            poisoned: false,
        })
    }
    pub(crate) async fn decode_charset(
        &mut self,
        bytes: &[u8],
        charset: &[u16],
        deadline: Instant,
        cap: usize,
    ) -> Result<DecodedCharset, HeaderDecodeError> {
        match self
            .convert(
                Input::Bytes(bytes),
                Direction::Decode,
                charset,
                deadline,
                cap,
            )
            .await?
        {
            Converted::Units(units, branch) => Ok(DecodedCharset { units, branch }),
            _ => Err(HeaderDecodeError::CodecProtocol),
        }
    }
    pub(crate) async fn encode_charset(
        &mut self,
        units: &[u16],
        charset: &[u16],
        deadline: Instant,
        cap: usize,
    ) -> Result<EncodedCharset, HeaderDecodeError> {
        match self
            .convert(
                Input::Units(units),
                Direction::Encode,
                charset,
                deadline,
                cap,
            )
            .await?
        {
            Converted::Bytes(bytes, Some(branch)) => Ok(EncodedCharset { bytes, branch }),
            _ => Err(HeaderDecodeError::CodecProtocol),
        }
    }
    pub(crate) async fn decode_base64(
        &mut self,
        units: &[u16],
        deadline: Instant,
        cap: usize,
    ) -> Result<Vec<u8>, HeaderDecodeError> {
        match self
            .convert(Input::Units(units), Direction::Base64, &[], deadline, cap)
            .await?
        {
            Converted::Bytes(bytes, None) => Ok(bytes),
            _ => Err(HeaderDecodeError::CodecProtocol),
        }
    }
    fn admit(
        &mut self,
        input: &Input<'_>,
        direction: Direction,
        charset: &[u16],
        cap: usize,
    ) -> Result<(), HeaderDecodeError> {
        if self.poisoned {
            return Err(HeaderDecodeError::InvalidState);
        }
        let input_cap = if matches!(input, Input::Bytes(_)) {
            self.limits.max_input_bytes
        } else {
            self.limits.max_input_units
        };
        let output_cap = if matches!(direction, Direction::Decode) {
            self.limits.max_output_units
        } else {
            self.limits.max_output_bytes
        };
        if input.len() > input_cap
            || charset.len() > 1024
            || cap > output_cap
            || self.operations >= self.limits.max_operations
        {
            return Err(HeaderDecodeError::LimitExceeded);
        }
        // Charge input/transport and conservative conversion expansion without
        // charging a huge caller cap on every 76-unit attachment line.
        let factor = if matches!(direction, Direction::Encode) {
            64
        } else {
            16
        };
        let charge = (input.len() as u64)
            .checked_mul(factor)
            .and_then(|n| n.checked_add(16 * charset.len() as u64 + 256))
            .ok_or(HeaderDecodeError::LimitExceeded)?;
        self.remaining_work = self
            .remaining_work
            .checked_sub(charge)
            .ok_or(HeaderDecodeError::LimitExceeded)?;
        self.operations += 1;
        Ok(())
    }
    async fn convert(
        &mut self,
        input: Input<'_>,
        direction: Direction,
        charset: &[u16],
        deadline: Instant,
        cap: usize,
    ) -> Result<Converted, HeaderDecodeError> {
        if let Err(error) = self.admit(&input, direction, charset, cap) {
            self.poisoned = true;
            return Err(error);
        }
        let factory = self.factory.clone();
        let mut pending = Pending {
            poisoned: &mut self.poisoned,
            complete: false,
        };
        let result = convert(&factory, input, direction, charset, deadline, cap).await;
        if result.is_ok() {
            pending.complete = true;
        }
        result
    }
}
struct Pending<'a> {
    poisoned: &'a mut bool,
    complete: bool,
}
impl Drop for Pending<'_> {
    fn drop(&mut self) {
        if !self.complete {
            *self.poisoned = true;
        }
    }
}
enum Input<'a> {
    Bytes(&'a [u8]),
    Units(&'a [u16]),
}
impl Input<'_> {
    fn len(&self) -> usize {
        match self {
            Self::Bytes(v) => v.len(),
            Self::Units(v) => v.len(),
        }
    }
}
#[derive(Clone, Copy, Serialize)]
#[serde(rename_all = "lowercase")]
enum Direction {
    Decode,
    Encode,
    Base64,
}
enum Converted {
    Units(Vec<u16>, CharsetBranch),
    Bytes(Vec<u8>, Option<CharsetBranch>),
}

fn remaining(deadline: Instant) -> Result<Duration, HeaderDecodeError> {
    deadline
        .checked_duration_since(Instant::now())
        .filter(|d| !d.is_zero())
        .ok_or(HeaderDecodeError::CodecTimeout)
}
#[derive(Serialize)]
#[serde(tag = "op")]
enum Operation<'a> {
    BodyBegin {
        direction: Direction,
        input_length: usize,
        output_cap: usize,
        charset: &'a [u16],
    },
    #[serde(rename = "BodyPush")]
    PushBytes {
        offset: usize,
        bytes: &'a [u8],
    },
    #[serde(rename = "BodyPush")]
    PushUnits {
        offset: usize,
        units: &'a [u16],
    },
    BodyCommit,
    BodyPull {
        offset: usize,
        count: usize,
    },
    BodyRelease,
}

async fn convert(
    factory: &CodecFactory,
    input: Input<'_>,
    direction: Direction,
    charset: &[u16],
    deadline: Instant,
    cap: usize,
) -> Result<Converted, HeaderDecodeError> {
    let mut lease = factory.lease(remaining(deadline)?).await?;
    // These operations fit the unchanged header protocol caps. They are still
    // actual whole-input conversions, not per-upload native conversions.
    match (&input, direction) {
        (Input::Bytes(bytes), Direction::Decode) if bytes.len() <= CHUNK => {
            let (units, branch) = lease
                .charset_with_branch(bytes, charset, remaining(deadline)?)
                .await?;
            remaining(deadline)?;
            if units.len() > cap {
                return Err(HeaderDecodeError::LimitExceeded);
            }
            return Ok(Converted::Units(units, branch));
        }
        (Input::Units(units), Direction::Base64) if units.len() <= CHUNK => {
            let bytes = lease.base64(units, remaining(deadline)?).await?;
            remaining(deadline)?;
            if bytes.len() > cap {
                return Err(HeaderDecodeError::LimitExceeded);
            }
            return Ok(Converted::Bytes(bytes, None));
        }
        _ => {}
    }
    lease.begin_body()?;
    let epoch = factory.epoch();
    async fn exchange(
        lease: &mut super::codec::CodecLease<'_>,
        operation: Operation<'_>,
        deadline: Instant,
        epoch: &str,
    ) -> Result<Kind, HeaderDecodeError> {
        let (id, reply): (_, Wire) = lease
            .body_exchange(&operation, remaining(deadline)?)
            .await?;
        remaining(deadline)?;
        reply.validate(id, epoch)
    }
    match exchange(
        &mut lease,
        Operation::BodyBegin {
            direction,
            input_length: input.len(),
            output_cap: cap,
            charset,
        },
        deadline,
        epoch,
    )
    .await?
    {
        Kind::Upload(0) => {}
        _ => return Err(HeaderDecodeError::CodecProtocol),
    }
    let mut offset = 0;
    while offset < input.len() {
        let end = (offset + CHUNK).min(input.len());
        let operation = match &input {
            Input::Bytes(bytes) => Operation::PushBytes {
                offset,
                bytes: &bytes[offset..end],
            },
            Input::Units(units) => Operation::PushUnits {
                offset,
                units: &units[offset..end],
            },
        };
        match exchange(&mut lease, operation, deadline, epoch).await? {
            Kind::Upload(n) if n == end => {}
            _ => return Err(HeaderDecodeError::CodecProtocol),
        }
        offset = end;
    }
    let (length, branch) =
        match exchange(&mut lease, Operation::BodyCommit, deadline, epoch).await? {
            Kind::Output { length, branch } if length <= cap => (length, branch),
            Kind::Output { .. } => return Err(HeaderDecodeError::LimitExceeded),
            _ => return Err(HeaderDecodeError::CodecProtocol),
        };
    if matches!(direction, Direction::Base64) != branch.is_none() {
        return Err(HeaderDecodeError::CodecProtocol);
    }
    let mut units = Vec::new();
    let mut bytes = Vec::new();
    if matches!(direction, Direction::Decode) {
        units
            .try_reserve_exact(length)
            .map_err(|_| HeaderDecodeError::LimitExceeded)?;
    } else {
        bytes
            .try_reserve_exact(length)
            .map_err(|_| HeaderDecodeError::LimitExceeded)?;
    }
    offset = 0;
    while offset < length {
        let count = CHUNK.min(length - offset);
        match exchange(
            &mut lease,
            Operation::BodyPull { offset, count },
            deadline,
            epoch,
        )
        .await?
        {
            Kind::Units { offset: n, data }
                if matches!(direction, Direction::Decode) && n == offset && data.len() == count =>
            {
                units.extend(data)
            }
            Kind::Bytes { offset: n, data }
                if !matches!(direction, Direction::Decode)
                    && n == offset
                    && data.len() == count =>
            {
                bytes.extend(data)
            }
            _ => return Err(HeaderDecodeError::CodecProtocol),
        }
        offset += count;
    }
    match exchange(&mut lease, Operation::BodyRelease, deadline, epoch).await? {
        Kind::Released => {}
        _ => return Err(HeaderDecodeError::CodecProtocol),
    }
    lease.finish_body();
    remaining(deadline)?;
    if matches!(direction, Direction::Decode) {
        Ok(Converted::Units(
            units,
            branch.ok_or(HeaderDecodeError::CodecProtocol)?,
        ))
    } else {
        Ok(Converted::Bytes(bytes, branch))
    }
}

#[derive(Deserialize)]
#[serde(rename_all = "lowercase")]
enum Status {
    Upload,
    Output,
    Chunk,
    Released,
}
#[derive(Deserialize)]
#[serde(deny_unknown_fields)]
struct Wire {
    v: u8,
    id: u32,
    epoch: String,
    ok: bool,
    #[serde(default)]
    status: Field<Status>,
    #[serde(default)]
    offset: Field<usize>,
    #[serde(default)]
    length: Field<usize>,
    #[serde(default)]
    branch: Field<CharsetBranch>,
    #[serde(default)]
    units: Field<Small<u16>>,
    #[serde(default)]
    bytes: Field<Small<u8>>,
    #[serde(default)]
    error: Field<String>,
}
struct Field<T>(Option<T>);
impl<T> Default for Field<T> {
    fn default() -> Self {
        Self(None)
    }
}
impl<'de, T: Deserialize<'de>> Deserialize<'de> for Field<T> {
    fn deserialize<D: serde::Deserializer<'de>>(d: D) -> Result<Self, D::Error> {
        T::deserialize(d).map(|v| Self(Some(v)))
    }
}
struct Small<T>(Vec<T>);
impl<'de, T: Deserialize<'de>> Deserialize<'de> for Small<T> {
    fn deserialize<D: serde::Deserializer<'de>>(d: D) -> Result<Self, D::Error> {
        struct Visitor<T>(PhantomData<T>);
        impl<'de, T: Deserialize<'de>> serde::de::Visitor<'de> for Visitor<T> {
            type Value = Small<T>;
            fn expecting(&self, f: &mut std::fmt::Formatter<'_>) -> std::fmt::Result {
                f.write_str("bounded body codec chunk")
            }
            fn visit_seq<A: serde::de::SeqAccess<'de>>(
                self,
                mut sequence: A,
            ) -> Result<Self::Value, A::Error> {
                let mut values = Vec::new();
                while let Some(value) = sequence.next_element()? {
                    if values.len() == CHUNK {
                        return Err(serde::de::Error::custom("body codec chunk limit"));
                    }
                    values.push(value);
                }
                Ok(Small(values))
            }
        }
        d.deserialize_seq(Visitor(PhantomData))
    }
}
enum Kind {
    Upload(usize),
    Output {
        length: usize,
        branch: Option<CharsetBranch>,
    },
    Units {
        offset: usize,
        data: Vec<u16>,
    },
    Bytes {
        offset: usize,
        data: Vec<u8>,
    },
    Released,
}
impl Wire {
    fn validate(self, id: u32, epoch: &str) -> Result<Kind, HeaderDecodeError> {
        if self.v != 1 || self.id != id || self.epoch != epoch {
            return Err(HeaderDecodeError::CodecProtocol);
        }
        let shape = (
            self.status.0,
            self.offset.0,
            self.length.0,
            self.branch.0,
            self.units.0,
            self.bytes.0,
            self.error.0,
        );
        match (self.ok, shape) {
            (true, (Some(Status::Upload), Some(offset), None, None, None, None, None)) => {
                Ok(Kind::Upload(offset))
            }
            (true, (Some(Status::Output), None, Some(length), branch, None, None, None)) => {
                Ok(Kind::Output { length, branch })
            }
            (true, (Some(Status::Chunk), Some(offset), None, None, Some(data), None, None)) => {
                Ok(Kind::Units {
                    offset,
                    data: data.0,
                })
            }
            (true, (Some(Status::Chunk), Some(offset), None, None, None, Some(data), None)) => {
                Ok(Kind::Bytes {
                    offset,
                    data: data.0,
                })
            }
            (true, (Some(Status::Released), None, None, None, None, None, None)) => {
                Ok(Kind::Released)
            }
            (false, (None, None, None, None, None, None, Some(error))) => {
                Err(match error.as_str() {
                    "limit" => HeaderDecodeError::LimitExceeded,
                    "profile" => HeaderDecodeError::UnsupportedProfile,
                    "internal" => HeaderDecodeError::CodecUnavailable,
                    _ => HeaderDecodeError::CodecProtocol,
                })
            }
            _ => Err(HeaderDecodeError::CodecProtocol),
        }
    }
}

#[cfg(test)]
mod tests {
    use super::{BodyCodecLimits, BodyCodecs, CharsetBranch, DecodedCharset, EncodedCharset};
    use crate::header_decode::{HeaderDecodeError, HeaderDecodeFactory};
    use std::future::Future;
    use tokio::time::Instant;

    #[test]
    fn body_codec_defaults_cover_full_body_and_source_per_line_operations() {
        let limits = BodyCodecLimits::default();
        assert_eq!(limits.max_input_bytes, 64 * 1024 * 1024);
        assert_eq!(limits.max_input_units, 64 * 1024 * 1024);
        assert_eq!(limits.max_output_bytes, 64 * 1024 * 1024);
        assert_eq!(limits.max_output_units, 64 * 1024 * 1024);
        assert_eq!(limits.work_units, 16 * 1024 * 1024 * 1024);
        assert_eq!(limits.max_operations, 1_048_576);
    }

    #[test]
    fn body_codec_factory_is_concrete_and_branch_metadata_is_typed() {
        let _: fn(&HeaderDecodeFactory, BodyCodecLimits) -> Result<BodyCodecs, HeaderDecodeError> =
            HeaderDecodeFactory::body_codecs;
        fn copy_branch<T: Copy + Eq>(_: T) {}
        copy_branch(CharsetBranch::Lite);
        copy_branch(CharsetBranch::Native);
        copy_branch(CharsetBranch::Utf8Fallback);
    }

    #[test]
    fn body_codec_methods_preserve_utf16_and_absolute_deadline_contracts() {
        fn decode_future<F: Future<Output = Result<DecodedCharset, HeaderDecodeError>>>(_: F) {}
        fn encode_future<F: Future<Output = Result<EncodedCharset, HeaderDecodeError>>>(_: F) {}
        fn bytes_future<F: Future<Output = Result<Vec<u8>, HeaderDecodeError>>>(_: F) {}
        fn methods(codecs: &mut BodyCodecs, deadline: Instant) {
            // Construct/drop futures only: no worker, native profile or hidden
            // backend is needed to check these private API contracts.
            decode_future(codecs.decode_charset(&[], &[0xD800], deadline, 0));
            encode_future(codecs.encode_charset(&[0xD800], &[], deadline, 0));
            bytes_future(codecs.decode_base64(&[0x0100, 0xD800], deadline, 0));
        }
        let _: fn(&mut BodyCodecs, Instant) = methods;
    }
}

#[cfg(all(test, target_os = "linux", target_arch = "x86_64"))]
mod native_tests;
