//! Operation-specific blockchain payload codecs
//! Payload versions describe immutable wire representations
//! Decoding may migrate historical representations into the current application model

use super::block_data::BlockDataEncoding;
use super::{Error, Result};

/// Codec for an operation-specific blockchain payload
pub trait BlockPayloadCodec: Sized {
    type OpCode;
    const CURRENT_VERSION: u16;
    const SUPPORTED_VERSIONS: &'static [u16];
    fn matches_op_code(op_code: &Self::OpCode) -> bool;
    fn decode_version(version: u16, bytes: &[u8]) -> Result<Self>;
    fn encode_current(&self) -> Result<Vec<u8>>;
}

pub(super) fn require_payload_version<T: BlockPayloadCodec>(version: u16) -> Result<()> {
    if version == 0 {
        return Err(Error::BlockInvalid);
    }
    if !T::SUPPORTED_VERSIONS.contains(&version) {
        return Err(Error::UnsupportedBlockPayloadVersion { version });
    }
    Ok(())
}

pub(super) fn decode_payload<T: BlockPayloadCodec>(
    op_code: &T::OpCode,
    version: u16,
    bytes: &[u8],
) -> Result<T> {
    if !T::matches_op_code(op_code) {
        return Err(Error::InvalidBlockOp);
    }
    require_payload_version::<T>(version)?;
    T::decode_version(version, bytes)
}

pub(super) fn encode_payload_for_write<T: BlockPayloadCodec>(
    op_code: &T::OpCode,
    payload: &T,
) -> Result<(BlockDataEncoding, Vec<u8>)> {
    if !T::matches_op_code(op_code) {
        return Err(Error::InvalidBlockOp);
    }

    require_payload_version::<T>(T::CURRENT_VERSION)?;

    let encoding = block_data_encoding_for_write(T::CURRENT_VERSION)?;
    let bytes = payload.encode_current()?;
    Ok((encoding, bytes))
}

/// Newly authored blocks always use the versioned encrypted block data envelope
fn block_data_encoding_for_write(version: u16) -> Result<BlockDataEncoding> {
    if version == 0 {
        return Err(Error::BlockInvalid);
    }
    Ok(BlockDataEncoding::Versioned {
        payload_version: version,
    })
}

pub(super) fn payload_to_json_value<T: BlockPayloadCodec + serde::Serialize>(
    op_code: &T::OpCode,
    version: u16,
    bytes: &[u8],
) -> Result<serde_json::Value> {
    let payload = decode_payload::<T>(op_code, version, bytes)?;
    serde_json::to_value(&payload).map_err(|e| Error::JSON(e.to_string()))
}

/// Macro to register the payload types for a chain
/// `v1` uses the unchanged legacy Borsh representation
/// `custom` refers to a manually implemented, versioned codec
macro_rules! register_payload_codecs {
    (
        $opcode:ty;
        $(
            upcast $legacy:ty => $current:ty => $($op:path)|+
        ),+ $(,)?
    ) => {
        $(
            $crate::protocol::blockchain::payload::register_payload_codecs!(
                @impl v1, $opcode, $legacy, $($op)|+
            );
        )+

        $crate::protocol::blockchain::payload::register_payload_codecs! {
            $opcode;

            $(
                custom $current => $($op)|+
            ),+
        }
    };

    (
        $opcode:ty;
        $(
            $kind:ident $payload:ty => $($op:path)|+
        ),+ $(,)?
    ) => {
        $(
            $crate::protocol::blockchain::payload::register_payload_codecs!(
                @impl $kind, $opcode, $payload, $($op)|+
            );
        )+

        pub(super) fn require_supported_payload_version(
            op_code: &$opcode,
            version: u16,
        ) -> $crate::protocol::blockchain::Result<()> {
            match op_code {
                $(
                    $($op)|+ =>
                        $crate::protocol::blockchain::payload::require_payload_version::<
                            $payload
                        >(version),
                )+
            }
        }
    };

    (
        @impl v1,
        $opcode:ty,
        $payload:ty,
        $($op:path)|+
    ) => {
        impl $crate::protocol::blockchain::BlockPayloadCodec
            for $payload
        {
            type OpCode = $opcode;

            const CURRENT_VERSION: u16 =
                $crate::protocol::blockchain::block_data::LEGACY_PAYLOAD_VERSION;

            const SUPPORTED_VERSIONS: &'static [u16] =
                &[Self::CURRENT_VERSION];

            fn matches_op_code(
                op_code: &Self::OpCode,
            ) -> bool {
                matches!(op_code, $($op)|+)
            }

            fn decode_version(
                version: u16,
                bytes: &[u8],
            ) -> $crate::protocol::blockchain::Result<Self> {
                $crate::protocol::blockchain::payload::require_payload_version::<Self>(
                    version,
                )?;

                Ok(borsh::from_slice(bytes)?)
            }

            fn encode_current(
                &self,
            ) -> $crate::protocol::blockchain::Result<Vec<u8>> {
                Ok(borsh::to_vec(self)?)
            }
        }
    };

    (
        @impl custom,
        $opcode:ty,
        $payload:ty,
        $($op:path)|+
    ) => {
        // This payload supplies its own BlockPayloadCodec implementation
    };
}

pub(super) use register_payload_codecs;

#[cfg(test)]
mod tests {
    use super::*;
    use borsh_derive::{BorshDeserialize, BorshSerialize};

    #[derive(Debug, PartialEq)]
    enum TestOpCode {
        Update,
        Other,
    }

    #[derive(BorshSerialize, BorshDeserialize)]
    struct TestPayloadV1 {
        value: u32,
    }

    #[derive(BorshSerialize, BorshDeserialize)]
    struct TestPayloadV2 {
        value: u32,
        additional_field: bool,
    }

    // The current application model does not implement Borsh serialization
    #[derive(Debug, PartialEq)]
    struct TestPayload {
        value: u32,
        additional_field: bool,
    }

    impl BlockPayloadCodec for TestPayload {
        type OpCode = TestOpCode;
        const CURRENT_VERSION: u16 = 2;
        const SUPPORTED_VERSIONS: &'static [u16] = &[1, 2];
        fn matches_op_code(op_code: &Self::OpCode) -> bool {
            matches!(op_code, TestOpCode::Update)
        }

        fn decode_version(version: u16, bytes: &[u8]) -> Result<Self> {
            match version {
                1 => {
                    let old: TestPayloadV1 = borsh::from_slice(bytes)?;
                    Ok(Self {
                        value: old.value,
                        additional_field: false,
                    })
                }
                2 => {
                    let current: TestPayloadV2 = borsh::from_slice(bytes)?;
                    Ok(Self {
                        value: current.value,
                        additional_field: current.additional_field,
                    })
                }
                version => Err(Error::UnsupportedBlockPayloadVersion { version }),
            }
        }

        fn encode_current(&self) -> Result<Vec<u8>> {
            Ok(borsh::to_vec(&TestPayloadV2 {
                value: self.value,
                additional_field: self.additional_field,
            })?)
        }
    }

    #[test]
    fn historical_payload_is_upcast() {
        let bytes = borsh::to_vec(&TestPayloadV1 { value: 42 }).unwrap();
        let decoded = decode_payload::<TestPayload>(&TestOpCode::Update, 1, &bytes).unwrap();
        assert_eq!(
            decoded,
            TestPayload {
                value: 42,
                additional_field: false,
            }
        );
    }

    #[test]
    fn current_payload_roundtrips() {
        let payload = TestPayload {
            value: 42,
            additional_field: true,
        };
        let bytes = payload.encode_current().unwrap();
        assert_eq!(
            decode_payload::<TestPayload>(
                &TestOpCode::Update,
                TestPayload::CURRENT_VERSION,
                &bytes,
            )
            .unwrap(),
            payload
        );
    }

    #[test]
    fn unsupported_payload_version_is_reported() {
        let bytes = borsh::to_vec(&TestPayloadV1 { value: 42 }).unwrap();
        assert!(matches!(
            decode_payload::<TestPayload>(&TestOpCode::Update, 3, &bytes,),
            Err(Error::UnsupportedBlockPayloadVersion { version: 3 })
        ));
    }

    #[test]
    fn malformed_v2_does_not_fall_back_to_v1() {
        let bytes = borsh::to_vec(&TestPayloadV1 { value: 42 }).unwrap();
        // These are valid V1 bytes, but not valid V2 bytes
        assert!(decode_payload::<TestPayload>(&TestOpCode::Update, 2, &bytes,).is_err());
    }

    #[test]
    fn trailing_payload_bytes_are_rejected() {
        let mut bytes = TestPayload {
            value: 42,
            additional_field: true,
        }
        .encode_current()
        .unwrap();
        bytes.push(0);
        assert!(decode_payload::<TestPayload>(&TestOpCode::Update, 2, &bytes,).is_err());
    }

    #[test]
    fn payload_must_match_operation() {
        let payload = TestPayload {
            value: 42,
            additional_field: true,
        };
        let bytes = payload.encode_current().unwrap();
        assert!(matches!(
            decode_payload::<TestPayload>(&TestOpCode::Other, 2, &bytes,),
            Err(Error::InvalidBlockOp)
        ));
        assert!(matches!(
            encode_payload_for_write(&TestOpCode::Other, &payload,),
            Err(Error::InvalidBlockOp)
        ));
    }

    #[test]
    fn newer_payload_uses_versioned_encoding() {
        let payload = TestPayload {
            value: 42,
            additional_field: true,
        };
        let (encoding, bytes) = encode_payload_for_write(&TestOpCode::Update, &payload).unwrap();
        assert_eq!(
            encoding,
            BlockDataEncoding::Versioned { payload_version: 2 },
        );
        assert_eq!(bytes, payload.encode_current().unwrap(),);
    }

    #[test]
    fn production_write_policy_is_versioned() {
        for version in [1, 2, 3, u16::MAX] {
            assert_eq!(
                block_data_encoding_for_write(version).unwrap(),
                BlockDataEncoding::Versioned {
                    payload_version: version,
                },
            );
        }
        assert!(matches!(
            block_data_encoding_for_write(0),
            Err(Error::BlockInvalid),
        ));
    }
}
