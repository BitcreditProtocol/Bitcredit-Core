//! Encoding and decoding of encrypted blockchain payloads
//!
//! Historical block data is immutable. New envelope formats
//! must never change the interpretation of existing bytes

use super::{Block, BlockchainType, Error, Result};
use crate::protocol::{Sha256Hash, crypto};
use bitcoin::secp256k1::SecretKey;
use borsh::{from_slice, to_vec};
use borsh_derive::{BorshDeserialize, BorshSerialize};
use log::error;

/// Cannot occur in a valid legacy (pre-versioning) encrypted container
/// Bill/company: zero-length ciphertext followed by an invalid Borsh Option discriminant (0xff)
/// Identity: not a valid SEC1 ephemeral public key prefix
const ENVELOPE_PREFIX: &[u8] = &[0, 0, 0, 0, 0xff];
const ENVELOPE_V1: u8 = 1;
pub(super) const LEGACY_PAYLOAD_VERSION: u16 = 1;

/// Frozen Borsh representation of the V1 encrypted container
/// Also matches the historical bill/company container layout
/// Do not change the order or serialized representation of these fields
#[derive(BorshSerialize, BorshDeserialize, Debug, Clone, PartialEq, Eq)]
pub(super) struct EncryptedBlockData {
    pub(super) ciphertext: Vec<u8>,
    /// Base58-encoded encrypted chain private key
    pub(super) encrypted_chain_key: Option<String>,
}

#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub(super) enum BlockDataEncoding {
    Legacy,
    #[allow(dead_code)]
    Versioned {
        payload_version: u16,
    },
}

pub(super) fn encode_block_data(
    chain: BlockchainType,
    encoding: BlockDataEncoding,
    data: EncryptedBlockData,
) -> Result<Vec<u8>> {
    validate_encrypted_data(chain, &data)?;
    match encoding {
        BlockDataEncoding::Legacy => match chain {
            BlockchainType::Identity => Ok(data.ciphertext),
            BlockchainType::Bill | BlockchainType::Company => Ok(to_vec(&data)?),
        },
        BlockDataEncoding::Versioned { payload_version } => {
            if payload_version == 0 {
                return Err(Error::BlockInvalid);
            }
            let mut bytes = ENVELOPE_PREFIX.to_vec();
            bytes.push(ENVELOPE_V1);
            bytes.extend_from_slice(&payload_version.to_le_bytes());
            borsh::BorshSerialize::serialize(&data, &mut bytes)?;
            Ok(bytes)
        }
    }
}

pub(super) fn decode_block_data(
    chain: BlockchainType,
    bytes: &[u8],
) -> Result<(u16, EncryptedBlockData)> {
    let (payload_version, data) = if let Some(framed) = bytes.strip_prefix(ENVELOPE_PREFIX) {
        let (&envelope_version, rest) = framed.split_first().ok_or(Error::BlockInvalid)?;
        if envelope_version != ENVELOPE_V1 {
            return Err(Error::UnsupportedBlockDataEnvelopeVersion {
                version: envelope_version,
            });
        }
        let [low, high, body @ ..] = rest else {
            return Err(Error::BlockInvalid);
        };
        let payload_version = u16::from_le_bytes([*low, *high]);
        if payload_version == 0 {
            return Err(Error::BlockInvalid);
        }
        (payload_version, from_slice::<EncryptedBlockData>(body)?)
    } else {
        let data = match chain {
            BlockchainType::Identity => EncryptedBlockData {
                ciphertext: bytes.to_vec(),
                encrypted_chain_key: None,
            },
            BlockchainType::Bill | BlockchainType::Company => from_slice(bytes)?,
        };
        (LEGACY_PAYLOAD_VERSION, data)
    };
    validate_encrypted_data(chain, &data)?;
    Ok((payload_version, data))
}

fn validate_encrypted_data(chain: BlockchainType, data: &EncryptedBlockData) -> Result<()> {
    if data.ciphertext.is_empty()
        || (chain == BlockchainType::Identity && data.encrypted_chain_key.is_some())
    {
        return Err(Error::BlockInvalid);
    }
    Ok(())
}

/// Decrypts the original payload without interpreting its operation-specific schema
pub(super) fn decrypt_block_data(
    chain: BlockchainType,
    bytes: &[u8],
    private_key: &SecretKey,
) -> Result<(u16, Vec<u8>)> {
    decrypt_supported_block_data(chain, bytes, private_key, |_| Ok(()))
}

/// Decrypts a payload after checking that its version is supported by the caller
pub(super) fn decrypt_supported_block_data(
    chain: BlockchainType,
    bytes: &[u8],
    private_key: &SecretKey,
    check_version: impl FnOnce(u16) -> Result<()>,
) -> Result<(u16, Vec<u8>)> {
    let (version, data) = decode_block_data(chain, bytes)?;
    check_version(version)?;
    let plaintext = crypto::decrypt_ecies(&data.ciphertext, private_key)?;
    Ok((version, plaintext))
}

#[cfg(test)]
/// Guard for legacy payloads
fn require_v1_payload(version: u16) -> Result<()> {
    if version != LEGACY_PAYLOAD_VERSION {
        return Err(Error::UnsupportedBlockPayloadVersion { version });
    }

    Ok(())
}

#[cfg(test)]
pub(super) fn decrypt_v1_block_data(
    chain: BlockchainType,
    bytes: &[u8],
    private_key: &SecretKey,
) -> Result<Vec<u8>> {
    let (version, data) = decode_block_data(chain, bytes)?;
    require_v1_payload(version)?;
    Ok(crypto::decrypt_ecies(&data.ciphertext, private_key)?)
}

#[cfg(test)]
pub(super) fn require_v1_block_data(chain: BlockchainType, bytes: &[u8]) -> Result<()> {
    let (version, _) = decode_block_data(chain, bytes)?;
    require_v1_payload(version)
}

pub(super) fn validate_block_plaintext_hash<B: Block>(
    chain: BlockchainType,
    block: &B,
    private_key: &SecretKey,
) -> bool {
    match decrypt_block_data(chain, block.data(), private_key) {
        Ok((_, plaintext)) => block.plaintext_hash() == &Sha256Hash::from_bytes(&plaintext),
        Err(e) => {
            error!(
                "Error validating plaintext hash for block {}: {e}",
                block.id(),
            );
            false
        }
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    const CHAINS: [BlockchainType; 3] = [
        BlockchainType::Bill,
        BlockchainType::Company,
        BlockchainType::Identity,
    ];

    fn encrypted_data(chain: BlockchainType) -> EncryptedBlockData {
        EncryptedBlockData {
            ciphertext: vec![4, 10, 20, 30],
            encrypted_chain_key: match chain {
                BlockchainType::Identity => None,

                BlockchainType::Bill | BlockchainType::Company => Some("encrypted-key".to_string()),
            },
        }
    }

    #[test]
    fn legacy_encoding_is_unchanged() {
        for chain in CHAINS {
            let data = encrypted_data(chain);

            let expected = match chain {
                BlockchainType::Identity => data.ciphertext.clone(),
                BlockchainType::Bill | BlockchainType::Company => {
                    // Independent description of the old Borsh container layout
                    to_vec(&(data.ciphertext.clone(), data.encrypted_chain_key.clone())).unwrap()
                }
            };
            let encoded =
                encode_block_data(chain, BlockDataEncoding::Legacy, data.clone()).unwrap();
            assert_eq!(encoded, expected);
            assert_eq!(
                decode_block_data(chain, &encoded).unwrap(),
                (LEGACY_PAYLOAD_VERSION, data)
            );
        }
    }

    #[test]
    fn versioned_encoding_roundtrips() {
        for chain in CHAINS {
            for payload_version in [1, 2, 256, u16::MAX] {
                let data = encrypted_data(chain);
                let encoded = encode_block_data(
                    chain,
                    BlockDataEncoding::Versioned { payload_version },
                    data.clone(),
                )
                .unwrap();
                assert!(encoded.starts_with(ENVELOPE_PREFIX));
                assert_eq!(
                    decode_block_data(chain, &encoded).unwrap(),
                    (payload_version, data)
                );
            }
        }
    }

    #[test]
    fn versioned_wire_format_is_frozen() {
        let data = EncryptedBlockData {
            ciphertext: vec![4, 10, 20],
            encrypted_chain_key: None,
        };
        let expected = vec![
            // Reserved prefix
            0, 0, 0, 0, 0xff, // Envelope version
            1,    // Payload version 258, little endian
            2, 1, // Ciphertext vector length
            3, 0, 0, 0, // Ciphertext
            4, 10, 20, // No encrypted chain key
            0,
        ];
        for chain in CHAINS {
            assert_eq!(
                encode_block_data(
                    chain,
                    BlockDataEncoding::Versioned {
                        payload_version: 258,
                    },
                    data.clone(),
                )
                .unwrap(),
                expected,
            );
            assert_eq!(
                decode_block_data(chain, &expected).unwrap(),
                (258, data.clone())
            );
        }
    }

    #[test]
    fn truncated_headers_are_rejected() {
        for chain in CHAINS {
            for suffix in [vec![], vec![ENVELOPE_V1], vec![ENVELOPE_V1, 1]] {
                let mut bytes = ENVELOPE_PREFIX.to_vec();
                bytes.extend(suffix);
                assert!(matches!(
                    decode_block_data(chain, &bytes),
                    Err(Error::BlockInvalid)
                ));
            }
        }
    }

    #[test]
    fn unsupported_envelope_version_is_reported() {
        for chain in CHAINS {
            let mut bytes = ENVELOPE_PREFIX.to_vec();
            bytes.push(2);
            assert!(matches!(
                decode_block_data(chain, &bytes),
                Err(Error::UnsupportedBlockDataEnvelopeVersion { version: 2 })
            ));
        }
    }

    #[test]
    fn zero_payload_version_is_rejected() {
        for chain in CHAINS {
            assert!(matches!(
                encode_block_data(
                    chain,
                    BlockDataEncoding::Versioned { payload_version: 0 },
                    encrypted_data(chain),
                ),
                Err(Error::BlockInvalid)
            ));
            let mut bytes = encode_block_data(
                chain,
                BlockDataEncoding::Versioned { payload_version: 1 },
                encrypted_data(chain),
            )
            .unwrap();
            let offset = ENVELOPE_PREFIX.len() + 1;
            bytes[offset] = 0;
            bytes[offset + 1] = 0;
            assert!(matches!(
                decode_block_data(chain, &bytes),
                Err(Error::BlockInvalid)
            ));
        }
    }

    #[test]
    fn unsupported_payload_version_is_reported() {
        for chain in CHAINS {
            let bytes = encode_block_data(
                chain,
                BlockDataEncoding::Versioned { payload_version: 2 },
                encrypted_data(chain),
            )
            .unwrap();
            // The container itself is supported
            assert_eq!(decode_block_data(chain, &bytes).unwrap().0, 2);
            // The current payload reader is not
            assert!(matches!(
                require_v1_block_data(chain, &bytes),
                Err(Error::UnsupportedBlockPayloadVersion { version: 2 })
            ));
        }
    }

    #[test]
    fn malformed_versioned_body_never_falls_back() {
        for chain in CHAINS {
            let mut bytes = encode_block_data(
                chain,
                BlockDataEncoding::Versioned { payload_version: 1 },
                encrypted_data(chain),
            )
            .unwrap();
            bytes.pop();
            assert!(decode_block_data(chain, &bytes).is_err());
        }
    }

    #[test]
    fn trailing_bytes_are_rejected() {
        for chain in CHAINS {
            let mut bytes = encode_block_data(
                chain,
                BlockDataEncoding::Versioned { payload_version: 1 },
                encrypted_data(chain),
            )
            .unwrap();
            bytes.push(0);
            assert!(decode_block_data(chain, &bytes).is_err());
        }
    }

    #[test]
    fn empty_ciphertext_is_rejected() {
        for chain in CHAINS {
            let data = EncryptedBlockData {
                ciphertext: vec![],
                encrypted_chain_key: None,
            };
            for encoding in [
                BlockDataEncoding::Legacy,
                BlockDataEncoding::Versioned { payload_version: 1 },
            ] {
                assert!(matches!(
                    encode_block_data(chain, encoding, data.clone(),),
                    Err(Error::BlockInvalid)
                ));
            }
            // serialize invalid data to ensure validation also runs during decoding
            let mut bytes = ENVELOPE_PREFIX.to_vec();
            bytes.extend_from_slice(&[ENVELOPE_V1, 1, 0]);
            bytes.extend_from_slice(&to_vec(&data).unwrap());
            assert!(matches!(
                decode_block_data(chain, &bytes),
                Err(Error::BlockInvalid)
            ));
        }
    }

    #[test]
    fn identity_cannot_contain_encrypted_chain_key() {
        let data = EncryptedBlockData {
            ciphertext: vec![4, 10, 20],
            encrypted_chain_key: Some("unexpected-key".to_string()),
        };
        for encoding in [
            BlockDataEncoding::Legacy,
            BlockDataEncoding::Versioned { payload_version: 1 },
        ] {
            assert!(matches!(
                encode_block_data(BlockchainType::Identity, encoding, data.clone(),),
                Err(Error::BlockInvalid)
            ));
        }

        // Encode using the bill container, then try interpreting it as identity data
        let bytes = encode_block_data(
            BlockchainType::Bill,
            BlockDataEncoding::Versioned { payload_version: 1 },
            data,
        )
        .unwrap();
        assert!(matches!(
            decode_block_data(BlockchainType::Identity, &bytes,),
            Err(Error::BlockInvalid)
        ));
    }

    #[test]
    fn versioned_data_is_not_a_legacy_container() {
        let bytes = encode_block_data(
            BlockchainType::Bill,
            BlockDataEncoding::Versioned { payload_version: 1 },
            encrypted_data(BlockchainType::Bill),
        )
        .unwrap();
        assert!(from_slice::<(Vec<u8>, Option<String>)>(&bytes,).is_err());
    }
}
