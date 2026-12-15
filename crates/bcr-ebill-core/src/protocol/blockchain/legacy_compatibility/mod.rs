//! Golden tests for the pre-versioning blockchain wire format
//! Never regenerate legacy fixtures to make a new reader pass

use super::Error;
use super::bill::BillBlock;
use super::bill::block::{BillAcceptBlockData, BillIssueBlockData};
use super::bill::block::{
    BillMintBlockData, BillOfferToSellBlockData, BillRecourseReasonBlockData,
    BillRequestRecourseBlockData, BillRequestToPayBlockData, ContactType,
};
use super::bill::chain::BillBlockPlaintextWrapper;
use super::bill::{BillBlockchain, BillOpCode, BillToShareWithExternalParty};
use super::block_data::{
    BlockDataEncoding, LEGACY_PAYLOAD_VERSION, decode_block_data, decrypt_v1_block_data,
    encode_block_data,
};
use super::company::CompanyBlockPayload;
use super::company::block::CompanyBlock;
use super::company::block::SignatoryType;
use super::company::chain::CompanyBlockPlaintextWrapper;
use super::company::{CompanyBlockchain, CompanyOpCode};
use super::identity::IdentityBlock;
use super::identity::{
    IdentityBlockPayload, IdentityBlockPlaintextWrapper, IdentityBlockchain, IdentityOpCode,
    IdentityType,
};
use super::{Block, Blockchain, BlockchainType};
use crate::protocol::SchnorrSignature;
use crate::protocol::blockchain::block_data::decrypt_block_data;
use crate::protocol::crypto::BcrKeys;
use crate::protocol::money::as_sat;
use crate::protocol::{EditOptionalFieldMode, SecretKey, Sha256Hash};
use borsh::{BorshDeserialize, BorshSerialize, from_slice, to_vec};
use serde::de::DeserializeOwned;
use std::{fs, path::PathBuf, str::FromStr};

fn fixture_keys(byte: u8) -> BcrKeys {
    let secret = SecretKey::from_str(&format!("{byte:02x}").repeat(32)).unwrap();
    BcrKeys::from_private_key(&secret)
}

fn fixture_dir() -> PathBuf {
    PathBuf::from(env!("CARGO_MANIFEST_DIR")).join("tests/fixtures/blockchain/legacy_v1")
}

fn read_fixture(name: &str) -> Vec<u8> {
    let path = fixture_dir().join(name);
    fs::read(&path)
        .unwrap_or_else(|e| panic!("Could not read frozen fixture {}: {e}", path.display()))
}

fn read_borsh<T: BorshDeserialize + BorshSerialize>(name: &str) -> T {
    let bytes = read_fixture(name);
    let decoded: T = from_slice(&bytes).unwrap();
    assert_eq!(
        to_vec(&decoded).unwrap(),
        bytes,
        "outer wire format changed: {name}"
    );
    decoded
}

fn check_json_blocks<B>(name: &str, expected: &[B])
where
    B: Block + DeserializeOwned + PartialEq + std::fmt::Debug,
{
    let decoded: Vec<B> = serde_json::from_slice(&read_fixture(name)).unwrap();
    assert_eq!(
        decoded.as_slice(),
        expected,
        "historical JSON block decoding changed: {name}"
    );
}

fn check_block<B: Block>(block: &B, plaintext: &[u8], keys: &BcrKeys) {
    assert!(
        block.validate_hash(),
        "hash changed for block {}",
        block.id()
    );
    assert!(block.verify(), "signature invalid for block {}", block.id());
    assert_eq!(block.plaintext_hash(), &Sha256Hash::from_bytes(plaintext));
    assert!(block.validate_plaintext_hash(&keys.get_private_key()));
    assert!(!block.data().starts_with(&[0, 0, 0, 0, 0xff]));
}

const BILL_OPS: [BillOpCode; 14] = [
    BillOpCode::Issue,
    BillOpCode::Accept,
    BillOpCode::Endorse,
    BillOpCode::RequestToAccept,
    BillOpCode::RequestToPay,
    BillOpCode::OfferToSell,
    BillOpCode::Sell,
    BillOpCode::Mint,
    BillOpCode::RejectToAccept,
    BillOpCode::RejectToPay,
    BillOpCode::RejectToBuy,
    BillOpCode::RejectToPayRecourse,
    BillOpCode::RequestRecourse,
    BillOpCode::Recourse,
];

const COMPANY_OPS: [CompanyOpCode; 8] = [
    CompanyOpCode::Create,
    CompanyOpCode::Update,
    CompanyOpCode::InviteSignatory,
    CompanyOpCode::RemoveSignatory,
    CompanyOpCode::SignatoryAcceptInvite,
    CompanyOpCode::SignatoryRejectInvite,
    CompanyOpCode::SignCompanyBill,
    CompanyOpCode::IdentityProof,
];

const IDENTITY_OPS: [IdentityOpCode; 10] = [
    IdentityOpCode::Create,
    IdentityOpCode::Update,
    IdentityOpCode::SignPersonBill,
    IdentityOpCode::SignCompanyBill,
    IdentityOpCode::CreateCompany,
    IdentityOpCode::InviteSignatory,
    IdentityOpCode::AcceptSignatoryInvite,
    IdentityOpCode::RejectSignatoryInvite,
    IdentityOpCode::RemoveSignatory,
    IdentityOpCode::IdentityProof,
];

fn check_discriminants<T: BorshSerialize + BorshDeserialize + PartialEq + std::fmt::Debug>(
    ops: &[T],
) {
    for (index, op) in ops.iter().enumerate() {
        let expected = [u8::try_from(index).unwrap()];

        assert_eq!(to_vec(op).unwrap(), expected);

        assert_eq!(&from_slice::<T>(&expected).unwrap(), op);
    }
}

#[test]
fn legacy_opcode_discriminants() {
    check_discriminants(&BILL_OPS);
    check_discriminants(&COMPANY_OPS);
    check_discriminants(&IDENTITY_OPS);
    check_discriminants(&[
        BlockchainType::Bill,
        BlockchainType::Company,
        BlockchainType::Identity,
    ]);
    check_discriminants(&[ContactType::Person, ContactType::Company, ContactType::Anon]);
    check_discriminants(&[IdentityType::Ident, IdentityType::Anon]);
    check_discriminants(&[SignatoryType::Solo]);
    check_discriminants(&[
        BillRecourseReasonBlockData::Accept,
        BillRecourseReasonBlockData::Pay,
    ]);
    check_discriminants(&[
        EditOptionalFieldMode::Set(()),
        EditOptionalFieldMode::Unset,
        EditOptionalFieldMode::Ignore,
    ]);
}

// The fixture chains intentionally cover every opcode, not a legal sequence of business actions
#[test]
fn legacy_bill_blocks() {
    let keys = fixture_keys(3);
    let original: Vec<BillBlockPlaintextWrapper> = read_borsh("bill.borsh");
    assert_eq!(
        original
            .iter()
            .map(|w| w.block.op_code.clone())
            .collect::<Vec<_>>(),
        BILL_OPS
    );
    let blocks: Vec<_> = original.iter().map(|w| w.block.clone()).collect();
    check_json_blocks("bill.json", &blocks);
    let chain = BillBlockchain::new_from_blocks(blocks).unwrap();
    assert!(chain.is_chain_valid());
    assert_eq!(
        as_sat(&chain.get_first_version_bill(&keys).unwrap().amount).unwrap(),
        50_000
    );
    let exported = chain.get_chain_with_plaintext_block_data(&keys).unwrap();
    assert_eq!(to_vec(&exported).unwrap(), read_fixture("bill.borsh"));
    for wrapper in &original {
        let block = &wrapper.block;
        check_block(block, &wrapper.plaintext_data_bytes, &keys);
        assert!(
            wrapper.to_json_text().is_ok(),
            "plaintext export failed: {:?}",
            block.op_code
        );
        let (_, action) = block.verify_and_get_signer(&keys).unwrap();
        assert_eq!(
            action.as_ref().map(|a| a.op_code()),
            if block.op_code == BillOpCode::Issue {
                None
            } else {
                Some(block.op_code.clone())
            }
        );
        match block.op_code {
            BillOpCode::RequestToPay => {
                let data: BillRequestToPayBlockData = block.get_decrypted_block(&keys).unwrap();
                assert_eq!(data.payment_data.sum.as_sat(), 50_000);
                assert_eq!(
                    data.payment_data.sum.reference_exchange_rate().to_string(),
                    "1.25"
                );
            }
            BillOpCode::OfferToSell => {
                let data: BillOfferToSellBlockData = block.get_decrypted_block(&keys).unwrap();
                assert_eq!(data.payment_data.sum.as_sat(), 45_000);
            }
            BillOpCode::RequestRecourse => {
                let data: BillRequestRecourseBlockData = block.get_decrypted_block(&keys).unwrap();
                assert_eq!(data.payment_data.sum.as_sat(), 50_000);
            }
            BillOpCode::Mint => {
                let data: BillMintBlockData = block.get_decrypted_block(&keys).unwrap();
                assert_eq!(data.sum.as_sat(), 47_000);
            }
            _ => {}
        }
    }
}

#[test]
fn legacy_company_blocks() {
    let keys = fixture_keys(4);
    let original: Vec<CompanyBlockPlaintextWrapper> = read_borsh("company.borsh");
    assert_eq!(
        original
            .iter()
            .map(|w| w.block.op_code.clone())
            .collect::<Vec<_>>(),
        COMPANY_OPS
    );
    let blocks: Vec<_> = original.iter().map(|w| w.block.clone()).collect();
    check_json_blocks("company.json", &blocks);
    let chain = CompanyBlockchain::new_from_blocks(blocks).unwrap();
    assert!(chain.is_chain_valid());
    let exported = chain.get_chain_with_plaintext_block_data(&keys).unwrap();
    assert_eq!(to_vec(&exported).unwrap(), read_fixture("company.borsh"));
    for wrapper in &original {
        check_block(&wrapper.block, &wrapper.plaintext_data_bytes, &keys);
        let payload = wrapper.block.get_block_data(&keys).unwrap();
        if let CompanyBlockPayload::SignBill(data) = payload {
            assert_eq!(data.bill_key, Some(fixture_keys(3).get_private_key()));
            assert_eq!(data.operation, BillOpCode::Issue);
        }
        wrapper.block.verify_and_get_signer(&keys).unwrap();
        wrapper.to_json_text().unwrap();
    }
}

#[test]
fn legacy_identity_blocks() {
    let keys = fixture_keys(1);
    let original: Vec<IdentityBlockPlaintextWrapper> = read_borsh("identity.borsh");
    assert_eq!(
        original
            .iter()
            .map(|w| w.block.op_code.clone())
            .collect::<Vec<_>>(),
        IDENTITY_OPS
    );
    let blocks: Vec<_> = original.iter().map(|w| w.block.clone()).collect();
    check_json_blocks("identity.json", &blocks);
    let chain = IdentityBlockchain::new_from_blocks(blocks).unwrap();
    assert!(chain.is_chain_valid());
    let exported = chain.get_chain_with_plaintext_block_data(&keys).unwrap();
    assert_eq!(to_vec(&exported).unwrap(), read_fixture("identity.borsh"));
    for wrapper in &original {
        check_block(&wrapper.block, &wrapper.plaintext_data_bytes, &keys);
        match wrapper.block.get_block_data(&keys).unwrap() {
            IdentityBlockPayload::SignPersonalBill(data) => {
                assert_eq!(data.bill_key, Some(fixture_keys(3).get_private_key()));
                assert_eq!(data.operation, BillOpCode::Issue);
            }
            IdentityBlockPayload::CreateCompany(data) => {
                assert_eq!(data.company_key, fixture_keys(4).get_private_key());
            }
            _ => {}
        }
        wrapper.block.verify_and_get_signer(&keys).unwrap();
        wrapper.to_json_text().unwrap();
    }
}

#[test]
fn legacy_external_bill_share() {
    let share: BillToShareWithExternalParty = read_borsh("bill_share.borsh");
    let receiver = fixture_keys(6);
    let sharer = fixture_keys(1);
    assert_eq!(share.receiver, receiver.pub_key());
    let exported = share
        .get_unencrypted_data(&receiver.get_private_key())
        .unwrap();
    let bytes = to_vec(&exported).unwrap();
    assert_eq!(bytes, read_fixture("bill.borsh"));
    assert_eq!(share.hash, Sha256Hash::from_bytes(&bytes));
    assert!(
        share
            .signature
            .verify(&share.hash, &sharer.pub_key())
            .unwrap()
    );
}
// Frozen layout of the bill/company encrypted container
fn check_legacy_key_wrapper<B: Block>(
    block: &B,
    recipient: Option<&BcrKeys>,
    chain_keys: &BcrKeys,
) {
    let (ciphertext, encrypted_key): (Vec<u8>, Option<String>) = from_slice(block.data()).unwrap();
    assert!(!ciphertext.is_empty());
    match (encrypted_key, recipient) {
        (None, None) => {}
        (Some(encrypted_key), Some(recipient)) => {
            let encrypted = bitcoin::base58::decode(&encrypted_key).unwrap();
            let bytes =
                crate::protocol::crypto::decrypt_ecies(&encrypted, &recipient.get_private_key())
                    .unwrap();
            let key: String = from_slice(&bytes).unwrap();
            assert_eq!(key, chain_keys.get_private_key_string());
        }
        _ => panic!("unexpected key wrapping in legacy block {}", block.id()),
    }
}

#[test]
fn legacy_encrypted_recipient_keys() {
    let alice = fixture_keys(1);
    let bob = fixture_keys(2);
    let bill_keys = fixture_keys(3);
    let company_keys = fixture_keys(4);
    let bill: Vec<BillBlockPlaintextWrapper> = read_borsh("bill.borsh");
    for wrapper in &bill {
        let recipient = match wrapper.block.op_code {
            BillOpCode::Issue => Some(&alice),
            BillOpCode::Endorse | BillOpCode::Sell | BillOpCode::Mint => Some(&bob),
            _ => None,
        };
        check_legacy_key_wrapper(&wrapper.block, recipient, &bill_keys);
    }
    let company: Vec<CompanyBlockPlaintextWrapper> = read_borsh("company.borsh");
    for wrapper in &company {
        let recipient = match wrapper.block.op_code {
            CompanyOpCode::Create => Some(&alice),
            CompanyOpCode::InviteSignatory => Some(&bob),
            _ => None,
        };
        check_legacy_key_wrapper(&wrapper.block, recipient, &company_keys);
    }
}

#[test]
fn legacy_tampering_is_detected() {
    let blocks: Vec<BillBlockPlaintextWrapper> = read_borsh("bill.borsh");
    let mut block = blocks[0].block.clone();
    block.data[0] ^= 1;
    assert!(!block.validate_hash());
    let mut plaintext = blocks[0].plaintext_data_bytes.clone();
    plaintext[0] ^= 1;
    assert_ne!(
        blocks[0].block.plaintext_hash(),
        &Sha256Hash::from_bytes(&plaintext)
    );
}

fn check_encrypted_container<B: Block>(
    chain: BlockchainType,
    block: &B,
    plaintext: &[u8],
    keys: &BcrKeys,
) {
    let (version, data) = decode_block_data(chain, block.data()).unwrap();
    assert_eq!(version, LEGACY_PAYLOAD_VERSION);
    // Re-encoding the legacy container must reproduce the exact original bytes, including wrapped keys
    let legacy = encode_block_data(chain, BlockDataEncoding::Legacy, data.clone()).unwrap();
    assert_eq!(legacy.as_slice(), block.data());

    // The same ciphertext can be represented in a versioned envelope without modifying plaintext
    let framed = encode_block_data(
        chain,
        BlockDataEncoding::Versioned { payload_version: 1 },
        data.clone(),
    )
    .unwrap();
    assert_eq!(decode_block_data(chain, &framed).unwrap(), (1, data));
    let decrypted = decrypt_v1_block_data(chain, &framed, &keys.get_private_key()).unwrap();
    assert_eq!(decrypted.as_slice(), plaintext);
}

#[test]
fn legacy_encrypted_containers_roundtrip() {
    let bill: Vec<BillBlockPlaintextWrapper> = read_borsh("bill.borsh");
    let bill_keys = fixture_keys(3);
    for wrapper in &bill {
        check_encrypted_container(
            BlockchainType::Bill,
            &wrapper.block,
            &wrapper.plaintext_data_bytes,
            &bill_keys,
        );
    }
    let company: Vec<CompanyBlockPlaintextWrapper> = read_borsh("company.borsh");
    let company_keys = fixture_keys(4);
    for wrapper in &company {
        check_encrypted_container(
            BlockchainType::Company,
            &wrapper.block,
            &wrapper.plaintext_data_bytes,
            &company_keys,
        );
    }
    let identity: Vec<IdentityBlockPlaintextWrapper> = read_borsh("identity.borsh");
    let identity_keys = fixture_keys(1);
    for wrapper in &identity {
        check_encrypted_container(
            BlockchainType::Identity,
            &wrapper.block,
            &wrapper.plaintext_data_bytes,
            &identity_keys,
        );
    }
}

#[test]
fn version_header_is_part_of_signed_block_hash() {
    let original: Vec<BillBlockPlaintextWrapper> = read_borsh("bill.borsh");
    let alice = fixture_keys(1);
    let bill_keys = fixture_keys(3);
    let mut block = original[0].block.clone();
    block.data = frame_legacy_data(BlockchainType::Bill, &block.data, 1);
    block.hash = BillBlock::calculate_hash(block.get_block_data_to_hash()).unwrap();
    block.signature = SchnorrSignature::sign_aggregated(
        &block.hash,
        &[alice.get_private_key(), bill_keys.get_private_key()],
    )
    .unwrap();
    assert!(block.validate_hash());
    assert!(block.verify());
    // Change the payload version from 1 to 2, leaving ciphertext and plaintext untouched
    block.data[6] = 2;
    assert!(!block.validate_hash());
    // Recalculating the hash is insufficient - original signature no longer matches
    block.hash = BillBlock::calculate_hash(block.get_block_data_to_hash()).unwrap();
    assert!(!block.verify());
}

// mixed legacy and versioned chains

fn frame_legacy_data(chain: BlockchainType, bytes: &[u8], payload_version: u16) -> Vec<u8> {
    let (_, encrypted) = decode_block_data(chain, bytes).unwrap();
    encode_block_data(
        chain,
        BlockDataEncoding::Versioned { payload_version },
        encrypted,
    )
    .unwrap()
}

#[test]
fn versioned_bill_block_extends_legacy_chain() {
    let original: Vec<BillBlockPlaintextWrapper> = read_borsh("bill.borsh");
    let bill_keys = fixture_keys(3);
    let bob = fixture_keys(2);
    for version in [1, 3] {
        let mut wrapper = original[1].clone();
        wrapper.block.data = frame_legacy_data(BlockchainType::Bill, &wrapper.block.data, version);
        wrapper.block.hash =
            BillBlock::calculate_hash(wrapper.block.get_block_data_to_hash()).unwrap();
        wrapper.block.signature = SchnorrSignature::sign_aggregated(
            &wrapper.block.hash,
            &[bob.get_private_key(), bill_keys.get_private_key()],
        )
        .unwrap();
        assert!(wrapper.block.validate_hash());
        assert!(wrapper.block.verify());

        assert!(
            wrapper
                .block
                .try_validate_plaintext_hash(&bill_keys.get_private_key(),)
                .unwrap()
        );
        // Changing the envelope version makes the encryption representation uninterpretable to this reader
        let mut unsupported = wrapper.block.clone();
        unsupported.data[5] = 2;
        assert!(matches!(
            unsupported.try_validate_plaintext_hash(&bill_keys.get_private_key(),),
            Err(Error::UnsupportedBlockDataEnvelopeVersion { version: 2 })
        ));
        // The boolean convenience interface is fail-closed
        assert!(!unsupported.validate_plaintext_hash(&bill_keys.get_private_key(),));
        // A supported envelope with a wrong plaintext commitment is distinguishable from an unsupported envelope
        let mut bad_commitment = wrapper.block.clone();
        bad_commitment.plaintext_hash = Sha256Hash::from_bytes(b"wrong plaintext commitment");
        assert!(
            !bad_commitment
                .try_validate_plaintext_hash(&bill_keys.get_private_key(),)
                .unwrap()
        );
        assert!(
            wrapper
                .block
                .validate_plaintext_hash(&bill_keys.get_private_key(),)
        );
        let chain =
            BillBlockchain::new_from_blocks(vec![original[0].block.clone(), wrapper.block.clone()])
                .unwrap();
        assert!(chain.is_chain_valid());
        if version == 1 {
            let (_, action) = wrapper.block.verify_and_get_signer(&bill_keys).unwrap();
            assert_eq!(action.unwrap().op_code(), BillOpCode::Accept);
            let exported = chain
                .get_chain_with_plaintext_block_data(&bill_keys)
                .unwrap();
            assert_eq!(
                exported[1].plaintext_data_bytes,
                original[1].plaintext_data_bytes
            );
            wrapper.get_history().unwrap();
            wrapper.to_json_text().unwrap();
        } else {
            assert!(matches!(
                wrapper.block.verify_and_get_signer(&bill_keys),
                Err(Error::UnsupportedBlockPayloadVersion { version: 3 })
            ));
            assert!(matches!(
                wrapper.get_history(),
                Err(Error::UnsupportedBlockPayloadVersion { version: 3 })
            ));
            assert!(matches!(
                wrapper.to_json_text(),
                Err(Error::UnsupportedBlockPayloadVersion { version: 3 })
            ));
        }
    }
}

#[test]
fn versioned_company_block_extends_legacy_chain() {
    let original: Vec<CompanyBlockPlaintextWrapper> = read_borsh("company.borsh");
    let company_keys = fixture_keys(4);
    let alice = fixture_keys(1);
    for version in [1, 2] {
        let mut wrapper = original[1].clone();
        wrapper.block.data =
            frame_legacy_data(BlockchainType::Company, &wrapper.block.data, version);
        wrapper.block.hash =
            CompanyBlock::calculate_hash(wrapper.block.get_block_data_to_hash()).unwrap();
        wrapper.block.signature = SchnorrSignature::sign_aggregated(
            &wrapper.block.hash,
            &[alice.get_private_key(), company_keys.get_private_key()],
        )
        .unwrap();
        assert!(wrapper.block.validate_hash());
        assert!(wrapper.block.verify());

        assert!(
            wrapper
                .block
                .try_validate_plaintext_hash(&company_keys.get_private_key(),)
                .unwrap()
        );
        // Changing the envelope version makes the encryption representation uninterpretable to this reader
        let mut unsupported = wrapper.block.clone();
        unsupported.data[5] = 2;
        assert!(matches!(
            unsupported.try_validate_plaintext_hash(&company_keys.get_private_key(),),
            Err(Error::UnsupportedBlockDataEnvelopeVersion { version: 2 })
        ));
        // The boolean convenience interface is fail-closed
        assert!(!unsupported.validate_plaintext_hash(&company_keys.get_private_key(),));
        // A supported envelope with a wrong plaintext commitment is distinguishable from an unsupported envelope
        let mut bad_commitment = wrapper.block.clone();
        bad_commitment.plaintext_hash = Sha256Hash::from_bytes(b"wrong plaintext commitment");
        assert!(
            !bad_commitment
                .try_validate_plaintext_hash(&company_keys.get_private_key(),)
                .unwrap()
        );

        assert!(
            wrapper
                .block
                .validate_plaintext_hash(&company_keys.get_private_key(),)
        );
        let chain = CompanyBlockchain::new_from_blocks(vec![
            original[0].block.clone(),
            wrapper.block.clone(),
        ])
        .unwrap();
        assert!(chain.is_chain_valid());
        if version == 1 {
            assert!(matches!(
                wrapper.block.get_block_data(&company_keys),
                Ok(CompanyBlockPayload::Update(_))
            ));
            wrapper.block.verify_and_get_signer(&company_keys).unwrap();
            let exported = chain
                .get_chain_with_plaintext_block_data(&company_keys)
                .unwrap();
            assert_eq!(
                exported[1].plaintext_data_bytes,
                original[1].plaintext_data_bytes
            );
            wrapper.to_json_text().unwrap();
        } else {
            assert!(matches!(
                wrapper.block.get_block_data(&company_keys),
                Err(Error::UnsupportedBlockPayloadVersion { version: 2 })
            ));
            assert!(matches!(
                wrapper.to_json_text(),
                Err(Error::UnsupportedBlockPayloadVersion { version: 2 })
            ));
        }
    }
}

#[test]
fn versioned_identity_block_extends_legacy_chain() {
    let original: Vec<IdentityBlockPlaintextWrapper> = read_borsh("identity.borsh");
    let keys = fixture_keys(1);
    for version in [1, 2] {
        let mut wrapper = original[1].clone();
        wrapper.block.data =
            frame_legacy_data(BlockchainType::Identity, &wrapper.block.data, version);
        wrapper.block.hash =
            IdentityBlock::calculate_hash(wrapper.block.get_block_data_to_hash()).unwrap();
        wrapper.block.signature =
            SchnorrSignature::sign(&wrapper.block.hash, &keys.get_private_key()).unwrap();
        assert!(wrapper.block.validate_hash());
        assert!(wrapper.block.verify());

        assert!(
            wrapper
                .block
                .try_validate_plaintext_hash(&keys.get_private_key(),)
                .unwrap()
        );
        // Changing the envelope version makes the encryption representation uninterpretable to this reader
        let mut unsupported = wrapper.block.clone();
        unsupported.data[5] = 2;
        assert!(matches!(
            unsupported.try_validate_plaintext_hash(&keys.get_private_key(),),
            Err(Error::UnsupportedBlockDataEnvelopeVersion { version: 2 })
        ));
        // The boolean convenience interface is fail-closed
        assert!(!unsupported.validate_plaintext_hash(&keys.get_private_key(),));
        // A supported envelope with a wrong plaintext commitment is distinguishable from an unsupported envelope
        let mut bad_commitment = wrapper.block.clone();
        bad_commitment.plaintext_hash = Sha256Hash::from_bytes(b"wrong plaintext commitment");
        assert!(
            !bad_commitment
                .try_validate_plaintext_hash(&keys.get_private_key(),)
                .unwrap()
        );

        assert!(
            wrapper
                .block
                .validate_plaintext_hash(&keys.get_private_key(),)
        );
        let chain = IdentityBlockchain::new_from_blocks(vec![
            original[0].block.clone(),
            wrapper.block.clone(),
        ])
        .unwrap();
        assert!(chain.is_chain_valid());
        if version == 1 {
            assert!(matches!(
                wrapper.block.get_block_data(&keys),
                Ok(IdentityBlockPayload::Update(_))
            ));
            wrapper.block.verify_and_get_signer(&keys).unwrap();
            let exported = chain.get_chain_with_plaintext_block_data(&keys).unwrap();
            assert_eq!(
                exported[1].plaintext_data_bytes,
                original[1].plaintext_data_bytes
            );
            wrapper.to_json_text().unwrap();
        } else {
            assert!(matches!(
                wrapper.block.get_block_data(&keys),
                Err(Error::UnsupportedBlockPayloadVersion { version: 2 })
            ));
            assert!(matches!(
                wrapper.to_json_text(),
                Err(Error::UnsupportedBlockPayloadVersion { version: 2 })
            ));
        }
    }
}

fn check_new_block<B: Block>(
    chain: BlockchainType,
    block: &B,
    expected_plaintext: &[u8],
    keys: &BcrKeys,
    expected_encoding: BlockDataEncoding,
) {
    let (version, encrypted) = decode_block_data(chain, block.data()).unwrap();
    assert_eq!(version, 1);
    // Check the actual envelope representation, not just the decoded payload version
    let encoded = encode_block_data(chain, expected_encoding, encrypted).unwrap();
    assert_eq!(encoded.as_slice(), block.data());
    let (version, plaintext) =
        decrypt_block_data(chain, block.data(), &keys.get_private_key()).unwrap();
    assert_eq!(version, 1);
    assert_eq!(plaintext.as_slice(), expected_plaintext);
    assert_eq!(
        block.plaintext_hash(),
        &Sha256Hash::from_bytes(expected_plaintext),
    );
    assert!(block.validate_hash());
    assert!(block.verify());
    assert!(block.validate_plaintext_hash(&keys.get_private_key()));
}

#[test]
fn bill_constructors_preserve_legacy_wire_format() {
    let original: Vec<BillBlockPlaintextWrapper> = read_borsh("bill.borsh");
    let keys = fixture_keys(3);
    let alice = fixture_keys(1);
    let bob = fixture_keys(2);
    let issue_data: BillIssueBlockData = original[0].block.get_decrypted_block(&keys).unwrap();
    let issue = BillBlock::create_legacy_block_for_issue(
        original[0].block.bill_id.clone(),
        original[0].block.previous_hash.clone(),
        &issue_data,
        &alice,
        None,
        &keys,
        original[0].block.timestamp,
    )
    .unwrap();
    check_new_block(
        BlockchainType::Bill,
        &issue,
        &original[0].plaintext_data_bytes,
        &keys,
        BlockDataEncoding::Legacy,
    );
    let decoded_issue: BillIssueBlockData = issue.get_decrypted_block(&keys).unwrap();
    assert_eq!(decoded_issue, issue_data);
    let accept_data: BillAcceptBlockData = original[1].block.get_decrypted_block(&keys).unwrap();
    let accept = BillBlock::create_legacy_block_for_accept(
        issue.bill_id.clone(),
        &issue,
        &accept_data,
        &bob,
        None,
        &keys,
        original[1].block.timestamp,
    )
    .unwrap();
    check_new_block(
        BlockchainType::Bill,
        &accept,
        &original[1].plaintext_data_bytes,
        &keys,
        BlockDataEncoding::Legacy,
    );
    assert!(accept.validate_with_previous(&issue));
    let decoded_accept: BillAcceptBlockData = accept.get_decrypted_block(&keys).unwrap();
    assert_eq!(decoded_accept, accept_data);
    let (_, action) = accept.verify_and_get_signer(&keys).unwrap();
    assert_eq!(action.unwrap().op_code(), BillOpCode::Accept,);
}

#[test]
fn company_constructors_use_versioned_wire_format() {
    let original: Vec<CompanyBlockPlaintextWrapper> = read_borsh("company.borsh");
    let keys = fixture_keys(4);
    let alice = fixture_keys(1);
    let CompanyBlockPayload::Create(create_data) = original[0].block.get_block_data(&keys).unwrap()
    else {
        panic!("Expected Create payload");
    };
    let create = CompanyBlock::create_block_for_create(
        original[0].block.company_id.clone(),
        original[0].block.previous_hash.clone(),
        &create_data,
        &alice,
        &keys,
        original[0].block.timestamp,
    )
    .unwrap();
    check_new_block(
        BlockchainType::Company,
        &create,
        &original[0].plaintext_data_bytes,
        &keys,
        BlockDataEncoding::Versioned { payload_version: 1 },
    );
    let CompanyBlockPayload::Update(update_data) = original[1].block.get_block_data(&keys).unwrap()
    else {
        panic!("Expected Update payload");
    };
    let update = CompanyBlock::create_block_for_update(
        create.company_id.clone(),
        &create,
        &update_data,
        &alice,
        &keys,
        original[1].block.timestamp,
    )
    .unwrap();
    check_new_block(
        BlockchainType::Company,
        &update,
        &original[1].plaintext_data_bytes,
        &keys,
        BlockDataEncoding::Versioned { payload_version: 1 },
    );
    assert!(update.validate_with_previous(&create));
    let CompanyBlockPayload::Update(decoded) = update.get_block_data(&keys).unwrap() else {
        panic!("Expected Update payload");
    };
    assert_eq!(decoded, update_data);
    update.verify_and_get_signer(&keys).unwrap();
}

#[test]
fn identity_constructors_use_versioned_wire_format() {
    let original: Vec<IdentityBlockPlaintextWrapper> = read_borsh("identity.borsh");
    let keys = fixture_keys(1);
    let IdentityBlockPayload::Create(create_data) =
        original[0].block.get_block_data(&keys).unwrap()
    else {
        panic!("Expected Create payload");
    };
    let create = IdentityBlock::create_block_for_create(
        original[0].block.previous_hash.clone(),
        &create_data,
        &keys,
        original[0].block.timestamp,
    )
    .unwrap();
    check_new_block(
        BlockchainType::Identity,
        &create,
        &original[0].plaintext_data_bytes,
        &keys,
        BlockDataEncoding::Versioned { payload_version: 1 },
    );
    let IdentityBlockPayload::Update(update_data) =
        original[1].block.get_block_data(&keys).unwrap()
    else {
        panic!("Expected Update payload");
    };
    let update = IdentityBlock::create_block_for_update(
        &create,
        &update_data,
        &keys,
        original[1].block.timestamp,
    )
    .unwrap();
    check_new_block(
        BlockchainType::Identity,
        &update,
        &original[1].plaintext_data_bytes,
        &keys,
        BlockDataEncoding::Versioned { payload_version: 1 },
    );
    assert!(update.validate_with_previous(&create));
    let IdentityBlockPayload::Update(decoded) = update.get_block_data(&keys).unwrap() else {
        panic!("Expected Update payload");
    };
    assert_eq!(decoded, update_data);
    update.verify_and_get_signer(&keys).unwrap();
}

#[test]
fn bill_payload_type_must_match_operation() {
    let original: Vec<BillBlockPlaintextWrapper> = read_borsh("bill.borsh");
    let keys = fixture_keys(3);
    let issue = &original[0];
    let accept = &original[1];
    // Correct payload types work
    assert!(
        issue
            .block
            .get_decrypted_block::<BillIssueBlockData>(&keys)
            .is_ok()
    );
    assert!(
        accept
            .block
            .get_decrypted_block::<BillAcceptBlockData>(&keys)
            .is_ok()
    );
    // Wrong payload types are rejected
    assert!(matches!(
        issue
            .block
            .get_decrypted_block::<BillAcceptBlockData>(&keys),
        Err(Error::InvalidBlockOp)
    ));
    assert!(matches!(
        accept
            .block
            .get_decrypted_block::<BillIssueBlockData>(&keys),
        Err(Error::InvalidBlockOp)
    ));
    // The plaintext reader works the same
    assert!(matches!(
        issue.decode_payload::<BillAcceptBlockData>(),
        Err(Error::InvalidBlockOp)
    ));
    assert!(matches!(
        accept.decode_payload::<BillIssueBlockData>(),
        Err(Error::InvalidBlockOp)
    ));
}
