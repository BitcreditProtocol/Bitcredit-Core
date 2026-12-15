use super::super::{Error, Result};
use super::BillHistoryBlockPaymentData;
use super::BillOpCode;
use super::BillOpCode::{
    Accept, Endorse, Issue, Mint, OfferToSell, Recourse, RejectToAccept, RejectToBuy, RejectToPay,
    RejectToPayRecourse, RequestRecourse, RequestToAccept, RequestToPay, Sell,
};
use super::validation::validate_continuation_money;
use crate::protocol::Country;
use crate::protocol::Date;
use crate::protocol::Name;
use crate::protocol::SchnorrSignature;
use crate::protocol::Sha256Hash;
use crate::protocol::SumV1;
use crate::protocol::Timestamp;
use crate::protocol::blockchain::Block;
#[cfg(any(test, feature = "legacy-test-utils"))]
use crate::protocol::blockchain::bill::BitcreditBill;
use crate::protocol::blockchain::bill::participant::SignedBy;
use crate::protocol::blockchain::bill::{BillAction, BillHistoryBlock, RecourseReason};
use crate::protocol::constants::{
    ACCEPT_DEADLINE_SECONDS, PAYMENT_DEADLINE_SECONDS, RECOURSE_DEADLINE_SECONDS,
};
use crate::protocol::crypto::{self, BcrKeys};
use crate::protocol::money::Amount;
#[cfg(any(test, feature = "legacy-test-utils"))]
use crate::protocol::money::legacy_sat_sum_for_write;
use crate::protocol::{BlockId, Email};
use crate::protocol::{City, EmailIdentityProofData, SignedIdentityProof};

use super::payload_v2::{
    BillAcceptBlockDataV2, BillEndorseBlockDataV2, BillIssueBlockDataV2, BillMintBlockDataV2,
    BillOfferToSellBlockDataV2, BillRecourseBlockDataV2, BillRejectBlockDataV2,
    BillRejectToBuyBlockDataV2, BillRequestRecourseBlockDataV2, BillRequestToAcceptBlockDataV2,
    BillRequestToPayBlockDataV2, BillSellBlockDataV2,
};
use crate::protocol::blockchain::BlockPayloadCodec;
use crate::protocol::blockchain::BlockchainType;
use crate::protocol::blockchain::block_data::{
    BlockDataEncoding, EncryptedBlockData, decode_block_data, decrypt_supported_block_data,
    encode_block_data, try_validate_block_plaintext_hash,
};
use crate::protocol::blockchain::payload::{
    decode_payload, encode_payload_for_write, register_payload_codecs,
};
use crate::protocol::{BitcoinAddress, File, PostalAddress, ProtocolValidationError, Validate};
use bcr_common::core::{BillId, NodeId};
use bitcoin::base58;
use bitcoin::secp256k1::PublicKey;
use borsh::to_vec;
use borsh_derive::{BorshDeserialize, BorshSerialize};
use log::{error, warn};
use serde::{Deserialize, Serialize};
use std::collections::HashSet;

#[derive(BorshSerialize, BorshDeserialize, Serialize, Deserialize, Debug, Clone, PartialEq)]
pub struct BillBlock {
    pub bill_id: BillId,
    pub id: BlockId,
    pub plaintext_hash: Sha256Hash,
    pub hash: Sha256Hash,
    pub previous_hash: Sha256Hash,
    pub timestamp: Timestamp,
    pub data: Vec<u8>, // encrypted block data
    #[borsh(
        serialize_with = "crate::protocol::serialization::serialize_pubkey",
        deserialize_with = "crate::protocol::serialization::deserialize_pubkey"
    )]
    pub public_key: PublicKey,
    pub signature: SchnorrSignature,
    pub op_code: BillOpCode,
}

#[derive(BorshSerialize)]
pub struct BillBlockDataToHash {
    pub bill_id: BillId,
    id: BlockId,
    plaintext_hash: Sha256Hash,
    previous_hash: Sha256Hash,
    data: Vec<u8>, // encrypted block data
    timestamp: Timestamp,
    #[borsh(
        serialize_with = "crate::protocol::serialization::serialize_pubkey",
        deserialize_with = "crate::protocol::serialization::deserialize_pubkey"
    )]
    public_key: PublicKey,
    op_code: BillOpCode,
}

/// Data for reject to accept/pay/recourse
#[derive(BorshSerialize, BorshDeserialize, Serialize, Debug, Clone, PartialEq)]
pub struct BillRejectBlockData {
    pub rejecter: BillIdentParticipantBlockData, // reject to accept/pay/recourse has to be identified
    pub signatory: Option<BillSignatoryBlockData>,
    pub signing_timestamp: Timestamp,
    pub signing_address: PostalAddress,
    pub signer_identity_proof: BillSignerIdentityProofBlockdata,
}

/// Data for reject to buy
#[derive(BorshSerialize, BorshDeserialize, Serialize, Debug, Clone, PartialEq)]
pub struct BillRejectToBuyBlockData {
    pub rejecter: BillParticipantBlockData, // reject to buy can be done by anon
    pub signatory: Option<BillSignatoryBlockData>,
    pub signing_timestamp: Timestamp,
    pub signing_address: Option<PostalAddress>,
    pub signer_identity_proof: Option<BillSignerIdentityProofBlockdata>,
}

#[derive(BorshSerialize, BorshDeserialize, Serialize, Debug, Clone, PartialEq)]
pub struct BillIssueBlockData {
    pub id: BillId,
    pub country_of_issuing: Country,
    pub city_of_issuing: City,
    pub drawee: BillIdentParticipantBlockData, // drawee always has to be identified
    pub drawer: BillIdentParticipantBlockData, // drawer always has to be identified
    pub payee: BillParticipantBlockData,       // payer can be anon
    pub sum: SumV1,
    pub maturity_date: Date,
    pub issue_date: Date,
    pub country_of_payment: Country,
    pub city_of_payment: City,
    pub files: Vec<File>,
    pub signatory: Option<BillSignatoryBlockData>,
    pub signing_timestamp: Timestamp,
    pub signing_address: PostalAddress,
    pub signer_identity_proof: BillSignerIdentityProofBlockdata,
}

impl Validate for BillIssueBlockData {
    fn validate(&self) -> std::result::Result<(), ProtocolValidationError> {
        if self.drawee.node_id == self.payee.node_id() {
            return Err(ProtocolValidationError::DraweeCantBePayee);
        }

        Ok(())
    }
}

#[cfg(any(test, feature = "legacy-test-utils"))]
impl BillIssueBlockData {
    pub fn try_from_bill(
        value: BitcreditBill,
        signatory: Option<BillSignatoryBlockData>,
        timestamp: Timestamp,
        identity_proof: (SignedIdentityProof, EmailIdentityProofData),
    ) -> std::result::Result<Self, ProtocolValidationError> {
        let sum = legacy_sat_sum_for_write(&value.amount)?;
        let signing_address = value.drawer.postal_address.clone();

        Ok(Self {
            id: value.id,
            country_of_issuing: value.country_of_issuing,
            city_of_issuing: value.city_of_issuing,
            drawee: value.drawee.into(),
            drawer: value.drawer.into(),
            payee: value.payee.into(),
            sum,
            maturity_date: value.maturity_date,
            issue_date: value.issue_date,
            country_of_payment: value.country_of_payment,
            city_of_payment: value.city_of_payment,
            files: value.files,
            signatory,
            signing_timestamp: timestamp,
            signing_address,
            signer_identity_proof: identity_proof.into(),
        })
    }
}

#[derive(BorshSerialize, BorshDeserialize, Serialize, Debug, Clone, PartialEq)]
pub struct BillAcceptBlockData {
    pub accepter: BillIdentParticipantBlockData, // accepter is drawer and has to be identified
    pub signatory: Option<BillSignatoryBlockData>,
    pub signing_timestamp: Timestamp,
    pub signing_address: PostalAddress, // address of the accepter
    pub signer_identity_proof: BillSignerIdentityProofBlockdata,
}

#[derive(BorshSerialize, BorshDeserialize, Serialize, Debug, Clone, PartialEq)]
pub struct BillRequestToPayBlockData {
    pub requester: BillParticipantBlockData, // requester is holder and can be anon
    pub payment_data: BillPaymentBlockData,
    pub signatory: Option<BillSignatoryBlockData>,
    pub signing_timestamp: Timestamp,
    pub signing_address: Option<PostalAddress>, // address of the requester
    pub signer_identity_proof: Option<BillSignerIdentityProofBlockdata>,
}

impl Validate for BillRequestToPayBlockData {
    fn validate(&self) -> std::result::Result<(), ProtocolValidationError> {
        // The deadline has to be at or after the end of the day of signing time plus 48h
        // This means it's implicitly also at least 48h after end of day of maturity date
        // Since request to pay can't happen before start of day of maturity date
        let signing_ts_plus_minimum_deadline = self.signing_timestamp + PAYMENT_DEADLINE_SECONDS;
        if !signing_ts_plus_minimum_deadline
            .deadline_is_at_or_after_end_of_day_of(&self.payment_data.payment_deadline)
        {
            return Err(ProtocolValidationError::DeadlineBeforeMinimum);
        }

        Ok(())
    }
}

#[derive(BorshSerialize, BorshDeserialize, Serialize, Debug, Clone, PartialEq)]
pub struct BillRequestToAcceptBlockData {
    pub requester: BillParticipantBlockData, // requester is holder and can be anon
    pub signatory: Option<BillSignatoryBlockData>,
    pub signing_timestamp: Timestamp,
    pub signing_address: Option<PostalAddress>, // address of the requester
    pub signer_identity_proof: Option<BillSignerIdentityProofBlockdata>,
    pub acceptance_deadline_timestamp: Timestamp,
}

impl Validate for BillRequestToAcceptBlockData {
    fn validate(&self) -> std::result::Result<(), ProtocolValidationError> {
        // The deadline has to be at or after the end of the day of signing time plus 48h
        let signing_ts_plus_minimum_deadline = self.signing_timestamp + ACCEPT_DEADLINE_SECONDS;
        if !signing_ts_plus_minimum_deadline
            .deadline_is_at_or_after_end_of_day_of(&self.acceptance_deadline_timestamp)
        {
            return Err(ProtocolValidationError::DeadlineBeforeMinimum);
        }

        Ok(())
    }
}

#[derive(BorshSerialize, BorshDeserialize, Serialize, Debug, Clone, PartialEq)]
pub struct BillMintBlockData {
    pub endorser: BillParticipantBlockData, // bill can be minted by anon
    pub endorsee: BillParticipantBlockData, // mints can be anon
    pub sum: SumV1,
    pub signatory: Option<BillSignatoryBlockData>,
    pub signing_timestamp: Timestamp,
    pub signing_address: Option<PostalAddress>, // address of the endorser
    pub signer_identity_proof: Option<BillSignerIdentityProofBlockdata>,
}

impl Validate for BillMintBlockData {
    fn validate(&self) -> std::result::Result<(), ProtocolValidationError> {
        if self.endorsee.node_id() == self.endorser.node_id() {
            return Err(ProtocolValidationError::EndorserCantBeEndorsee);
        }

        Ok(())
    }
}

#[derive(BorshSerialize, BorshDeserialize, Serialize, Debug, Clone, PartialEq)]
pub struct BillOfferToSellBlockData {
    pub seller: BillParticipantBlockData, // seller is holder and can be anon
    pub buyer: BillParticipantBlockData,  // buyer can be anon
    pub payment_data: BillPaymentBlockData,
    pub signatory: Option<BillSignatoryBlockData>,
    pub signing_timestamp: Timestamp,
    pub signing_address: Option<PostalAddress>, // address of the seller
    pub signer_identity_proof: Option<BillSignerIdentityProofBlockdata>,
}

impl Validate for BillOfferToSellBlockData {
    fn validate(&self) -> std::result::Result<(), ProtocolValidationError> {
        if self.buyer.node_id() == self.seller.node_id() {
            return Err(ProtocolValidationError::BuyerCantBeSeller);
        }

        // The deadline has to be at or after the end of the day of signing time
        if !self
            .signing_timestamp
            .deadline_is_at_or_after_end_of_day_of(&self.payment_data.payment_deadline)
        {
            return Err(ProtocolValidationError::DeadlineBeforeMinimum);
        }

        Ok(())
    }
}

#[derive(BorshSerialize, BorshDeserialize, Serialize, Debug, Clone, PartialEq)]
pub struct BillSellBlockData {
    pub seller: BillParticipantBlockData, // seller is holder and can be anon
    pub buyer: BillParticipantBlockData,  // buyer can be anon
    pub signatory: Option<BillSignatoryBlockData>,
    pub signing_timestamp: Timestamp,
    pub signing_address: Option<PostalAddress>, // address of the seller
    pub signer_identity_proof: Option<BillSignerIdentityProofBlockdata>,
}

impl Validate for BillSellBlockData {
    fn validate(&self) -> std::result::Result<(), ProtocolValidationError> {
        if self.buyer.node_id() == self.seller.node_id() {
            return Err(ProtocolValidationError::BuyerCantBeSeller);
        }

        Ok(())
    }
}

#[derive(BorshSerialize, BorshDeserialize, Serialize, Debug, Clone, PartialEq)]
pub struct BillEndorseBlockData {
    pub endorser: BillParticipantBlockData, // endorser is holder and can be anon
    pub endorsee: BillParticipantBlockData, // endorsee can be anon
    pub signatory: Option<BillSignatoryBlockData>,
    pub signing_timestamp: Timestamp,
    pub signing_address: Option<PostalAddress>, // address of the endorser
    pub signer_identity_proof: Option<BillSignerIdentityProofBlockdata>,
}

impl Validate for BillEndorseBlockData {
    fn validate(&self) -> std::result::Result<(), ProtocolValidationError> {
        if self.endorsee.node_id() == self.endorser.node_id() {
            return Err(ProtocolValidationError::EndorserCantBeEndorsee);
        }

        Ok(())
    }
}

#[derive(BorshSerialize, BorshDeserialize, Serialize, Debug, Clone, PartialEq)]
pub struct BillRequestRecourseBlockData {
    pub recourser: BillParticipantBlockData, // anon can do recourse
    pub recoursee: BillIdentParticipantBlockData, // anon can't be recoursed against
    pub payment_data: BillPaymentBlockData,
    pub recourse_reason: BillRecourseReasonBlockData,
    pub signatory: Option<BillSignatoryBlockData>,
    pub signing_timestamp: Timestamp,
    pub signing_address: Option<PostalAddress>, // address of the recourser
    pub signer_identity_proof: Option<BillSignerIdentityProofBlockdata>,
}

#[derive(BorshSerialize, BorshDeserialize, Serialize, Debug, Clone, PartialEq, Eq)]
pub enum BillRecourseReasonBlockData {
    Accept,
    Pay,
}

impl Validate for BillRequestRecourseBlockData {
    fn validate(&self) -> std::result::Result<(), ProtocolValidationError> {
        if self.recoursee.node_id == self.recourser.node_id() {
            return Err(ProtocolValidationError::RecourserCantBeRecoursee);
        }

        // The deadline has to be at or after the end of the day of signing time plus 48h
        let signing_ts_plus_minimum_deadline = self.signing_timestamp + RECOURSE_DEADLINE_SECONDS;
        if !signing_ts_plus_minimum_deadline
            .deadline_is_at_or_after_end_of_day_of(&self.payment_data.payment_deadline)
        {
            return Err(ProtocolValidationError::DeadlineBeforeMinimum);
        }

        Ok(())
    }
}

#[derive(BorshSerialize, BorshDeserialize, Serialize, Debug, Clone, PartialEq)]
pub struct BillRecourseBlockData {
    pub recourser: BillParticipantBlockData, // anon can do recourse
    pub recoursee: BillIdentParticipantBlockData, // anon can't be recoursed against
    pub signatory: Option<BillSignatoryBlockData>,
    pub signing_timestamp: Timestamp,
    pub signing_address: Option<PostalAddress>, // address of the endorser
    pub signer_identity_proof: Option<BillSignerIdentityProofBlockdata>,
}

impl Validate for BillRecourseBlockData {
    fn validate(&self) -> std::result::Result<(), ProtocolValidationError> {
        if self.recoursee.node_id == self.recourser.node_id() {
            return Err(ProtocolValidationError::RecourserCantBeRecoursee);
        }

        Ok(())
    }
}

register_payload_codecs! {
    BillOpCode;

    upcast BillIssueBlockData => BillIssueBlockDataV2 =>
        BillOpCode::Issue,

    upcast BillAcceptBlockData => BillAcceptBlockDataV2 =>
        BillOpCode::Accept,

    upcast BillEndorseBlockData => BillEndorseBlockDataV2 =>
        BillOpCode::Endorse,

    upcast BillRequestToAcceptBlockData => BillRequestToAcceptBlockDataV2 =>
        BillOpCode::RequestToAccept,

    upcast BillRequestToPayBlockData => BillRequestToPayBlockDataV2 =>
        BillOpCode::RequestToPay,

    upcast BillOfferToSellBlockData => BillOfferToSellBlockDataV2 =>
        BillOpCode::OfferToSell,

    upcast BillSellBlockData => BillSellBlockDataV2 =>
        BillOpCode::Sell,

    upcast BillMintBlockData => BillMintBlockDataV2 =>
        BillOpCode::Mint,

    upcast BillRejectBlockData => BillRejectBlockDataV2 =>
        BillOpCode::RejectToAccept
        | BillOpCode::RejectToPay
        | BillOpCode::RejectToPayRecourse,

    upcast BillRejectToBuyBlockData => BillRejectToBuyBlockDataV2 =>
        BillOpCode::RejectToBuy,

    upcast BillRequestRecourseBlockData => BillRequestRecourseBlockDataV2 =>
        BillOpCode::RequestRecourse,

    upcast BillRecourseBlockData => BillRecourseBlockDataV2 =>
        BillOpCode::Recourse,
}

#[derive(BorshSerialize, BorshDeserialize, Serialize, Debug, Clone, PartialEq)]
pub struct BillPaymentBlockData {
    pub sum: SumV1,
    #[borsh(
        serialize_with = "crate::protocol::serialization::serialize_bitcoin_address",
        deserialize_with = "crate::protocol::serialization::deserialize_bitcoin_address"
    )]
    pub payment_address: BitcoinAddress,
    pub payment_deadline: Timestamp,
}

/// Participant in a bill transaction - either anonymous, or identified
#[derive(BorshSerialize, BorshDeserialize, Serialize, Debug, Clone, PartialEq, Eq)]
pub enum BillParticipantBlockData {
    Anon(BillAnonParticipantBlockData),
    Ident(BillIdentParticipantBlockData),
}

impl BillParticipantBlockData {
    pub fn node_id(&self) -> NodeId {
        match self {
            BillParticipantBlockData::Anon(data) => data.node_id.clone(),
            BillParticipantBlockData::Ident(data) => data.node_id.clone(),
        }
    }

    pub fn is_anon(&self) -> bool {
        matches!(self, BillParticipantBlockData::Anon(_))
    }

    pub fn is_ident(&self) -> bool {
        matches!(self, BillParticipantBlockData::Ident(_))
    }
}

/// Anon bill participany data
#[derive(BorshSerialize, BorshDeserialize, Serialize, Debug, Clone, PartialEq, Eq)]
pub struct BillAnonParticipantBlockData {
    pub node_id: NodeId,
}

/// Legal data for parties of a bill within the liability chain
#[derive(BorshSerialize, BorshDeserialize, Serialize, Debug, Clone, PartialEq, Eq)]
pub struct BillIdentParticipantBlockData {
    pub t: ContactType,
    pub node_id: NodeId,
    pub name: Name,
    pub postal_address: PostalAddress,
}

impl BillIdentParticipantBlockData {
    pub fn node_id(&self) -> NodeId {
        self.node_id.clone()
    }
}

#[repr(u8)]
#[derive(
    Debug,
    Clone,
    serde_repr::Serialize_repr,
    serde_repr::Deserialize_repr,
    PartialEq,
    Eq,
    BorshSerialize,
    BorshDeserialize,
    Default,
)]
#[borsh(use_discriminant = true)]
pub enum ContactType {
    #[default]
    Person = 0,
    Company = 1,
    Anon = 2,
}

impl TryFrom<u64> for ContactType {
    type Error = ProtocolValidationError;

    fn try_from(value: u64) -> std::result::Result<Self, Self::Error> {
        match value {
            0 => Ok(ContactType::Person),
            1 => Ok(ContactType::Company),
            2 => Ok(ContactType::Anon),
            _ => Err(ProtocolValidationError::InvalidContactType),
        }
    }
}

/// The name and node_id of a company signatory
#[derive(BorshSerialize, BorshDeserialize, Serialize, Debug, Clone, PartialEq)]
pub struct BillSignatoryBlockData {
    pub node_id: NodeId,
    pub name: Option<Name>, // only set if the signer the signatory is signing for is not an anon holder
}

/// The identity proof data, signature and witness for the signer of the block
#[derive(BorshSerialize, BorshDeserialize, Serialize, Debug, Clone, PartialEq)]
pub struct BillSignerIdentityProofBlockdata {
    pub node_id: NodeId,
    pub company_node_id: Option<NodeId>,
    pub email: Email,
    pub created_at: Timestamp,
    pub signature: SchnorrSignature,
    pub witness: NodeId,
}

impl From<(SignedIdentityProof, EmailIdentityProofData)> for BillSignerIdentityProofBlockdata {
    fn from((proof, data): (SignedIdentityProof, EmailIdentityProofData)) -> Self {
        Self {
            node_id: data.node_id,
            company_node_id: data.company_node_id,
            email: data.email,
            created_at: data.created_at,
            signature: proof.signature,
            witness: proof.witness,
        }
    }
}

impl From<BillSignerIdentityProofBlockdata> for (SignedIdentityProof, EmailIdentityProofData) {
    fn from(
        value: BillSignerIdentityProofBlockdata,
    ) -> (SignedIdentityProof, EmailIdentityProofData) {
        (
            SignedIdentityProof {
                signature: value.signature,
                witness: value.witness,
            },
            EmailIdentityProofData {
                node_id: value.node_id,
                company_node_id: value.company_node_id,
                email: value.email,
                created_at: value.created_at,
            },
        )
    }
}

/// The data of the new holder in a holder-changing block, with the signatory data from the block
#[derive(Clone, Debug)]
pub struct HolderFromBlock {
    pub holder: BillParticipantBlockData, // holder can be anon
    pub signer: BillParticipantBlockData, // signer can be anon
    pub signatory: Option<BillSignatoryBlockData>,
}

impl Block for BillBlock {
    type OpCode = BillOpCode;
    type BlockDataToHash = BillBlockDataToHash;

    fn id(&self) -> BlockId {
        self.id
    }

    fn timestamp(&self) -> Timestamp {
        self.timestamp
    }

    fn op_code(&self) -> &Self::OpCode {
        &self.op_code
    }

    fn plaintext_hash(&self) -> &Sha256Hash {
        &self.plaintext_hash
    }

    fn hash(&self) -> &Sha256Hash {
        &self.hash
    }

    fn previous_hash(&self) -> &Sha256Hash {
        &self.previous_hash
    }

    fn data(&self) -> &[u8] {
        &self.data
    }

    fn signature(&self) -> &SchnorrSignature {
        &self.signature
    }

    fn public_key(&self) -> &PublicKey {
        &self.public_key
    }

    fn validate(&self) -> bool {
        true
    }

    fn try_validate_plaintext_hash(
        &self,
        private_key: &bitcoin::secp256k1::SecretKey,
    ) -> Result<bool> {
        try_validate_block_plaintext_hash(BlockchainType::Bill, self, private_key)
    }

    fn get_block_data_to_hash(&self) -> Self::BlockDataToHash {
        BillBlockDataToHash {
            bill_id: self.bill_id.clone(),
            id: self.id(),
            plaintext_hash: self.plaintext_hash().to_owned(),
            previous_hash: self.previous_hash().to_owned(),
            data: self.data().to_owned(),
            timestamp: self.timestamp(),
            public_key: self.public_key().to_owned(),
            op_code: self.op_code().to_owned(),
        }
    }
}

// constructors for all block types except issue so we don't have to implement them for each version
macro_rules! bill_continuation_writers {
    (
        $name:ident,
        $legacy_name:ident,
        $current:ty,
        $legacy:ty,
        $op:path
        $(, $recipient:ident)?
    ) => {
        pub fn $name(
            bill_id: BillId,
            previous_block: &Self,
            data: &$current,
            identity_keys: &BcrKeys,
            company_keys: Option<&BcrKeys>,
            bill_keys: &BcrKeys,
            timestamp: Timestamp,
        ) -> Result<Self> {
            let encoded =
                encode_payload_for_write(&$op, data)?;

            Self::encrypt_data_create_block_and_validate(
                bill_id,
                previous_block,
                encoded,
                identity_keys,
                company_keys,
                bill_keys,
                bill_continuation_writers!(
                    @recipient data $(, $recipient)?
                ),
                timestamp,
                $op,
            )
        }

        #[cfg(any(test, feature = "legacy-test-utils"))]
        pub fn $legacy_name(
            bill_id: BillId,
            previous_block: &Self,
            data: &$legacy,
            identity_keys: &BcrKeys,
            company_keys: Option<&BcrKeys>,
            bill_keys: &BcrKeys,
            timestamp: Timestamp,
        ) -> Result<Self> {
            let encoded =
                encode_legacy_bill_fixture(&$op, data)?;

            Self::encrypt_data_create_block_and_validate(
                bill_id,
                previous_block,
                encoded,
                identity_keys,
                company_keys,
                bill_keys,
                bill_continuation_writers!(
                    @recipient data $(, $recipient)?
                ),
                timestamp,
                $op,
            )
        }
    };

    (@recipient $data:ident) => {
        None
    };

    (@recipient $data:ident, $recipient:ident) => {
        Some($data.$recipient.node_id().pub_key())
    };
}

impl BillBlock {
    /// Create a new block and sign it with an aggregated key, combining the identity key of the
    /// signer, and the company key if it exists and the bill key
    pub fn new(
        bill_id: BillId,
        id: BlockId,
        previous_hash: Sha256Hash,
        data: Vec<u8>,
        op_code: BillOpCode,
        identity_keys: &BcrKeys,
        company_keys: Option<&BcrKeys>,
        bill_keys: &BcrKeys,
        timestamp: Timestamp,
        plaintext_hash: Sha256Hash,
    ) -> Result<Self> {
        // The order here is important: identity -> company -> bill
        let mut keys: Vec<bitcoin::secp256k1::SecretKey> = vec![];
        keys.push(identity_keys.get_private_key());
        if let Some(company_key) = company_keys {
            keys.push(company_key.get_private_key());
        }
        keys.push(bill_keys.get_private_key());

        let aggregated_public_key = SchnorrSignature::get_aggregated_public_key(&keys)?;
        let hash = Self::calculate_hash(BillBlockDataToHash {
            bill_id: bill_id.clone(),
            id,
            plaintext_hash: plaintext_hash.clone(),
            previous_hash: previous_hash.clone(),
            data: data.clone(),
            timestamp,
            public_key: aggregated_public_key.to_owned(),
            op_code: op_code.clone(),
        })?;
        let signature = SchnorrSignature::sign_aggregated(&hash, &keys)?;

        Ok(Self {
            bill_id,
            id,
            plaintext_hash,
            hash,
            timestamp,
            previous_hash,
            signature,
            public_key: aggregated_public_key,
            data,
            op_code,
        })
    }

    pub fn create_block_for_issue(
        bill_id: BillId,
        genesis_hash: Sha256Hash,
        bill: &BillIssueBlockDataV2,
        drawer_keys: &BcrKeys,
        drawer_company_keys: Option<&BcrKeys>,
        bill_keys: &BcrKeys,
        timestamp: Timestamp,
    ) -> Result<Self> {
        let encoded = encode_payload_for_write(&BillOpCode::Issue, bill)?;
        Self::create_issue_from_encoded_payload(
            bill_id,
            genesis_hash,
            encoded,
            drawer_keys,
            drawer_company_keys,
            bill_keys,
            timestamp,
        )
    }

    fn create_issue_from_encoded_payload(
        bill_id: BillId,
        genesis_hash: Sha256Hash,
        encoded: (BlockDataEncoding, Vec<u8>),
        drawer_keys: &BcrKeys,
        drawer_company_keys: Option<&BcrKeys>,
        bill_keys: &BcrKeys,
        timestamp: Timestamp,
    ) -> Result<Self> {
        let (encoding, issue_data_bytes) = encoded;
        let plaintext_hash = Sha256Hash::from_bytes(&issue_data_bytes);

        let key_bytes = to_vec(&bill_keys.get_private_key_string())?;
        // If drawer is a company, use drawer_company_keys for encryption
        let encrypted_key = match drawer_company_keys {
            None => base58::encode(&crypto::encrypt_ecies(&key_bytes, &drawer_keys.pub_key())?),
            Some(company_keys) => {
                base58::encode(&crypto::encrypt_ecies(&key_bytes, &company_keys.pub_key())?)
            }
        };

        let encrypted_data = crypto::encrypt_ecies(&issue_data_bytes, &bill_keys.pub_key())?;
        let serialized_data = encode_block_data(
            BlockchainType::Bill,
            encoding,
            EncryptedBlockData {
                ciphertext: encrypted_data,
                encrypted_chain_key: Some(encrypted_key),
            },
        )?;

        Self::new(
            bill_id,
            BlockId::first(),
            genesis_hash,
            serialized_data,
            BillOpCode::Issue,
            drawer_keys,
            drawer_company_keys,
            bill_keys,
            timestamp,
            plaintext_hash,
        )
    }

    #[cfg(any(test, feature = "legacy-test-utils"))]
    pub fn create_legacy_block_for_issue(
        bill_id: BillId,
        genesis_hash: Sha256Hash,
        bill: &BillIssueBlockData,
        drawer_keys: &BcrKeys,
        drawer_company_keys: Option<&BcrKeys>,
        bill_keys: &BcrKeys,
        timestamp: Timestamp,
    ) -> Result<Self> {
        let encoded = encode_legacy_bill_fixture(&BillOpCode::Issue, bill)?;
        Self::create_issue_from_encoded_payload(
            bill_id,
            genesis_hash,
            encoded,
            drawer_keys,
            drawer_company_keys,
            bill_keys,
            timestamp,
        )
    }

    bill_continuation_writers!(
        create_block_for_accept,
        create_legacy_block_for_accept,
        BillAcceptBlockDataV2,
        BillAcceptBlockData,
        BillOpCode::Accept
    );

    bill_continuation_writers!(
        create_block_for_request_to_accept,
        create_legacy_block_for_request_to_accept,
        BillRequestToAcceptBlockDataV2,
        BillRequestToAcceptBlockData,
        BillOpCode::RequestToAccept
    );

    bill_continuation_writers!(
        create_block_for_request_to_pay,
        create_legacy_block_for_request_to_pay,
        BillRequestToPayBlockDataV2,
        BillRequestToPayBlockData,
        BillOpCode::RequestToPay
    );

    bill_continuation_writers!(
        create_block_for_endorse,
        create_legacy_block_for_endorse,
        BillEndorseBlockDataV2,
        BillEndorseBlockData,
        BillOpCode::Endorse,
        endorsee
    );

    bill_continuation_writers!(
        create_block_for_mint,
        create_legacy_block_for_mint,
        BillMintBlockDataV2,
        BillMintBlockData,
        BillOpCode::Mint,
        endorsee
    );

    bill_continuation_writers!(
        create_block_for_offer_to_sell,
        create_legacy_block_for_offer_to_sell,
        BillOfferToSellBlockDataV2,
        BillOfferToSellBlockData,
        BillOpCode::OfferToSell
    );

    bill_continuation_writers!(
        create_block_for_sell,
        create_legacy_block_for_sell,
        BillSellBlockDataV2,
        BillSellBlockData,
        BillOpCode::Sell,
        buyer
    );

    bill_continuation_writers!(
        create_block_for_request_recourse,
        create_legacy_block_for_request_recourse,
        BillRequestRecourseBlockDataV2,
        BillRequestRecourseBlockData,
        BillOpCode::RequestRecourse
    );

    bill_continuation_writers!(
        create_block_for_recourse,
        create_legacy_block_for_recourse,
        BillRecourseBlockDataV2,
        BillRecourseBlockData,
        BillOpCode::Recourse
    );

    bill_continuation_writers!(
        create_block_for_reject_to_accept,
        create_legacy_block_for_reject_to_accept,
        BillRejectBlockDataV2,
        BillRejectBlockData,
        BillOpCode::RejectToAccept
    );

    bill_continuation_writers!(
        create_block_for_reject_to_pay,
        create_legacy_block_for_reject_to_pay,
        BillRejectBlockDataV2,
        BillRejectBlockData,
        BillOpCode::RejectToPay
    );

    bill_continuation_writers!(
        create_block_for_reject_to_buy,
        create_legacy_block_for_reject_to_buy,
        BillRejectToBuyBlockDataV2,
        BillRejectToBuyBlockData,
        BillOpCode::RejectToBuy
    );

    bill_continuation_writers!(
        create_block_for_reject_to_pay_recourse,
        create_legacy_block_for_reject_to_pay_recourse,
        BillRejectBlockDataV2,
        BillRejectBlockData,
        BillOpCode::RejectToPayRecourse
    );

    fn encrypt_data_create_block_and_validate(
        bill_id: BillId,
        previous_block: &Self,
        encoded: (BlockDataEncoding, Vec<u8>),
        identity_keys: &BcrKeys,
        company_keys: Option<&BcrKeys>,
        bill_keys: &BcrKeys,
        public_key_for_keys: Option<PublicKey>, // when encrypting keys for a new holder
        timestamp: Timestamp,
        op_code: BillOpCode,
    ) -> Result<Self> {
        let (encoding, bytes) = encoded;
        let plaintext_hash = Sha256Hash::from_bytes(&bytes);

        // encrypt data using the bill pub key
        let encrypted_data = crypto::encrypt_ecies(&bytes, &bill_keys.pub_key())?;

        let mut key = None;

        // in case there are keys to encrypt, encrypt them using the receiver's identity pub key
        if (op_code == BillOpCode::Endorse
            || op_code == BillOpCode::Sell
            || op_code == BillOpCode::Mint)
            && let Some(new_holder_public_key) = public_key_for_keys
        {
            let key_bytes = to_vec(&bill_keys.get_private_key_string())?;
            let encrypted_key =
                base58::encode(&crypto::encrypt_ecies(&key_bytes, &new_holder_public_key)?);
            key = Some(encrypted_key);
        }

        let serialized_data = encode_block_data(
            BlockchainType::Bill,
            encoding,
            EncryptedBlockData {
                ciphertext: encrypted_data,
                encrypted_chain_key: key,
            },
        )?;

        let new_block = Self::new(
            bill_id,
            BlockId::next_from_previous_block_id(&previous_block.id),
            previous_block.hash.clone(),
            serialized_data,
            op_code,
            identity_keys,
            company_keys,
            bill_keys,
            timestamp,
            plaintext_hash,
        )?;

        if !new_block.validate_with_previous(previous_block) {
            return Err(Error::BlockInvalid);
        }
        Ok(new_block)
    }

    /// Decrypt and decode the operation-specific payload
    pub fn get_decrypted_block<T: BlockPayloadCodec<OpCode = BillOpCode>>(
        &self,
        bill_keys: &BcrKeys,
    ) -> Result<T> {
        if !T::matches_op_code(self.op_code()) {
            return Err(Error::InvalidBlockOp);
        }
        let (version, bytes) = self.decrypt_payload_bytes(bill_keys)?;
        decode_payload::<T>(self.op_code(), version, &bytes)
    }

    /// Decrypt a supported payload, preserving its original serialized bytes
    fn decrypt_payload_bytes(&self, bill_keys: &BcrKeys) -> Result<(u16, Vec<u8>)> {
        decrypt_supported_block_data(
            BlockchainType::Bill,
            &self.data,
            &bill_keys.get_private_key(),
            |version| require_supported_payload_version(self.op_code(), version),
        )
    }

    /// Returns ORIGINAL plaintext bytes, not a reserialized current-application representation
    pub(super) fn get_decrypted_block_bytes(&self, bill_keys: &BcrKeys) -> Result<Vec<u8>> {
        let (_, bytes) = self.decrypt_payload_bytes(bill_keys)?;
        Ok(bytes)
    }

    /// Validates a continuation block's monetary contents against the original Issue amount
    pub fn validate_money_for_bill(&self, face_amount: &Amount, bill_keys: &BcrKeys) -> Result<()> {
        let version = self.payload_version()?;
        require_supported_payload_version(self.op_code(), version)?;
        validate_continuation_money(face_amount, self.op_code(), version, || {
            self.get_decrypted_block_bytes(bill_keys)
        })
    }

    /// Extracts a list of unique node IDs involved in a block operation.
    ///
    /// # Parameters
    /// - `bill_keys`: The bill's keys
    ///
    /// # Returns
    /// A `Vec<String>` containing the unique peer IDs involved in the block. Peer IDs are included
    /// only if they are non-empty.
    ///
    pub fn get_nodes_from_block(&self, bill_keys: &BcrKeys) -> Result<Vec<NodeId>> {
        let mut nodes = HashSet::new();
        match self.op_code {
            Issue => {
                let bill: BillIssueBlockDataV2 = self.get_decrypted_block(bill_keys)?;
                nodes.insert(bill.drawer.node_id);
                nodes.insert(bill.payee.node_id().to_owned());
                nodes.insert(bill.drawee.node_id);
            }
            Endorse => {
                let block_data_decrypted: BillEndorseBlockDataV2 =
                    self.get_decrypted_block(bill_keys)?;
                nodes.insert(block_data_decrypted.endorsee.node_id());
                nodes.insert(block_data_decrypted.endorser.node_id());
            }
            Mint => {
                let block_data_decrypted: BillMintBlockDataV2 =
                    self.get_decrypted_block(bill_keys)?;
                nodes.insert(block_data_decrypted.endorsee.node_id());
                nodes.insert(block_data_decrypted.endorser.node_id());
            }
            RequestToAccept => {
                let block_data_decrypted: BillRequestToAcceptBlockDataV2 =
                    self.get_decrypted_block(bill_keys)?;
                nodes.insert(block_data_decrypted.requester.node_id());
            }
            Accept => {
                let block_data_decrypted: BillAcceptBlockDataV2 =
                    self.get_decrypted_block(bill_keys)?;
                nodes.insert(block_data_decrypted.accepter.node_id);
            }
            RequestToPay => {
                let block_data_decrypted: BillRequestToPayBlockDataV2 =
                    self.get_decrypted_block(bill_keys)?;
                nodes.insert(block_data_decrypted.requester.node_id());
            }
            OfferToSell => {
                let block_data_decrypted: BillOfferToSellBlockDataV2 =
                    self.get_decrypted_block(bill_keys)?;
                nodes.insert(block_data_decrypted.buyer.node_id());
                nodes.insert(block_data_decrypted.seller.node_id());
            }
            Sell => {
                let block_data_decrypted: BillSellBlockDataV2 =
                    self.get_decrypted_block(bill_keys)?;
                nodes.insert(block_data_decrypted.buyer.node_id());
                nodes.insert(block_data_decrypted.seller.node_id());
            }
            RejectToAccept | RejectToPay | RejectToPayRecourse => {
                let block_data_decrypted: BillRejectBlockDataV2 =
                    self.get_decrypted_block(bill_keys)?;
                nodes.insert(block_data_decrypted.rejecter.node_id);
            }
            RejectToBuy => {
                let block_data_decrypted: BillRejectToBuyBlockDataV2 =
                    self.get_decrypted_block(bill_keys)?;
                nodes.insert(block_data_decrypted.rejecter.node_id());
            }
            RequestRecourse => {
                let block_data_decrypted: BillRequestRecourseBlockDataV2 =
                    self.get_decrypted_block(bill_keys)?;
                nodes.insert(block_data_decrypted.recourser.node_id());
                nodes.insert(block_data_decrypted.recoursee.node_id);
            }
            Recourse => {
                let block_data_decrypted: BillRecourseBlockDataV2 =
                    self.get_decrypted_block(bill_keys)?;
                nodes.insert(block_data_decrypted.recourser.node_id());
                nodes.insert(block_data_decrypted.recoursee.node_id);
            }
        }
        Ok(nodes.into_iter().collect())
    }

    /// If the block is a holder-changing block with a financial beneficiary(sell, recourse),
    /// return the node_id of the beneficiary
    pub fn get_beneficiary_from_block(&self, bill_keys: &BcrKeys) -> Result<Option<NodeId>> {
        match self.op_code {
            Sell => {
                let block: BillSellBlockDataV2 = self.get_decrypted_block(bill_keys)?;
                Ok(Some(block.seller.node_id()))
            }
            Recourse => {
                let block: BillRecourseBlockDataV2 = self.get_decrypted_block(bill_keys)?;
                Ok(Some(block.recourser.node_id()))
            }
            _ => Ok(None),
        }
    }

    /// If the block is a request with a financial beneficiary(req to pay, offer to sell, req to recourse),
    /// return the node_id of the beneficiary
    pub fn get_beneficiary_from_request_funds_block(
        &self,
        bill_keys: &BcrKeys,
    ) -> Result<Option<NodeId>> {
        match self.op_code {
            OfferToSell => {
                let block: BillOfferToSellBlockDataV2 = self.get_decrypted_block(bill_keys)?;
                Ok(Some(block.seller.node_id()))
            }
            RequestRecourse => {
                let block: BillRequestRecourseBlockDataV2 = self.get_decrypted_block(bill_keys)?;
                Ok(Some(block.recourser.node_id()))
            }
            RequestToPay => {
                let block: BillRequestToPayBlockDataV2 = self.get_decrypted_block(bill_keys)?;
                Ok(Some(block.requester.node_id()))
            }
            _ => Ok(None),
        }
    }

    pub fn get_history_from_block(&self, bill_keys: &BcrKeys) -> Result<BillHistoryBlock> {
        let payload_version = self.payload_version()?;
        Ok(match self.op_code {
            Issue => {
                let block_data_decrypted: BillIssueBlockDataV2 =
                    self.get_decrypted_block(bill_keys)?;
                BillHistoryBlock::new(
                    self,
                    None,
                    None,
                    None,
                    SignedBy::from((
                        BillParticipantBlockData::Ident(block_data_decrypted.drawer),
                        block_data_decrypted.signatory,
                    )),
                    Some(block_data_decrypted.signing_address),
                )
            }
            Endorse => {
                let block_data_decrypted: BillEndorseBlockDataV2 =
                    self.get_decrypted_block(bill_keys)?;
                BillHistoryBlock::new(
                    self,
                    Some(block_data_decrypted.endorsee.into()),
                    None,
                    None,
                    SignedBy::from((
                        block_data_decrypted.endorser,
                        block_data_decrypted.signatory,
                    )),
                    block_data_decrypted.signing_address,
                )
            }
            Mint => {
                let block_data_decrypted: BillMintBlockDataV2 =
                    self.get_decrypted_block(bill_keys)?;
                BillHistoryBlock::new(
                    self,
                    Some(block_data_decrypted.endorsee.into()),
                    None,
                    None,
                    SignedBy::from((
                        block_data_decrypted.endorser,
                        block_data_decrypted.signatory,
                    )),
                    block_data_decrypted.signing_address,
                )
            }
            RequestToAccept => {
                let block_data_decrypted: BillRequestToAcceptBlockDataV2 =
                    self.get_decrypted_block(bill_keys)?;
                BillHistoryBlock::new(
                    self,
                    None,
                    None,
                    Some(block_data_decrypted.acceptance_deadline_timestamp),
                    SignedBy::from((
                        block_data_decrypted.requester,
                        block_data_decrypted.signatory,
                    )),
                    block_data_decrypted.signing_address,
                )
            }
            Accept => {
                let block_data_decrypted: BillAcceptBlockDataV2 =
                    self.get_decrypted_block(bill_keys)?;
                BillHistoryBlock::new(
                    self,
                    None,
                    None,
                    None,
                    SignedBy::from((
                        BillParticipantBlockData::Ident(block_data_decrypted.accepter),
                        block_data_decrypted.signatory,
                    )),
                    Some(block_data_decrypted.signing_address),
                )
            }
            RequestToPay => {
                let block_data_decrypted: BillRequestToPayBlockDataV2 =
                    self.get_decrypted_block(bill_keys)?;
                BillHistoryBlock::new(
                    self,
                    None,
                    Some(BillHistoryBlockPaymentData::from_payment_data(
                        &block_data_decrypted.payment_data,
                        payload_version,
                    )?),
                    Some(block_data_decrypted.payment_data.payment_deadline),
                    SignedBy::from((
                        block_data_decrypted.requester,
                        block_data_decrypted.signatory,
                    )),
                    block_data_decrypted.signing_address,
                )
            }
            OfferToSell => {
                let block_data_decrypted: BillOfferToSellBlockDataV2 =
                    self.get_decrypted_block(bill_keys)?;
                BillHistoryBlock::new(
                    self,
                    Some(block_data_decrypted.buyer.into()),
                    Some(BillHistoryBlockPaymentData::from_payment_data(
                        &block_data_decrypted.payment_data,
                        payload_version,
                    )?),
                    Some(block_data_decrypted.payment_data.payment_deadline),
                    SignedBy::from((block_data_decrypted.seller, block_data_decrypted.signatory)),
                    block_data_decrypted.signing_address,
                )
            }
            Sell => {
                let block_data_decrypted: BillSellBlockDataV2 =
                    self.get_decrypted_block(bill_keys)?;
                BillHistoryBlock::new(
                    self,
                    Some(block_data_decrypted.buyer.into()),
                    None,
                    None,
                    SignedBy::from((block_data_decrypted.seller, block_data_decrypted.signatory)),
                    block_data_decrypted.signing_address,
                )
            }
            RejectToAccept => {
                let block_data_decrypted: BillRejectBlockDataV2 =
                    self.get_decrypted_block(bill_keys)?;
                BillHistoryBlock::new(
                    self,
                    None,
                    None,
                    None,
                    SignedBy::from((
                        BillParticipantBlockData::Ident(block_data_decrypted.rejecter),
                        block_data_decrypted.signatory,
                    )),
                    Some(block_data_decrypted.signing_address),
                )
            }
            RejectToPay => {
                let block_data_decrypted: BillRejectBlockDataV2 =
                    self.get_decrypted_block(bill_keys)?;
                BillHistoryBlock::new(
                    self,
                    None,
                    None,
                    None,
                    SignedBy::from((
                        BillParticipantBlockData::Ident(block_data_decrypted.rejecter),
                        block_data_decrypted.signatory,
                    )),
                    Some(block_data_decrypted.signing_address),
                )
            }
            RejectToPayRecourse => {
                let block_data_decrypted: BillRejectBlockDataV2 =
                    self.get_decrypted_block(bill_keys)?;
                BillHistoryBlock::new(
                    self,
                    None,
                    None,
                    None,
                    SignedBy::from((
                        BillParticipantBlockData::Ident(block_data_decrypted.rejecter),
                        block_data_decrypted.signatory,
                    )),
                    Some(block_data_decrypted.signing_address),
                )
            }
            RejectToBuy => {
                let block_data_decrypted: BillRejectToBuyBlockDataV2 =
                    self.get_decrypted_block(bill_keys)?;
                BillHistoryBlock::new(
                    self,
                    None,
                    None,
                    None,
                    SignedBy::from((
                        block_data_decrypted.rejecter,
                        block_data_decrypted.signatory,
                    )),
                    block_data_decrypted.signing_address,
                )
            }
            RequestRecourse => {
                let block_data_decrypted: BillRequestRecourseBlockDataV2 =
                    self.get_decrypted_block(bill_keys)?;
                BillHistoryBlock::new(
                    self,
                    Some(BillParticipantBlockData::Ident(block_data_decrypted.recoursee).into()),
                    Some(BillHistoryBlockPaymentData::from_payment_data(
                        &block_data_decrypted.payment_data,
                        payload_version,
                    )?),
                    Some(block_data_decrypted.payment_data.payment_deadline),
                    SignedBy::from((
                        block_data_decrypted.recourser,
                        block_data_decrypted.signatory,
                    )),
                    block_data_decrypted.signing_address,
                )
            }
            Recourse => {
                let block_data_decrypted: BillRecourseBlockDataV2 =
                    self.get_decrypted_block(bill_keys)?;
                BillHistoryBlock::new(
                    self,
                    Some(BillParticipantBlockData::Ident(block_data_decrypted.recoursee).into()),
                    None,
                    None,
                    SignedBy::from((
                        block_data_decrypted.recourser,
                        block_data_decrypted.signatory,
                    )),
                    block_data_decrypted.signing_address,
                )
            }
        })
    }

    /// If the block is holder-changing block (issue, endorse, sell, mint, recourse), returns
    /// the new holder and signer data from the block
    pub fn get_holder_from_block(&self, bill_keys: &BcrKeys) -> Result<Option<HolderFromBlock>> {
        match self.op_code {
            Issue => {
                let bill: BillIssueBlockDataV2 = self.get_decrypted_block(bill_keys)?;
                Ok(Some(HolderFromBlock {
                    holder: bill.payee,
                    signer: BillParticipantBlockData::Ident(bill.drawer),
                    signatory: bill.signatory,
                }))
            }
            Endorse => {
                let block: BillEndorseBlockDataV2 = self.get_decrypted_block(bill_keys)?;
                Ok(Some(HolderFromBlock {
                    holder: block.endorsee,
                    signer: block.endorser,
                    signatory: block.signatory,
                }))
            }
            Mint => {
                let block: BillMintBlockDataV2 = self.get_decrypted_block(bill_keys)?;
                Ok(Some(HolderFromBlock {
                    holder: block.endorsee,
                    signer: block.endorser,
                    signatory: block.signatory,
                }))
            }
            Sell => {
                let block: BillSellBlockDataV2 = self.get_decrypted_block(bill_keys)?;
                Ok(Some(HolderFromBlock {
                    holder: block.buyer,
                    signer: block.seller,
                    signatory: block.signatory,
                }))
            }
            Recourse => {
                let block: BillRecourseBlockDataV2 = self.get_decrypted_block(bill_keys)?;
                Ok(Some(HolderFromBlock {
                    holder: BillParticipantBlockData::Ident(block.recoursee),
                    signer: block.recourser,
                    signatory: block.signatory,
                }))
            }
            _ => Ok(None),
        }
    }

    /// Validates the block data and Verifies that the signer/signatory combo in the block is the one who signed the block and
    /// returns the signer_node_id and bill action for the block
    pub fn verify_and_get_signer(
        &self,
        bill_keys: &BcrKeys,
    ) -> Result<(NodeId, Option<BillAction>)> {
        let payload_version = self.payload_version()?;
        let (signer, signatory, bill_action, identity_proof) = match self.op_code {
            Issue => {
                let data: BillIssueBlockDataV2 = self.get_decrypted_block(bill_keys)?;
                if payload_version == 1 {
                    data.validate_legacy_rules()?;
                } else {
                    data.validate()?;
                }
                (
                    data.drawer.node_id,
                    data.signatory.map(|s| s.node_id),
                    None,
                    Some(data.signer_identity_proof),
                )
            }
            Endorse => {
                let data: BillEndorseBlockDataV2 = self.get_decrypted_block(bill_keys)?;
                data.validate()?;
                (
                    data.endorser.node_id(),
                    data.signatory.map(|s| s.node_id),
                    Some(BillAction::Endorse(data.endorsee.into())),
                    data.signer_identity_proof,
                )
            }
            Mint => {
                let data: BillMintBlockDataV2 = self.get_decrypted_block(bill_keys)?;
                if payload_version == 1 {
                    data.validate_legacy_rules()?;
                } else {
                    data.validate()?;
                }
                (
                    data.endorser.node_id(),
                    data.signatory.map(|s| s.node_id),
                    Some(BillAction::Mint(data.endorsee.into(), data.amount)),
                    data.signer_identity_proof,
                )
            }
            RequestToAccept => {
                let data: BillRequestToAcceptBlockDataV2 = self.get_decrypted_block(bill_keys)?;
                data.validate()?;
                (
                    data.requester.node_id(),
                    data.signatory.map(|s| s.node_id),
                    Some(BillAction::RequestAcceptance(
                        data.acceptance_deadline_timestamp,
                    )),
                    data.signer_identity_proof,
                )
            }
            Accept => {
                let data: BillAcceptBlockDataV2 = self.get_decrypted_block(bill_keys)?;
                // nothing to validate - all checked via type system
                (
                    data.accepter.node_id,
                    data.signatory.map(|s| s.node_id),
                    Some(BillAction::Accept),
                    Some(data.signer_identity_proof),
                )
            }
            RequestToPay => {
                let data: BillRequestToPayBlockDataV2 = self.get_decrypted_block(bill_keys)?;
                if payload_version == 1 {
                    data.validate_legacy_rules()?;
                } else {
                    data.validate()?;
                }
                (
                    data.requester.node_id(),
                    data.signatory.map(|s| s.node_id),
                    Some(BillAction::RequestToPay(
                        data.payment_data.amount.rate(),
                        data.payment_data.payment_deadline,
                        None,
                    )),
                    data.signer_identity_proof,
                )
            }
            OfferToSell => {
                let data: BillOfferToSellBlockDataV2 = self.get_decrypted_block(bill_keys)?;
                if payload_version == 1 {
                    data.validate_legacy_rules()?;
                } else {
                    data.validate()?;
                }
                (
                    data.seller.node_id(),
                    data.signatory.map(|s| s.node_id),
                    Some(BillAction::OfferToSell(
                        data.buyer.into(),
                        data.payment_data.amount,
                        data.payment_data.payment_deadline,
                    )),
                    data.signer_identity_proof,
                )
            }
            Sell => {
                let data: BillSellBlockDataV2 = self.get_decrypted_block(bill_keys)?;
                data.validate()?;
                (
                    data.seller.node_id(),
                    data.signatory.map(|s| s.node_id),
                    Some(BillAction::Sell(data.buyer.into())),
                    data.signer_identity_proof,
                )
            }
            RejectToAccept => {
                let data: BillRejectBlockDataV2 = self.get_decrypted_block(bill_keys)?;
                // nothing to validate - all checked via type system
                (
                    data.rejecter.node_id,
                    data.signatory.map(|s| s.node_id),
                    Some(BillAction::RejectAcceptance),
                    Some(data.signer_identity_proof),
                )
            }
            RejectToBuy => {
                let data: BillRejectToBuyBlockDataV2 = self.get_decrypted_block(bill_keys)?;
                // nothing to validate - all checked via type system
                (
                    data.rejecter.node_id(),
                    data.signatory.map(|s| s.node_id),
                    Some(BillAction::RejectBuying),
                    data.signer_identity_proof,
                )
            }
            RejectToPay => {
                let data: BillRejectBlockDataV2 = self.get_decrypted_block(bill_keys)?;
                // nothing to validate - all checked via type system
                (
                    data.rejecter.node_id,
                    data.signatory.map(|s| s.node_id),
                    Some(BillAction::RejectPayment),
                    Some(data.signer_identity_proof),
                )
            }
            RejectToPayRecourse => {
                let data: BillRejectBlockDataV2 = self.get_decrypted_block(bill_keys)?;
                // nothing to validate - all checked via type system
                (
                    data.rejecter.node_id,
                    data.signatory.map(|s| s.node_id),
                    Some(BillAction::RejectPaymentForRecourse),
                    Some(data.signer_identity_proof),
                )
            }
            RequestRecourse => {
                let data: BillRequestRecourseBlockDataV2 = self.get_decrypted_block(bill_keys)?;
                if payload_version == 1 {
                    data.validate_legacy_rules()?;
                } else {
                    data.validate()?;
                }
                let reason = match data.recourse_reason {
                    BillRecourseReasonBlockData::Pay => {
                        RecourseReason::Pay(data.payment_data.amount.amount())
                    }
                    BillRecourseReasonBlockData::Accept => RecourseReason::Accept,
                };
                (
                    data.recourser.node_id(),
                    data.signatory.map(|s| s.node_id),
                    Some(BillAction::RequestRecourse(
                        data.recoursee.into(),
                        reason,
                        data.payment_data.amount.rate(),
                        data.payment_data.payment_deadline,
                    )),
                    data.signer_identity_proof,
                )
            }
            Recourse => {
                let data: BillRecourseBlockDataV2 = self.get_decrypted_block(bill_keys)?;
                data.validate()?;
                (
                    data.recourser.node_id(),
                    data.signatory.map(|s| s.node_id),
                    Some(BillAction::Recourse(data.recoursee.into())),
                    data.signer_identity_proof,
                )
            }
        };

        if !self.verify_signer(&signer, &signatory, bill_keys)? {
            return Err(Error::BlockSignatureDoesNotMatchSigner);
        }

        // If the identity proof doesn't match with the signer, or isn't valid, we show a warning
        if let Some(ip) = identity_proof {
            let (proof, data): (SignedIdentityProof, EmailIdentityProofData) = ip.into();
            if let Some(sig) = signatory {
                if data.node_id != sig || data.company_node_id != Some(signer.clone()) {
                    warn!(
                        "Identity Proof Verification failed for bill {}, block {} and signer {}, signatory {} - signatory and signer don't match with identity proof",
                        self.bill_id,
                        self.id(),
                        signer,
                        sig
                    );
                }
            } else if data.node_id != signer || data.company_node_id.is_some() {
                warn!(
                    "Identity Proof Verification failed for bill {}, block {} and signer {} -  signer doesn't match with identity proof",
                    self.bill_id,
                    self.id(),
                    signer,
                );
            }

            if !proof.verify(&data).unwrap_or(false) {
                warn!(
                    "Identity Proof Verification failed for bill {}, block {} and signer {}",
                    self.bill_id,
                    self.id(),
                    signer
                );
            }
        }

        Ok((signer, bill_action))
    }

    fn verify_signer(
        &self,
        signer: &NodeId,
        signatory: &Option<NodeId>,
        bill_keys: &BcrKeys,
    ) -> Result<bool> {
        let mut keys: Vec<PublicKey> = vec![];
        // if there is a company signatory, add that key first, since it's the identity key
        if let Some(signatory) = signatory {
            keys.push(signatory.pub_key());
        }
        // then, add the signer key
        keys.push(signer.pub_key());
        // finally, add the bill key
        keys.push(bill_keys.pub_key());
        let aggregated_public_key = match SchnorrSignature::combine_pub_keys(&keys) {
            Ok(res) => res,
            Err(e) => {
                error!(
                    "Error while aggregating keys for block id {}: {e}",
                    self.id()
                );
                return Ok(false);
            }
        };
        match self.signature().verify(self.hash(), &aggregated_public_key) {
            Err(e) => {
                error!("Error while verifying block id {}: {e}", self.id());
                Ok(false)
            }
            Ok(res) => Ok(res),
        }
    }

    /// This does not establish that the version or the payload is semantically valid
    pub fn payload_version(&self) -> Result<u16> {
        let (version, _) = decode_block_data(BlockchainType::Bill, &self.data)?;
        Ok(version)
    }
}

/// Constructs the original pre-versioning payload representation for historical regression tests
#[cfg(any(test, feature = "legacy-test-utils"))]
fn encode_legacy_bill_fixture<T>(
    op_code: &BillOpCode,
    payload: &T,
) -> Result<(BlockDataEncoding, Vec<u8>)>
where
    T: BlockPayloadCodec<OpCode = BillOpCode>,
{
    if !T::matches_op_code(op_code) {
        return Err(Error::InvalidBlockOp);
    }
    if T::CURRENT_VERSION != 1 {
        return Err(Error::BlockInvalid);
    }
    Ok((BlockDataEncoding::Legacy, payload.encode_current()?))
}

#[cfg(test)]
pub mod tests {
    use super::*;
    use crate::protocol::blockchain::Blockchain;
    use crate::protocol::blockchain::bill::chain::BillBlockPlaintextWrapper;
    use crate::protocol::blockchain::bill::chain::bill_payload_to_original_json;
    use crate::protocol::blockchain::bill::validation::validate_continuation_money;
    use crate::protocol::blockchain::bill::{BillBlockchain, BillPaymentInstruction};
    use crate::protocol::blockchain::bill::{
        OfferToSellWaitingForPayment, RecourseWaitingForPayment, payload_v2::*,
    };
    use crate::protocol::blockchain::block_data::BlockDataEncoding;
    use crate::protocol::money::{Amount, CurrencyUnit, ExchangeRate, sat_identity_rate};
    use crate::protocol::{
        Address, Country, Zip,
        blockchain::bill::{participant::BillParticipant, tests::get_baseline_identity},
        constants::DAY_IN_SECS,
        tests::tests::{
            bill_id_test, bill_identified_participant_only_node_id, bill_participant_only_node_id,
            empty_bill_identified_participant, empty_bitcredit_bill, get_bill_keys, node_id_test,
            node_id_test_other, private_key_test, signed_identity_proof_test, test_ts,
            valid_address, valid_payment_address_testnet,
        },
    };
    use crate::protocol::{CurrencyV1, ExchangeRateV1};
    use bcr_common::ecash::DEFAULT_CURRENCY_UNIT;
    use bcr_common::rust_decimal::Decimal;

    fn chain_money_usd(amount: u64) -> Amount {
        Amount {
            amount,
            unit: CurrencyUnit::new("usd").unwrap(),
        }
    }

    fn chain_money_sat(amount: u64) -> Amount {
        Amount {
            amount,
            unit: DEFAULT_CURRENCY_UNIT,
        }
    }

    fn chain_money_usd_rate() -> ExchangeRate {
        ExchangeRate {
            rate: Decimal::from_str_exact("1005.005").unwrap(),
            base: CurrencyUnit::new("usd").unwrap(),
            quote: DEFAULT_CURRENCY_UNIT,
        }
    }

    fn chain_money_payment_data(
        previous: &BillPaymentBlockDataV2,
        amount: Amount,
        rate: ExchangeRate,
    ) -> BillPaymentBlockDataV2 {
        BillPaymentBlockDataV2::new(
            amount,
            rate,
            previous.payment_address.clone(),
            previous.payment_deadline,
        )
        .unwrap()
    }

    fn check_v2_chain_money<T>(face_amount: &Amount, op_code: BillOpCode, payload: &T) -> Result<()>
    where
        T: BlockPayloadCodec<OpCode = BillOpCode>,
    {
        validate_continuation_money(face_amount, &op_code, 2, || payload.encode_current())
    }

    fn payment_instruction_test_issue(bill_keys: &BcrKeys, signer_keys: &BcrKeys) -> BillBlock {
        let mut issue = valid_bill_issue_block_data();
        issue.sum = SumV1::new_sat(1500).unwrap();
        BillBlock::create_legacy_block_for_issue(
            issue.id.clone(),
            Sha256Hash::from_bytes(issue.id.to_string().as_bytes()),
            &issue,
            signer_keys,
            None,
            bill_keys,
            issue.signing_timestamp,
        )
        .unwrap()
    }

    fn payload_test_file() -> File {
        use bitcoin::hashes::Hash;
        File {
            name: Name::new("attachment.pdf").unwrap(),
            hash: Sha256Hash::from_bytes(b"plaintext"),
            nostr_hash: bitcoin::hashes::sha256::Hash::hash(b"encrypted file"),
        }
    }

    fn get_first_block() -> BillBlock {
        let mut bill = empty_bitcredit_bill();
        bill.id = bill_id_test();
        let mut drawer = empty_bill_identified_participant();
        let node_id = NodeId::new(BcrKeys::new().pub_key(), bitcoin::Network::Testnet);
        let mut payer = empty_bill_identified_participant();
        let payer_node_id = NodeId::new(BcrKeys::new().pub_key(), bitcoin::Network::Testnet);
        payer.node_id = payer_node_id.clone();
        drawer.node_id = node_id.clone();

        bill.drawer = drawer.clone();
        bill.payee = BillParticipant::Ident(drawer.clone());
        bill.drawee = payer;

        BillBlock::create_legacy_block_for_issue(
            bill_id_test(),
            Sha256Hash::new("prevhash"),
            &BillIssueBlockData::try_from_bill(bill, None, test_ts(), signed_identity_proof_test())
                .unwrap(),
            &get_baseline_identity().1,
            None,
            &BcrKeys::from_private_key(&get_bill_keys().get_private_key()),
            test_ts(),
        )
        .unwrap()
    }

    #[test]
    fn test_plaintext_hash() {
        let bill = empty_bitcredit_bill();
        let bill_keys = BcrKeys::new();
        let block = BillBlock::create_legacy_block_for_issue(
            bill_id_test(),
            Sha256Hash::new("genesis"),
            &BillIssueBlockData::try_from_bill(bill, None, test_ts(), signed_identity_proof_test())
                .unwrap(),
            &BcrKeys::new(),
            None,
            &bill_keys,
            test_ts(),
        )
        .unwrap();
        assert!(block.verify());
        assert!(block.validate_plaintext_hash(&bill_keys.get_private_key()));
    }

    #[test]
    fn signature_can_be_verified() {
        let block = BillBlock::new(
            bill_id_test(),
            BlockId::first(),
            Sha256Hash::new("prevhash"),
            Vec::new(),
            BillOpCode::Issue,
            &BcrKeys::new(),
            None,
            &BcrKeys::new(),
            test_ts(),
            Sha256Hash::new("some plaintext hash"),
        )
        .unwrap();
        assert!(block.verify());
    }

    #[test]
    fn get_nodes_from_block_issue() {
        let mut bill = empty_bitcredit_bill();
        let mut drawer = empty_bill_identified_participant();
        let node_id = NodeId::new(BcrKeys::new().pub_key(), bitcoin::Network::Testnet);
        let mut payer = empty_bill_identified_participant();
        let payer_node_id = NodeId::new(BcrKeys::new().pub_key(), bitcoin::Network::Testnet);
        payer.node_id = payer_node_id.clone();
        drawer.node_id = node_id.clone();
        bill.drawer = drawer.clone();
        bill.payee = BillParticipant::Ident(drawer.clone());
        bill.drawee = payer;

        let block = BillBlock::create_legacy_block_for_issue(
            bill_id_test(),
            Sha256Hash::new("prevhash"),
            &BillIssueBlockData::try_from_bill(bill, None, test_ts(), signed_identity_proof_test())
                .unwrap(),
            &BcrKeys::new(),
            None,
            &BcrKeys::from_private_key(&get_bill_keys().get_private_key()),
            test_ts(),
        )
        .unwrap();
        let res = block.get_nodes_from_block(&get_bill_keys());
        assert!(res.is_ok());
        assert_eq!(res.as_ref().unwrap().len(), 2);
        assert!(res.as_ref().unwrap().contains(&node_id));
        assert!(res.as_ref().unwrap().contains(&payer_node_id));
    }

    #[test]
    fn get_nodes_from_block_endorse() {
        let node_id = NodeId::new(BcrKeys::new().pub_key(), bitcoin::Network::Testnet);
        let endorsee = bill_participant_only_node_id(node_id.clone());
        let endorser = bill_participant_only_node_id(get_baseline_identity().0);
        let block = BillBlock::create_legacy_block_for_endorse(
            bill_id_test(),
            &get_first_block(),
            &BillEndorseBlockData {
                endorser: endorser.clone().into(),
                endorsee: endorsee.into(),
                signatory: None,
                signing_timestamp: test_ts(),
                signing_address: Some(valid_address()),
                signer_identity_proof: Some(signed_identity_proof_test().into()),
            },
            &get_baseline_identity().1,
            None,
            &BcrKeys::from_private_key(&private_key_test()),
            test_ts(),
        )
        .unwrap();
        let res = block.get_nodes_from_block(&get_bill_keys());
        assert!(res.is_ok());
        assert_eq!(res.as_ref().unwrap().len(), 2);
        assert!(res.as_ref().unwrap().contains(&node_id));
        assert!(res.as_ref().unwrap().contains(&endorser.node_id()));
    }

    #[test]
    fn get_nodes_from_block_mint() {
        let node_id = NodeId::new(BcrKeys::new().pub_key(), bitcoin::Network::Testnet);
        let mint = bill_participant_only_node_id(node_id.clone());
        let minter_node_id = NodeId::new(BcrKeys::new().pub_key(), bitcoin::Network::Testnet);
        let minter = bill_participant_only_node_id(minter_node_id.clone());
        let block = BillBlock::create_legacy_block_for_mint(
            bill_id_test(),
            &get_first_block(),
            &BillMintBlockData {
                endorser: minter.clone().into(),
                endorsee: mint.into(),
                sum: SumV1::new_sat(5000).expect("sat works"),
                signatory: None,
                signing_timestamp: test_ts(),
                signing_address: Some(valid_address()),
                signer_identity_proof: Some(signed_identity_proof_test().into()),
            },
            &get_baseline_identity().1,
            None,
            &BcrKeys::from_private_key(&private_key_test()),
            test_ts(),
        )
        .unwrap();
        let res = block.get_nodes_from_block(&get_bill_keys());
        assert!(res.is_ok());
        assert_eq!(res.as_ref().unwrap().len(), 2);
        assert!(res.as_ref().unwrap().contains(&node_id));
        assert!(res.as_ref().unwrap().contains(&minter_node_id));
    }

    #[test]
    fn get_nodes_from_block_req_to_accept() {
        let node_id = NodeId::new(BcrKeys::new().pub_key(), bitcoin::Network::Testnet);
        let requester = bill_participant_only_node_id(node_id.clone());

        let block = BillBlock::create_legacy_block_for_request_to_accept(
            bill_id_test(),
            &get_first_block(),
            &BillRequestToAcceptBlockData {
                requester: requester.clone().into(),
                signatory: None,
                signing_timestamp: test_ts(),
                signing_address: Some(valid_address()),
                signer_identity_proof: Some(signed_identity_proof_test().into()),
                acceptance_deadline_timestamp: test_ts() + 2 * ACCEPT_DEADLINE_SECONDS,
            },
            &get_baseline_identity().1,
            None,
            &BcrKeys::from_private_key(&private_key_test()),
            test_ts(),
        )
        .unwrap();
        let res = block.get_nodes_from_block(&get_bill_keys());
        assert!(res.is_ok());
        assert_eq!(res.as_ref().unwrap().len(), 1);
        assert!(res.as_ref().unwrap().contains(&node_id));
    }

    #[test]
    fn get_nodes_from_block_accept() {
        let mut accepter = empty_bill_identified_participant();
        let node_id = NodeId::new(BcrKeys::new().pub_key(), bitcoin::Network::Testnet);
        accepter.node_id = node_id.clone();
        accepter.postal_address = PostalAddress {
            country: Country::AT,
            city: City::new("Vienna").unwrap(),
            zip: Some(Zip::new("1020").unwrap()),
            address: Address::new("Hayekweg 12").unwrap(),
        };

        let block = BillBlock::create_legacy_block_for_accept(
            bill_id_test(),
            &get_first_block(),
            &BillAcceptBlockData {
                accepter: accepter.clone().into(),
                signatory: None,
                signing_timestamp: test_ts(),
                signing_address: accepter.postal_address,
                signer_identity_proof: signed_identity_proof_test().into(),
            },
            &get_baseline_identity().1,
            None,
            &BcrKeys::from_private_key(&private_key_test()),
            test_ts(),
        )
        .unwrap();
        let res = block.get_nodes_from_block(&get_bill_keys());
        assert!(res.is_ok());
        assert_eq!(res.as_ref().unwrap().len(), 1);
        assert!(res.as_ref().unwrap().contains(&node_id));
    }

    #[test]
    fn get_nodes_from_block_req_to_pay() {
        let node_id = NodeId::new(BcrKeys::new().pub_key(), bitcoin::Network::Testnet);
        let requester = bill_participant_only_node_id(node_id.clone());

        let block = BillBlock::create_legacy_block_for_request_to_pay(
            bill_id_test(),
            &get_first_block(),
            &BillRequestToPayBlockData {
                requester: requester.clone().into(),
                payment_data: BillPaymentBlockData {
                    sum: SumV1::new_sat(500).unwrap(),
                    payment_address: valid_payment_address_testnet(),
                    payment_deadline: test_ts() + 2 * PAYMENT_DEADLINE_SECONDS,
                },
                signatory: None,
                signing_timestamp: test_ts(),
                signing_address: Some(valid_address()),
                signer_identity_proof: Some(signed_identity_proof_test().into()),
            },
            &get_baseline_identity().1,
            None,
            &BcrKeys::from_private_key(&private_key_test()),
            test_ts(),
        )
        .unwrap();
        let res = block.get_nodes_from_block(&get_bill_keys());
        assert!(res.is_ok());
        assert_eq!(res.as_ref().unwrap().len(), 1);
        assert!(res.as_ref().unwrap().contains(&node_id));
    }

    #[test]
    fn get_nodes_from_block_offer_to_sell() {
        let node_id = NodeId::new(BcrKeys::new().pub_key(), bitcoin::Network::Testnet);
        let buyer = bill_participant_only_node_id(node_id.clone());
        let seller_node_id = get_baseline_identity().0;
        let seller = bill_participant_only_node_id(seller_node_id.clone());
        let block = BillBlock::create_legacy_block_for_offer_to_sell(
            bill_id_test(),
            &get_first_block(),
            &BillOfferToSellBlockData {
                buyer: buyer.clone().into(),
                seller: seller.clone().into(),
                payment_data: BillPaymentBlockData {
                    sum: SumV1::new_sat(5000).expect("sat works"),
                    payment_address: valid_payment_address_testnet(),
                    payment_deadline: test_ts() + 2 * DAY_IN_SECS,
                },
                signatory: None,
                signing_timestamp: test_ts(),
                signing_address: Some(valid_address()),
                signer_identity_proof: Some(signed_identity_proof_test().into()),
            },
            &get_baseline_identity().1,
            None,
            &BcrKeys::from_private_key(&private_key_test()),
            test_ts(),
        )
        .unwrap();
        let res = block.get_nodes_from_block(&get_bill_keys());
        assert!(res.is_ok());
        assert_eq!(res.as_ref().unwrap().len(), 2);
        assert!(res.as_ref().unwrap().contains(&node_id));
        assert!(res.as_ref().unwrap().contains(&seller_node_id));
    }

    #[test]
    fn get_nodes_from_block_sell() {
        let node_id = NodeId::new(BcrKeys::new().pub_key(), bitcoin::Network::Testnet);
        let buyer = bill_participant_only_node_id(node_id.clone());
        let seller_node_id = get_baseline_identity().0;
        let seller = bill_participant_only_node_id(seller_node_id.clone());
        let block = BillBlock::create_legacy_block_for_sell(
            bill_id_test(),
            &get_first_block(),
            &BillSellBlockData {
                buyer: buyer.clone().into(),
                seller: seller.clone().into(),
                signatory: Some(BillSignatoryBlockData {
                    node_id: buyer.node_id().clone(),
                    name: Some(Name::new("some name").unwrap()),
                }),
                signing_timestamp: test_ts(),
                signing_address: Some(valid_address()),
                signer_identity_proof: Some(signed_identity_proof_test().into()),
            },
            &get_baseline_identity().1,
            None,
            &BcrKeys::from_private_key(&private_key_test()),
            test_ts(),
        )
        .unwrap();
        let res = block.get_nodes_from_block(&get_bill_keys());
        assert!(res.is_ok());
        assert_eq!(res.as_ref().unwrap().len(), 2);
        assert!(res.as_ref().unwrap().contains(&node_id));
        assert!(res.as_ref().unwrap().contains(&seller_node_id));
    }

    #[test]
    fn get_nodes_from_block_reject_to_accept() {
        let rejecter = bill_identified_participant_only_node_id(NodeId::new(
            BcrKeys::new().pub_key(),
            bitcoin::Network::Testnet,
        ));
        let block = BillBlock::create_legacy_block_for_reject_to_accept(
            bill_id_test(),
            &get_first_block(),
            &BillRejectBlockData {
                rejecter: rejecter.clone().into(),
                signatory: None,
                signing_timestamp: test_ts(),
                signing_address: rejecter.postal_address,
                signer_identity_proof: signed_identity_proof_test().into(),
            },
            &get_baseline_identity().1,
            None,
            &BcrKeys::from_private_key(&private_key_test()),
            test_ts(),
        )
        .unwrap();
        let res = block.get_nodes_from_block(&get_bill_keys());
        assert!(res.is_ok());
        assert_eq!(res.as_ref().unwrap().len(), 1);
        assert!(res.as_ref().unwrap().contains(&rejecter.node_id));
    }

    #[test]
    fn get_nodes_from_block_reject_to_pay() {
        let rejecter = bill_identified_participant_only_node_id(NodeId::new(
            BcrKeys::new().pub_key(),
            bitcoin::Network::Testnet,
        ));
        let block = BillBlock::create_legacy_block_for_reject_to_pay(
            bill_id_test(),
            &get_first_block(),
            &BillRejectBlockData {
                rejecter: rejecter.clone().into(),
                signatory: None,
                signing_timestamp: test_ts(),
                signing_address: rejecter.postal_address,
                signer_identity_proof: signed_identity_proof_test().into(),
            },
            &get_baseline_identity().1,
            None,
            &BcrKeys::from_private_key(&private_key_test()),
            test_ts(),
        )
        .unwrap();
        let res = block.get_nodes_from_block(&get_bill_keys());
        assert!(res.is_ok());
        assert_eq!(res.as_ref().unwrap().len(), 1);
        assert!(res.as_ref().unwrap().contains(&rejecter.node_id));
    }

    #[test]
    fn get_nodes_from_block_reject_to_buy() {
        let rejecter = bill_identified_participant_only_node_id(NodeId::new(
            BcrKeys::new().pub_key(),
            bitcoin::Network::Testnet,
        ));
        let block = BillBlock::create_legacy_block_for_reject_to_buy(
            bill_id_test(),
            &get_first_block(),
            &BillRejectToBuyBlockData {
                rejecter: BillParticipant::Ident(rejecter.clone()).into(),
                signatory: None,
                signing_timestamp: test_ts(),
                signing_address: Some(rejecter.postal_address),
                signer_identity_proof: Some(signed_identity_proof_test().into()),
            },
            &get_baseline_identity().1,
            None,
            &BcrKeys::from_private_key(&private_key_test()),
            test_ts(),
        )
        .unwrap();
        let res = block.get_nodes_from_block(&get_bill_keys());
        assert!(res.is_ok());
        assert_eq!(res.as_ref().unwrap().len(), 1);
        assert!(res.as_ref().unwrap().contains(&rejecter.node_id));
    }

    #[test]
    fn get_nodes_from_block_reject_to_pay_recourse() {
        let rejecter = bill_identified_participant_only_node_id(NodeId::new(
            BcrKeys::new().pub_key(),
            bitcoin::Network::Testnet,
        ));
        let block = BillBlock::create_legacy_block_for_reject_to_pay_recourse(
            bill_id_test(),
            &get_first_block(),
            &BillRejectBlockData {
                rejecter: rejecter.clone().into(),
                signatory: None,
                signing_timestamp: test_ts(),
                signing_address: rejecter.postal_address,
                signer_identity_proof: signed_identity_proof_test().into(),
            },
            &get_baseline_identity().1,
            None,
            &BcrKeys::from_private_key(&private_key_test()),
            test_ts(),
        )
        .unwrap();
        let res = block.get_nodes_from_block(&get_bill_keys());
        assert!(res.is_ok());
        assert_eq!(res.as_ref().unwrap().len(), 1);
        assert!(res.as_ref().unwrap().contains(&rejecter.node_id));
    }

    #[test]
    fn get_nodes_from_block_request_recourse() {
        let recoursee = bill_identified_participant_only_node_id(NodeId::new(
            BcrKeys::new().pub_key(),
            bitcoin::Network::Testnet,
        ));
        let recourser = bill_identified_participant_only_node_id(NodeId::new(
            BcrKeys::new().pub_key(),
            bitcoin::Network::Testnet,
        ));
        let block = BillBlock::create_legacy_block_for_request_recourse(
            bill_id_test(),
            &get_first_block(),
            &BillRequestRecourseBlockData {
                recourser: BillParticipant::Ident(recourser.clone()).into(),
                recoursee: recoursee.clone().into(),
                payment_data: BillPaymentBlockData {
                    sum: SumV1::new_sat(15000).expect("sat works"),
                    payment_address: valid_payment_address_testnet(),
                    payment_deadline: test_ts() + 2 * RECOURSE_DEADLINE_SECONDS,
                },
                recourse_reason: BillRecourseReasonBlockData::Pay,
                signatory: None,
                signing_timestamp: test_ts(),
                signing_address: Some(recourser.postal_address),
                signer_identity_proof: Some(signed_identity_proof_test().into()),
            },
            &get_baseline_identity().1,
            None,
            &BcrKeys::from_private_key(&private_key_test()),
            test_ts(),
        )
        .unwrap();
        let res = block.get_nodes_from_block(&get_bill_keys());
        assert!(res.is_ok());
        assert_eq!(res.as_ref().unwrap().len(), 2);
        assert!(res.as_ref().unwrap().contains(&recourser.node_id));
        assert!(res.as_ref().unwrap().contains(&recoursee.node_id));
    }

    #[test]
    fn get_nodes_from_block_recourse() {
        let recoursee = bill_identified_participant_only_node_id(NodeId::new(
            BcrKeys::new().pub_key(),
            bitcoin::Network::Testnet,
        ));
        let recourser = bill_identified_participant_only_node_id(NodeId::new(
            BcrKeys::new().pub_key(),
            bitcoin::Network::Testnet,
        ));
        let block = BillBlock::create_legacy_block_for_recourse(
            bill_id_test(),
            &get_first_block(),
            &BillRecourseBlockData {
                recourser: BillParticipant::Ident(recourser.clone()).into(),
                recoursee: recoursee.clone().into(),
                signatory: None,
                signing_timestamp: test_ts(),
                signing_address: Some(recourser.postal_address),
                signer_identity_proof: Some(signed_identity_proof_test().into()),
            },
            &get_baseline_identity().1,
            None,
            &BcrKeys::from_private_key(&private_key_test()),
            test_ts(),
        )
        .unwrap();
        let res = block.get_nodes_from_block(&get_bill_keys());
        assert!(res.is_ok());
        assert_eq!(res.as_ref().unwrap().len(), 2);
        assert!(res.as_ref().unwrap().contains(&recourser.node_id));
        assert!(res.as_ref().unwrap().contains(&recoursee.node_id));
    }

    #[test]
    fn verify_and_get_signer_baseline() {
        let bill_keys = BcrKeys::new();
        let identity_keys = BcrKeys::new();
        let bill_keys_obj = BcrKeys::from_private_key(&bill_keys.get_private_key());

        let mut bill = empty_bitcredit_bill();
        let signer = bill_identified_participant_only_node_id(NodeId::new(
            identity_keys.pub_key(),
            bitcoin::Network::Testnet,
        ));
        let other_party = bill_identified_participant_only_node_id(NodeId::new(
            BcrKeys::new().pub_key(),
            bitcoin::Network::Testnet,
        ));
        bill.drawer = signer.clone();
        bill.drawee = signer.clone();
        bill.payee = BillParticipant::Ident(other_party.clone());

        let issue_block = BillBlock::create_legacy_block_for_issue(
            bill_id_test(),
            Sha256Hash::new("genesis"),
            &BillIssueBlockData::try_from_bill(bill, None, test_ts(), signed_identity_proof_test())
                .unwrap(),
            &identity_keys,
            None,
            &bill_keys,
            test_ts(),
        )
        .unwrap();
        let issue_result = issue_block.verify_and_get_signer(&bill_keys_obj);
        assert!(issue_result.is_ok());
        assert_eq!(
            issue_result.as_ref().unwrap().0,
            NodeId::new(identity_keys.pub_key(), bitcoin::Network::Testnet)
        );
        assert!(issue_result.as_ref().unwrap().1.is_none());
        assert!(issue_block.validate_plaintext_hash(&bill_keys.get_private_key()));

        let endorse_block = BillBlock::create_legacy_block_for_endorse(
            bill_id_test(),
            &issue_block,
            &BillEndorseBlockData {
                endorser: BillParticipant::Ident(signer.clone()).into(),
                endorsee: BillParticipant::Ident(other_party.clone()).into(),
                signatory: None,
                signing_timestamp: test_ts(),
                signing_address: Some(signer.postal_address.clone()),
                signer_identity_proof: Some(signed_identity_proof_test().into()),
            },
            &identity_keys,
            None,
            &bill_keys,
            test_ts(),
        )
        .unwrap();
        let endorse_result = endorse_block.verify_and_get_signer(&bill_keys_obj);
        assert!(endorse_result.is_ok());
        assert_eq!(
            endorse_result.as_ref().unwrap().0,
            NodeId::new(identity_keys.pub_key(), bitcoin::Network::Testnet)
        );
        assert!(matches!(
            endorse_result.as_ref().unwrap().1,
            Some(BillAction::Endorse(_))
        ));
        assert!(endorse_block.validate_plaintext_hash(&bill_keys.get_private_key()));

        let mint_block = BillBlock::create_legacy_block_for_mint(
            bill_id_test(),
            &issue_block,
            &BillMintBlockData {
                endorser: BillParticipant::Ident(signer.clone()).into(),
                endorsee: BillParticipant::Ident(other_party.clone()).into(),
                sum: SumV1::new_sat(5000).expect("sat works"),
                signatory: None,
                signing_timestamp: test_ts(),
                signing_address: Some(signer.postal_address.clone()),
                signer_identity_proof: Some(signed_identity_proof_test().into()),
            },
            &identity_keys,
            None,
            &bill_keys,
            test_ts(),
        )
        .unwrap();
        let mint_result = mint_block.verify_and_get_signer(&bill_keys_obj);
        assert!(mint_result.is_ok());
        assert_eq!(
            mint_result.as_ref().unwrap().0,
            NodeId::new(identity_keys.pub_key(), bitcoin::Network::Testnet)
        );
        assert!(matches!(
            mint_result.as_ref().unwrap().1,
            Some(BillAction::Mint(_, _))
        ));
        assert!(mint_block.validate_plaintext_hash(&bill_keys.get_private_key()));

        let req_to_accept_block = BillBlock::create_legacy_block_for_request_to_accept(
            bill_id_test(),
            &issue_block,
            &BillRequestToAcceptBlockData {
                requester: BillParticipant::Ident(signer.clone()).into(),
                signatory: None,
                signing_timestamp: test_ts(),
                signing_address: Some(signer.postal_address.clone()),
                signer_identity_proof: Some(signed_identity_proof_test().into()),
                acceptance_deadline_timestamp: test_ts() + 2 * ACCEPT_DEADLINE_SECONDS,
            },
            &identity_keys,
            None,
            &bill_keys,
            test_ts(),
        )
        .unwrap();
        let req_to_accept_result = req_to_accept_block.verify_and_get_signer(&bill_keys_obj);
        assert!(req_to_accept_result.is_ok());
        assert_eq!(
            req_to_accept_result.as_ref().unwrap().0,
            NodeId::new(identity_keys.pub_key(), bitcoin::Network::Testnet)
        );
        assert!(matches!(
            req_to_accept_result.as_ref().unwrap().1,
            Some(BillAction::RequestAcceptance(_))
        ));
        assert!(req_to_accept_block.validate_plaintext_hash(&bill_keys.get_private_key()));

        let req_to_pay_block = BillBlock::create_legacy_block_for_request_to_pay(
            bill_id_test(),
            &issue_block,
            &BillRequestToPayBlockData {
                requester: BillParticipant::Ident(signer.clone()).into(),
                payment_data: BillPaymentBlockData {
                    sum: SumV1::new_sat(500).expect("sat works"),
                    payment_address: valid_payment_address_testnet(),
                    payment_deadline: test_ts() + 2 * PAYMENT_DEADLINE_SECONDS,
                },
                signatory: None,
                signing_timestamp: test_ts(),
                signing_address: Some(signer.postal_address.clone()),
                signer_identity_proof: Some(signed_identity_proof_test().into()),
            },
            &identity_keys,
            None,
            &bill_keys,
            test_ts(),
        )
        .unwrap();
        let req_to_pay_result = req_to_pay_block.verify_and_get_signer(&bill_keys_obj);
        assert!(req_to_pay_result.is_ok());
        assert_eq!(
            req_to_pay_result.as_ref().unwrap().0,
            NodeId::new(identity_keys.pub_key(), bitcoin::Network::Testnet)
        );
        assert!(matches!(
            req_to_pay_result.as_ref().unwrap().1,
            Some(BillAction::RequestToPay(_, _, _))
        ));
        assert!(req_to_pay_block.validate_plaintext_hash(&bill_keys.get_private_key()));

        let accept_block = BillBlock::create_legacy_block_for_accept(
            bill_id_test(),
            &issue_block,
            &BillAcceptBlockData {
                accepter: signer.clone().into(),
                signatory: None,
                signing_timestamp: test_ts(),
                signing_address: signer.postal_address.clone(),
                signer_identity_proof: signed_identity_proof_test().into(),
            },
            &identity_keys,
            None,
            &bill_keys,
            test_ts(),
        )
        .unwrap();
        let accept_result = accept_block.verify_and_get_signer(&bill_keys_obj);
        assert!(accept_result.is_ok());
        assert_eq!(
            accept_result.as_ref().unwrap().0,
            NodeId::new(identity_keys.pub_key(), bitcoin::Network::Testnet)
        );
        assert!(matches!(
            accept_result.as_ref().unwrap().1,
            Some(BillAction::Accept)
        ));
        assert!(accept_block.validate_plaintext_hash(&bill_keys.get_private_key()));

        let offer_to_sell_block = BillBlock::create_legacy_block_for_offer_to_sell(
            bill_id_test(),
            &issue_block,
            &BillOfferToSellBlockData {
                seller: BillParticipant::Ident(signer.clone()).into(),
                buyer: BillParticipant::Ident(other_party.clone()).into(),
                payment_data: BillPaymentBlockData {
                    sum: SumV1::new_sat(5000).expect("sat works"),
                    payment_address: valid_payment_address_testnet(),
                    payment_deadline: test_ts() + 2 * DAY_IN_SECS,
                },
                signatory: None,
                signing_timestamp: test_ts(),
                signing_address: Some(signer.postal_address.clone()),
                signer_identity_proof: Some(signed_identity_proof_test().into()),
            },
            &identity_keys,
            None,
            &bill_keys,
            test_ts(),
        )
        .unwrap();
        let offer_to_sell_result = offer_to_sell_block.verify_and_get_signer(&bill_keys_obj);
        assert!(offer_to_sell_result.is_ok());
        assert_eq!(
            offer_to_sell_result.as_ref().unwrap().0,
            NodeId::new(identity_keys.pub_key(), bitcoin::Network::Testnet)
        );
        assert!(matches!(
            offer_to_sell_result.as_ref().unwrap().1,
            Some(BillAction::OfferToSell(_, _, _))
        ));
        assert!(offer_to_sell_block.validate_plaintext_hash(&bill_keys.get_private_key()));

        let sell_block = BillBlock::create_legacy_block_for_sell(
            bill_id_test(),
            &issue_block,
            &BillSellBlockData {
                seller: BillParticipant::Ident(signer.clone()).into(),
                buyer: BillParticipant::Ident(other_party.clone()).into(),
                signatory: None,
                signing_timestamp: test_ts(),
                signing_address: Some(signer.postal_address.clone()),
                signer_identity_proof: Some(signed_identity_proof_test().into()),
            },
            &identity_keys,
            None,
            &bill_keys,
            test_ts(),
        )
        .unwrap();
        let sell_result = sell_block.verify_and_get_signer(&bill_keys_obj);
        assert!(sell_result.is_ok());
        assert_eq!(
            sell_result.as_ref().unwrap().0,
            NodeId::new(identity_keys.pub_key(), bitcoin::Network::Testnet)
        );
        assert!(matches!(
            sell_result.as_ref().unwrap().1,
            Some(BillAction::Sell(_))
        ));
        assert!(sell_block.validate_plaintext_hash(&bill_keys.get_private_key()));

        let reject_to_accept_block = BillBlock::create_legacy_block_for_reject_to_accept(
            bill_id_test(),
            &issue_block,
            &BillRejectBlockData {
                rejecter: signer.clone().into(),
                signatory: None,
                signing_timestamp: test_ts(),
                signing_address: signer.postal_address.clone(),
                signer_identity_proof: signed_identity_proof_test().into(),
            },
            &identity_keys,
            None,
            &bill_keys,
            test_ts(),
        )
        .unwrap();
        let reject_to_accept_result = reject_to_accept_block.verify_and_get_signer(&bill_keys_obj);
        assert!(reject_to_accept_result.is_ok());
        assert_eq!(
            reject_to_accept_result.as_ref().unwrap().0,
            NodeId::new(identity_keys.pub_key(), bitcoin::Network::Testnet)
        );
        assert!(matches!(
            reject_to_accept_result.as_ref().unwrap().1,
            Some(BillAction::RejectAcceptance)
        ));
        assert!(reject_to_accept_block.validate_plaintext_hash(&bill_keys.get_private_key()));

        let reject_to_buy_block = BillBlock::create_legacy_block_for_reject_to_buy(
            bill_id_test(),
            &issue_block,
            &BillRejectToBuyBlockData {
                rejecter: BillParticipant::Ident(signer.clone()).into(),
                signatory: None,
                signing_timestamp: test_ts(),
                signing_address: Some(signer.postal_address.clone()),
                signer_identity_proof: Some(signed_identity_proof_test().into()),
            },
            &identity_keys,
            None,
            &bill_keys,
            test_ts(),
        )
        .unwrap();
        let reject_to_buy_result = reject_to_buy_block.verify_and_get_signer(&bill_keys_obj);
        assert!(reject_to_buy_result.is_ok());
        assert_eq!(
            reject_to_buy_result.as_ref().unwrap().0,
            NodeId::new(identity_keys.pub_key(), bitcoin::Network::Testnet)
        );
        assert!(matches!(
            reject_to_buy_result.as_ref().unwrap().1,
            Some(BillAction::RejectBuying)
        ));
        assert!(reject_to_buy_block.validate_plaintext_hash(&bill_keys.get_private_key()));

        let reject_to_pay_block = BillBlock::create_legacy_block_for_reject_to_pay(
            bill_id_test(),
            &issue_block,
            &BillRejectBlockData {
                rejecter: signer.clone().into(),
                signatory: None,
                signing_timestamp: test_ts(),
                signing_address: signer.postal_address.clone(),
                signer_identity_proof: signed_identity_proof_test().into(),
            },
            &identity_keys,
            None,
            &bill_keys,
            test_ts(),
        )
        .unwrap();
        let reject_to_pay_result = reject_to_pay_block.verify_and_get_signer(&bill_keys_obj);
        assert!(reject_to_pay_result.is_ok());
        assert_eq!(
            reject_to_pay_result.as_ref().unwrap().0,
            NodeId::new(identity_keys.pub_key(), bitcoin::Network::Testnet)
        );
        assert!(matches!(
            reject_to_pay_result.as_ref().unwrap().1,
            Some(BillAction::RejectPayment)
        ));
        assert!(reject_to_pay_block.validate_plaintext_hash(&bill_keys.get_private_key()));

        let reject_to_pay_recourse_block =
            BillBlock::create_legacy_block_for_reject_to_pay_recourse(
                bill_id_test(),
                &issue_block,
                &BillRejectBlockData {
                    rejecter: signer.clone().into(),
                    signatory: None,
                    signing_timestamp: test_ts(),
                    signing_address: signer.postal_address.clone(),
                    signer_identity_proof: signed_identity_proof_test().into(),
                },
                &identity_keys,
                None,
                &bill_keys,
                test_ts(),
            )
            .unwrap();
        let reject_to_pay_recourse_result =
            reject_to_pay_recourse_block.verify_and_get_signer(&bill_keys_obj);
        assert!(reject_to_pay_recourse_result.is_ok());
        assert_eq!(
            reject_to_pay_recourse_result.as_ref().unwrap().0,
            NodeId::new(identity_keys.pub_key(), bitcoin::Network::Testnet)
        );
        assert!(matches!(
            reject_to_pay_recourse_result.as_ref().unwrap().1,
            Some(BillAction::RejectPaymentForRecourse)
        ));
        assert!(reject_to_pay_recourse_block.validate_plaintext_hash(&bill_keys.get_private_key()));

        let request_recourse_block = BillBlock::create_legacy_block_for_request_recourse(
            bill_id_test(),
            &issue_block,
            &BillRequestRecourseBlockData {
                recourser: BillParticipant::Ident(signer.clone()).into(),
                recoursee: other_party.clone().into(),
                payment_data: BillPaymentBlockData {
                    sum: SumV1::new_sat(15000).expect("sat works"),
                    payment_address: valid_payment_address_testnet(),
                    payment_deadline: test_ts() + 2 * RECOURSE_DEADLINE_SECONDS,
                },
                recourse_reason: BillRecourseReasonBlockData::Accept,
                signatory: None,
                signing_timestamp: test_ts(),
                signing_address: Some(signer.postal_address.clone()),
                signer_identity_proof: Some(signed_identity_proof_test().into()),
            },
            &identity_keys,
            None,
            &bill_keys,
            test_ts(),
        )
        .unwrap();
        let request_recourse_result = request_recourse_block.verify_and_get_signer(&bill_keys_obj);
        assert!(request_recourse_result.is_ok());
        assert_eq!(
            request_recourse_result.as_ref().unwrap().0,
            NodeId::new(identity_keys.pub_key(), bitcoin::Network::Testnet)
        );
        assert!(matches!(
            request_recourse_result.as_ref().unwrap().1,
            Some(BillAction::RequestRecourse(_, _, _, _))
        ));
        assert!(request_recourse_block.validate_plaintext_hash(&bill_keys.get_private_key()));

        let recourse_block = BillBlock::create_legacy_block_for_recourse(
            bill_id_test(),
            &issue_block,
            &BillRecourseBlockData {
                recourser: BillParticipant::Ident(signer.clone()).into(),
                recoursee: other_party.clone().into(),
                signatory: None,
                signing_timestamp: test_ts(),
                signing_address: Some(signer.postal_address.clone()),
                signer_identity_proof: Some(signed_identity_proof_test().into()),
            },
            &identity_keys,
            None,
            &bill_keys,
            test_ts(),
        )
        .unwrap();
        let recourse_result = recourse_block.verify_and_get_signer(&bill_keys_obj);
        assert!(recourse_result.is_ok());
        assert_eq!(
            recourse_result.as_ref().unwrap().0,
            NodeId::new(identity_keys.pub_key(), bitcoin::Network::Testnet)
        );
        assert!(matches!(
            recourse_result.as_ref().unwrap().1,
            Some(BillAction::Recourse(_))
        ));
        assert!(recourse_block.validate_plaintext_hash(&bill_keys.get_private_key()));
    }

    #[test]
    fn verify_and_get_signer_baseline_company() {
        let bill_keys = BcrKeys::new();
        let company_keys = BcrKeys::new();
        let identity_keys = BcrKeys::new();
        let bill_keys_obj = BcrKeys::from_private_key(&bill_keys.get_private_key());

        let mut bill = empty_bitcredit_bill();
        let signer = bill_identified_participant_only_node_id(NodeId::new(
            company_keys.pub_key(),
            bitcoin::Network::Testnet,
        ));
        let other_party = bill_identified_participant_only_node_id(NodeId::new(
            BcrKeys::new().pub_key(),
            bitcoin::Network::Testnet,
        ));
        bill.drawer = signer.clone();
        bill.drawee = signer.clone();
        bill.payee = BillParticipant::Ident(other_party.clone());

        let issue_block = BillBlock::create_legacy_block_for_issue(
            bill_id_test(),
            Sha256Hash::new("genesis"),
            &BillIssueBlockData::try_from_bill(
                bill,
                Some(BillSignatoryBlockData {
                    node_id: NodeId::new(identity_keys.pub_key(), bitcoin::Network::Testnet),
                    name: Some(Name::new("signatory name").unwrap()),
                }),
                test_ts(),
                signed_identity_proof_test(),
            )
            .unwrap(),
            &identity_keys,
            Some(&company_keys),
            &bill_keys,
            test_ts(),
        )
        .unwrap();

        let issue_result = issue_block.verify_and_get_signer(&bill_keys_obj);
        assert!(issue_result.is_ok());
        assert_eq!(
            issue_result.as_ref().unwrap().0,
            NodeId::new(company_keys.pub_key(), bitcoin::Network::Testnet)
        );
        assert!(issue_result.as_ref().unwrap().1.is_none());
        assert!(issue_block.validate_plaintext_hash(&bill_keys.get_private_key()));

        let endorse_block = BillBlock::create_legacy_block_for_endorse(
            bill_id_test(),
            &issue_block,
            &BillEndorseBlockData {
                endorser: BillParticipant::Ident(signer.clone()).into(),
                endorsee: BillParticipant::Ident(other_party.clone()).into(),
                signatory: Some(BillSignatoryBlockData {
                    node_id: NodeId::new(identity_keys.pub_key(), bitcoin::Network::Testnet),
                    name: Some(Name::new("signatory name").unwrap()),
                }),
                signing_timestamp: test_ts(),
                signing_address: Some(signer.postal_address.clone()),
                signer_identity_proof: Some(signed_identity_proof_test().into()),
            },
            &identity_keys,
            Some(&company_keys),
            &bill_keys,
            test_ts(),
        )
        .unwrap();
        let endorse_result = endorse_block.verify_and_get_signer(&bill_keys_obj);
        assert!(endorse_result.is_ok());
        assert_eq!(
            endorse_result.as_ref().unwrap().0,
            NodeId::new(company_keys.pub_key(), bitcoin::Network::Testnet)
        );
        assert!(matches!(
            endorse_result.as_ref().unwrap().1,
            Some(BillAction::Endorse(_))
        ));
        assert!(endorse_block.validate_plaintext_hash(&bill_keys.get_private_key()));

        let mint_block = BillBlock::create_legacy_block_for_mint(
            bill_id_test(),
            &issue_block,
            &BillMintBlockData {
                endorser: BillParticipant::Ident(signer.clone()).into(),
                endorsee: BillParticipant::Ident(other_party.clone()).into(),
                sum: SumV1::new_sat(5000).expect("sat works"),
                signatory: Some(BillSignatoryBlockData {
                    node_id: NodeId::new(identity_keys.pub_key(), bitcoin::Network::Testnet),
                    name: Some(Name::new("signatory name").unwrap()),
                }),
                signing_timestamp: test_ts(),
                signing_address: Some(signer.postal_address.clone()),
                signer_identity_proof: Some(signed_identity_proof_test().into()),
            },
            &identity_keys,
            Some(&company_keys),
            &bill_keys,
            test_ts(),
        )
        .unwrap();
        let mint_result = mint_block.verify_and_get_signer(&bill_keys_obj);
        assert!(mint_result.is_ok());
        assert_eq!(
            mint_result.as_ref().unwrap().0,
            NodeId::new(company_keys.pub_key(), bitcoin::Network::Testnet)
        );
        assert!(matches!(
            mint_result.as_ref().unwrap().1,
            Some(BillAction::Mint(_, _))
        ));
        assert!(mint_block.validate_plaintext_hash(&bill_keys.get_private_key()));

        let req_to_accept_block = BillBlock::create_legacy_block_for_request_to_accept(
            bill_id_test(),
            &issue_block,
            &BillRequestToAcceptBlockData {
                requester: BillParticipant::Ident(signer.clone()).into(),
                signatory: Some(BillSignatoryBlockData {
                    node_id: NodeId::new(identity_keys.pub_key(), bitcoin::Network::Testnet),
                    name: Some(Name::new("signatory name").unwrap()),
                }),
                signing_timestamp: test_ts(),
                signing_address: Some(signer.postal_address.clone()),
                signer_identity_proof: Some(signed_identity_proof_test().into()),
                acceptance_deadline_timestamp: test_ts() + 2 * ACCEPT_DEADLINE_SECONDS,
            },
            &identity_keys,
            Some(&company_keys),
            &bill_keys,
            test_ts(),
        )
        .unwrap();
        let req_to_accept_result = req_to_accept_block.verify_and_get_signer(&bill_keys_obj);
        assert!(req_to_accept_result.is_ok());
        assert_eq!(
            req_to_accept_result.as_ref().unwrap().0,
            NodeId::new(company_keys.pub_key(), bitcoin::Network::Testnet)
        );
        assert!(matches!(
            req_to_accept_result.as_ref().unwrap().1,
            Some(BillAction::RequestAcceptance(_))
        ));
        assert!(req_to_accept_block.validate_plaintext_hash(&bill_keys.get_private_key()));

        let req_to_pay_block = BillBlock::create_legacy_block_for_request_to_pay(
            bill_id_test(),
            &issue_block,
            &BillRequestToPayBlockData {
                requester: BillParticipant::Ident(signer.clone()).into(),
                payment_data: BillPaymentBlockData {
                    sum: SumV1::new_sat(500).expect("sat works"),
                    payment_address: valid_payment_address_testnet(),
                    payment_deadline: test_ts() + 2 * PAYMENT_DEADLINE_SECONDS,
                },
                signatory: Some(BillSignatoryBlockData {
                    node_id: NodeId::new(identity_keys.pub_key(), bitcoin::Network::Testnet),
                    name: Some(Name::new("signatory name").unwrap()),
                }),
                signing_timestamp: test_ts(),
                signing_address: Some(signer.postal_address.clone()),
                signer_identity_proof: Some(signed_identity_proof_test().into()),
            },
            &identity_keys,
            Some(&company_keys),
            &bill_keys,
            test_ts(),
        )
        .unwrap();
        let req_to_pay_result = req_to_pay_block.verify_and_get_signer(&bill_keys_obj);
        assert!(req_to_pay_result.is_ok());
        assert_eq!(
            req_to_pay_result.as_ref().unwrap().0,
            NodeId::new(company_keys.pub_key(), bitcoin::Network::Testnet)
        );
        assert!(matches!(
            req_to_pay_result.as_ref().unwrap().1,
            Some(BillAction::RequestToPay(_, _, _))
        ));
        assert!(req_to_pay_block.validate_plaintext_hash(&bill_keys.get_private_key()));

        let accept_block = BillBlock::create_legacy_block_for_accept(
            bill_id_test(),
            &issue_block,
            &BillAcceptBlockData {
                accepter: signer.clone().into(),
                signatory: Some(BillSignatoryBlockData {
                    node_id: NodeId::new(identity_keys.pub_key(), bitcoin::Network::Testnet),
                    name: Some(Name::new("signatory name").unwrap()),
                }),
                signing_timestamp: test_ts(),
                signing_address: signer.postal_address.clone(),
                signer_identity_proof: signed_identity_proof_test().into(),
            },
            &identity_keys,
            Some(&company_keys),
            &bill_keys,
            test_ts(),
        )
        .unwrap();
        let accept_result = accept_block.verify_and_get_signer(&bill_keys_obj);
        assert!(accept_result.is_ok());
        assert_eq!(
            accept_result.as_ref().unwrap().0,
            NodeId::new(company_keys.pub_key(), bitcoin::Network::Testnet)
        );
        assert!(matches!(
            accept_result.as_ref().unwrap().1,
            Some(BillAction::Accept)
        ));
        assert!(accept_block.validate_plaintext_hash(&bill_keys.get_private_key()));

        let offer_to_sell_block = BillBlock::create_legacy_block_for_offer_to_sell(
            bill_id_test(),
            &issue_block,
            &BillOfferToSellBlockData {
                seller: BillParticipant::Ident(signer.clone()).into(),
                buyer: BillParticipant::Ident(other_party.clone()).into(),
                payment_data: BillPaymentBlockData {
                    sum: SumV1::new_sat(5000).expect("sat works"),
                    payment_address: valid_payment_address_testnet(),
                    payment_deadline: test_ts() + 2 * DAY_IN_SECS,
                },
                signatory: Some(BillSignatoryBlockData {
                    node_id: NodeId::new(identity_keys.pub_key(), bitcoin::Network::Testnet),
                    name: Some(Name::new("signatory name").unwrap()),
                }),
                signing_timestamp: test_ts(),
                signing_address: Some(signer.postal_address.clone()),
                signer_identity_proof: Some(signed_identity_proof_test().into()),
            },
            &identity_keys,
            Some(&company_keys),
            &bill_keys,
            test_ts(),
        )
        .unwrap();
        let offer_to_sell_result = offer_to_sell_block.verify_and_get_signer(&bill_keys_obj);
        assert!(offer_to_sell_result.is_ok());
        assert_eq!(
            offer_to_sell_result.as_ref().unwrap().0,
            NodeId::new(company_keys.pub_key(), bitcoin::Network::Testnet)
        );
        assert!(matches!(
            offer_to_sell_result.as_ref().unwrap().1,
            Some(BillAction::OfferToSell(_, _, _))
        ));
        assert!(offer_to_sell_block.validate_plaintext_hash(&bill_keys.get_private_key()));

        let sell_block = BillBlock::create_legacy_block_for_sell(
            bill_id_test(),
            &issue_block,
            &BillSellBlockData {
                seller: BillParticipant::Ident(signer.clone()).into(),
                buyer: BillParticipant::Ident(other_party.clone()).into(),
                signatory: Some(BillSignatoryBlockData {
                    node_id: NodeId::new(identity_keys.pub_key(), bitcoin::Network::Testnet),
                    name: Some(Name::new("signatory name").unwrap()),
                }),
                signing_timestamp: test_ts(),
                signing_address: Some(signer.postal_address.clone()),
                signer_identity_proof: Some(signed_identity_proof_test().into()),
            },
            &identity_keys,
            Some(&company_keys),
            &bill_keys,
            test_ts(),
        )
        .unwrap();
        let sell_result = sell_block.verify_and_get_signer(&bill_keys_obj);
        assert!(sell_result.is_ok());
        assert_eq!(
            sell_result.as_ref().unwrap().0,
            NodeId::new(company_keys.pub_key(), bitcoin::Network::Testnet)
        );
        assert!(matches!(
            sell_result.as_ref().unwrap().1,
            Some(BillAction::Sell(_))
        ));
        assert!(sell_block.validate_plaintext_hash(&bill_keys.get_private_key()));

        let reject_to_accept_block = BillBlock::create_legacy_block_for_reject_to_accept(
            bill_id_test(),
            &issue_block,
            &BillRejectBlockData {
                rejecter: signer.clone().into(),
                signatory: Some(BillSignatoryBlockData {
                    node_id: NodeId::new(identity_keys.pub_key(), bitcoin::Network::Testnet),
                    name: Some(Name::new("signatory name").unwrap()),
                }),
                signing_timestamp: test_ts(),
                signing_address: signer.postal_address.clone(),
                signer_identity_proof: signed_identity_proof_test().into(),
            },
            &identity_keys,
            Some(&company_keys),
            &bill_keys,
            test_ts(),
        )
        .unwrap();
        let reject_to_accept_result = reject_to_accept_block.verify_and_get_signer(&bill_keys_obj);
        assert!(reject_to_accept_result.is_ok());
        assert_eq!(
            reject_to_accept_result.as_ref().unwrap().0,
            NodeId::new(company_keys.pub_key(), bitcoin::Network::Testnet)
        );
        assert!(matches!(
            reject_to_accept_result.as_ref().unwrap().1,
            Some(BillAction::RejectAcceptance)
        ));
        assert!(reject_to_accept_block.validate_plaintext_hash(&bill_keys.get_private_key()));

        let reject_to_buy_block = BillBlock::create_legacy_block_for_reject_to_buy(
            bill_id_test(),
            &issue_block,
            &BillRejectToBuyBlockData {
                rejecter: BillParticipant::Ident(signer.clone()).into(),
                signatory: Some(BillSignatoryBlockData {
                    node_id: NodeId::new(identity_keys.pub_key(), bitcoin::Network::Testnet),
                    name: Some(Name::new("signatory name").unwrap()),
                }),
                signing_timestamp: test_ts(),
                signing_address: Some(signer.postal_address.clone()),
                signer_identity_proof: Some(signed_identity_proof_test().into()),
            },
            &identity_keys,
            Some(&company_keys),
            &bill_keys,
            test_ts(),
        )
        .unwrap();
        let reject_to_buy_result = reject_to_buy_block.verify_and_get_signer(&bill_keys_obj);
        assert!(reject_to_buy_result.is_ok());
        assert_eq!(
            reject_to_buy_result.as_ref().unwrap().0,
            NodeId::new(company_keys.pub_key(), bitcoin::Network::Testnet)
        );
        assert!(matches!(
            reject_to_buy_result.as_ref().unwrap().1,
            Some(BillAction::RejectBuying)
        ));
        assert!(reject_to_buy_block.validate_plaintext_hash(&bill_keys.get_private_key()));

        let reject_to_pay_block = BillBlock::create_legacy_block_for_reject_to_pay(
            bill_id_test(),
            &issue_block,
            &BillRejectBlockData {
                rejecter: signer.clone().into(),
                signatory: Some(BillSignatoryBlockData {
                    node_id: NodeId::new(identity_keys.pub_key(), bitcoin::Network::Testnet),
                    name: Some(Name::new("signatory name").unwrap()),
                }),
                signing_timestamp: test_ts(),
                signing_address: signer.postal_address.clone(),
                signer_identity_proof: signed_identity_proof_test().into(),
            },
            &identity_keys,
            Some(&company_keys),
            &bill_keys,
            test_ts(),
        )
        .unwrap();
        let reject_to_pay_result = reject_to_pay_block.verify_and_get_signer(&bill_keys_obj);
        assert!(reject_to_pay_result.is_ok());
        assert_eq!(
            reject_to_pay_result.as_ref().unwrap().0,
            NodeId::new(company_keys.pub_key(), bitcoin::Network::Testnet)
        );
        assert!(matches!(
            reject_to_pay_result.as_ref().unwrap().1,
            Some(BillAction::RejectPayment)
        ));
        assert!(reject_to_pay_block.validate_plaintext_hash(&bill_keys.get_private_key()));

        let reject_to_pay_recourse_block =
            BillBlock::create_legacy_block_for_reject_to_pay_recourse(
                bill_id_test(),
                &issue_block,
                &BillRejectBlockData {
                    rejecter: signer.clone().into(),
                    signatory: Some(BillSignatoryBlockData {
                        node_id: NodeId::new(identity_keys.pub_key(), bitcoin::Network::Testnet),
                        name: Some(Name::new("signatory name").unwrap()),
                    }),
                    signing_timestamp: test_ts(),
                    signing_address: signer.postal_address.clone(),
                    signer_identity_proof: signed_identity_proof_test().into(),
                },
                &identity_keys,
                Some(&company_keys),
                &bill_keys,
                test_ts(),
            )
            .unwrap();
        let reject_to_pay_recourse_result =
            reject_to_pay_recourse_block.verify_and_get_signer(&bill_keys_obj);
        assert!(reject_to_pay_recourse_result.is_ok());
        assert_eq!(
            reject_to_pay_recourse_result.as_ref().unwrap().0,
            NodeId::new(company_keys.pub_key(), bitcoin::Network::Testnet)
        );
        assert!(matches!(
            reject_to_pay_recourse_result.as_ref().unwrap().1,
            Some(BillAction::RejectPaymentForRecourse)
        ));
        assert!(reject_to_pay_recourse_block.validate_plaintext_hash(&bill_keys.get_private_key()));

        let request_recourse_block = BillBlock::create_legacy_block_for_request_recourse(
            bill_id_test(),
            &issue_block,
            &BillRequestRecourseBlockData {
                recourser: BillParticipant::Ident(signer.clone()).into(),
                recoursee: other_party.clone().into(),
                payment_data: BillPaymentBlockData {
                    sum: SumV1::new_sat(15000).expect("sat works"),
                    payment_address: valid_payment_address_testnet(),
                    payment_deadline: test_ts() + 2 * RECOURSE_DEADLINE_SECONDS,
                },
                recourse_reason: BillRecourseReasonBlockData::Accept,
                signatory: Some(BillSignatoryBlockData {
                    node_id: NodeId::new(identity_keys.pub_key(), bitcoin::Network::Testnet),
                    name: Some(Name::new("signatory name").unwrap()),
                }),
                signing_timestamp: test_ts(),
                signing_address: Some(signer.postal_address.clone()),
                signer_identity_proof: Some(signed_identity_proof_test().into()),
            },
            &identity_keys,
            Some(&company_keys),
            &bill_keys,
            test_ts(),
        )
        .unwrap();
        let request_recourse_result = request_recourse_block.verify_and_get_signer(&bill_keys_obj);
        assert!(request_recourse_result.is_ok());
        assert_eq!(
            request_recourse_result.as_ref().unwrap().0,
            NodeId::new(company_keys.pub_key(), bitcoin::Network::Testnet)
        );
        assert!(matches!(
            request_recourse_result.as_ref().unwrap().1,
            Some(BillAction::RequestRecourse(_, _, _, _))
        ));
        assert!(request_recourse_block.validate_plaintext_hash(&bill_keys.get_private_key()));

        let recourse_block = BillBlock::create_legacy_block_for_recourse(
            bill_id_test(),
            &issue_block,
            &BillRecourseBlockData {
                recourser: BillParticipant::Ident(signer.clone()).into(),
                recoursee: other_party.clone().into(),
                signatory: Some(BillSignatoryBlockData {
                    node_id: NodeId::new(identity_keys.pub_key(), bitcoin::Network::Testnet),
                    name: Some(Name::new("signatory name").unwrap()),
                }),
                signing_timestamp: test_ts(),
                signing_address: Some(signer.postal_address.clone()),
                signer_identity_proof: Some(signed_identity_proof_test().into()),
            },
            &identity_keys,
            Some(&company_keys),
            &bill_keys,
            test_ts(),
        )
        .unwrap();
        let recourse_result = recourse_block.verify_and_get_signer(&bill_keys_obj);
        assert!(recourse_result.is_ok());
        assert_eq!(
            recourse_result.as_ref().unwrap().0,
            NodeId::new(company_keys.pub_key(), bitcoin::Network::Testnet)
        );
        assert!(matches!(
            recourse_result.as_ref().unwrap().1,
            Some(BillAction::Recourse(_))
        ));
        assert!(recourse_block.validate_plaintext_hash(&bill_keys.get_private_key()));
    }

    #[test]
    fn verify_and_get_signer_baseline_wrong_key() {
        let bill_keys = BcrKeys::new();
        let company_keys = BcrKeys::new();
        let identity_keys = BcrKeys::new();
        let bill_keys_obj = BcrKeys::from_private_key(&bill_keys.get_private_key());

        let mut bill = empty_bitcredit_bill();
        bill.drawer = bill_identified_participant_only_node_id(NodeId::new(
            BcrKeys::new().pub_key(),
            bitcoin::Network::Testnet,
        )); //company is drawer

        let block = BillBlock::create_legacy_block_for_issue(
            bill_id_test(),
            Sha256Hash::new("genesis"),
            &BillIssueBlockData::try_from_bill(
                bill,
                Some(BillSignatoryBlockData {
                    node_id: node_id_test(),
                    name: Some(Name::new("signatory name").unwrap()),
                }),
                test_ts(),
                signed_identity_proof_test(),
            )
            .unwrap(),
            &identity_keys,
            Some(&company_keys),
            &bill_keys,
            test_ts(),
        )
        .unwrap();

        let result = block.verify_and_get_signer(&bill_keys_obj);
        assert!(result.is_err());
    }

    // Validation
    fn valid_bill_participant_block_data() -> BillParticipantBlockData {
        BillParticipantBlockData::Ident(BillIdentParticipantBlockData {
            t: ContactType::Person,
            node_id: node_id_test(),
            name: Name::new("Johanna Smith").unwrap(),
            postal_address: valid_address(),
        })
    }

    fn other_valid_bill_participant_block_data() -> BillParticipantBlockData {
        BillParticipantBlockData::Ident(BillIdentParticipantBlockData {
            t: ContactType::Person,
            node_id: node_id_test_other(),
            name: Name::new("John Smith").unwrap(),
            postal_address: valid_address(),
        })
    }

    fn valid_bill_identity_block_data() -> BillIdentParticipantBlockData {
        BillIdentParticipantBlockData {
            t: ContactType::Person,
            node_id: node_id_test(),
            name: Name::new("Johanna Smith").unwrap(),
            postal_address: valid_address(),
        }
    }

    fn other_valid_bill_identity_block_data() -> BillIdentParticipantBlockData {
        BillIdentParticipantBlockData {
            t: ContactType::Person,
            node_id: node_id_test_other(),
            name: Name::new("John Smith").unwrap(),
            postal_address: valid_address(),
        }
    }

    fn valid_bill_signatory_block_data() -> BillSignatoryBlockData {
        BillSignatoryBlockData {
            node_id: node_id_test(),
            name: Some(Name::new("Johanna Smith").unwrap()),
        }
    }

    pub fn valid_bill_issue_block_data() -> BillIssueBlockData {
        BillIssueBlockData {
            id: bill_id_test(),
            country_of_issuing: Country::AT,
            city_of_issuing: City::new("Vienna").unwrap(),
            drawee: other_valid_bill_identity_block_data(),
            drawer: valid_bill_identity_block_data(),
            payee: valid_bill_participant_block_data(),
            sum: SumV1::new_sat(500).expect("sat works"),
            maturity_date: Date::new("2025-11-12").unwrap(),
            issue_date: Date::new("2025-08-12").unwrap(),
            country_of_payment: Country::FR,
            city_of_payment: City::new("Paris").unwrap(),
            files: vec![],
            signatory: Some(valid_bill_signatory_block_data()),
            signing_timestamp: test_ts(),
            signing_address: valid_address(),
            signer_identity_proof: signed_identity_proof_test().into(),
        }
    }

    #[test]
    fn test_valid_bill_issue_block_data() {
        let bill = valid_bill_issue_block_data();
        assert_eq!(bill.validate(), Ok(()));
    }

    fn valid_req_to_accept_block_data() -> BillRequestToAcceptBlockData {
        BillRequestToAcceptBlockData {
            requester: valid_bill_participant_block_data(),
            signatory: Some(valid_bill_signatory_block_data()),
            signing_timestamp: test_ts(),
            signing_address: Some(valid_address()),
            signer_identity_proof: Some(signed_identity_proof_test().into()),
            acceptance_deadline_timestamp: test_ts() + 2 * ACCEPT_DEADLINE_SECONDS,
        }
    }

    #[test]
    fn test_valid_req_to_accept_block_data() {
        let accept = valid_req_to_accept_block_data();
        assert_eq!(accept.validate(), Ok(()));
    }

    fn valid_req_to_pay_block_data() -> BillRequestToPayBlockData {
        BillRequestToPayBlockData {
            requester: valid_bill_participant_block_data(),
            payment_data: BillPaymentBlockData {
                sum: SumV1::new_sat(500).expect("sat works"),
                payment_address: valid_payment_address_testnet(),
                payment_deadline: test_ts() + 2 * PAYMENT_DEADLINE_SECONDS,
            },
            signatory: Some(valid_bill_signatory_block_data()),
            signing_timestamp: test_ts(),
            signing_address: Some(valid_address()),
            signer_identity_proof: Some(signed_identity_proof_test().into()),
        }
    }

    #[test]
    fn test_valid_req_to_pay_block_data() {
        let accept = valid_req_to_pay_block_data();
        assert_eq!(accept.validate(), Ok(()));
    }

    fn valid_mint_block_data() -> BillMintBlockData {
        BillMintBlockData {
            endorser: valid_bill_participant_block_data(),
            endorsee: other_valid_bill_participant_block_data(),
            sum: SumV1::new_sat(500).expect("sat works"),
            signatory: Some(valid_bill_signatory_block_data()),
            signing_timestamp: test_ts(),
            signing_address: Some(valid_address()),
            signer_identity_proof: Some(signed_identity_proof_test().into()),
        }
    }

    #[test]
    fn test_valid_mint_block_data() {
        let accept = valid_mint_block_data();
        assert_eq!(accept.validate(), Ok(()));
    }

    fn valid_offer_to_sell_block_data() -> BillOfferToSellBlockData {
        BillOfferToSellBlockData {
            seller: valid_bill_participant_block_data(),
            buyer: other_valid_bill_participant_block_data(),
            payment_data: BillPaymentBlockData {
                sum: SumV1::new_sat(500).expect("sat works"),
                payment_address: valid_payment_address_testnet(),
                payment_deadline: test_ts() + 2 * DAY_IN_SECS,
            },
            signatory: Some(valid_bill_signatory_block_data()),
            signing_timestamp: test_ts(),
            signing_address: Some(valid_address()),
            signer_identity_proof: Some(signed_identity_proof_test().into()),
        }
    }

    #[test]
    fn test_valid_offer_to_sell_block_data() {
        let accept = valid_offer_to_sell_block_data();
        assert_eq!(accept.validate(), Ok(()));
    }

    fn valid_sell_block_data() -> BillSellBlockData {
        BillSellBlockData {
            seller: valid_bill_participant_block_data(),
            buyer: other_valid_bill_participant_block_data(),
            signatory: Some(valid_bill_signatory_block_data()),
            signing_timestamp: test_ts(),
            signing_address: Some(valid_address()),
            signer_identity_proof: Some(signed_identity_proof_test().into()),
        }
    }

    #[test]
    fn test_valid_sell_block_data() {
        let accept = valid_sell_block_data();
        assert_eq!(accept.validate(), Ok(()));
    }

    fn valid_endorse_block_data() -> BillEndorseBlockData {
        BillEndorseBlockData {
            endorser: valid_bill_participant_block_data(),
            endorsee: other_valid_bill_participant_block_data(),
            signatory: Some(valid_bill_signatory_block_data()),
            signing_timestamp: test_ts(),
            signing_address: Some(valid_address()),
            signer_identity_proof: Some(signed_identity_proof_test().into()),
        }
    }

    #[test]
    fn test_valid_endorse_block_data() {
        let accept = valid_endorse_block_data();
        assert_eq!(accept.validate(), Ok(()));
    }

    fn valid_req_to_recourse_block_data() -> BillRequestRecourseBlockData {
        BillRequestRecourseBlockData {
            recourser: valid_bill_participant_block_data(),
            recoursee: other_valid_bill_identity_block_data(),
            payment_data: BillPaymentBlockData {
                sum: SumV1::new_sat(500).expect("sat works"),
                payment_address: valid_payment_address_testnet(),
                payment_deadline: test_ts() + 2 * RECOURSE_DEADLINE_SECONDS,
            },
            recourse_reason: BillRecourseReasonBlockData::Pay,
            signatory: Some(valid_bill_signatory_block_data()),
            signing_timestamp: test_ts(),
            signing_address: Some(valid_address()),
            signer_identity_proof: Some(signed_identity_proof_test().into()),
        }
    }

    #[test]
    fn test_valid_req_to_recourse_block_data() {
        let accept = valid_req_to_recourse_block_data();
        assert_eq!(accept.validate(), Ok(()));
    }

    fn valid_recourse_block_data() -> BillRecourseBlockData {
        BillRecourseBlockData {
            recourser: BillParticipantBlockData::Ident(valid_bill_identity_block_data()),
            recoursee: other_valid_bill_identity_block_data(),
            signatory: Some(valid_bill_signatory_block_data()),
            signing_timestamp: test_ts(),
            signing_address: Some(valid_address()),
            signer_identity_proof: Some(signed_identity_proof_test().into()),
        }
    }

    #[test]
    fn test_valid_recourse_block_data() {
        let accept = valid_recourse_block_data();
        assert_eq!(accept.validate(), Ok(()));
    }

    #[test]
    fn test_truncate_from_mid_chain() {
        use crate::protocol::blockchain::Blockchain;
        use crate::protocol::blockchain::bill::chain::BillBlockchain;

        let keys = BcrKeys::new();
        let bill_keys = BcrKeys::new();
        let ts = test_ts();

        let block1 = BillBlock::new(
            bill_id_test(),
            BlockId::first(),
            Sha256Hash::new("genesis"),
            Vec::new(),
            BillOpCode::Issue,
            &keys,
            None,
            &bill_keys,
            ts,
            Sha256Hash::new("ph1"),
        )
        .unwrap();

        let block2 = BillBlock::new(
            bill_id_test(),
            BlockId::next_from_previous_block_id(&block1.id),
            block1.hash.clone(),
            Vec::new(),
            BillOpCode::Issue,
            &keys,
            None,
            &bill_keys,
            ts + 1,
            Sha256Hash::new("ph2"),
        )
        .unwrap();

        let block3 = BillBlock::new(
            bill_id_test(),
            BlockId::next_from_previous_block_id(&block2.id),
            block2.hash.clone(),
            Vec::new(),
            BillOpCode::Issue,
            &keys,
            None,
            &bill_keys,
            ts + 2,
            Sha256Hash::new("ph3"),
        )
        .unwrap();

        let mut chain =
            BillBlockchain::new_from_blocks(vec![block1.clone(), block2, block3]).unwrap();
        assert_eq!(chain.blocks().len(), 3);

        chain.truncate_from(BlockId::next_from_previous_block_id(&BlockId::first()));
        assert_eq!(chain.blocks().len(), 1);
        assert_eq!(chain.blocks()[0].id, block1.id);
    }

    #[test]
    fn test_truncate_from_genesis() {
        use crate::protocol::blockchain::Blockchain;
        use crate::protocol::blockchain::bill::chain::BillBlockchain;

        let keys = BcrKeys::new();
        let bill_keys = BcrKeys::new();
        let ts = test_ts();

        let block1 = BillBlock::new(
            bill_id_test(),
            BlockId::first(),
            Sha256Hash::new("genesis"),
            Vec::new(),
            BillOpCode::Issue,
            &keys,
            None,
            &bill_keys,
            ts,
            Sha256Hash::new("ph1"),
        )
        .unwrap();

        let block2 = BillBlock::new(
            bill_id_test(),
            BlockId::next_from_previous_block_id(&block1.id),
            block1.hash.clone(),
            Vec::new(),
            BillOpCode::Issue,
            &keys,
            None,
            &bill_keys,
            ts + 1,
            Sha256Hash::new("ph2"),
        )
        .unwrap();

        let mut chain = BillBlockchain::new_from_blocks(vec![block1, block2]).unwrap();
        chain.truncate_from(BlockId::first());
        assert_eq!(chain.blocks().len(), 0);
    }

    #[test]
    fn test_truncate_from_beyond_end() {
        use crate::protocol::blockchain::Blockchain;
        use crate::protocol::blockchain::bill::chain::BillBlockchain;

        let keys = BcrKeys::new();
        let bill_keys = BcrKeys::new();
        let ts = test_ts();

        let block1 = BillBlock::new(
            bill_id_test(),
            BlockId::first(),
            Sha256Hash::new("genesis"),
            Vec::new(),
            BillOpCode::Issue,
            &keys,
            None,
            &bill_keys,
            ts,
            Sha256Hash::new("ph1"),
        )
        .unwrap();

        let block2 = BillBlock::new(
            bill_id_test(),
            BlockId::next_from_previous_block_id(&block1.id),
            block1.hash.clone(),
            Vec::new(),
            BillOpCode::Issue,
            &keys,
            None,
            &bill_keys,
            ts + 1,
            Sha256Hash::new("ph2"),
        )
        .unwrap();

        let mut chain = BillBlockchain::new_from_blocks(vec![block1, block2]).unwrap();
        chain.truncate_from(BlockId::first().add(10));
        assert_eq!(chain.blocks().len(), 2);
    }

    fn check_bill_payload_codec<V1, V2>(
        op_code: BillOpCode,
        legacy: &V1,
        expected_files: &[File],
        files: impl Fn(&mut V2) -> &mut Vec<File>,
    ) -> V2
    where
        V1: borsh::BorshSerialize + serde::Serialize,
        V2: BlockPayloadCodec<OpCode = BillOpCode>
            + std::fmt::Debug
            + PartialEq
            + Clone
            + serde::Serialize,
    {
        let legacy_bytes = borsh::to_vec(legacy).unwrap();
        assert_eq!(
            bill_payload_to_original_json(&op_code, 1, &legacy_bytes,).unwrap(),
            serde_json::to_value(legacy).unwrap(),
        );
        let mut current = decode_payload::<V2>(&op_code, 1, &legacy_bytes).unwrap();
        assert_eq!(V2::CURRENT_VERSION, 2);
        assert_eq!(V2::SUPPORTED_VERSIONS, &[1, 2]);
        // Legacy files must be preserved, or default to an empty vector for operations without files
        assert_eq!(files(&mut current).as_slice(), expected_files,);
        let current_bytes = current.encode_current().unwrap();
        assert_eq!(
            bill_payload_to_original_json(&op_code, 2, &current_bytes,).unwrap(),
            serde_json::to_value(&current).unwrap(),
        );
        // Roundtrip the normalized payload
        assert_eq!(
            decode_payload::<V2>(&op_code, 2, &current_bytes,).unwrap(),
            current,
        );
        // Verify that nonempty attachments survive V2 serialization and deserialization
        let mut with_files = current.clone();
        files(&mut with_files).push(payload_test_file());
        let with_files_bytes = with_files.encode_current().unwrap();
        assert_eq!(
            bill_payload_to_original_json(&op_code, 2, &with_files_bytes,).unwrap(),
            serde_json::to_value(&with_files).unwrap(),
        );
        assert_ne!(with_files_bytes, current_bytes);
        assert_eq!(
            decode_payload::<V2>(&op_code, 2, &with_files_bytes,).unwrap(),
            with_files,
        );

        // Unknown payload versions remain distinguishable
        assert!(matches!(
            decode_payload::<V2>(&op_code, 258, &current_bytes,),
            Err(Error::UnsupportedBlockPayloadVersion { version: 258 }),
        ));
        // Version zero is invalid
        assert!(matches!(
            decode_payload::<V2>(&op_code, 0, &current_bytes,),
            Err(Error::BlockInvalid),
        ));
        // Select an opcode that cannot match this type
        let wrong_op = if V2::matches_op_code(&BillOpCode::Issue) {
            BillOpCode::Accept
        } else {
            BillOpCode::Issue
        };
        assert!(matches!(
            decode_payload::<V2>(&wrong_op, 1, &legacy_bytes,),
            Err(Error::InvalidBlockOp),
        ));
        assert!(matches!(
            bill_payload_to_original_json(&op_code, 258, &current_bytes,),
            Err(Error::UnsupportedBlockPayloadVersion { version: 258 }),
        ));
        assert!(matches!(
            bill_payload_to_original_json(&op_code, 0, &current_bytes,),
            Err(Error::BlockInvalid),
        ));

        // Both schemas must consume the entire input
        for (version, mut bytes) in [(1, legacy_bytes.clone()), (2, current_bytes)] {
            bytes.push(0xff);
            assert!(decode_payload::<V2>(&op_code, version, &bytes,).is_err());
            assert!(bill_payload_to_original_json(&op_code, version, &bytes,).is_err());
        }
        // Both historical and current payload versions
        // are supported by the production registry.
        assert!(require_supported_payload_version(&op_code, 1,).is_ok());
        assert!(require_supported_payload_version(&op_code, 2,).is_ok());
        assert!(matches!(
            require_supported_payload_version(&op_code, 258,),
            Err(Error::UnsupportedBlockPayloadVersion { version: 258 }),
        ));
        // Production encoding uses the current payload inside a versioned envelope
        let (encoding, bytes) = encode_payload_for_write(&op_code, &current).unwrap();
        assert_eq!(
            encoding,
            BlockDataEncoding::Versioned { payload_version: 2 },
        );
        assert_eq!(bytes, current.encode_current().unwrap(),);
        // The historical representation is untouched
        assert_eq!(borsh::to_vec(legacy).unwrap(), legacy_bytes,);
        current
    }

    #[test]
    fn bill_payload_issue_codec() {
        let mut legacy = valid_bill_issue_block_data();
        legacy.files.push(payload_test_file());
        let mut current = check_bill_payload_codec::<_, BillIssueBlockDataV2>(
            BillOpCode::Issue,
            &legacy,
            &legacy.files,
            |data| &mut data.files,
        );
        assert_eq!(
            current.amount,
            Amount {
                amount: legacy.sum.amount(),
                unit: DEFAULT_CURRENCY_UNIT,
            },
        );
        assert_eq!(current.id, legacy.id);
        assert_eq!(current.drawer, legacy.drawer);
        assert_eq!(current.drawee, legacy.drawee);
        assert_eq!(current.payee, legacy.payee);

        // V1 has no corresponding text fields
        assert_eq!(current.arbitration_offer_text, None);
        assert_eq!(current.bill_text, None);
        // Both fields can be populated in V2 without introducing another serialized schema
        current.arbitration_offer_text = Some("Example arbitration offer".to_owned());
        current.bill_text = Some("Example bill text".to_owned());
        let bytes = current.encode_current().unwrap();
        assert_eq!(
            decode_payload::<BillIssueBlockDataV2>(&BillOpCode::Issue, 2, &bytes,).unwrap(),
            current,
        );
        // Explicitly empty and absent are distinct
        current.bill_text = Some(String::new());
        let bytes = current.encode_current().unwrap();
        let decoded =
            decode_payload::<BillIssueBlockDataV2>(&BillOpCode::Issue, 2, &bytes).unwrap();
        assert_eq!(decoded.bill_text, Some(String::new()));
        assert_eq!(decoded, current);
    }

    #[test]
    fn monetary_mint_payload_codec() {
        let legacy = valid_mint_block_data();
        let current = check_bill_payload_codec::<_, BillMintBlockDataV2>(
            BillOpCode::Mint,
            &legacy,
            &[],
            |data| &mut data.files,
        );
        assert_eq!(
            current.amount,
            Amount {
                amount: legacy.sum.amount(),
                unit: DEFAULT_CURRENCY_UNIT,
            },
        );
        assert_eq!(current.endorser, legacy.endorser);
        assert_eq!(current.endorsee, legacy.endorsee);
    }

    fn assert_upcast_payment_data(current: &BillPaymentBlockDataV2, legacy: &BillPaymentBlockData) {
        let expected = Amount {
            amount: legacy.sum.amount(),
            unit: DEFAULT_CURRENCY_UNIT,
        };
        assert_eq!(current.amount.amount(), expected);
        assert_eq!(current.amount.rate(), sat_identity_rate());
        assert_eq!(current.settlement_amount, expected);
        assert_eq!(current.payment_address, legacy.payment_address,);
        assert_eq!(current.payment_deadline, legacy.payment_deadline,);
    }

    #[test]
    fn monetary_request_to_pay_payload_codec() {
        let legacy = valid_req_to_pay_block_data();
        let current = check_bill_payload_codec::<_, BillRequestToPayBlockDataV2>(
            BillOpCode::RequestToPay,
            &legacy,
            &[],
            |data| &mut data.files,
        );
        assert_upcast_payment_data(&current.payment_data, &legacy.payment_data);
        assert_eq!(current.requester, legacy.requester);
    }

    #[test]
    fn monetary_offer_to_sell_payload_codec() {
        let legacy = valid_offer_to_sell_block_data();
        let current = check_bill_payload_codec::<_, BillOfferToSellBlockDataV2>(
            BillOpCode::OfferToSell,
            &legacy,
            &[],
            |data| &mut data.files,
        );
        assert_upcast_payment_data(&current.payment_data, &legacy.payment_data);
        assert_eq!(current.seller, legacy.seller);
        assert_eq!(current.buyer, legacy.buyer);
    }

    #[test]
    fn monetary_request_recourse_payload_codec() {
        let legacy = valid_req_to_recourse_block_data();
        let current = check_bill_payload_codec::<_, BillRequestRecourseBlockDataV2>(
            BillOpCode::RequestRecourse,
            &legacy,
            &[],
            |data| &mut data.files,
        );
        assert_upcast_payment_data(&current.payment_data, &legacy.payment_data);
        assert_eq!(current.recourse_reason, legacy.recourse_reason,);
        assert_eq!(current.recourser, legacy.recourser);
        assert_eq!(current.recoursee, legacy.recoursee);
    }

    #[test]
    fn monetary_legacy_reference_rate_is_not_a_payment_rate() {
        let mut legacy = valid_req_to_pay_block_data();
        legacy.payment_data.sum = SumV1::new(
            1500,
            CurrencyV1::sat(),
            "1021.00".parse::<ExchangeRateV1>().unwrap(),
        )
        .unwrap();
        let current = check_bill_payload_codec::<_, BillRequestToPayBlockDataV2>(
            BillOpCode::RequestToPay,
            &legacy,
            &[],
            |data| &mut data.files,
        );
        assert_upcast_payment_data(&current.payment_data, &legacy.payment_data);
        assert_eq!(current.payment_data.settlement_amount.amount, 1500,);
        assert_eq!(current.payment_data.amount.rate().rate, Decimal::ONE,);
    }

    fn check_attachment_only_codec<V1, V2>(
        op_code: BillOpCode,
        legacy: &V1,
        files: impl Fn(&mut V2) -> &mut Vec<File>,
    ) where
        V1: borsh::BorshSerialize + serde::Serialize,
        V2: BlockPayloadCodec<OpCode = BillOpCode>
            + std::fmt::Debug
            + PartialEq
            + Clone
            + serde::Serialize,
    {
        let current = check_bill_payload_codec::<V1, V2>(op_code.clone(), legacy, &[], files);
        let mut expected = borsh::to_vec(legacy).unwrap();
        expected.extend_from_slice(&0u32.to_le_bytes());
        assert_eq!(
            current.encode_current().unwrap(),
            expected,
            "Unexpected V2 wire layout for {op_code:?}",
        );
    }

    fn valid_accept_payload_for_codec_test() -> BillAcceptBlockData {
        BillAcceptBlockData {
            accepter: valid_bill_identity_block_data(),
            signatory: Some(valid_bill_signatory_block_data()),
            signing_timestamp: test_ts(),
            signing_address: valid_address(),
            signer_identity_proof: signed_identity_proof_test().into(),
        }
    }

    #[test]
    fn bill_payload_accept_codec() {
        check_attachment_only_codec::<_, BillAcceptBlockDataV2>(
            BillOpCode::Accept,
            &valid_accept_payload_for_codec_test(),
            |data| &mut data.files,
        );
    }

    #[test]
    fn bill_payload_endorse_codec() {
        check_attachment_only_codec::<_, BillEndorseBlockDataV2>(
            BillOpCode::Endorse,
            &valid_endorse_block_data(),
            |data| &mut data.files,
        );
    }

    #[test]
    fn bill_payload_request_to_accept_codec() {
        check_attachment_only_codec::<_, BillRequestToAcceptBlockDataV2>(
            BillOpCode::RequestToAccept,
            &valid_req_to_accept_block_data(),
            |data| &mut data.files,
        );
    }

    #[test]
    fn bill_payload_sell_codec() {
        check_attachment_only_codec::<_, BillSellBlockDataV2>(
            BillOpCode::Sell,
            &valid_sell_block_data(),
            |data| &mut data.files,
        );
    }

    #[test]
    fn bill_payload_reject_codec() {
        let legacy = BillRejectBlockData {
            rejecter: valid_bill_identity_block_data(),
            signatory: Some(valid_bill_signatory_block_data()),
            signing_timestamp: test_ts(),
            signing_address: valid_address(),
            signer_identity_proof: signed_identity_proof_test().into(),
        };

        for op_code in [
            BillOpCode::RejectToAccept,
            BillOpCode::RejectToPay,
            BillOpCode::RejectToPayRecourse,
        ] {
            check_attachment_only_codec::<_, BillRejectBlockDataV2>(op_code, &legacy, |data| {
                &mut data.files
            });
        }
    }

    #[test]
    fn bill_payload_reject_to_buy_codec() {
        let legacy = BillRejectToBuyBlockData {
            rejecter: valid_bill_participant_block_data(),
            signatory: Some(valid_bill_signatory_block_data()),
            signing_timestamp: test_ts(),
            signing_address: Some(valid_address()),
            signer_identity_proof: Some(signed_identity_proof_test().into()),
        };
        check_attachment_only_codec::<_, BillRejectToBuyBlockDataV2>(
            BillOpCode::RejectToBuy,
            &legacy,
            |data| &mut data.files,
        );
    }

    #[test]
    fn bill_payload_recourse_codec() {
        check_attachment_only_codec::<_, BillRecourseBlockDataV2>(
            BillOpCode::Recourse,
            &valid_recourse_block_data(),
            |data| &mut data.files,
        );
    }

    #[test]
    fn monetary_usd_payment_payload_roundtrip() {
        let legacy = valid_req_to_pay_block_data();
        let mut current = BillRequestToPayBlockDataV2::try_from(legacy).unwrap();
        let usd = CurrencyUnit::new("usd").unwrap();
        let nominal_amount = Amount {
            amount: 10_000,
            unit: usd,
        };
        let rate = ExchangeRate {
            rate: Decimal::from_str_exact("1005.005").unwrap(),
            base: usd,
            quote: DEFAULT_CURRENCY_UNIT,
        };
        current.payment_data = BillPaymentBlockDataV2::new(
            nominal_amount,
            rate,
            current.payment_data.payment_address,
            current.payment_data.payment_deadline,
        )
        .unwrap();
        assert_eq!(
            current.payment_data.settlement_amount,
            Amount {
                amount: 100_501,
                unit: DEFAULT_CURRENCY_UNIT,
            },
        );
        assert_eq!(current.payment_data.validate(), Ok(()),);
        let bytes = current.encode_current().unwrap();
        let decoded =
            decode_payload::<BillRequestToPayBlockDataV2>(&BillOpCode::RequestToPay, 2, &bytes)
                .unwrap();
        assert_eq!(decoded, current);
        assert_eq!(decoded.payment_data.amount.amount(), nominal_amount,);
        assert_eq!(decoded.payment_data.amount.rate(), rate,);
        assert_eq!(decoded.payment_data.validate(), Ok(()),);
    }

    #[test]
    fn monetary_inconsistent_settlement_is_invalid() {
        let legacy = valid_req_to_pay_block_data();
        let mut current = BillRequestToPayBlockDataV2::try_from(legacy).unwrap();
        // inconsistent data produced outside the normal payment constructor
        current.payment_data.settlement_amount.amount += 1;
        let bytes = current.encode_current().unwrap();
        let decoded =
            decode_payload::<BillRequestToPayBlockDataV2>(&BillOpCode::RequestToPay, 2, &bytes)
                .unwrap();
        assert_eq!(
            decoded.payment_data.validate(),
            Err(ProtocolValidationError::InvalidSum),
        );
        assert_eq!(decoded.validate(), Err(ProtocolValidationError::InvalidSum),);
    }

    fn assert_v2_block_can_be_read<V1, V2>(op_code: BillOpCode, payload: &V2)
    where
        V1: BlockPayloadCodec<OpCode = BillOpCode>,
        V2: BlockPayloadCodec<OpCode = BillOpCode> + std::fmt::Debug + PartialEq + serde::Serialize,
    {
        let plaintext = payload.encode_current().unwrap();
        let bill_keys = BcrKeys::new();
        let signer_keys = BcrKeys::new();
        let ciphertext = crypto::encrypt_ecies(&plaintext, &bill_keys.pub_key()).unwrap();
        let data = encode_block_data(
            BlockchainType::Bill,
            BlockDataEncoding::Versioned { payload_version: 2 },
            EncryptedBlockData {
                ciphertext,
                encrypted_chain_key: None,
            },
        )
        .unwrap();
        let block = BillBlock::new(
            bill_id_test(),
            BlockId::first(),
            Sha256Hash::new("genesis"),
            data,
            op_code,
            &signer_keys,
            None,
            &bill_keys,
            test_ts(),
            Sha256Hash::from_bytes(&plaintext),
        )
        .unwrap();
        // Cryptographically valid
        assert!(block.validate_hash());
        assert!(block.verify());
        assert!(
            block
                .try_validate_plaintext_hash(&bill_keys.get_private_key(),)
                .unwrap()
        );
        assert_eq!(block.payload_version().unwrap(), 2);
        // The existing V1 reader rejects V2
        assert!(matches!(
            block.get_decrypted_block::<V1>(&bill_keys),
            Err(Error::UnsupportedBlockPayloadVersion { version: 2 }),
        ));
        // Even selecting the V2 codec explicitly cannot bypass the production registry
        let decoded = block.get_decrypted_block::<V2>(&bill_keys).unwrap();
        assert_eq!(&decoded, payload);
        let wrapper = BillBlockPlaintextWrapper {
            block,
            plaintext_data_bytes: plaintext,
        };
        assert!(matches!(
            wrapper.decode_payload::<V1>(),
            Err(Error::UnsupportedBlockPayloadVersion { version: 2 }),
        ));
        let decoded = wrapper.decode_payload::<V2>().unwrap();
        assert_eq!(&decoded, payload);
        let json: serde_json::Value =
            serde_json::from_str(&wrapper.to_json_text().unwrap()).unwrap();

        assert_eq!(json["data"], serde_json::to_value(payload).unwrap(),);
        if matches!(wrapper.block.op_code(), BillOpCode::Issue) {
            let chain = BillBlockchain::new_from_blocks(vec![wrapper.block.clone()]).unwrap();
            let issue = chain.get_first_version_bill(&bill_keys).unwrap();
            assert_eq!(serde_json::to_value(&issue).unwrap(), json["data"],);
            assert_eq!(wrapper.get_bill_data().unwrap(), issue,);
            assert!(matches!(
                chain.get_legacy_issue_sum(&bill_keys),
                Err(Error::UnsupportedBlockPayloadVersion { version: 2 }),
            ));
        }
    }

    #[test]
    fn monetary_v2_block_can_be_read() {
        let mut issue = BillIssueBlockDataV2::try_from(valid_bill_issue_block_data()).unwrap();
        issue.amount = Amount {
            amount: 10_000,
            unit: CurrencyUnit::new("usd").unwrap(),
        };
        issue.arbitration_offer_text = Some("Example arbitration offer".to_owned());
        issue.bill_text = Some("Example bill text".to_owned());
        issue.files.push(payload_test_file());
        assert_v2_block_can_be_read::<BillIssueBlockData, BillIssueBlockDataV2>(
            BillOpCode::Issue,
            &issue,
        );
    }

    #[test]
    fn bill_payload_v2_accept_can_be_read() {
        let mut accept = BillAcceptBlockDataV2::from(valid_accept_payload_for_codec_test());
        accept.files.push(payload_test_file());
        assert_v2_block_can_be_read::<BillAcceptBlockData, BillAcceptBlockDataV2>(
            BillOpCode::Accept,
            &accept,
        );
    }

    fn assert_v2_validation_parity<V1, V2>(legacy: V1)
    where
        V1: Validate,
        V2: TryFrom<V1> + Validate,
        <V2 as TryFrom<V1>>::Error: std::fmt::Debug,
    {
        let expected = legacy.validate();
        let current = V2::try_from(legacy).unwrap();
        assert_eq!(current.validate(), expected);
    }

    #[test]
    fn v2_payload_validation_valid_data() {
        assert_v2_validation_parity::<_, BillIssueBlockDataV2>(valid_bill_issue_block_data());
        assert_v2_validation_parity::<_, BillEndorseBlockDataV2>(valid_endorse_block_data());
        assert_v2_validation_parity::<_, BillMintBlockDataV2>(valid_mint_block_data());
        assert_v2_validation_parity::<_, BillRequestToAcceptBlockDataV2>(
            valid_req_to_accept_block_data(),
        );
        assert_v2_validation_parity::<_, BillRequestToPayBlockDataV2>(valid_req_to_pay_block_data());
        assert_v2_validation_parity::<_, BillOfferToSellBlockDataV2>(
            valid_offer_to_sell_block_data(),
        );
        assert_v2_validation_parity::<_, BillSellBlockDataV2>(valid_sell_block_data());
        assert_v2_validation_parity::<_, BillRequestRecourseBlockDataV2>(
            valid_req_to_recourse_block_data(),
        );
        assert_v2_validation_parity::<_, BillRecourseBlockDataV2>(valid_recourse_block_data());
    }

    #[test]
    fn v2_payload_validation_invalid_participants() {
        let mut issue = valid_bill_issue_block_data();
        issue.payee = BillParticipantBlockData::Ident(issue.drawee.clone());
        assert_v2_validation_parity::<_, BillIssueBlockDataV2>(issue);
        let mut endorse = valid_endorse_block_data();
        endorse.endorsee = endorse.endorser.clone();
        assert_v2_validation_parity::<_, BillEndorseBlockDataV2>(endorse);
        let mut mint = valid_mint_block_data();
        mint.endorsee = mint.endorser.clone();
        assert_v2_validation_parity::<_, BillMintBlockDataV2>(mint);
        let mut offer = valid_offer_to_sell_block_data();
        offer.buyer = offer.seller.clone();
        assert_v2_validation_parity::<_, BillOfferToSellBlockDataV2>(offer);
        let mut sell = valid_sell_block_data();
        sell.buyer = sell.seller.clone();
        assert_v2_validation_parity::<_, BillSellBlockDataV2>(sell);
        let mut request_recourse = valid_req_to_recourse_block_data();
        request_recourse.recourser =
            BillParticipantBlockData::Ident(request_recourse.recoursee.clone());
        assert_v2_validation_parity::<_, BillRequestRecourseBlockDataV2>(request_recourse);
        let mut recourse = valid_recourse_block_data();
        recourse.recourser = BillParticipantBlockData::Ident(recourse.recoursee.clone());
        assert_v2_validation_parity::<_, BillRecourseBlockDataV2>(recourse);
    }

    #[test]
    fn v2_payload_validation_invalid_deadlines() {
        let mut request_accept = valid_req_to_accept_block_data();
        request_accept.acceptance_deadline_timestamp = Timestamp::zero();
        assert_v2_validation_parity::<_, BillRequestToAcceptBlockDataV2>(request_accept);
        let mut request_pay = valid_req_to_pay_block_data();
        request_pay.payment_data.payment_deadline = Timestamp::zero();
        assert_v2_validation_parity::<_, BillRequestToPayBlockDataV2>(request_pay);
        let mut offer = valid_offer_to_sell_block_data();
        offer.payment_data.payment_deadline = Timestamp::zero();
        assert_v2_validation_parity::<_, BillOfferToSellBlockDataV2>(offer);
        let mut request_recourse = valid_req_to_recourse_block_data();
        request_recourse.payment_data.payment_deadline = Timestamp::zero();
        assert_v2_validation_parity::<_, BillRequestRecourseBlockDataV2>(request_recourse);
    }

    #[test]
    fn v2_payload_validation_preserves_legacy_issue_rules() {
        let mut legacy = valid_bill_issue_block_data();
        legacy.sum = SumV1::new_sat_zero_allowed(0);
        // The legacy payload-local validator does not impose new monetary validation rules
        assert_eq!(legacy.validate(), Ok(()));
        let original_bytes = borsh::to_vec(&legacy).unwrap();
        // Legacy data must still decode successfully
        let current =
            decode_payload::<BillIssueBlockDataV2>(&BillOpCode::Issue, 1, &original_bytes).unwrap();
        assert_eq!(current.amount.amount, 0);
        assert_eq!(current.validate_legacy_rules(), Ok(()),);
        // A newly created V2 Issue must have a valid amount
        assert!(matches!(
            current.validate(),
            Err(ProtocolValidationError::InvalidAmount(_)),
        ));
        assert_eq!(borsh::to_vec(&legacy).unwrap(), original_bytes,);
    }

    #[test]
    fn v2_payload_reader_verifies_legacy_request_to_accept() {
        let bill_keys = get_bill_keys();
        let signer_keys = BcrKeys::new();
        let signer_node_id = NodeId::new(signer_keys.pub_key(), bitcoin::Network::Testnet);
        let previous = get_first_block();
        let mut legacy = valid_req_to_accept_block_data();

        // Use a participant whose signing key we actually have, with no company signatory
        legacy.requester = BillParticipantBlockData::Anon(BillAnonParticipantBlockData {
            node_id: signer_node_id.clone(),
        });
        legacy.signatory = None;
        legacy.signing_address = None;
        legacy.signer_identity_proof = None;
        assert_eq!(legacy.validate(), Ok(()));
        let original_plaintext = borsh::to_vec(&legacy).unwrap();

        // Use the normal production constructor that writes v1 legacy data
        let block = BillBlock::create_legacy_block_for_request_to_accept(
            previous.bill_id.clone(),
            &previous,
            &legacy,
            &signer_keys,
            None,
            &bill_keys,
            legacy.signing_timestamp,
        )
        .unwrap();
        let original_block_bytes = borsh::to_vec(&block).unwrap();
        assert_eq!(block.payload_version().unwrap(), 1);
        assert!(block.validate_hash());
        assert!(block.verify());
        assert!(block.validate_with_previous(&previous));
        assert!(
            block
                .try_validate_plaintext_hash(&bill_keys.get_private_key(),)
                .unwrap()
        );

        // normal encrypted V2 typed read of V1 data
        let current: BillRequestToAcceptBlockDataV2 =
            block.get_decrypted_block(&bill_keys).unwrap();
        assert_eq!(
            current,
            BillRequestToAcceptBlockDataV2::from(legacy.clone(),),
        );
        assert!(current.files.is_empty());
        assert_eq!(current.validate(), Ok(()));
        let (signer, action) = block.verify_and_get_signer(&bill_keys).unwrap();
        assert_eq!(signer, signer_node_id);
        assert_eq!(
            action,
            Some(BillAction::RequestAcceptance(
                legacy.acceptance_deadline_timestamp,
            )),
        );
        assert_eq!(
            block.get_nodes_from_block(&bill_keys).unwrap(),
            vec![signer_node_id],
        );
        // Normal history processing has the same acceptance deadline
        let history = block.get_history_from_block(&bill_keys).unwrap();
        assert_eq!(
            history.request_deadline,
            Some(legacy.acceptance_deadline_timestamp),
        );
        // Exported plaintext must be the original V1 bytes, not the serialized V2 representation
        let plaintext = block.get_decrypted_block_bytes(&bill_keys).unwrap();
        assert_eq!(plaintext, original_plaintext);
        let wrapper = BillBlockPlaintextWrapper {
            block: block.clone(),
            plaintext_data_bytes: plaintext,
        };
        let from_wrapper = wrapper
            .decode_payload::<BillRequestToAcceptBlockDataV2>()
            .unwrap();
        assert_eq!(from_wrapper, current);
        let wrapper_history = wrapper.get_history().unwrap();
        assert_eq!(wrapper_history.request_deadline, history.request_deadline,);
        // Neither decoding nor validation rewrites anything
        assert_eq!(borsh::to_vec(&block).unwrap(), original_block_bytes,);
    }

    #[test]
    fn payment_instruction_preserves_legacy_settlement_basis() {
        let bill_keys = BcrKeys::new();
        let signer_keys = BcrKeys::new();
        let issue = payment_instruction_test_issue(&bill_keys, &signer_keys);
        let mut request_to_pay = valid_req_to_pay_block_data();
        let mut offer_to_sell = valid_offer_to_sell_block_data();
        let mut request_recourse = valid_req_to_recourse_block_data();

        // use a different request amount and a nonidentity legacy reference rate
        let legacy_sum = SumV1::new(
            500,
            CurrencyV1::sat(),
            "1021.00".parse::<ExchangeRateV1>().unwrap(),
        )
        .unwrap();
        request_to_pay.payment_data.sum = legacy_sum.clone();
        offer_to_sell.payment_data.sum = legacy_sum.clone();
        request_recourse.payment_data.sum = legacy_sum;

        let request_to_pay_block = BillBlock::create_legacy_block_for_request_to_pay(
            issue.bill_id.clone(),
            &issue,
            &request_to_pay,
            &signer_keys,
            None,
            &bill_keys,
            request_to_pay.signing_timestamp,
        )
        .unwrap();
        let offer_to_sell_block = BillBlock::create_legacy_block_for_offer_to_sell(
            issue.bill_id.clone(),
            &issue,
            &offer_to_sell,
            &signer_keys,
            None,
            &bill_keys,
            offer_to_sell.signing_timestamp,
        )
        .unwrap();
        let request_recourse_block = BillBlock::create_legacy_block_for_request_recourse(
            issue.bill_id.clone(),
            &issue,
            &request_recourse,
            &signer_keys,
            None,
            &bill_keys,
            request_recourse.signing_timestamp,
        )
        .unwrap();

        for (block, payment_data, expected_sats) in [
            (request_to_pay_block, request_to_pay.payment_data, 1500),
            (offer_to_sell_block, offer_to_sell.payment_data, 500),
            (request_recourse_block, request_recourse.payment_data, 500),
        ] {
            assert_eq!(block.payload_version().unwrap(), 1);
            assert!(block.validate_hash());
            assert!(block.verify());

            let chain =
                BillBlockchain::new_from_blocks(vec![issue.clone(), block.clone()]).unwrap();
            let face_amount = chain.get_first_version_bill(&bill_keys).unwrap().amount;
            assert_eq!(face_amount, chain_money_sat(1500),);
            assert!(
                block
                    .validate_money_for_bill(&face_amount, &bill_keys,)
                    .is_ok()
            );
            assert!(matches!(
                block.validate_money_for_bill(&chain_money_usd(10_000), &bill_keys,),
                Err(Error::BlockDataInvalid(
                    ProtocolValidationError::InvalidCurrency,
                )),
            ));
            let original_bytes = borsh::to_vec(&block).unwrap();
            let instruction = chain.get_payment_instruction(block.id, &bill_keys).unwrap();
            match block.op_code() {
                BillOpCode::OfferToSell => {
                    let state = chain
                        .is_last_offer_to_sell_block_waiting_for_payment(
                            &bill_keys,
                            block.timestamp(),
                        )
                        .unwrap();
                    let OfferToSellWaitingForPayment::Yes(info) = state else {
                        panic!("expected sale waiting state");
                    };
                    assert_eq!(info.instruction, instruction);
                    assert_eq!(info.block_id, block.id());
                }

                BillOpCode::RequestRecourse => {
                    let state = chain
                        .is_last_request_to_recourse_block_waiting_for_payment(
                            &bill_keys,
                            block.timestamp(),
                        )
                        .unwrap();
                    let RecourseWaitingForPayment::Yes(info) = state else {
                        panic!("expected recourse waiting state");
                    };
                    assert_eq!(info.instruction, instruction);
                    assert_eq!(info.block_id, block.id());
                }

                BillOpCode::RequestToPay => {
                    assert_eq!(instruction.settlement_amount.amount, 1500,);
                }

                _ => unreachable!(),
            }
            let history = block.get_history_from_block(&bill_keys).unwrap();
            let history_payment = history.payment_data.as_ref().unwrap();
            assert_eq!(
                history_payment.rated_amount.amount(),
                Amount {
                    amount: 500,
                    unit: DEFAULT_CURRENCY_UNIT,
                },
            );
            assert_eq!(history_payment.rated_amount.rate(), sat_identity_rate(),);
            assert_eq!(history_payment.recorded_settlement_amount, None,);
            assert_eq!(history_payment.payment_address, instruction.payment_address,);
            assert_eq!(
                instruction.settlement_amount,
                Amount {
                    amount: expected_sats,
                    unit: DEFAULT_CURRENCY_UNIT,
                },
            );
            assert_eq!(
                instruction.rated_amount.amount(),
                instruction.settlement_amount,
            );
            assert_eq!(instruction.rated_amount.rate(), sat_identity_rate(),);
            assert_eq!(instruction.payment_address, payment_data.payment_address,);
            assert_eq!(instruction.payment_deadline, payment_data.payment_deadline,);
            assert_eq!(
                borsh::to_vec(chain.get_latest_block()).unwrap(),
                original_bytes,
            );
            let wrapper = BillBlockPlaintextWrapper {
                block: block.clone(),
                plaintext_data_bytes: block.get_decrypted_block_bytes(&bill_keys).unwrap(),
            };
            let plaintext_history = wrapper.get_history().unwrap();
            assert_eq!(
                plaintext_history.payment_data.as_ref(),
                Some(history_payment),
            );
            assert_eq!(plaintext_history.request_deadline, history.request_deadline,);
        }
    }

    #[test]
    fn payment_instruction_requires_payment_request_block() {
        let bill_keys = BcrKeys::new();
        let signer_keys = BcrKeys::new();
        let issue = payment_instruction_test_issue(&bill_keys, &signer_keys);
        let chain = BillBlockchain::new_from_blocks(vec![issue.clone()]).unwrap();
        // Issue is not a payment request
        assert!(matches!(
            chain.get_payment_instruction(issue.id, &bill_keys,),
            Err(Error::InvalidBlockOp),
        ));
        // The requested block does not exist in this chain
        let missing_id = BlockId::next_from_previous_block_id(&issue.id);
        assert!(matches!(
            chain.get_payment_instruction(missing_id, &bill_keys,),
            Err(Error::BlockInvalid),
        ));
    }

    #[test]
    fn payment_instruction_uses_recorded_v2_settlement() {
        let legacy = valid_req_to_pay_block_data();
        let usd = CurrencyUnit::new("usd").unwrap();
        let nominal_amount = Amount {
            amount: 10_000,
            unit: usd,
        };
        let rate = ExchangeRate {
            rate: Decimal::from_str_exact("1005.005").unwrap(),
            base: usd,
            quote: DEFAULT_CURRENCY_UNIT,
        };
        let payment = BillPaymentBlockDataV2::new(
            nominal_amount,
            rate,
            legacy.payment_data.payment_address,
            legacy.payment_data.payment_deadline,
        )
        .unwrap();
        let history_payment = BillHistoryBlockPaymentData::from_payment_data(&payment, 2).unwrap();
        assert_eq!(history_payment.rated_amount, payment.amount,);
        assert_eq!(
            history_payment.recorded_settlement_amount,
            Some(payment.settlement_amount),
        );
        assert_eq!(history_payment.payment_address, payment.payment_address,);
        assert_eq!(payment.validate(), Ok(()));
        let instruction = BillPaymentInstruction::from_payment_data(payment.clone()).unwrap();
        assert_eq!(
            instruction.settlement_amount,
            Amount {
                amount: 100_501,
                unit: DEFAULT_CURRENCY_UNIT,
            },
        );
        assert_eq!(instruction.settlement_amount, payment.settlement_amount,);
        assert_eq!(instruction.payment_address, payment.payment_address,);
        assert_eq!(instruction.payment_deadline, payment.payment_deadline,);
        assert_eq!(instruction.rated_amount, payment.amount,);
        assert_eq!(instruction.rated_amount.amount(), nominal_amount,);
        assert_eq!(instruction.rated_amount.rate(), rate,);
    }

    #[test]
    fn payment_instruction_rejects_non_sat_settlement() {
        let legacy = valid_req_to_pay_block_data();
        let mut payment = BillPaymentBlockDataV2::try_from(legacy.payment_data).unwrap();
        payment.settlement_amount.unit = CurrencyUnit::new("usd").unwrap();
        assert!(matches!(
            BillPaymentInstruction::from_payment_data(payment),
            Err(Error::BlockDataInvalid(
                ProtocolValidationError::InvalidCurrency,
            )),
        ));
    }

    #[test]
    fn payment_instruction_does_not_bypass_version_gate() {
        let bill_keys = BcrKeys::new();
        let signer_keys = BcrKeys::new();
        let issue = payment_instruction_test_issue(&bill_keys, &signer_keys);
        let request = BillRequestToPayBlockDataV2::try_from(valid_req_to_pay_block_data()).unwrap();
        let plaintext = request.encode_current().unwrap();
        let ciphertext = crypto::encrypt_ecies(&plaintext, &bill_keys.pub_key()).unwrap();
        for version in [3, 258] {
            let data = encode_block_data(
                BlockchainType::Bill,
                BlockDataEncoding::Versioned {
                    payload_version: version,
                },
                EncryptedBlockData {
                    ciphertext: ciphertext.clone(),
                    encrypted_chain_key: None,
                },
            )
            .unwrap();
            let block = BillBlock::new(
                issue.bill_id.clone(),
                BlockId::next_from_previous_block_id(&issue.id),
                issue.hash.clone(),
                data,
                BillOpCode::RequestToPay,
                &signer_keys,
                None,
                &bill_keys,
                request.signing_timestamp,
                Sha256Hash::from_bytes(&plaintext),
            )
            .unwrap();
            assert!(block.validate_hash());
            assert!(block.verify());
            assert!(block.validate_with_previous(&issue));
            assert!(
                block
                    .try_validate_plaintext_hash(&bill_keys.get_private_key(),)
                    .unwrap()
            );
            let chain =
                BillBlockchain::new_from_blocks(vec![issue.clone(), block.clone()]).unwrap();
            assert!(matches!(
                chain.get_payment_instruction(
                    block.id,
                    &bill_keys,
                ),
                Err(Error::UnsupportedBlockPayloadVersion {
                    version: unsupported_version,
                }) if unsupported_version == version,
            ));
            assert!(matches!(
                block.validate_money_for_bill(
                    &chain_money_sat(1500),
                    &bill_keys,
                ),
                Err(Error::UnsupportedBlockPayloadVersion {
                    version: unsupported_version,
                }) if unsupported_version == version,
            ));
            assert!(matches!(
                chain.get_chain_with_plaintext_block_data(
                    &bill_keys,
                ),
                Err(Error::UnsupportedBlockPayloadVersion {
                    version: unsupported_version,
                }) if unsupported_version == version,
            ));
        }
    }

    #[test]
    fn payment_instruction_preserves_legacy_zero_amount() {
        let legacy = valid_req_to_pay_block_data();
        let payment_data = BillPaymentBlockDataV2::try_from(legacy.payment_data).unwrap();
        let instruction = BillPaymentInstruction::from_legacy_request_to_pay(
            payment_data,
            Amount {
                amount: 0,
                unit: DEFAULT_CURRENCY_UNIT,
            },
        )
        .unwrap();
        assert_eq!(
            instruction.settlement_amount,
            Amount {
                amount: 0,
                unit: DEFAULT_CURRENCY_UNIT,
            },
        );
        assert_eq!(
            instruction.rated_amount.amount(),
            instruction.settlement_amount,
        );
        assert_eq!(instruction.rated_amount.rate(), sat_identity_rate(),);
    }

    #[test]
    fn nominal_bill_amount_creates_legacy_sat_issue_payload() {
        let mut bill = empty_bitcredit_bill();
        bill.amount = Amount {
            amount: 1500,
            unit: DEFAULT_CURRENCY_UNIT,
        };
        let payload =
            BillIssueBlockData::try_from_bill(bill, None, test_ts(), signed_identity_proof_test())
                .unwrap();
        assert_eq!(payload.sum, SumV1::new_sat(1500).unwrap(),);
    }

    #[test]
    fn nominal_usd_bill_cannot_use_legacy_issue_writer() {
        let mut bill = empty_bitcredit_bill();
        bill.amount = Amount {
            amount: 10_000,
            unit: CurrencyUnit::new("usd").unwrap(),
        };
        let result =
            BillIssueBlockData::try_from_bill(bill, None, test_ts(), signed_identity_proof_test());
        assert!(matches!(
            result,
            Err(ProtocolValidationError::InvalidCurrency),
        ));
    }

    #[test]
    fn monetary_signer_reader_preserves_legacy_request_to_pay() {
        let bill_keys = get_bill_keys();
        let signer_keys = BcrKeys::new();
        let signer_node_id = NodeId::new(signer_keys.pub_key(), bitcoin::Network::Testnet);
        let previous = get_first_block();
        let mut legacy = valid_req_to_pay_block_data();
        legacy.requester = BillParticipantBlockData::Anon(BillAnonParticipantBlockData {
            node_id: signer_node_id.clone(),
        });
        legacy.signatory = None;
        legacy.signing_address = None;
        legacy.signer_identity_proof = None;
        // Historical reference rate is not the payment rate
        legacy.payment_data.sum = SumV1::new(
            1500,
            CurrencyV1::sat(),
            "1021.00".parse::<ExchangeRateV1>().unwrap(),
        )
        .unwrap();
        let plaintext = borsh::to_vec(&legacy).unwrap();
        let block = BillBlock::create_legacy_block_for_request_to_pay(
            previous.bill_id.clone(),
            &previous,
            &legacy,
            &signer_keys,
            None,
            &bill_keys,
            legacy.signing_timestamp,
        )
        .unwrap();
        assert_eq!(block.payload_version().unwrap(), 1);
        assert!(block.validate_hash());
        assert!(block.verify());
        let (signer, action) = block.verify_and_get_signer(&bill_keys).unwrap();
        assert_eq!(signer, signer_node_id);
        assert_eq!(
            action,
            Some(BillAction::RequestToPay(
                sat_identity_rate(),
                legacy.payment_data.payment_deadline,
                None,
            )),
        );
        assert_eq!(
            block.get_decrypted_block_bytes(&bill_keys).unwrap(),
            plaintext,
        );
    }

    #[test]
    fn issue_reader_preserves_original_legacy_data() {
        let bill_keys = BcrKeys::new();
        let signer_keys = BcrKeys::new();
        let mut legacy = valid_bill_issue_block_data();
        legacy.sum = SumV1::new(
            1500,
            CurrencyV1::sat(),
            "1021.00".parse::<ExchangeRateV1>().unwrap(),
        )
        .unwrap();
        legacy.files.push(payload_test_file());
        let original_plaintext = borsh::to_vec(&legacy).unwrap();
        let block = BillBlock::create_legacy_block_for_issue(
            legacy.id.clone(),
            Sha256Hash::from_bytes(legacy.id.to_string().as_bytes()),
            &legacy,
            &signer_keys,
            None,
            &bill_keys,
            legacy.signing_timestamp,
        )
        .unwrap();
        assert_eq!(block.payload_version().unwrap(), 1);
        assert!(block.validate_hash());
        assert!(block.verify());
        let original_block_bytes = borsh::to_vec(&block).unwrap();
        let chain = BillBlockchain::new_from_blocks(vec![block.clone()]).unwrap();
        // Normal application reader uses shared money
        let current = chain.get_first_version_bill(&bill_keys).unwrap();
        assert_eq!(
            current,
            BillIssueBlockDataV2::try_from(legacy.clone(),).unwrap(),
        );
        assert_eq!(
            current.amount,
            Amount {
                amount: 1500,
                unit: DEFAULT_CURRENCY_UNIT,
            },
        );
        assert_eq!(current.files, legacy.files);
        assert_eq!(current.arbitration_offer_text, None);
        assert_eq!(current.bill_text, None);
        // Explicit compatibility reader retains all legacy monetary information
        assert_eq!(chain.get_legacy_issue_sum(&bill_keys).unwrap(), legacy.sum,);
        // Plaintext export remains byte-for-byte identical
        let wrappers = chain
            .get_chain_with_plaintext_block_data(&bill_keys)
            .unwrap();
        let wrapper = &wrappers[0];
        assert_eq!(wrapper.plaintext_data_bytes, original_plaintext,);
        assert_eq!(wrapper.get_bill_data().unwrap(), current,);
        // Developer JSON renders V1, not the upcast
        let json: serde_json::Value =
            serde_json::from_str(&wrapper.to_json_text().unwrap()).unwrap();
        assert_eq!(json["data"], serde_json::to_value(&legacy).unwrap(),);
        assert!(json["data"].get("sum").is_some());
        assert!(json["data"].get("amount").is_none());
        assert!(json["data"].get("arbitration_offer_text").is_none());
        assert!(json["data"].get("bill_text").is_none());
        // Reading did not rewrite the signed block
        assert_eq!(
            borsh::to_vec(chain.get_first_block()).unwrap(),
            original_block_bytes,
        );
    }

    #[test]
    fn chain_money_request_to_pay_must_match_face_amount() {
        let face_amount = chain_money_usd(10_000);
        let mut request =
            BillRequestToPayBlockDataV2::try_from(valid_req_to_pay_block_data()).unwrap();
        request.payment_data =
            chain_money_payment_data(&request.payment_data, face_amount, chain_money_usd_rate());
        assert!(check_v2_chain_money(&face_amount, BillOpCode::RequestToPay, &request,).is_ok());
        // Both amounts produce internally valid conversions but neither matches the original obligation
        for amount in [5000, 15_000] {
            request.payment_data = chain_money_payment_data(
                &request.payment_data,
                chain_money_usd(amount),
                chain_money_usd_rate(),
            );
            assert_eq!(request.payment_data.validate(), Ok(()),);
            assert!(matches!(
                check_v2_chain_money(&face_amount, BillOpCode::RequestToPay, &request,),
                Err(Error::BlockDataInvalid(
                    ProtocolValidationError::InvalidAmount(_),
                )),
            ));
        }
    }

    #[test]
    fn chain_money_offer_to_sell_must_match_currency() {
        let face_amount = chain_money_usd(10_000);
        let mut offer =
            BillOfferToSellBlockDataV2::try_from(valid_offer_to_sell_block_data()).unwrap();
        offer.payment_data = chain_money_payment_data(
            &offer.payment_data,
            chain_money_usd(9500),
            chain_money_usd_rate(),
        );
        assert!(check_v2_chain_money(&face_amount, BillOpCode::OfferToSell, &offer,).is_ok());
        // A valid SAT payment instruction is invalid as the price of this USD bill
        offer.payment_data = chain_money_payment_data(
            &offer.payment_data,
            chain_money_sat(9500),
            sat_identity_rate(),
        );
        assert_eq!(offer.payment_data.validate(), Ok(()),);
        assert!(matches!(
            check_v2_chain_money(&face_amount, BillOpCode::OfferToSell, &offer,),
            Err(Error::BlockDataInvalid(
                ProtocolValidationError::InvalidCurrency,
            )),
        ));
    }

    #[test]
    fn chain_money_recourse_depends_on_reason() {
        let face_amount = chain_money_usd(10_000);
        let mut request =
            BillRequestRecourseBlockDataV2::try_from(valid_req_to_recourse_block_data()).unwrap();
        request.recourse_reason = BillRecourseReasonBlockData::Accept;
        request.payment_data =
            chain_money_payment_data(&request.payment_data, face_amount, chain_money_usd_rate());
        // Acceptance recourse uses the face amount
        assert!(check_v2_chain_money(&face_amount, BillOpCode::RequestRecourse, &request,).is_ok());
        request.payment_data = chain_money_payment_data(
            &request.payment_data,
            chain_money_usd(8000),
            chain_money_usd_rate(),
        );
        assert!(matches!(
            check_v2_chain_money(&face_amount, BillOpCode::RequestRecourse, &request,),
            Err(Error::BlockDataInvalid(
                ProtocolValidationError::InvalidAmount(_),
            )),
        ));
        // Payment recourse retains its explicitly requested nominal amount
        request.recourse_reason = BillRecourseReasonBlockData::Pay;
        assert!(check_v2_chain_money(&face_amount, BillOpCode::RequestRecourse, &request,).is_ok());
        // Payment recourse must still use the bill currency
        request.payment_data = chain_money_payment_data(
            &request.payment_data,
            chain_money_sat(8000),
            sat_identity_rate(),
        );
        assert!(matches!(
            check_v2_chain_money(&face_amount, BillOpCode::RequestRecourse, &request,),
            Err(Error::BlockDataInvalid(
                ProtocolValidationError::InvalidCurrency,
            )),
        ));
    }

    #[test]
    fn chain_money_mint_must_match_bill_currency() {
        let face_amount = chain_money_usd(10_000);
        let mut mint = BillMintBlockDataV2::try_from(valid_mint_block_data()).unwrap();
        mint.amount = chain_money_usd(9500);
        assert!(check_v2_chain_money(&face_amount, BillOpCode::Mint, &mint,).is_ok());
        mint.amount = chain_money_sat(9500);
        assert!(matches!(
            check_v2_chain_money(&face_amount, BillOpCode::Mint, &mint,),
            Err(Error::BlockDataInvalid(
                ProtocolValidationError::InvalidCurrency,
            )),
        ));
        mint.amount = chain_money_usd(0);
        assert!(matches!(
            check_v2_chain_money(&face_amount, BillOpCode::Mint, &mint,),
            Err(Error::BlockDataInvalid(
                ProtocolValidationError::InvalidAmount(_),
            )),
        ));
    }

    #[test]
    fn chain_money_rejects_incorrect_recorded_settlement() {
        let face_amount = chain_money_usd(10_000);
        let mut request =
            BillRequestToPayBlockDataV2::try_from(valid_req_to_pay_block_data()).unwrap();
        request.payment_data =
            chain_money_payment_data(&request.payment_data, face_amount, chain_money_usd_rate());
        let expected = request.payment_data.settlement_amount;
        assert_eq!(expected.amount, 100_501);
        for sats in [100_500, 100_502] {
            request.payment_data.settlement_amount.amount = sats;
            assert!(matches!(
                check_v2_chain_money(&face_amount, BillOpCode::RequestToPay, &request,),
                Err(Error::BlockDataInvalid(ProtocolValidationError::InvalidSum,)),
            ));
        }
        // Restore the correct integer, but change the unit
        request.payment_data.settlement_amount = Amount {
            amount: expected.amount,
            unit: CurrencyUnit::new("usd").unwrap(),
        };
        assert!(matches!(
            check_v2_chain_money(&face_amount, BillOpCode::RequestToPay, &request,),
            Err(Error::BlockDataInvalid(ProtocolValidationError::InvalidSum,)),
        ));
    }

    #[test]
    fn chain_money_accepts_v2_sat_payment() {
        let face_amount = chain_money_sat(1500);
        let mut request =
            BillRequestToPayBlockDataV2::try_from(valid_req_to_pay_block_data()).unwrap();
        request.payment_data =
            chain_money_payment_data(&request.payment_data, face_amount, sat_identity_rate());
        assert!(check_v2_chain_money(&face_amount, BillOpCode::RequestToPay, &request,).is_ok());
    }

    #[test]
    fn chain_money_preserves_legacy_sat_rules() {
        let sat = chain_money_sat(1500);
        let usd = chain_money_usd(10_000);
        let no_plaintext = || -> Result<Vec<u8>> {
            panic!("legacy monetary validation must not decrypt");
        };
        for op_code in [
            BillOpCode::RequestToPay,
            BillOpCode::OfferToSell,
            BillOpCode::RequestRecourse,
            BillOpCode::Mint,
        ] {
            // Retain historical SAT semantics
            assert!(validate_continuation_money(&sat, &op_code, 1, no_plaintext,).is_ok());
            // A legacy monetary continuation cannot represent the obligation of a USD bill
            assert!(matches!(
                validate_continuation_money(&usd, &op_code, 1, no_plaintext,),
                Err(Error::BlockDataInvalid(
                    ProtocolValidationError::InvalidCurrency,
                )),
            ));
        }
        // No blanket version restriction is introduced for operations without monetary fields
        assert!(validate_continuation_money(&usd, &BillOpCode::Accept, 1, no_plaintext,).is_ok());
    }

    #[test]
    fn chain_money_preserves_version_errors() {
        let face_amount = chain_money_sat(1500);
        let no_plaintext = || -> Result<Vec<u8>> {
            panic!("unsupported version must not decode");
        };
        assert!(matches!(
            validate_continuation_money(&face_amount, &BillOpCode::RequestToPay, 258, no_plaintext,),
            Err(Error::UnsupportedBlockPayloadVersion { version: 258 }),
        ));
        assert!(matches!(
            validate_continuation_money(&face_amount, &BillOpCode::RequestToPay, 0, no_plaintext,),
            Err(Error::BlockInvalid),
        ));
    }

    #[test]
    fn production_writer_creates_usd_payment_request() {
        let bill_keys = BcrKeys::new();
        let signer_keys = BcrKeys::new();
        let mut issue = BillIssueBlockDataV2::try_from(valid_bill_issue_block_data()).unwrap();
        issue.amount = chain_money_usd(10_000);
        assert_eq!(issue.validate(), Ok(()));
        let chain = BillBlockchain::new(
            &issue,
            signer_keys.clone(),
            None,
            bill_keys.clone(),
            issue.signing_timestamp,
        )
        .unwrap();
        let first = chain.get_first_block();
        assert_eq!(first.payload_version().unwrap(), 2,);
        assert!(first.validate_hash());
        assert!(first.verify());
        assert!(
            first
                .try_validate_plaintext_hash(&bill_keys.get_private_key(),)
                .unwrap()
        );
        assert_eq!(chain.get_first_version_bill(&bill_keys).unwrap(), issue,);
        let mut request =
            BillRequestToPayBlockDataV2::try_from(valid_req_to_pay_block_data()).unwrap();
        request.payment_data =
            chain_money_payment_data(&request.payment_data, issue.amount, chain_money_usd_rate());
        assert_eq!(request.validate(), Ok(()));
        let request_block = BillBlock::create_block_for_request_to_pay(
            issue.id.clone(),
            first,
            &request,
            &signer_keys,
            None,
            &bill_keys,
            request.signing_timestamp,
        )
        .unwrap();
        assert_eq!(request_block.payload_version().unwrap(), 2,);
        assert!(request_block.validate_hash());
        assert!(request_block.verify());
        assert!(request_block.validate_with_previous(first));
        assert!(
            request_block
                .validate_money_for_bill(&issue.amount, &bill_keys,)
                .is_ok()
        );
        let chain =
            BillBlockchain::new_from_blocks(vec![first.clone(), request_block.clone()]).unwrap();
        let instruction = chain
            .get_payment_instruction(request_block.id(), &bill_keys)
            .unwrap();
        assert_eq!(instruction.rated_amount, request.payment_data.amount,);
        assert_eq!(instruction.settlement_amount, chain_money_sat(100_501),);
        let wrappers = chain
            .get_chain_with_plaintext_block_data(&bill_keys)
            .unwrap();
        assert_eq!(
            wrappers[0].plaintext_data_bytes,
            issue.encode_current().unwrap(),
        );
        assert_eq!(
            wrappers[1].plaintext_data_bytes,
            request.encode_current().unwrap(),
        );
    }

    #[test]
    fn production_writer_supports_legacy_sat_issue() {
        let bill_keys = BcrKeys::new();
        let signer_keys = BcrKeys::new();
        let issue = payment_instruction_test_issue(&bill_keys, &signer_keys);
        assert_eq!(issue.payload_version().unwrap(), 1);
        let chain = BillBlockchain::new_from_blocks(vec![issue.clone()]).unwrap();
        let face_amount = chain.get_first_version_bill(&bill_keys).unwrap().amount;
        let original_issue = borsh::to_vec(&issue).unwrap();
        let mut request =
            BillRequestToPayBlockDataV2::try_from(valid_req_to_pay_block_data()).unwrap();
        request.payment_data =
            chain_money_payment_data(&request.payment_data, face_amount, sat_identity_rate());
        let block = BillBlock::create_block_for_request_to_pay(
            issue.bill_id.clone(),
            &issue,
            &request,
            &signer_keys,
            None,
            &bill_keys,
            request.signing_timestamp,
        )
        .unwrap();
        assert_eq!(block.payload_version().unwrap(), 2);
        assert!(
            block
                .validate_money_for_bill(&face_amount, &bill_keys,)
                .is_ok()
        );
        let chain = BillBlockchain::new_from_blocks(vec![issue, block.clone()]).unwrap();
        let instruction = chain
            .get_payment_instruction(block.id(), &bill_keys)
            .unwrap();
        assert_eq!(instruction.settlement_amount, face_amount,);
        assert_eq!(instruction.rated_amount.rate(), sat_identity_rate(),);
        assert_eq!(
            borsh::to_vec(chain.get_first_block()).unwrap(),
            original_issue,
        );
        let wrappers = chain
            .get_chain_with_plaintext_block_data(&bill_keys)
            .unwrap();
        assert_eq!(wrappers[0].block.payload_version().unwrap(), 1,);
        assert_eq!(wrappers[1].block.payload_version().unwrap(), 2,);
    }

    #[test]
    fn production_writer_fails_inconsistent_usd_payment_request() {
        let bill_keys = BcrKeys::new();
        let signer_keys = BcrKeys::new();
        let mut issue = BillIssueBlockDataV2::try_from(valid_bill_issue_block_data()).unwrap();
        issue.amount = chain_money_usd(10_000);
        assert_eq!(issue.validate(), Ok(()));
        let chain = BillBlockchain::new(
            &issue,
            signer_keys.clone(),
            None,
            bill_keys.clone(),
            issue.signing_timestamp,
        )
        .unwrap();
        let first = chain.get_first_block();
        assert!(first.data().starts_with(&[0, 0, 0, 0, 0xff, 1, 2, 0]));
        assert_eq!(first.payload_version().unwrap(), 2,);
        assert!(first.validate_hash());
        assert!(first.verify());
        assert!(
            first
                .try_validate_plaintext_hash(&bill_keys.get_private_key(),)
                .unwrap()
        );
        assert_eq!(chain.get_first_version_bill(&bill_keys).unwrap(), issue,);
        let mut request =
            BillRequestToPayBlockDataV2::try_from(valid_req_to_pay_block_data()).unwrap();
        request.payment_data = chain_money_payment_data(
            &request.payment_data,
            chain_money_usd(5000),
            chain_money_usd_rate(),
        );
        assert_eq!(request.payment_data.validate(), Ok(()),);
        assert_eq!(request.validate(), Ok(()));
        let request_block = BillBlock::create_block_for_request_to_pay(
            issue.id.clone(),
            first,
            &request,
            &signer_keys,
            None,
            &bill_keys,
            request.signing_timestamp,
        )
        .unwrap();
        assert_eq!(request_block.payload_version().unwrap(), 2,);
        assert!(request_block.validate_hash());
        assert!(request_block.verify());
        assert!(request_block.validate_with_previous(first));
        assert!(matches!(
            request_block.validate_money_for_bill(&chain_money_usd(10_000), &bill_keys,),
            Err(Error::BlockDataInvalid(
                ProtocolValidationError::InvalidAmount(_),
            )),
        ));
    }
}
