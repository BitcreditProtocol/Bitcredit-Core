//! Version 2 bill operation payloads
//! The serialized field layouts are part of the signed blockchain protocol
//! Legacy V1 payloads are decoded and upcast without modifying the original signed bytes

use super::BillOpCode;
use super::BitcreditBill;
use super::block::{
    BillAcceptBlockData, BillEndorseBlockData, BillIdentParticipantBlockData, BillIssueBlockData,
    BillMintBlockData, BillOfferToSellBlockData, BillParticipantBlockData, BillPaymentBlockData,
    BillRecourseBlockData, BillRecourseReasonBlockData, BillRejectBlockData,
    BillRejectToBuyBlockData, BillRequestRecourseBlockData, BillRequestToAcceptBlockData,
    BillRequestToPayBlockData, BillSellBlockData, BillSignatoryBlockData,
    BillSignerIdentityProofBlockdata,
};
use crate::protocol::blockchain::payload::require_payload_version;
use crate::protocol::blockchain::{BlockPayloadCodec, Error, Result as BlockResult};
use crate::protocol::constants::{
    ACCEPT_DEADLINE_SECONDS, PAYMENT_DEADLINE_SECONDS, RECOURSE_DEADLINE_SECONDS,
};
use crate::protocol::money::validate_bill_amount;
use crate::protocol::money::{
    Amount, ExchangeRate, RatedAmount, calculate_settlement_amount, legacy_sat_amount,
    sat_identity_rate, validate_settlement_amount,
};
use crate::protocol::{
    BitcoinAddress, City, Country, Date, File, PostalAddress, ProtocolValidationError, Timestamp,
    Validate,
};
use crate::protocol::{EmailIdentityProofData, SignedIdentityProof};
use bcr_common::core::BillId;
use borsh_derive::{BorshDeserialize, BorshSerialize};
use serde::Serialize;

impl BillIssueBlockDataV2 {
    pub fn try_from_bill(
        value: BitcreditBill,
        signatory: Option<BillSignatoryBlockData>,
        timestamp: Timestamp,
        identity_proof: (SignedIdentityProof, EmailIdentityProofData),
    ) -> Result<Self, ProtocolValidationError> {
        validate_bill_amount(&value.amount)?;
        let signing_address = value.drawer.postal_address.clone();
        Ok(Self {
            id: value.id,
            country_of_issuing: value.country_of_issuing,
            city_of_issuing: value.city_of_issuing,
            drawee: value.drawee.into(),
            drawer: value.drawer.into(),
            payee: value.payee.into(),
            amount: value.amount,
            maturity_date: value.maturity_date,
            issue_date: value.issue_date,
            country_of_payment: value.country_of_payment,
            city_of_payment: value.city_of_payment,
            files: value.files,
            signatory,
            signing_timestamp: timestamp,
            signing_address,
            signer_identity_proof: identity_proof.into(),
            arbitration_offer_text: None,
            bill_text: None,
        })
    }
}

#[derive(BorshSerialize, BorshDeserialize, Serialize, Debug, Clone, PartialEq)]
pub struct BillPaymentBlockDataV2 {
    pub amount: RatedAmount,
    pub settlement_amount: Amount,
    #[borsh(
        serialize_with = "crate::protocol::serialization::serialize_bitcoin_address",
        deserialize_with = "crate::protocol::serialization::deserialize_bitcoin_address"
    )]
    pub payment_address: BitcoinAddress,
    pub payment_deadline: Timestamp,
}

impl BillPaymentBlockDataV2 {
    pub fn new(
        amount: Amount,
        rate: ExchangeRate,
        payment_address: BitcoinAddress,
        payment_deadline: Timestamp,
    ) -> Result<Self, ProtocolValidationError> {
        let settlement_amount = calculate_settlement_amount(amount, rate)?;
        let amount = amount.to_rate(rate)?;
        Ok(Self {
            amount,
            settlement_amount,
            payment_address,
            payment_deadline,
        })
    }
}

impl Validate for BillPaymentBlockDataV2 {
    fn validate(&self) -> Result<(), ProtocolValidationError> {
        validate_settlement_amount(&self.amount, &self.settlement_amount)
    }
}

impl TryFrom<BillPaymentBlockData> for BillPaymentBlockDataV2 {
    type Error = ProtocolValidationError;

    fn try_from(old: BillPaymentBlockData) -> Result<Self, Self::Error> {
        let nominal_amount = legacy_sat_amount(&old.sum)?;
        let amount = nominal_amount.to_rate(sat_identity_rate())?;
        // don't use new() here, since this is just for upcasting, not for validating new data
        Ok(Self {
            amount,
            settlement_amount: nominal_amount,
            payment_address: old.payment_address,
            payment_deadline: old.payment_deadline,
        })
    }
}

#[derive(BorshSerialize, BorshDeserialize, Serialize, Debug, Clone, PartialEq)]
pub struct BillIssueBlockDataV2 {
    pub id: BillId,
    pub country_of_issuing: Country,
    pub city_of_issuing: City,
    pub drawee: BillIdentParticipantBlockData,
    pub drawer: BillIdentParticipantBlockData,
    pub payee: BillParticipantBlockData,
    pub amount: Amount,
    pub maturity_date: Date,
    pub issue_date: Date,
    pub country_of_payment: Country,
    pub city_of_payment: City,
    pub files: Vec<File>,
    pub signatory: Option<BillSignatoryBlockData>,
    pub signing_timestamp: Timestamp,
    pub signing_address: PostalAddress,
    pub signer_identity_proof: BillSignerIdentityProofBlockdata,
    pub arbitration_offer_text: Option<String>,
    pub bill_text: Option<String>,
}

impl TryFrom<BillIssueBlockData> for BillIssueBlockDataV2 {
    type Error = ProtocolValidationError;

    fn try_from(old: BillIssueBlockData) -> Result<Self, Self::Error> {
        Ok(Self {
            id: old.id,
            country_of_issuing: old.country_of_issuing,
            city_of_issuing: old.city_of_issuing,
            drawee: old.drawee,
            drawer: old.drawer,
            payee: old.payee,
            amount: legacy_sat_amount(&old.sum)?,
            maturity_date: old.maturity_date,
            issue_date: old.issue_date,
            country_of_payment: old.country_of_payment,
            city_of_payment: old.city_of_payment,
            files: old.files,
            signatory: old.signatory,
            signing_timestamp: old.signing_timestamp,
            signing_address: old.signing_address,
            signer_identity_proof: old.signer_identity_proof,
            arbitration_offer_text: None,
            bill_text: None,
        })
    }
}

impl BillIssueBlockDataV2 {
    pub(super) fn validate_legacy_rules(&self) -> Result<(), ProtocolValidationError> {
        if self.drawee.node_id == self.payee.node_id() {
            return Err(ProtocolValidationError::DraweeCantBePayee);
        }
        Ok(())
    }
}

impl Validate for BillIssueBlockDataV2 {
    fn validate(&self) -> Result<(), ProtocolValidationError> {
        self.validate_legacy_rules()?;
        validate_bill_amount(&self.amount)?;
        Ok(())
    }
}

#[derive(BorshSerialize, BorshDeserialize, Serialize, Debug, Clone, PartialEq)]
pub struct BillRequestToPayBlockDataV2 {
    pub requester: BillParticipantBlockData,
    pub payment_data: BillPaymentBlockDataV2,
    pub signatory: Option<BillSignatoryBlockData>,
    pub signing_timestamp: Timestamp,
    pub signing_address: Option<PostalAddress>,
    pub signer_identity_proof: Option<BillSignerIdentityProofBlockdata>,
    pub files: Vec<File>,
}

impl TryFrom<BillRequestToPayBlockData> for BillRequestToPayBlockDataV2 {
    type Error = ProtocolValidationError;

    fn try_from(old: BillRequestToPayBlockData) -> Result<Self, Self::Error> {
        Ok(Self {
            requester: old.requester,
            payment_data: old.payment_data.try_into()?,
            signatory: old.signatory,
            signing_timestamp: old.signing_timestamp,
            signing_address: old.signing_address,
            signer_identity_proof: old.signer_identity_proof,
            files: Vec::new(),
        })
    }
}

impl BillRequestToPayBlockDataV2 {
    pub(super) fn validate_legacy_rules(&self) -> Result<(), ProtocolValidationError> {
        let minimum_deadline = self.signing_timestamp + PAYMENT_DEADLINE_SECONDS;
        if !minimum_deadline
            .deadline_is_at_or_after_end_of_day_of(&self.payment_data.payment_deadline)
        {
            return Err(ProtocolValidationError::DeadlineBeforeMinimum);
        }
        Ok(())
    }
}

impl Validate for BillRequestToPayBlockDataV2 {
    fn validate(&self) -> Result<(), ProtocolValidationError> {
        self.validate_legacy_rules()?;
        self.payment_data.validate()?;
        Ok(())
    }
}

#[derive(BorshSerialize, BorshDeserialize, Serialize, Debug, Clone, PartialEq)]
pub struct BillOfferToSellBlockDataV2 {
    pub seller: BillParticipantBlockData,
    pub buyer: BillParticipantBlockData,
    pub payment_data: BillPaymentBlockDataV2,
    pub signatory: Option<BillSignatoryBlockData>,
    pub signing_timestamp: Timestamp,
    pub signing_address: Option<PostalAddress>,
    pub signer_identity_proof: Option<BillSignerIdentityProofBlockdata>,
    pub files: Vec<File>,
}

impl TryFrom<BillOfferToSellBlockData> for BillOfferToSellBlockDataV2 {
    type Error = ProtocolValidationError;

    fn try_from(old: BillOfferToSellBlockData) -> Result<Self, Self::Error> {
        Ok(Self {
            seller: old.seller,
            buyer: old.buyer,
            payment_data: old.payment_data.try_into()?,
            signatory: old.signatory,
            signing_timestamp: old.signing_timestamp,
            signing_address: old.signing_address,
            signer_identity_proof: old.signer_identity_proof,
            files: Vec::new(),
        })
    }
}

impl BillOfferToSellBlockDataV2 {
    pub(super) fn validate_legacy_rules(&self) -> Result<(), ProtocolValidationError> {
        if self.buyer.node_id() == self.seller.node_id() {
            return Err(ProtocolValidationError::BuyerCantBeSeller);
        }
        if !self
            .signing_timestamp
            .deadline_is_at_or_after_end_of_day_of(&self.payment_data.payment_deadline)
        {
            return Err(ProtocolValidationError::DeadlineBeforeMinimum);
        }
        Ok(())
    }
}

impl Validate for BillOfferToSellBlockDataV2 {
    fn validate(&self) -> Result<(), ProtocolValidationError> {
        self.validate_legacy_rules()?;
        self.payment_data.validate()?;
        Ok(())
    }
}

#[derive(BorshSerialize, BorshDeserialize, Serialize, Debug, Clone, PartialEq)]
pub struct BillRequestRecourseBlockDataV2 {
    pub recourser: BillParticipantBlockData,
    pub recoursee: BillIdentParticipantBlockData,
    pub payment_data: BillPaymentBlockDataV2,
    pub recourse_reason: BillRecourseReasonBlockData,
    pub signatory: Option<BillSignatoryBlockData>,
    pub signing_timestamp: Timestamp,
    pub signing_address: Option<PostalAddress>,
    pub signer_identity_proof: Option<BillSignerIdentityProofBlockdata>,
    pub files: Vec<File>,
}

impl TryFrom<BillRequestRecourseBlockData> for BillRequestRecourseBlockDataV2 {
    type Error = ProtocolValidationError;

    fn try_from(old: BillRequestRecourseBlockData) -> Result<Self, Self::Error> {
        Ok(Self {
            recourser: old.recourser,
            recoursee: old.recoursee,
            payment_data: old.payment_data.try_into()?,
            recourse_reason: old.recourse_reason,
            signatory: old.signatory,
            signing_timestamp: old.signing_timestamp,
            signing_address: old.signing_address,
            signer_identity_proof: old.signer_identity_proof,
            files: Vec::new(),
        })
    }
}

impl BillRequestRecourseBlockDataV2 {
    pub(super) fn validate_legacy_rules(&self) -> Result<(), ProtocolValidationError> {
        if self.recoursee.node_id == self.recourser.node_id() {
            return Err(ProtocolValidationError::RecourserCantBeRecoursee);
        }
        let minimum_deadline = self.signing_timestamp + RECOURSE_DEADLINE_SECONDS;
        if !minimum_deadline
            .deadline_is_at_or_after_end_of_day_of(&self.payment_data.payment_deadline)
        {
            return Err(ProtocolValidationError::DeadlineBeforeMinimum);
        }
        Ok(())
    }
}

impl Validate for BillRequestRecourseBlockDataV2 {
    fn validate(&self) -> Result<(), ProtocolValidationError> {
        self.validate_legacy_rules()?;
        self.payment_data.validate()?;
        Ok(())
    }
}

#[derive(BorshSerialize, BorshDeserialize, Serialize, Debug, Clone, PartialEq)]
pub struct BillMintBlockDataV2 {
    pub endorser: BillParticipantBlockData,
    pub endorsee: BillParticipantBlockData,
    pub amount: Amount,
    pub signatory: Option<BillSignatoryBlockData>,
    pub signing_timestamp: Timestamp,
    pub signing_address: Option<PostalAddress>,
    pub signer_identity_proof: Option<BillSignerIdentityProofBlockdata>,
    pub files: Vec<File>,
}

impl TryFrom<BillMintBlockData> for BillMintBlockDataV2 {
    type Error = ProtocolValidationError;

    fn try_from(old: BillMintBlockData) -> Result<Self, Self::Error> {
        Ok(Self {
            endorser: old.endorser,
            endorsee: old.endorsee,
            amount: legacy_sat_amount(&old.sum)?,
            signatory: old.signatory,
            signing_timestamp: old.signing_timestamp,
            signing_address: old.signing_address,
            signer_identity_proof: old.signer_identity_proof,
            files: Vec::new(),
        })
    }
}

impl BillMintBlockDataV2 {
    pub(super) fn validate_legacy_rules(&self) -> Result<(), ProtocolValidationError> {
        if self.endorser.node_id() == self.endorsee.node_id() {
            return Err(ProtocolValidationError::EndorserCantBeEndorsee);
        }
        Ok(())
    }
}

impl Validate for BillMintBlockDataV2 {
    fn validate(&self) -> Result<(), ProtocolValidationError> {
        self.validate_legacy_rules()?;
        validate_bill_amount(&self.amount)?;
        Ok(())
    }
}

// implement payload codex for the payment payloads
macro_rules! impl_bill_payload_codec {
    (
        $current:ty,
        $legacy:ty,
        $conversion:ident,
        $($op:path)|+
    ) => {
        impl BlockPayloadCodec for $current {
            type OpCode = BillOpCode;

            const CURRENT_VERSION: u16 = 2;

            const SUPPORTED_VERSIONS: &'static [u16] =
                &[1, 2];

            fn matches_op_code(
                op_code: &Self::OpCode,
            ) -> bool {
                matches!(op_code, $($op)|+)
            }

            fn decode_version(
                version: u16,
                bytes: &[u8],
            ) -> BlockResult<Self> {
                require_payload_version::<Self>(version)?;

                match version {
                    1 => {
                        let legacy: $legacy =
                            borsh::from_slice(bytes)?;
                        impl_bill_payload_codec!(
                            @upcast $conversion, legacy
                        )
                    }
                    2 => Ok(borsh::from_slice(bytes)?),
                    version => Err(
                        Error::UnsupportedBlockPayloadVersion {
                            version,
                        },
                    ),
                }
            }

            fn encode_current(&self) -> BlockResult<Vec<u8>> {
                Ok(borsh::to_vec(self)?)
            }
        }
    };

    (@upcast try_from, $legacy:ident) => {
        Ok(Self::try_from($legacy)?)
    };

    (@upcast from, $legacy:ident) => {
        Ok(Self::from($legacy))
    };
}

// ---------------- register monetary codecs
impl_bill_payload_codec!(
    BillIssueBlockDataV2,
    BillIssueBlockData,
    try_from,
    BillOpCode::Issue
);

impl_bill_payload_codec!(
    BillRequestToPayBlockDataV2,
    BillRequestToPayBlockData,
    try_from,
    BillOpCode::RequestToPay
);

impl_bill_payload_codec!(
    BillOfferToSellBlockDataV2,
    BillOfferToSellBlockData,
    try_from,
    BillOpCode::OfferToSell
);

impl_bill_payload_codec!(
    BillRequestRecourseBlockDataV2,
    BillRequestRecourseBlockData,
    try_from,
    BillOpCode::RequestRecourse
);

impl_bill_payload_codec!(
    BillMintBlockDataV2,
    BillMintBlockData,
    try_from,
    BillOpCode::Mint
);

// ---------------- blocks where we only add the files field
#[derive(BorshSerialize, BorshDeserialize, Serialize, Debug, Clone, PartialEq)]
pub struct BillAcceptBlockDataV2 {
    pub accepter: BillIdentParticipantBlockData,
    pub signatory: Option<BillSignatoryBlockData>,
    pub signing_timestamp: Timestamp,
    pub signing_address: PostalAddress,
    pub signer_identity_proof: BillSignerIdentityProofBlockdata,
    pub files: Vec<File>,
}

#[derive(BorshSerialize, BorshDeserialize, Serialize, Debug, Clone, PartialEq)]
pub struct BillEndorseBlockDataV2 {
    pub endorser: BillParticipantBlockData,
    pub endorsee: BillParticipantBlockData,
    pub signatory: Option<BillSignatoryBlockData>,
    pub signing_timestamp: Timestamp,
    pub signing_address: Option<PostalAddress>,
    pub signer_identity_proof: Option<BillSignerIdentityProofBlockdata>,
    pub files: Vec<File>,
}

impl Validate for BillEndorseBlockDataV2 {
    fn validate(&self) -> Result<(), ProtocolValidationError> {
        if self.endorser.node_id() == self.endorsee.node_id() {
            return Err(ProtocolValidationError::EndorserCantBeEndorsee);
        }

        Ok(())
    }
}

#[derive(BorshSerialize, BorshDeserialize, Serialize, Debug, Clone, PartialEq)]
pub struct BillRequestToAcceptBlockDataV2 {
    pub requester: BillParticipantBlockData,
    pub signatory: Option<BillSignatoryBlockData>,
    pub signing_timestamp: Timestamp,
    pub signing_address: Option<PostalAddress>,
    pub signer_identity_proof: Option<BillSignerIdentityProofBlockdata>,
    pub acceptance_deadline_timestamp: Timestamp,
    pub files: Vec<File>,
}

impl Validate for BillRequestToAcceptBlockDataV2 {
    fn validate(&self) -> Result<(), ProtocolValidationError> {
        let minimum_deadline = self.signing_timestamp + ACCEPT_DEADLINE_SECONDS;

        if !minimum_deadline
            .deadline_is_at_or_after_end_of_day_of(&self.acceptance_deadline_timestamp)
        {
            return Err(ProtocolValidationError::DeadlineBeforeMinimum);
        }

        Ok(())
    }
}

#[derive(BorshSerialize, BorshDeserialize, Serialize, Debug, Clone, PartialEq)]
pub struct BillSellBlockDataV2 {
    pub seller: BillParticipantBlockData,
    pub buyer: BillParticipantBlockData,
    pub signatory: Option<BillSignatoryBlockData>,
    pub signing_timestamp: Timestamp,
    pub signing_address: Option<PostalAddress>,
    pub signer_identity_proof: Option<BillSignerIdentityProofBlockdata>,
    pub files: Vec<File>,
}

impl Validate for BillSellBlockDataV2 {
    fn validate(&self) -> Result<(), ProtocolValidationError> {
        if self.buyer.node_id() == self.seller.node_id() {
            return Err(ProtocolValidationError::BuyerCantBeSeller);
        }

        Ok(())
    }
}

#[derive(BorshSerialize, BorshDeserialize, Serialize, Debug, Clone, PartialEq)]
pub struct BillRejectBlockDataV2 {
    pub rejecter: BillIdentParticipantBlockData,
    pub signatory: Option<BillSignatoryBlockData>,
    pub signing_timestamp: Timestamp,
    pub signing_address: PostalAddress,
    pub signer_identity_proof: BillSignerIdentityProofBlockdata,
    pub files: Vec<File>,
}

#[derive(BorshSerialize, BorshDeserialize, Serialize, Debug, Clone, PartialEq)]
pub struct BillRejectToBuyBlockDataV2 {
    pub rejecter: BillParticipantBlockData,
    pub signatory: Option<BillSignatoryBlockData>,
    pub signing_timestamp: Timestamp,
    pub signing_address: Option<PostalAddress>,
    pub signer_identity_proof: Option<BillSignerIdentityProofBlockdata>,
    pub files: Vec<File>,
}

#[derive(BorshSerialize, BorshDeserialize, Serialize, Debug, Clone, PartialEq)]
pub struct BillRecourseBlockDataV2 {
    pub recourser: BillParticipantBlockData,
    pub recoursee: BillIdentParticipantBlockData,
    pub signatory: Option<BillSignatoryBlockData>,
    pub signing_timestamp: Timestamp,
    pub signing_address: Option<PostalAddress>,
    pub signer_identity_proof: Option<BillSignerIdentityProofBlockdata>,
    pub files: Vec<File>,
}

impl Validate for BillRecourseBlockDataV2 {
    fn validate(&self) -> Result<(), ProtocolValidationError> {
        if self.recoursee.node_id == self.recourser.node_id() {
            return Err(ProtocolValidationError::RecourserCantBeRecoursee);
        }

        Ok(())
    }
}

// implement legacy upcasting for the new files field
macro_rules! impl_file_payload_upcast {
    (
        $current:ty,
        $legacy:ty,
        $($field:ident),+ $(,)?
    ) => {
        impl From<$legacy> for $current {
            fn from(old: $legacy) -> Self {
                Self {
                    $(
                        $field: old.$field,
                    )+
                    files: Vec::new(),
                }
            }
        }
    };
}

impl_file_payload_upcast!(
    BillAcceptBlockDataV2,
    BillAcceptBlockData,
    accepter,
    signatory,
    signing_timestamp,
    signing_address,
    signer_identity_proof,
);

impl_file_payload_upcast!(
    BillEndorseBlockDataV2,
    BillEndorseBlockData,
    endorser,
    endorsee,
    signatory,
    signing_timestamp,
    signing_address,
    signer_identity_proof,
);

impl_file_payload_upcast!(
    BillRequestToAcceptBlockDataV2,
    BillRequestToAcceptBlockData,
    requester,
    signatory,
    signing_timestamp,
    signing_address,
    signer_identity_proof,
    acceptance_deadline_timestamp,
);

impl_file_payload_upcast!(
    BillSellBlockDataV2,
    BillSellBlockData,
    seller,
    buyer,
    signatory,
    signing_timestamp,
    signing_address,
    signer_identity_proof,
);

impl_file_payload_upcast!(
    BillRejectBlockDataV2,
    BillRejectBlockData,
    rejecter,
    signatory,
    signing_timestamp,
    signing_address,
    signer_identity_proof,
);

impl_file_payload_upcast!(
    BillRejectToBuyBlockDataV2,
    BillRejectToBuyBlockData,
    rejecter,
    signatory,
    signing_timestamp,
    signing_address,
    signer_identity_proof,
);

impl_file_payload_upcast!(
    BillRecourseBlockDataV2,
    BillRecourseBlockData,
    recourser,
    recoursee,
    signatory,
    signing_timestamp,
    signing_address,
    signer_identity_proof,
);

// ---------------- register files blocks codecs
impl_bill_payload_codec!(
    BillAcceptBlockDataV2,
    BillAcceptBlockData,
    from,
    BillOpCode::Accept
);

impl_bill_payload_codec!(
    BillEndorseBlockDataV2,
    BillEndorseBlockData,
    from,
    BillOpCode::Endorse
);

impl_bill_payload_codec!(
    BillRequestToAcceptBlockDataV2,
    BillRequestToAcceptBlockData,
    from,
    BillOpCode::RequestToAccept
);

impl_bill_payload_codec!(
    BillSellBlockDataV2,
    BillSellBlockData,
    from,
    BillOpCode::Sell
);

impl_bill_payload_codec!(
    BillRejectBlockDataV2,
    BillRejectBlockData,
    from,
    BillOpCode::RejectToAccept | BillOpCode::RejectToPay | BillOpCode::RejectToPayRecourse
);

impl_bill_payload_codec!(
    BillRejectToBuyBlockDataV2,
    BillRejectToBuyBlockData,
    from,
    BillOpCode::RejectToBuy
);

impl_bill_payload_codec!(
    BillRecourseBlockDataV2,
    BillRecourseBlockData,
    from,
    BillOpCode::Recourse
);
