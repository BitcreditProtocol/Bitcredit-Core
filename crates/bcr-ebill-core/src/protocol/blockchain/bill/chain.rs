use super::super::Result;
use super::BillPaymentInstruction;
use super::SellPaymentInfo;
use super::block::require_supported_payload_version;
use super::block::{
    BillAcceptBlockData, BillBlock, BillEndorseBlockData, BillIdentParticipantBlockData,
    BillIssueBlockData, BillMintBlockData, BillOfferToSellBlockData, BillParticipantBlockData,
    BillRecourseBlockData, BillRejectBlockData, BillRequestRecourseBlockData,
    BillRequestToAcceptBlockData, BillRequestToPayBlockData, BillSellBlockData, HolderFromBlock,
};
use super::payload_v2::{
    BillAcceptBlockDataV2, BillEndorseBlockDataV2, BillRecourseBlockDataV2, BillRejectBlockDataV2,
    BillRejectToBuyBlockDataV2, BillRequestToAcceptBlockDataV2, BillSellBlockDataV2,
};
use super::payload_v2::{
    BillOfferToSellBlockDataV2, BillRequestRecourseBlockDataV2, BillRequestToPayBlockDataV2,
};
use super::{BillOpCode, RecourseWaitingForPayment};
use super::{OfferToSellWaitingForPayment, RecoursePaymentInfo};
use crate::protocol::Timestamp;
use crate::protocol::blockchain::BlockPayloadCodec;
use crate::protocol::blockchain::bill::block::BillRejectToBuyBlockData;
use crate::protocol::blockchain::bill::participant::{
    BillParticipant, BillSignatory, PastEndorsee, SignedBy,
};
use crate::protocol::blockchain::bill::{BillHistory, BillHistoryBlock, PaymentStatus};
use crate::protocol::blockchain::payload::{decode_payload, payload_to_json_value};
use crate::protocol::blockchain::{Block, Blockchain, Error};
use crate::protocol::crypto::BcrKeys;
use crate::protocol::crypto::btc::{
    BtcDescriptor, calculate_tweak_hash_for_payment_request, get_combined_private_descriptor,
};
use crate::protocol::{BitcoinAddress, Sha256Hash};
use bcr_common::core::NodeId;
use borsh_derive::{BorshDeserialize, BorshSerialize};
use log::error;
use serde::{Deserialize, Serialize};
use std::collections::{HashMap, HashSet};

use crate::protocol::BlockId;

#[derive(Debug, Clone, Eq, PartialEq)]
pub struct BillParties {
    pub drawee: BillIdentParticipantBlockData,
    pub drawer: BillIdentParticipantBlockData,
    pub payee: BillParticipantBlockData,
    pub endorsee: Option<BillParticipantBlockData>,
}

#[derive(BorshSerialize, BorshDeserialize, Serialize, Deserialize, Debug, Clone)]
pub struct BillBlockPlaintextWrapper {
    pub block: BillBlock,
    pub plaintext_data_bytes: Vec<u8>,
}

impl BillBlockPlaintextWrapper {
    fn require_supported_payload(&self) -> Result<()> {
        require_supported_payload_version(self.block.op_code(), self.block.payload_version()?)
    }

    /// Decodes the original plaintext using the schema declared by its associated signed block
    pub fn decode_payload<T: BlockPayloadCodec<OpCode = BillOpCode>>(&self) -> Result<T> {
        if !T::matches_op_code(self.block.op_code()) {
            return Err(Error::InvalidBlockOp);
        }
        let version = self.block.payload_version()?;
        require_supported_payload_version(self.block.op_code(), version)?;
        decode_payload::<T>(self.block.op_code(), version, &self.plaintext_data_bytes)
    }

    pub fn get_bill_data(&self) -> Result<BillIssueBlockData> {
        if !matches!(self.block.op_code(), BillOpCode::Issue) {
            return Err(Error::BlockInvalid);
        }
        self.decode_payload()
    }

    pub fn get_holder(&self) -> Result<Option<HolderFromBlock>> {
        match self.block.op_code() {
            BillOpCode::Issue => {
                let bill: BillIssueBlockData = self.decode_payload()?;
                Ok(Some(HolderFromBlock {
                    holder: bill.payee,
                    signer: BillParticipantBlockData::Ident(bill.drawer),
                    signatory: bill.signatory,
                }))
            }
            BillOpCode::Endorse => {
                let block: BillEndorseBlockDataV2 = self.decode_payload()?;
                Ok(Some(HolderFromBlock {
                    holder: block.endorsee,
                    signer: block.endorser,
                    signatory: block.signatory,
                }))
            }
            BillOpCode::Mint => {
                let block: BillMintBlockData = self.decode_payload()?;
                Ok(Some(HolderFromBlock {
                    holder: block.endorsee,
                    signer: block.endorser,
                    signatory: block.signatory,
                }))
            }
            BillOpCode::Sell => {
                let block: BillSellBlockDataV2 = self.decode_payload()?;
                Ok(Some(HolderFromBlock {
                    holder: block.buyer,
                    signer: block.seller,
                    signatory: block.signatory,
                }))
            }
            BillOpCode::Recourse => {
                let block: BillRecourseBlockDataV2 = self.decode_payload()?;
                Ok(Some(HolderFromBlock {
                    holder: BillParticipantBlockData::Ident(block.recoursee),
                    signer: block.recourser,
                    signatory: block.signatory,
                }))
            }
            _ => {
                self.require_supported_payload()?;
                Ok(None)
            }
        }
    }

    pub fn get_history(&self) -> Result<BillHistoryBlock> {
        Ok(match self.block.op_code() {
            BillOpCode::Issue => {
                let block_data: BillIssueBlockData = self.decode_payload()?;
                BillHistoryBlock::new(
                    &self.block,
                    None,
                    None,
                    None,
                    SignedBy::from((
                        BillParticipantBlockData::Ident(block_data.drawer),
                        block_data.signatory,
                    )),
                    Some(block_data.signing_address),
                )
            }
            BillOpCode::Endorse => {
                let block_data: BillEndorseBlockDataV2 = self.decode_payload()?;
                BillHistoryBlock::new(
                    &self.block,
                    Some(block_data.endorsee.into()),
                    None,
                    None,
                    SignedBy::from((block_data.endorser, block_data.signatory)),
                    block_data.signing_address,
                )
            }
            BillOpCode::Mint => {
                let block_data: BillMintBlockData = self.decode_payload()?;
                BillHistoryBlock::new(
                    &self.block,
                    Some(block_data.endorsee.into()),
                    None,
                    None,
                    SignedBy::from((block_data.endorser, block_data.signatory)),
                    block_data.signing_address,
                )
            }
            BillOpCode::RequestToAccept => {
                let block_data: BillRequestToAcceptBlockDataV2 = self.decode_payload()?;
                BillHistoryBlock::new(
                    &self.block,
                    None,
                    None,
                    Some(block_data.acceptance_deadline_timestamp),
                    SignedBy::from((block_data.requester, block_data.signatory)),
                    block_data.signing_address,
                )
            }
            BillOpCode::Accept => {
                let block_data: BillAcceptBlockDataV2 = self.decode_payload()?;
                BillHistoryBlock::new(
                    &self.block,
                    None,
                    None,
                    None,
                    SignedBy::from((
                        BillParticipantBlockData::Ident(block_data.accepter),
                        block_data.signatory,
                    )),
                    Some(block_data.signing_address),
                )
            }
            BillOpCode::RequestToPay => {
                let block_data: BillRequestToPayBlockData = self.decode_payload()?;
                BillHistoryBlock::new(
                    &self.block,
                    None,
                    Some(block_data.payment_data.clone().into()),
                    Some(block_data.payment_data.payment_deadline),
                    SignedBy::from((block_data.requester, block_data.signatory)),
                    block_data.signing_address,
                )
            }
            BillOpCode::OfferToSell => {
                let block_data: BillOfferToSellBlockData = self.decode_payload()?;
                BillHistoryBlock::new(
                    &self.block,
                    Some(block_data.buyer.into()),
                    Some(block_data.payment_data.clone().into()),
                    Some(block_data.payment_data.payment_deadline),
                    SignedBy::from((block_data.seller, block_data.signatory)),
                    block_data.signing_address,
                )
            }
            BillOpCode::Sell => {
                let block_data: BillSellBlockDataV2 = self.decode_payload()?;
                BillHistoryBlock::new(
                    &self.block,
                    Some(block_data.buyer.into()),
                    None,
                    None,
                    SignedBy::from((block_data.seller, block_data.signatory)),
                    block_data.signing_address,
                )
            }
            BillOpCode::RejectToAccept => {
                let block_data: BillRejectBlockDataV2 = self.decode_payload()?;
                BillHistoryBlock::new(
                    &self.block,
                    None,
                    None,
                    None,
                    SignedBy::from((
                        BillParticipantBlockData::Ident(block_data.rejecter),
                        block_data.signatory,
                    )),
                    Some(block_data.signing_address),
                )
            }
            BillOpCode::RejectToPay => {
                let block_data: BillRejectBlockDataV2 = self.decode_payload()?;
                BillHistoryBlock::new(
                    &self.block,
                    None,
                    None,
                    None,
                    SignedBy::from((
                        BillParticipantBlockData::Ident(block_data.rejecter),
                        block_data.signatory,
                    )),
                    Some(block_data.signing_address),
                )
            }
            BillOpCode::RejectToPayRecourse => {
                let block_data: BillRejectBlockDataV2 = self.decode_payload()?;
                BillHistoryBlock::new(
                    &self.block,
                    None,
                    None,
                    None,
                    SignedBy::from((
                        BillParticipantBlockData::Ident(block_data.rejecter),
                        block_data.signatory,
                    )),
                    Some(block_data.signing_address),
                )
            }
            BillOpCode::RejectToBuy => {
                let block_data: BillRejectToBuyBlockDataV2 = self.decode_payload()?;
                BillHistoryBlock::new(
                    &self.block,
                    None,
                    None,
                    None,
                    SignedBy::from((block_data.rejecter, block_data.signatory)),
                    block_data.signing_address,
                )
            }
            BillOpCode::RequestRecourse => {
                let block_data: BillRequestRecourseBlockData = self.decode_payload()?;
                BillHistoryBlock::new(
                    &self.block,
                    Some(BillParticipantBlockData::Ident(block_data.recoursee).into()),
                    Some(block_data.payment_data.clone().into()),
                    Some(block_data.payment_data.payment_deadline),
                    SignedBy::from((block_data.recourser, block_data.signatory)),
                    block_data.signing_address,
                )
            }
            BillOpCode::Recourse => {
                let block_data: BillRecourseBlockDataV2 = self.decode_payload()?;
                BillHistoryBlock::new(
                    &self.block,
                    Some(BillParticipantBlockData::Ident(block_data.recoursee).into()),
                    None,
                    None,
                    SignedBy::from((block_data.recourser, block_data.signatory)),
                    block_data.signing_address,
                )
            }
        })
    }

    /// This is only used for dev mode
    pub fn to_json_text(&self) -> Result<String> {
        let version = self.block.payload_version()?;
        let op_code = self.block.op_code();
        let mut serialized =
            serde_json::to_value(&self.block).map_err(|e| Error::JSON(e.to_string()))?;
        let block_data: serde_json::Value = match self.block.op_code() {
            BillOpCode::Issue => payload_to_json_value::<BillIssueBlockData>(
                op_code,
                version,
                &self.plaintext_data_bytes,
            )?,
            BillOpCode::Accept => payload_to_json_value::<BillAcceptBlockData>(
                op_code,
                version,
                &self.plaintext_data_bytes,
            )?,
            BillOpCode::Endorse => payload_to_json_value::<BillEndorseBlockData>(
                op_code,
                version,
                &self.plaintext_data_bytes,
            )?,
            BillOpCode::RequestToAccept => payload_to_json_value::<BillRequestToAcceptBlockData>(
                op_code,
                version,
                &self.plaintext_data_bytes,
            )?,
            BillOpCode::RequestToPay => payload_to_json_value::<BillRequestToPayBlockData>(
                op_code,
                version,
                &self.plaintext_data_bytes,
            )?,
            BillOpCode::OfferToSell => payload_to_json_value::<BillOfferToSellBlockData>(
                op_code,
                version,
                &self.plaintext_data_bytes,
            )?,
            BillOpCode::Sell => payload_to_json_value::<BillSellBlockData>(
                op_code,
                version,
                &self.plaintext_data_bytes,
            )?,
            BillOpCode::Mint => payload_to_json_value::<BillMintBlockData>(
                op_code,
                version,
                &self.plaintext_data_bytes,
            )?,
            BillOpCode::RejectToAccept => payload_to_json_value::<BillRejectBlockData>(
                op_code,
                version,
                &self.plaintext_data_bytes,
            )?,
            BillOpCode::RejectToPay => payload_to_json_value::<BillRejectBlockData>(
                op_code,
                version,
                &self.plaintext_data_bytes,
            )?,
            BillOpCode::RejectToBuy => payload_to_json_value::<BillRejectToBuyBlockData>(
                op_code,
                version,
                &self.plaintext_data_bytes,
            )?,
            BillOpCode::RejectToPayRecourse => payload_to_json_value::<BillRejectBlockData>(
                op_code,
                version,
                &self.plaintext_data_bytes,
            )?,
            BillOpCode::RequestRecourse => payload_to_json_value::<BillRequestRecourseBlockData>(
                op_code,
                version,
                &self.plaintext_data_bytes,
            )?,
            BillOpCode::Recourse => payload_to_json_value::<BillRecourseBlockData>(
                op_code,
                version,
                &self.plaintext_data_bytes,
            )?,
        };

        if let Some(obj) = serialized.as_object_mut() {
            obj.insert("data".to_string(), block_data);
        } else {
            return Err(Error::JSON(
                "Block didn't serialize to JSON object".to_string(),
            ));
        }

        serde_json::to_string(&serialized).map_err(|e| Error::JSON(e.to_string()))
    }
}

/// Gets bill parties from blocks with their plaintext data
pub fn get_bill_parties_from_chain_with_plaintext(
    chain_with_plaintext: &[BillBlockPlaintextWrapper],
) -> Result<BillParties> {
    let chain = BillBlockchain::new_from_blocks(
        chain_with_plaintext
            .iter()
            .map(|wrapper| wrapper.block.to_owned())
            .collect::<Vec<BillBlock>>(),
    )?;
    for wrapper in chain_with_plaintext {
        wrapper.require_supported_payload()?;
    }

    let bill_first_version = chain_with_plaintext
        .first()
        .ok_or(Error::BlockchainInvalid)?
        .get_bill_data()?;

    let last_version_block_endorse = if let Some(endorse_block_encrypted) =
        chain.get_last_version_block_with_op_code(BillOpCode::Endorse)
    {
        let block_id = endorse_block_encrypted.id;
        let endorse_plaintext_wrapper = chain_with_plaintext
            .iter()
            .find(|wrapper| wrapper.block.id() == block_id)
            .ok_or(Error::BlockInvalid)?;
        Some((
            block_id,
            endorse_plaintext_wrapper
                .decode_payload::<BillEndorseBlockDataV2>()?
                .endorsee,
        ))
    } else {
        None
    };
    let last_version_block_mint = if let Some(mint_block_encrypted) =
        chain.get_last_version_block_with_op_code(BillOpCode::Mint)
    {
        let block_id = mint_block_encrypted.id;
        let mint_plaintext_wrapper = chain_with_plaintext
            .iter()
            .find(|wrapper| wrapper.block.id() == block_id)
            .ok_or(Error::BlockInvalid)?;
        Some((
            block_id,
            mint_plaintext_wrapper
                .decode_payload::<BillMintBlockData>()?
                .endorsee,
        ))
    } else {
        None
    };
    let last_version_block_sell = if let Some(sell_block_encrypted) =
        chain.get_last_version_block_with_op_code(BillOpCode::Sell)
    {
        let block_id = sell_block_encrypted.id;
        let sell_plaintext_wrapper = chain_with_plaintext
            .iter()
            .find(|wrapper| wrapper.block.id() == block_id)
            .ok_or(Error::BlockInvalid)?;
        Some((
            block_id,
            sell_plaintext_wrapper
                .decode_payload::<BillSellBlockDataV2>()?
                .buyer,
        ))
    } else {
        None
    };
    let last_version_block_recourse = if let Some(recourse_block_encrypted) =
        chain.get_last_version_block_with_op_code(BillOpCode::Recourse)
    {
        let block_id = recourse_block_encrypted.id;
        let recourse_plaintext_wrapper = chain_with_plaintext
            .iter()
            .find(|wrapper| wrapper.block.id() == block_id)
            .ok_or(Error::BlockInvalid)?;
        Some((
            block_id,
            BillParticipantBlockData::Ident(
                recourse_plaintext_wrapper
                    .decode_payload::<BillRecourseBlockDataV2>()?
                    .recoursee,
            ),
        ))
    } else {
        None
    };

    let last_endorsee = vec![
        last_version_block_endorse,
        last_version_block_mint,
        last_version_block_sell,
        last_version_block_recourse,
    ]
    .into_iter()
    .flatten()
    .max_by_key(|(id, _)| *id)
    .map(|b| b.1);

    Ok(BillParties {
        drawee: bill_first_version.drawee.to_owned(),
        drawer: bill_first_version.drawer.to_owned(),
        payee: bill_first_version.payee.to_owned(),
        endorsee: last_endorsee,
    })
}

/// Gets endorsees from blocks with their plaintext data
pub fn get_endorsees_from_chain_with_plaintext(
    chain_with_plaintext: &[BillBlockPlaintextWrapper],
) -> Vec<BillParticipant> {
    let mut result: Vec<BillParticipant> = vec![];
    // iterate from the front to the back, collecting all endorsement blocks
    for block_wrapper in chain_with_plaintext.iter() {
        // we ignore issue blocks, since we are only interested in endorsements
        if block_wrapper.block.op_code == BillOpCode::Issue {
            continue;
        }
        if let Ok(Some(holder_from_block)) = block_wrapper.get_holder() {
            let holder = holder_from_block.holder;
            result.push(holder.into());
        }
    }

    result
}

#[derive(BorshSerialize, BorshDeserialize, Serialize, Deserialize, Debug, Clone)]
pub struct BillBlockchain {
    blocks: Vec<BillBlock>,
}

impl Blockchain for BillBlockchain {
    type Block = BillBlock;

    fn blocks(&self) -> &Vec<Self::Block> {
        &self.blocks
    }

    fn blocks_mut(&mut self) -> &mut Vec<Self::Block> {
        &mut self.blocks
    }
}

impl BillBlockchain {
    /// Creates a new blockchain for the given bill, encrypting the metadata using the bill's public
    /// key
    pub fn new(
        bill: &BillIssueBlockData,
        drawer_key_pair: BcrKeys,
        drawer_company_key_pair: Option<BcrKeys>,
        bill_keys: BcrKeys,
        timestamp: Timestamp,
    ) -> Result<Self> {
        let genesis_hash = Sha256Hash::from_bytes(bill.id.to_string().as_bytes());

        let first_block = BillBlock::create_block_for_issue(
            bill.id.clone(),
            genesis_hash,
            bill,
            &drawer_key_pair,
            drawer_company_key_pair.as_ref(),
            &bill_keys,
            timestamp,
        )?;

        Ok(Self {
            blocks: vec![first_block],
        })
    }

    /// Creates a bill chain from a vec of blocks
    pub fn new_from_blocks(blocks_to_add: Vec<BillBlock>) -> Result<Self> {
        match blocks_to_add.first() {
            None => Err(Error::BlockchainInvalid),
            Some(first) => {
                if !first.verify() || !first.validate_hash() {
                    return Err(Error::BlockchainInvalid);
                }

                let chain = Self {
                    blocks: blocks_to_add,
                };

                if !chain.is_chain_valid() {
                    return Err(Error::BlockchainInvalid);
                }

                Ok(chain)
            }
        }
    }

    /// Gets the past payment information for the given node id regarding sell operations (offer to sell, reject to buy,
    /// / sell), where the node id is the beneficiary (seller)
    pub fn get_past_sell_payments_for_node_id(
        &self,
        bill_keys: &BcrKeys,
        caller_keys: &BcrKeys,
        btc_network: bitcoin::Network,
        node_id: &NodeId,
        timestamp: Timestamp,
    ) -> Result<Vec<(SellPaymentInfo, PaymentStatus, Timestamp, BtcDescriptor)>> {
        let mut result = vec![];
        let blocks = self.blocks();
        let mut sell_pairs: Vec<(BillBlock, Option<BillBlock>)> = vec![];

        let mut current_offer_to_sell: Option<BillBlock> = None;
        // collect offer to sell / (sell / reject to buy) block pairs
        for block in blocks {
            match block.op_code() {
                BillOpCode::OfferToSell => {
                    if let Some(offer_to_sell_block) = current_offer_to_sell {
                        // offer to sell after offer to sell - push current without sell and set new
                        sell_pairs.push((offer_to_sell_block.clone(), None));
                        current_offer_to_sell = Some(block.clone());
                    } else {
                        // no offer to sell found yet - set it
                        current_offer_to_sell = Some(block.clone());
                    }
                }
                BillOpCode::RejectToBuy => {
                    if let Some(offer_to_sell_block) = current_offer_to_sell {
                        // reject after offer to sell - push both, reset offer to sell
                        sell_pairs.push((offer_to_sell_block.clone(), Some(block.clone())));
                        current_offer_to_sell = None;
                    } else {
                        error!("RejectToBuy block without Offer to Sell block detected");
                        return Err(Error::BlockchainInvalid);
                    }
                }
                BillOpCode::Sell => {
                    if let Some(offer_to_sell_block) = current_offer_to_sell {
                        // sell after offer to sell - push both, reset offer to sell
                        sell_pairs.push((offer_to_sell_block.clone(), Some(block.clone())));
                        current_offer_to_sell = None;
                    } else {
                        error!("Sell block without Offer to Sell block detected");
                        return Err(Error::BlockchainInvalid);
                    }
                }
                _ => (),
            };
        }

        if let Some(leftover_offer_to_sell_block) = current_offer_to_sell {
            sell_pairs.push((leftover_offer_to_sell_block.clone(), None));
        }

        for sell_pair in sell_pairs {
            let offer_to_sell_block = sell_pair.0;
            let block_data_decrypted: BillOfferToSellBlockData =
                offer_to_sell_block.get_decrypted_block(bill_keys)?;

            if *node_id != block_data_decrypted.seller.node_id() {
                // node id is not beneficiary - skip
                continue;
            }

            let payment_info = SellPaymentInfo {
                buyer: block_data_decrypted.buyer.into(),
                seller: block_data_decrypted.seller.into(),
                sum: block_data_decrypted.payment_data.sum,
                payment_address: block_data_decrypted.payment_data.payment_address,
                block_id: offer_to_sell_block.id(),
                buying_deadline_timestamp: block_data_decrypted.payment_data.payment_deadline,
            };

            // calculate tweak
            let tweak = calculate_tweak_hash_for_payment_request(
                offer_to_sell_block.op_code().to_owned(),
                &offer_to_sell_block.id(),
                offer_to_sell_block.previous_hash(),
            )?;
            let descriptor_to_spend = get_combined_private_descriptor(
                &BcrKeys::from_private_key(&bill_keys.get_private_key())
                    .get_bitcoin_private_key(btc_network),
                &caller_keys.get_bitcoin_private_key(btc_network),
                &tweak,
                btc_network,
            )?;

            match sell_pair.1 {
                Some(reject_or_sell_block) => match reject_or_sell_block.op_code() {
                    BillOpCode::RejectToBuy => {
                        result.push((
                            payment_info,
                            PaymentStatus::Rejected(reject_or_sell_block.timestamp),
                            offer_to_sell_block.timestamp,
                            descriptor_to_spend,
                        ));
                    }
                    BillOpCode::Sell => {
                        result.push((
                            payment_info,
                            PaymentStatus::Paid(reject_or_sell_block.timestamp),
                            offer_to_sell_block.timestamp,
                            descriptor_to_spend,
                        ));
                    }
                    _ => (),
                },
                None => {
                    // check if deadline expired, if not, ignore, otherwise add as expired
                    if timestamp
                        .has_deadline_passed(&block_data_decrypted.payment_data.payment_deadline)
                    {
                        result.push((
                            payment_info,
                            PaymentStatus::Expired(
                                block_data_decrypted.payment_data.payment_deadline,
                            ),
                            offer_to_sell_block.timestamp,
                            descriptor_to_spend,
                        ));
                    }
                }
            }
        }
        Ok(result)
    }

    /// Gets the past payment information for the given node id regarding recourse operations (req
    /// to recourse, reject recourse, recourse where the node id is the beneficiary (seller)
    pub fn get_past_recourse_payments_for_node_id(
        &self,
        bill_keys: &BcrKeys,
        caller_keys: &BcrKeys,
        btc_network: bitcoin::Network,
        node_id: &NodeId,
        timestamp: Timestamp,
    ) -> Result<Vec<(RecoursePaymentInfo, PaymentStatus, Timestamp, BtcDescriptor)>> {
        let mut result = vec![];
        let blocks = self.blocks();
        let mut recourse_pairs: Vec<(BillBlock, Option<BillBlock>)> = vec![];

        let mut current_req_to_recourse: Option<BillBlock> = None;
        // collect req to recourse / (reject recourse / recourse) block pairs
        for block in blocks {
            match block.op_code() {
                BillOpCode::RequestRecourse => {
                    if let Some(req_to_recourse_block) = current_req_to_recourse {
                        // req to recourse after req_to_recourse_block - push current without recourse and set new
                        recourse_pairs.push((req_to_recourse_block.clone(), None));
                        current_req_to_recourse = Some(block.clone());
                    } else {
                        // no offer to sell found yet - set it
                        current_req_to_recourse = Some(block.clone());
                    }
                }
                BillOpCode::RejectToPayRecourse => {
                    if let Some(req_to_recourse_block) = current_req_to_recourse {
                        // reject after offer to sell - push both, reset offer to sell
                        recourse_pairs.push((req_to_recourse_block.clone(), Some(block.clone())));
                        current_req_to_recourse = None;
                    } else {
                        error!("RejectToPayRecourse block without Req to Recourse block detected");
                        return Err(Error::BlockchainInvalid);
                    }
                }
                BillOpCode::Recourse => {
                    if let Some(req_to_recourse_block) = current_req_to_recourse {
                        // recourse after req to recourse- push both, reset req to recourse
                        recourse_pairs.push((req_to_recourse_block.clone(), Some(block.clone())));
                        current_req_to_recourse = None;
                    } else {
                        error!("Recourse block without Req to Recourse block detected");
                        return Err(Error::BlockchainInvalid);
                    }
                }
                _ => (),
            };
        }

        if let Some(leftover_req_to_recourse_block) = current_req_to_recourse {
            recourse_pairs.push((leftover_req_to_recourse_block.clone(), None));
        }

        for recourse_pair in recourse_pairs {
            let request_to_recourse_block = recourse_pair.0;
            let block_data_decrypted: BillRequestRecourseBlockData =
                request_to_recourse_block.get_decrypted_block(bill_keys)?;

            if *node_id != block_data_decrypted.recourser.node_id() {
                // node id is not beneficiary - skip
                continue;
            }

            let payment_info = RecoursePaymentInfo {
                recoursee: block_data_decrypted.recoursee,
                recourser: block_data_decrypted.recourser,
                sum: block_data_decrypted.payment_data.sum,
                payment_address: block_data_decrypted.payment_data.payment_address,
                reason: block_data_decrypted.recourse_reason,
                block_id: request_to_recourse_block.id(),
                recourse_deadline_timestamp: block_data_decrypted.payment_data.payment_deadline,
            };

            // calculate tweak
            let tweak = calculate_tweak_hash_for_payment_request(
                request_to_recourse_block.op_code().to_owned(),
                &request_to_recourse_block.id(),
                request_to_recourse_block.previous_hash(),
            )?;
            let descriptor_to_spend = get_combined_private_descriptor(
                &BcrKeys::from_private_key(&bill_keys.get_private_key())
                    .get_bitcoin_private_key(btc_network),
                &caller_keys.get_bitcoin_private_key(btc_network),
                &tweak,
                btc_network,
            )?;

            match recourse_pair.1 {
                Some(reject_or_recourse_block) => match reject_or_recourse_block.op_code() {
                    BillOpCode::RejectToPayRecourse => {
                        result.push((
                            payment_info,
                            PaymentStatus::Rejected(reject_or_recourse_block.timestamp),
                            request_to_recourse_block.timestamp,
                            descriptor_to_spend,
                        ));
                    }
                    BillOpCode::Recourse => {
                        result.push((
                            payment_info,
                            PaymentStatus::Paid(reject_or_recourse_block.timestamp),
                            request_to_recourse_block.timestamp,
                            descriptor_to_spend,
                        ));
                    }
                    _ => (),
                },
                None => {
                    // check if deadline expired, if not, ignore, otherwise add as expired
                    if timestamp
                        .has_deadline_passed(&block_data_decrypted.payment_data.payment_deadline)
                    {
                        result.push((
                            payment_info,
                            PaymentStatus::Expired(
                                block_data_decrypted.payment_data.payment_deadline,
                            ),
                            request_to_recourse_block.timestamp,
                            descriptor_to_spend,
                        ));
                    }
                }
            }
        }
        Ok(result)
    }

    /// Checks if the given node_id is a beneficiary of a holder-changing block with a financial
    /// beneficiary (sell, recourse)
    pub fn is_beneficiary_from_a_block(&self, bill_keys: &BcrKeys, node_id: &NodeId) -> bool {
        self.blocks()
            .iter()
            .filter_map(|b| b.get_beneficiary_from_block(bill_keys).ok())
            .flatten()
            .any(|s| s == *node_id)
    }

    /// Checks if the given node_id is a beneficiary of a request block with a financial
    /// beneficiary (offer to sell, req to recourse, req to pay)
    pub fn is_beneficiary_from_a_request_funds_block(
        &self,
        bill_keys: &BcrKeys,
        node_id: &NodeId,
    ) -> bool {
        self.blocks()
            .iter()
            .filter_map(|b| b.get_beneficiary_from_request_funds_block(bill_keys).ok())
            .flatten()
            .any(|s| s == *node_id)
    }

    /// Checks if the the chain has Endorse, Mint, or Sell blocks in it
    pub fn has_been_endorsed_sold_or_minted(&self) -> bool {
        self.blocks.iter().any(|block| {
            matches!(
                block.op_code,
                BillOpCode::Mint | BillOpCode::Sell | BillOpCode::Endorse
            )
        })
    }

    /// Checks if the the chain has Endorse, or Sell blocks in it
    pub fn has_been_endorsed_or_sold(&self) -> bool {
        self.blocks
            .iter()
            .any(|block| matches!(block.op_code, BillOpCode::Sell | BillOpCode::Endorse))
    }

    /// Returns the BTC payment instruction for a specific payment request in this chain by block_id
    /// Legacy payloads keep their original settlement semantics
    /// V2 payloads use the recorded settlement
    pub fn get_payment_instruction(
        &self,
        block_id: BlockId,
        bill_keys: &BcrKeys,
    ) -> Result<BillPaymentInstruction> {
        let block = self
            .blocks()
            .iter()
            .find(|block| block.id() == block_id)
            .ok_or(Error::BlockInvalid)?;
        let op_code = block.op_code();
        if !matches!(
            op_code,
            BillOpCode::RequestToPay | BillOpCode::OfferToSell | BillOpCode::RequestRecourse
        ) {
            return Err(Error::InvalidBlockOp);
        }

        let version = block.payload_version()?;
        require_supported_payload_version(op_code, version)?;
        match version {
            1 => {
                let payment_data = match op_code {
                    BillOpCode::RequestToPay => {
                        block
                            .get_decrypted_block::<BillRequestToPayBlockData>(bill_keys)?
                            .payment_data
                    }
                    BillOpCode::OfferToSell => {
                        block
                            .get_decrypted_block::<BillOfferToSellBlockData>(bill_keys)?
                            .payment_data
                    }
                    BillOpCode::RequestRecourse => {
                        block
                            .get_decrypted_block::<BillRequestRecourseBlockData>(bill_keys)?
                            .payment_data
                    }
                    _ => return Err(Error::InvalidBlockOp),
                };
                let settlement_sats = if matches!(op_code, BillOpCode::RequestToPay) {
                    // Legacy bill payments use the original Issue amount
                    let issue: BillIssueBlockData =
                        self.get_first_block().get_decrypted_block(bill_keys)?;
                    issue.sum.as_sat()
                } else {
                    // Legacy sell and recourse payments use the amount of their offer/request
                    payment_data.sum.as_sat()
                };
                BillPaymentInstruction::from_legacy(payment_data, settlement_sats)
            }
            2 => {
                let payment_data = match op_code {
                    BillOpCode::RequestToPay => {
                        block
                            .get_decrypted_block::<BillRequestToPayBlockDataV2>(bill_keys)?
                            .payment_data
                    }
                    BillOpCode::OfferToSell => {
                        block
                            .get_decrypted_block::<BillOfferToSellBlockDataV2>(bill_keys)?
                            .payment_data
                    }
                    BillOpCode::RequestRecourse => {
                        block
                            .get_decrypted_block::<BillRequestRecourseBlockDataV2>(bill_keys)?
                            .payment_data
                    }
                    _ => return Err(Error::InvalidBlockOp),
                };
                BillPaymentInstruction::from_v2(payment_data)
            }
            version => Err(Error::UnsupportedBlockPayloadVersion { version }),
        }
    }

    /// Checks if the req to pay of the given block is expired, returning the result and
    /// the payment deadline
    pub fn is_req_to_pay_block_payment_expired(
        &self,
        req_to_pay: &BillBlock,
        bill_keys: &BcrKeys,
        current_timestamp: Timestamp,
    ) -> Result<(bool, Timestamp, BitcoinAddress)> {
        let block_data_decrypted: BillRequestToPayBlockData =
            req_to_pay.get_decrypted_block(bill_keys)?;

        let deadline = block_data_decrypted.payment_data.payment_deadline;
        if current_timestamp.has_deadline_passed(&deadline) {
            return Ok((
                true,
                deadline,
                block_data_decrypted.payment_data.payment_address,
            ));
        }
        Ok((
            false,
            deadline,
            block_data_decrypted.payment_data.payment_address,
        ))
    }

    /// Checks if the req to accept of the given block is expired, returning the result and
    /// the deadline
    pub fn is_req_to_accept_block_expired(
        &self,
        req_to_accept: &BillBlock,
        bill_keys: &BcrKeys,
        current_timestamp: Timestamp,
    ) -> Result<(bool, Timestamp)> {
        let block_data_decrypted: BillRequestToAcceptBlockDataV2 =
            req_to_accept.get_decrypted_block(bill_keys)?;
        let deadline = block_data_decrypted.acceptance_deadline_timestamp;
        if current_timestamp.has_deadline_passed(&deadline) {
            return Ok((true, deadline));
        }
        Ok((false, deadline))
    }

    /// Checks if the offer to sell of the given block is expired, returning the result and
    /// the deadline
    pub fn is_offer_to_sell_block_payment_expired(
        &self,
        req_to_pay: &BillBlock,
        bill_keys: &BcrKeys,
        current_timestamp: Timestamp,
    ) -> Result<(bool, Timestamp)> {
        let block_data_decrypted: BillOfferToSellBlockData =
            req_to_pay.get_decrypted_block(bill_keys)?;
        let deadline = block_data_decrypted.payment_data.payment_deadline;
        if current_timestamp.has_deadline_passed(&deadline) {
            return Ok((true, deadline));
        }
        Ok((false, deadline))
    }

    /// Checks if the req to recourse of the given block is expired, returning the result and
    /// the deadline
    pub fn is_req_to_recourse_block_payment_expired(
        &self,
        req_to_pay: &BillBlock,
        bill_keys: &BcrKeys,
        current_timestamp: Timestamp,
    ) -> Result<(bool, Timestamp)> {
        let block_data_decrypted: BillRequestRecourseBlockData =
            req_to_pay.get_decrypted_block(bill_keys)?;
        let deadline = block_data_decrypted.payment_data.payment_deadline;
        if current_timestamp.has_deadline_passed(&deadline) {
            return Ok((true, deadline));
        }
        Ok((false, deadline))
    }

    /// Checks if the last block is a request to recourse block, if it's deadline is still active and if so,
    /// returns the recoursee, recourser and sum
    pub fn is_last_request_to_recourse_block_waiting_for_payment(
        &self,
        bill_keys: &BcrKeys,
        current_timestamp: Timestamp,
    ) -> Result<RecourseWaitingForPayment> {
        let last_block = self.get_latest_block();
        if let Some(last_version_block) =
            self.get_last_version_block_with_op_code(BillOpCode::RequestRecourse)
        {
            // we only wait for payment, if the last block is a Request to Recourse block
            if last_block.id == last_version_block.id {
                let block_data_decrypted: BillRequestRecourseBlockData =
                    last_version_block.get_decrypted_block(bill_keys)?;

                // if the deadline is up, we're not waiting for payment anymore
                if current_timestamp
                    .has_deadline_passed(&block_data_decrypted.payment_data.payment_deadline)
                {
                    return Ok(RecourseWaitingForPayment::No);
                }

                return Ok(RecourseWaitingForPayment::Yes(Box::new(
                    RecoursePaymentInfo {
                        recoursee: block_data_decrypted.recoursee,
                        recourser: block_data_decrypted.recourser,
                        sum: block_data_decrypted.payment_data.sum,
                        payment_address: block_data_decrypted.payment_data.payment_address,
                        reason: block_data_decrypted.recourse_reason,
                        block_id: last_version_block.id(),
                        recourse_deadline_timestamp: block_data_decrypted
                            .payment_data
                            .payment_deadline,
                    },
                )));
            }
        }
        Ok(RecourseWaitingForPayment::No)
    }

    /// Checks if the last block is an offer to sell block, if it's deadline is still active and if so,
    /// returns the buyer, seller and sum
    pub fn is_last_offer_to_sell_block_waiting_for_payment(
        &self,
        bill_keys: &BcrKeys,
        current_timestamp: Timestamp,
    ) -> Result<OfferToSellWaitingForPayment> {
        let last_block = self.get_latest_block();
        if let Some(last_version_block_offer_to_sell) =
            self.get_last_version_block_with_op_code(BillOpCode::OfferToSell)
        {
            // we only wait for payment, if the last block is an Offer to Sell block
            if last_block.id == last_version_block_offer_to_sell.id {
                let block_data_decrypted: BillOfferToSellBlockData =
                    last_version_block_offer_to_sell.get_decrypted_block(bill_keys)?;
                // if the deadline is up, we're not waiting for payment anymore
                if current_timestamp
                    .has_deadline_passed(&block_data_decrypted.payment_data.payment_deadline)
                {
                    return Ok(OfferToSellWaitingForPayment::No);
                }

                return Ok(OfferToSellWaitingForPayment::Yes(Box::new(
                    SellPaymentInfo {
                        buyer: block_data_decrypted.buyer.into(),
                        seller: block_data_decrypted.seller.into(),
                        sum: block_data_decrypted.payment_data.sum,
                        payment_address: block_data_decrypted.payment_data.payment_address,
                        block_id: last_version_block_offer_to_sell.id(),
                        buying_deadline_timestamp: block_data_decrypted
                            .payment_data
                            .payment_deadline,
                    },
                )));
            }
        }
        Ok(OfferToSellWaitingForPayment::No)
    }

    /// Returns the data the bill was created with (the data of the issue block)
    pub fn get_first_version_bill(&self, bill_keys: &BcrKeys) -> Result<BillIssueBlockData> {
        let first_block_data = &self.get_first_block();
        let bill_first_version: BillIssueBlockData =
            first_block_data.get_decrypted_block(bill_keys)?;
        Ok(bill_first_version)
    }

    /// Returns all nodes of the bill
    pub fn get_all_nodes_from_bill(&self, bill_keys: &BcrKeys) -> Result<Vec<NodeId>> {
        let node_map = self.get_all_nodes_with_added_block_height(bill_keys)?;
        Ok(node_map.keys().cloned().collect())
    }

    /// Returns all nodes of the bill with the block height they were added in
    pub fn get_all_nodes_with_added_block_height(
        &self,
        bill_keys: &BcrKeys,
    ) -> Result<HashMap<NodeId, usize>> {
        let mut nodes: HashMap<NodeId, usize> = HashMap::new();
        for (height, block) in self.blocks.iter().enumerate() {
            let nodes_in_block = block.get_nodes_from_block(bill_keys)?;
            for node in nodes_in_block {
                nodes.entry(node).or_insert_with(|| height + 1);
            }
        }
        Ok(nodes)
    }

    /// Returns all Ident (non-Anon) nodes of the bill with the block height they were added in.
    /// BEARER (Anon) participants are excluded, but nodes that appear as both Anon and Ident
    /// are included because they are not exclusively BEARER.
    pub fn get_all_ident_nodes_with_added_block_height(
        &self,
        bill_keys: &BcrKeys,
    ) -> Result<HashMap<NodeId, usize>> {
        let all_nodes = self.get_all_nodes_with_added_block_height(bill_keys)?;
        let ident_nodes = self.get_ident_node_ids(bill_keys)?;
        Ok(all_nodes
            .into_iter()
            .filter(|(node_id, _)| ident_nodes.contains(node_id))
            .collect())
    }

    /// Returns a set of all Ident node IDs that have participated in the bill chain.
    fn get_ident_node_ids(&self, bill_keys: &BcrKeys) -> Result<HashSet<NodeId>> {
        use super::block::BillParticipantBlockData;
        let mut ident_nodes: HashSet<NodeId> = HashSet::new();
        for block in self.blocks.iter() {
            match block.op_code {
                BillOpCode::Issue => {
                    let bill: BillIssueBlockData = block.get_decrypted_block(bill_keys)?;
                    // drawer and drawee are always Ident
                    ident_nodes.insert(bill.drawer.node_id.clone());
                    ident_nodes.insert(bill.drawee.node_id.clone());
                    if let BillParticipantBlockData::Ident(ref data) = bill.payee {
                        ident_nodes.insert(data.node_id.clone());
                    }
                }
                BillOpCode::Endorse => {
                    let block: BillEndorseBlockDataV2 = block.get_decrypted_block(bill_keys)?;
                    if let BillParticipantBlockData::Ident(ref data) = block.endorsee {
                        ident_nodes.insert(data.node_id.clone());
                    }
                    if let BillParticipantBlockData::Ident(ref data) = block.endorser {
                        ident_nodes.insert(data.node_id.clone());
                    }
                }
                BillOpCode::Mint => {
                    let block: BillMintBlockData = block.get_decrypted_block(bill_keys)?;
                    if let BillParticipantBlockData::Ident(ref data) = block.endorsee {
                        ident_nodes.insert(data.node_id.clone());
                    }
                    if let BillParticipantBlockData::Ident(ref data) = block.endorser {
                        ident_nodes.insert(data.node_id.clone());
                    }
                }
                BillOpCode::RequestToAccept => {
                    let block: BillRequestToAcceptBlockDataV2 =
                        block.get_decrypted_block(bill_keys)?;
                    if let BillParticipantBlockData::Ident(ref data) = block.requester {
                        ident_nodes.insert(data.node_id.clone());
                    }
                }
                BillOpCode::RequestToPay => {
                    let block: BillRequestToPayBlockData = block.get_decrypted_block(bill_keys)?;
                    if let BillParticipantBlockData::Ident(ref data) = block.requester {
                        ident_nodes.insert(data.node_id.clone());
                    }
                }
                BillOpCode::OfferToSell => {
                    let block: BillOfferToSellBlockData = block.get_decrypted_block(bill_keys)?;
                    if let BillParticipantBlockData::Ident(ref data) = block.buyer {
                        ident_nodes.insert(data.node_id.clone());
                    }
                    if let BillParticipantBlockData::Ident(ref data) = block.seller {
                        ident_nodes.insert(data.node_id.clone());
                    }
                }
                BillOpCode::Sell => {
                    let block: BillSellBlockDataV2 = block.get_decrypted_block(bill_keys)?;
                    if let BillParticipantBlockData::Ident(ref data) = block.buyer {
                        ident_nodes.insert(data.node_id.clone());
                    }
                    if let BillParticipantBlockData::Ident(ref data) = block.seller {
                        ident_nodes.insert(data.node_id.clone());
                    }
                }
                BillOpCode::RejectToBuy => {
                    let block: BillRejectToBuyBlockDataV2 = block.get_decrypted_block(bill_keys)?;
                    if let BillParticipantBlockData::Ident(ref data) = block.rejecter {
                        ident_nodes.insert(data.node_id.clone());
                    }
                }
                BillOpCode::RequestRecourse => {
                    let block: BillRequestRecourseBlockData =
                        block.get_decrypted_block(bill_keys)?;
                    if let BillParticipantBlockData::Ident(ref data) = block.recourser {
                        ident_nodes.insert(data.node_id.clone());
                    }
                    // recoursee can only be Ident
                    ident_nodes.insert(block.recoursee.node_id.clone());
                }
                BillOpCode::Recourse => {
                    let block: BillRecourseBlockDataV2 = block.get_decrypted_block(bill_keys)?;
                    if let BillParticipantBlockData::Ident(ref data) = block.recourser {
                        ident_nodes.insert(data.node_id.clone());
                    }
                    // recoursee can only be Ident
                    ident_nodes.insert(block.recoursee.node_id.clone());
                }
                BillOpCode::Accept => {
                    let block: BillAcceptBlockDataV2 = block.get_decrypted_block(bill_keys)?;
                    ident_nodes.insert(block.accepter.node_id.clone());
                }
                BillOpCode::RejectToAccept
                | BillOpCode::RejectToPay
                | BillOpCode::RejectToPayRecourse => {
                    let block: BillRejectBlockDataV2 = block.get_decrypted_block(bill_keys)?;
                    ident_nodes.insert(block.rejecter.node_id.clone());
                }
            }
        }
        Ok(ident_nodes)
    }

    pub fn get_bill_history(&self, bill_keys: &BcrKeys) -> Result<BillHistory> {
        let result: Result<Vec<BillHistoryBlock>> = self
            .blocks
            .iter()
            .map(|b| b.get_history_from_block(bill_keys))
            .collect();
        Ok(BillHistory { blocks: result? })
    }

    /// Returns all endorsees from front to back (current holder is the last one in the list)
    pub fn get_endorsees_for_bill(&self, bill_keys: &BcrKeys) -> Vec<BillParticipant> {
        let mut result: Vec<BillParticipant> = vec![];
        // iterate from the front to the back, collecting all endorsement blocks
        for block in self.blocks().iter() {
            // we ignore issue blocks, since we are only interested in endorsements
            if block.op_code == BillOpCode::Issue {
                continue;
            }
            if let Ok(Some(holder_from_block)) = block.get_holder_from_block(bill_keys) {
                let holder = holder_from_block.holder;
                result.push(holder.into());
            }
        }

        result
    }

    /// Returns past endorsees, which can be recoursed against (no recourse blocks, no anon)
    pub fn get_past_endorsees_for_bill(
        &self,
        bill_keys: &BcrKeys,
        current_identity_node_id: &NodeId,
    ) -> Result<Vec<PastEndorsee>> {
        let mut result: HashMap<NodeId, PastEndorsee> = HashMap::new();

        let first_version_bill = self.get_first_version_bill(bill_keys)?;

        // if the caller is the drawee (payer), there are no previous endorsees, since they are in the first block
        if current_identity_node_id == &first_version_bill.drawee.node_id {
            return Ok(vec![]);
        }

        // we ignore recourse blocks, since we're only interested in previous endorsees before
        // recourse
        let holders = self
            .blocks()
            .iter()
            .filter(|block| block.op_code != BillOpCode::Recourse)
            .filter_map(|block| {
                block
                    .get_holder_from_block(bill_keys)
                    .unwrap_or(None)
                    .map(|holder| (block.timestamp, holder))
            });
        let mut found_caller_in_holders = false;
        // Holders: Alice -> Bob -> Charly -> Dave -> Erin -> Charly -> Faythe
        // If Charly wants to request to recourse, he can only recourse against holders before the first time holding the bill
        // Alice -> Bob -> Charly(*we start from here*) -> Dave -> Erin -> Charly -> Faythe
        // So Charly can only recourse against Alice, or Bob
        for (timestamp, holder) in holders {
            // first, we search for the first non-recourse block in which we became holder
            // this is because one can only ever recourse against parties that became holders
            // before the first time oneself became a holder
            if holder.holder.node_id() == *current_identity_node_id {
                found_caller_in_holders = true;
                break; // if we found our first holder block, we stop looking
            }

            // if the holder is anonymous, we don't add them, because they can't be recoursed against
            if let BillParticipantBlockData::Ident(holder_data) = holder.holder {
                // we add the holders before ourselves, if they're not in the list already
                if holder_data.node_id() != *current_identity_node_id {
                    result
                        .entry(holder_data.node_id().clone())
                        .or_insert(PastEndorsee {
                            pay_to_the_order_of: holder_data.clone().into(),
                            signed: SignedBy {
                                data: holder.signer.clone().into(),
                                signatory: holder.signatory.map(|s| BillSignatory {
                                    name: s.name,
                                    node_id: s.node_id,
                                }),
                            },
                            signing_timestamp: timestamp,
                            signing_address: match holder.signer {
                                BillParticipantBlockData::Anon(_) => None,
                                BillParticipantBlockData::Ident(data) => Some(data.postal_address),
                            },
                        });
                }
            }
        }

        // If the caller was not part of the holders, we return an empty list
        // this can happen, if the caller is only the drawer and drawee of the bill
        if !found_caller_in_holders {
            return Ok(vec![]);
        }

        // If the drawer is not the drawee, the drawer is the first holder, if the drawer is the
        // payee, they are already in the list
        if first_version_bill.drawer.node_id != first_version_bill.drawee.node_id {
            result
                .entry(first_version_bill.drawer.node_id.clone())
                .or_insert(PastEndorsee {
                    pay_to_the_order_of: first_version_bill.drawer.clone().into(),
                    signed: SignedBy {
                        data: BillParticipant::Ident(first_version_bill.drawer.clone().into()),
                        signatory: first_version_bill.signatory.map(|s| BillSignatory {
                            name: s.name,
                            node_id: s.node_id,
                        }),
                    },
                    signing_timestamp: first_version_bill.signing_timestamp,
                    signing_address: Some(first_version_bill.drawer.postal_address),
                });
        }

        // remove ourselves from the list, if we're somehow on it
        result.remove(current_identity_node_id);
        // remove the drawee from the list, if they're on it (e.g. if they are payer and contingent holder
        // but since recourse only happens if the payer already rejected to pay/accept, it doesn't make sense to recourse against them
        result.remove(&first_version_bill.drawee.node_id);

        // sort by signing timestamp descending
        let mut list: Vec<PastEndorsee> = result.into_values().collect();
        list.sort_by_key(|e| std::cmp::Reverse(e.signing_timestamp));

        Ok(list)
    }

    /// Returns the latest bill parties (drawer, drawee, payee, endorsee)
    pub fn get_bill_parties(
        &self,
        bill_keys: &BcrKeys,
        bill_first_version: &BillIssueBlockData,
    ) -> Result<BillParties> {
        // check endorsing blocks
        let last_version_block_endorse = if let Some(endorse_block_encrypted) =
            self.get_last_version_block_with_op_code(BillOpCode::Endorse)
        {
            Some((
                endorse_block_encrypted.id,
                endorse_block_encrypted
                    .get_decrypted_block::<BillEndorseBlockDataV2>(bill_keys)?
                    .endorsee,
            ))
        } else {
            None
        };
        let last_version_block_mint = if let Some(mint_block_encrypted) =
            self.get_last_version_block_with_op_code(BillOpCode::Mint)
        {
            Some((
                mint_block_encrypted.id,
                mint_block_encrypted
                    .get_decrypted_block::<BillMintBlockData>(bill_keys)?
                    .endorsee,
            ))
        } else {
            None
        };
        let last_version_block_sell = if let Some(sell_block_encrypted) =
            self.get_last_version_block_with_op_code(BillOpCode::Sell)
        {
            Some((
                sell_block_encrypted.id,
                sell_block_encrypted
                    .get_decrypted_block::<BillSellBlockDataV2>(bill_keys)?
                    .buyer,
            ))
        } else {
            None
        };
        let last_version_block_recourse = if let Some(recourse_block_encrypted) =
            self.get_last_version_block_with_op_code(BillOpCode::Recourse)
        {
            Some((
                recourse_block_encrypted.id,
                BillParticipantBlockData::Ident(
                    recourse_block_encrypted
                        .get_decrypted_block::<BillRecourseBlockDataV2>(bill_keys)?
                        .recoursee,
                ),
            ))
        } else {
            None
        };

        let last_endorsee = vec![
            last_version_block_endorse,
            last_version_block_mint,
            last_version_block_sell,
            last_version_block_recourse,
        ]
        .into_iter()
        .flatten()
        .max_by_key(|(id, _)| *id)
        .map(|b| b.1);

        Ok(BillParties {
            drawee: bill_first_version.drawee.to_owned(),
            drawer: bill_first_version.drawer.to_owned(),
            payee: bill_first_version.payee.to_owned(),
            endorsee: last_endorsee,
        })
    }

    /// For each block, adds the decrypted and serialized plaintext data next to it
    /// This is an expensive operation, since it deserialized, decrypts and reserializes the block data
    /// validating the integrity of the data at the end
    pub fn get_chain_with_plaintext_block_data(
        &self,
        bill_keys: &BcrKeys,
    ) -> Result<Vec<BillBlockPlaintextWrapper>> {
        let mut result = Vec::with_capacity(self.blocks().len());
        for block in self.blocks.iter() {
            let plaintext_data_bytes = match block.op_code() {
                BillOpCode::Issue => block.get_decrypted_block_bytes(bill_keys)?,
                BillOpCode::Accept => block.get_decrypted_block_bytes(bill_keys)?,
                BillOpCode::Endorse => block.get_decrypted_block_bytes(bill_keys)?,
                BillOpCode::RequestToAccept => block.get_decrypted_block_bytes(bill_keys)?,
                BillOpCode::RequestToPay => block.get_decrypted_block_bytes(bill_keys)?,
                BillOpCode::OfferToSell => block.get_decrypted_block_bytes(bill_keys)?,
                BillOpCode::Sell => block.get_decrypted_block_bytes(bill_keys)?,
                BillOpCode::Mint => block.get_decrypted_block_bytes(bill_keys)?,
                BillOpCode::RejectToAccept => block.get_decrypted_block_bytes(bill_keys)?,
                BillOpCode::RejectToPay => block.get_decrypted_block_bytes(bill_keys)?,
                BillOpCode::RejectToBuy => block.get_decrypted_block_bytes(bill_keys)?,
                BillOpCode::RejectToPayRecourse => block.get_decrypted_block_bytes(bill_keys)?,
                BillOpCode::RequestRecourse => block.get_decrypted_block_bytes(bill_keys)?,
                BillOpCode::Recourse => block.get_decrypted_block_bytes(bill_keys)?,
            };

            if block.plaintext_hash != Sha256Hash::from_bytes(&plaintext_data_bytes) {
                return Err(Error::BlockInvalid);
            }

            result.push(BillBlockPlaintextWrapper {
                block: block.clone(),
                plaintext_data_bytes,
            });
        }

        // Validate the chain from the wrapper
        BillBlockchain::new_from_blocks(
            result
                .iter()
                .map(|wrapper| wrapper.block.to_owned())
                .collect::<Vec<BillBlock>>(),
        )?;

        Ok(result)
    }

    /// Detects if the current holder got the bill via a Mint action and if so, returns this holder
    /// Search for the last endorsement block and if it's mint, then the holder is a mint
    pub fn holder_is_mint(&self, bill_keys: &BcrKeys) -> Result<Option<BillParticipant>> {
        match self.get_last_version_block_with_op_code(BillOpCode::Mint) {
            Some(mint_block) => {
                let mint_block_id = mint_block.id();
                // got a mint block - make sure there's no endorsement block afterwards
                for block in self.blocks.iter().rev() {
                    if block.id() <= mint_block_id {
                        // we hit our block - eject
                        break;
                    } else {
                        // if there's an endorse block after the mint block, the holder is not holder by mint
                        if matches!(
                            block.op_code(),
                            BillOpCode::Endorse | BillOpCode::Sell | BillOpCode::Recourse
                        ) {
                            return Ok(None);
                        }
                    }
                }
                // mint block is the last endorsement block
                let block_data: BillMintBlockData = mint_block.get_decrypted_block(bill_keys)?;
                Ok(Some(block_data.endorsee.into()))
            }
            None => Ok(None),
        }
    }
}

#[cfg(test)]
mod tests {
    use super::*;
    use crate::protocol::{
        Sum,
        blockchain::bill::{
            block::{BillAnonParticipantBlockData, BillOfferToSellBlockData, BillPaymentBlockData},
            tests::get_baseline_identity,
        },
        constants::DAY_IN_SECS,
        money::legacy_sat_sum_for_write,
        tests::tests::{
            bill_id_test, bill_identified_participant_only_node_id, bill_participant_only_node_id,
            empty_bitcredit_bill, get_bill_keys, private_key_test, signed_identity_proof_test,
            test_ts, valid_address, valid_payment_address_testnet,
        },
    };

    fn get_offer_to_sell_block(
        buyer_node_id: NodeId,
        seller_node_id: NodeId,
        previous_block: &BillBlock,
    ) -> BillBlock {
        let buyer = bill_participant_only_node_id(buyer_node_id);
        let seller = bill_participant_only_node_id(seller_node_id);

        BillBlock::create_block_for_offer_to_sell(
            bill_id_test(),
            previous_block,
            &BillOfferToSellBlockData {
                buyer: buyer.clone().into(),
                seller: seller.clone().into(),
                payment_data: BillPaymentBlockData {
                    sum: Sum::new_sat(5000).expect("sat works"),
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
        .unwrap()
    }

    #[test]
    fn validity_check_1_block_always_valid() {
        let bill = empty_bitcredit_bill();
        let identity = get_baseline_identity();

        let chain = BillBlockchain::new(
            &BillIssueBlockData::try_from_bill(bill, None, test_ts(), signed_identity_proof_test())
                .unwrap(),
            identity.1,
            None,
            BcrKeys::from_private_key(&private_key_test()),
            test_ts(),
        )
        .unwrap();

        assert!(chain.is_chain_valid());
    }

    #[test]
    fn validity_check_2_blocks() {
        let bill = empty_bitcredit_bill();
        let identity = get_baseline_identity();

        let mut chain = BillBlockchain::new(
            &BillIssueBlockData::try_from_bill(bill, None, test_ts(), signed_identity_proof_test())
                .unwrap(),
            identity.1,
            None,
            BcrKeys::from_private_key(&private_key_test()),
            test_ts(),
        )
        .unwrap();
        assert!(chain.try_add_block(get_offer_to_sell_block(
            NodeId::new(BcrKeys::new().pub_key(), bitcoin::Network::Testnet),
            identity.0,
            chain.get_first_block()
        ),));
        assert!(chain.is_chain_valid());
    }

    #[test]
    fn is_last_sell_block_waiting_for_payment_deadline_passed() {
        let bill = empty_bitcredit_bill();
        let identity = get_baseline_identity();

        let mut chain = BillBlockchain::new(
            &BillIssueBlockData::try_from_bill(bill, None, test_ts(), signed_identity_proof_test())
                .unwrap(),
            identity.1,
            None,
            BcrKeys::from_private_key(&private_key_test()),
            test_ts(),
        )
        .unwrap();
        let node_id_last_endorsee =
            NodeId::new(BcrKeys::new().pub_key(), bitcoin::Network::Testnet);
        assert!(chain.try_add_block(get_offer_to_sell_block(
            node_id_last_endorsee.clone(),
            identity.0,
            chain.get_first_block()
        ),));

        let keys = get_bill_keys();
        let result =
            chain.is_last_offer_to_sell_block_waiting_for_payment(&keys, test_ts() + 20000000); // deadline
        // passed
        assert!(result.is_ok());
        assert_eq!(result.as_ref().unwrap(), &OfferToSellWaitingForPayment::No);
    }

    #[test]
    fn is_last_sell_block_waiting_for_payment_baseline() {
        let bill = empty_bitcredit_bill();
        let identity = get_baseline_identity();

        let mut chain = BillBlockchain::new(
            &BillIssueBlockData::try_from_bill(bill, None, test_ts(), signed_identity_proof_test())
                .unwrap(),
            identity.1,
            None,
            BcrKeys::from_private_key(&private_key_test()),
            test_ts(),
        )
        .unwrap();
        let node_id_last_endorsee =
            NodeId::new(BcrKeys::new().pub_key(), bitcoin::Network::Testnet);
        assert!(chain.try_add_block(get_offer_to_sell_block(
            node_id_last_endorsee.clone(),
            identity.0,
            chain.get_first_block()
        ),));

        let keys = get_bill_keys();
        let result = chain.is_last_offer_to_sell_block_waiting_for_payment(&keys, test_ts());

        assert!(result.is_ok());
        if let OfferToSellWaitingForPayment::Yes(info) = result.unwrap() {
            assert_eq!(info.sum, Sum::new_sat(5000).expect("sat works"));
            assert_eq!(info.buyer.node_id(), node_id_last_endorsee);
        } else {
            panic!("wrong result");
        }
    }

    #[test]
    fn get_all_nodes_from_bill_baseline() {
        let mut bill = empty_bitcredit_bill();
        let identity = get_baseline_identity();
        bill.drawer = bill_identified_participant_only_node_id(identity.0.clone());
        bill.drawee = bill_identified_participant_only_node_id(identity.0.clone());
        bill.payee = bill_participant_only_node_id(NodeId::new(
            BcrKeys::new().pub_key(),
            bitcoin::Network::Testnet,
        ));

        let mut chain = BillBlockchain::new(
            &BillIssueBlockData::try_from_bill(bill, None, test_ts(), signed_identity_proof_test())
                .unwrap(),
            identity.1,
            None,
            BcrKeys::from_private_key(&private_key_test()),
            test_ts(),
        )
        .unwrap();
        let node_id_last_endorsee =
            NodeId::new(BcrKeys::new().pub_key(), bitcoin::Network::Testnet);
        assert!(chain.try_add_block(get_offer_to_sell_block(
            node_id_last_endorsee.clone(),
            identity.0.to_owned(),
            chain.get_first_block()
        )));

        let keys = get_bill_keys();
        let result = chain.get_all_nodes_from_bill(&keys);

        let with_blocks = chain.get_all_nodes_with_added_block_height(&keys).unwrap();
        assert_eq!(
            with_blocks[&identity.0], 1,
            "Block 1 should have added drawer node_id"
        );
        assert_eq!(
            with_blocks[&node_id_last_endorsee], 2,
            "Block 2 should have added the new node_id"
        );

        assert!(result.is_ok());
        assert_eq!(result.as_ref().unwrap().len(), 3); // drawer, buyer, seller
    }

    #[test]
    fn get_blocks_to_add_from_other_chain_no_changes() {
        let bill = empty_bitcredit_bill();
        let identity = get_baseline_identity();

        let mut chain = BillBlockchain::new(
            &BillIssueBlockData::try_from_bill(bill, None, test_ts(), signed_identity_proof_test())
                .unwrap(),
            identity.1,
            None,
            BcrKeys::from_private_key(&private_key_test()),
            test_ts(),
        )
        .unwrap();
        let chain2 = chain.clone();
        let node_id_last_endorsee =
            NodeId::new(BcrKeys::new().pub_key(), bitcoin::Network::Testnet);
        assert!(chain.try_add_block(get_offer_to_sell_block(
            node_id_last_endorsee.clone(),
            identity.0,
            chain.get_first_block()
        ),));

        let result = chain.get_blocks_to_add_from_other_chain(&chain2);

        assert!(result.is_empty());
    }

    #[test]
    fn get_blocks_to_add_from_other_chain_changes() {
        let bill = empty_bitcredit_bill();
        let identity = get_baseline_identity();

        let mut chain = BillBlockchain::new(
            &BillIssueBlockData::try_from_bill(bill, None, test_ts(), signed_identity_proof_test())
                .unwrap(),
            identity.1,
            None,
            BcrKeys::from_private_key(&private_key_test()),
            test_ts(),
        )
        .unwrap();
        let mut chain2 = chain.clone();
        let node_id_last_endorsee =
            NodeId::new(BcrKeys::new().pub_key(), bitcoin::Network::Testnet);
        assert!(chain.try_add_block(get_offer_to_sell_block(
            node_id_last_endorsee.clone(),
            identity.0,
            chain.get_first_block()
        ),));

        let result = chain2.get_blocks_to_add_from_other_chain(&chain);

        assert!(!result.is_empty());
        assert_eq!(result.len(), 1);
        assert_eq!(result[0].id.inner(), 2);
    }

    #[test]
    fn test_get_serialized_chain_with_plaintext() {
        let bill = empty_bitcredit_bill();
        let bill_maturity_date = bill.maturity_date.clone();
        let bill_amount = bill.amount;
        let bill_id = bill.id.clone();
        let bill_keys = get_bill_keys();
        let identity = get_baseline_identity();
        let mut chain = BillBlockchain::new(
            &BillIssueBlockData::try_from_bill(bill, None, test_ts(), signed_identity_proof_test())
                .unwrap(),
            identity.1.clone(),
            None,
            BcrKeys::from_private_key(&bill_keys.get_private_key()),
            test_ts(),
        )
        .unwrap();
        let signer = bill_identified_participant_only_node_id(NodeId::new(
            identity.1.pub_key(),
            bitcoin::Network::Testnet,
        ));
        let other_party = bill_identified_participant_only_node_id(NodeId::new(
            BcrKeys::new().pub_key(),
            bitcoin::Network::Testnet,
        ));
        let offer_to_sell = get_offer_to_sell_block(
            other_party.node_id.clone(),
            identity.0.to_owned(),
            chain.get_first_block(),
        );
        assert!(chain.try_add_block(offer_to_sell.clone()));
        assert_eq!(
            chain
                .get_bill_parties(
                    &bill_keys,
                    &chain.get_first_version_bill(&bill_keys).unwrap(),
                )
                .unwrap(),
            get_bill_parties_from_chain_with_plaintext(
                chain
                    .get_chain_with_plaintext_block_data(&bill_keys)
                    .as_ref()
                    .unwrap()
            )
            .unwrap()
        );
        let sell = BillBlock::create_block_for_sell(
            bill_id.clone(),
            &offer_to_sell,
            &BillSellBlockData {
                seller: BillParticipant::Ident(signer.clone()).into(),
                buyer: BillParticipant::Ident(other_party.clone()).into(),
                signatory: None,
                signing_timestamp: test_ts() + 1,
                signing_address: Some(signer.postal_address.clone()),
                signer_identity_proof: Some(signed_identity_proof_test().into()),
            },
            &identity.1,
            None,
            &BcrKeys::from_private_key(&bill_keys.get_private_key()),
            test_ts() + 1,
        )
        .unwrap();
        assert!(chain.try_add_block(sell.clone()));
        assert_eq!(
            chain
                .get_bill_parties(
                    &bill_keys,
                    &chain.get_first_version_bill(&bill_keys).unwrap(),
                )
                .unwrap(),
            get_bill_parties_from_chain_with_plaintext(
                chain
                    .get_chain_with_plaintext_block_data(&bill_keys)
                    .as_ref()
                    .unwrap()
            )
            .unwrap()
        );
        let endorse = BillBlock::create_block_for_endorse(
            bill_id.clone(),
            &sell,
            &BillEndorseBlockData {
                endorser: BillParticipant::Ident(other_party.clone()).into(),
                endorsee: BillParticipant::Ident(signer.clone()).into(),
                signatory: None,

                signing_timestamp: test_ts() + 2,
                signing_address: Some(signer.postal_address.clone()),
                signer_identity_proof: Some(signed_identity_proof_test().into()),
            },
            &identity.1,
            None,
            &BcrKeys::from_private_key(&bill_keys.get_private_key()),
            test_ts() + 2,
        )
        .unwrap();
        assert!(chain.try_add_block(endorse.clone()));
        assert_eq!(
            chain
                .get_bill_parties(
                    &bill_keys,
                    &chain.get_first_version_bill(&bill_keys).unwrap(),
                )
                .unwrap(),
            get_bill_parties_from_chain_with_plaintext(
                chain
                    .get_chain_with_plaintext_block_data(&bill_keys)
                    .as_ref()
                    .unwrap()
            )
            .unwrap()
        );
        let mint = BillBlock::create_block_for_mint(
            bill_id.clone(),
            &endorse,
            &BillMintBlockData {
                endorser: BillParticipant::Ident(signer.clone()).into(),
                endorsee: BillParticipant::Ident(other_party.clone()).into(),
                sum: Sum::new_sat(5000).expect("sat works"),
                signatory: None,
                signing_timestamp: test_ts() + 3,
                signing_address: Some(signer.postal_address.clone()),
                signer_identity_proof: Some(signed_identity_proof_test().into()),
            },
            &identity.1,
            None,
            &BcrKeys::from_private_key(&bill_keys.get_private_key()),
            test_ts() + 3,
        )
        .unwrap();
        assert!(chain.try_add_block(mint.clone()));
        assert_eq!(
            chain
                .get_bill_parties(
                    &bill_keys,
                    &chain.get_first_version_bill(&bill_keys).unwrap(),
                )
                .unwrap(),
            get_bill_parties_from_chain_with_plaintext(
                chain
                    .get_chain_with_plaintext_block_data(&bill_keys)
                    .as_ref()
                    .unwrap()
            )
            .unwrap()
        );
        let recourse = BillBlock::create_block_for_recourse(
            bill_id.clone(),
            &mint,
            &BillRecourseBlockData {
                recourser: BillParticipant::Ident(other_party.clone()).into(),
                recoursee: signer.clone().into(),
                signatory: None,
                signing_timestamp: test_ts() + 4,
                signing_address: Some(signer.postal_address.clone()),
                signer_identity_proof: Some(signed_identity_proof_test().into()),
            },
            &identity.1,
            None,
            &BcrKeys::from_private_key(&bill_keys.get_private_key()),
            test_ts() + 4,
        )
        .unwrap();
        assert!(chain.try_add_block(recourse.clone()));

        let chain_with_plaintext = chain.get_chain_with_plaintext_block_data(&bill_keys);
        assert!(chain_with_plaintext.is_ok());
        assert_eq!(chain_with_plaintext.as_ref().unwrap().len(), 6);

        let first = chain_with_plaintext.as_ref().unwrap()[0].clone();
        let decrypted_block_data: BillIssueBlockData =
            borsh::from_slice(&first.plaintext_data_bytes).unwrap();
        assert_eq!(decrypted_block_data.id, bill_id);
        let bill_data = chain_with_plaintext.as_ref().unwrap()[0]
            .clone()
            .get_bill_data()
            .unwrap();
        assert_eq!(bill_data.id, bill_id);
        assert_eq!(
            bill_data.sum,
            legacy_sat_sum_for_write(&bill_amount).unwrap()
        );
        assert_eq!(bill_data.maturity_date, bill_maturity_date);

        let second = chain_with_plaintext.as_ref().unwrap()[1].clone();
        let decrypted_block_data: BillOfferToSellBlockData =
            borsh::from_slice(&second.plaintext_data_bytes).unwrap();
        assert_eq!(decrypted_block_data.buyer.node_id(), other_party.node_id);

        assert_eq!(
            chain
                .get_bill_parties(
                    &bill_keys,
                    &chain.get_first_version_bill(&bill_keys).unwrap(),
                )
                .unwrap(),
            get_bill_parties_from_chain_with_plaintext(
                chain
                    .get_chain_with_plaintext_block_data(&bill_keys)
                    .as_ref()
                    .unwrap()
            )
            .unwrap()
        );

        assert_eq!(
            chain.get_endorsees_for_bill(&bill_keys),
            get_endorsees_from_chain_with_plaintext(
                chain
                    .get_chain_with_plaintext_block_data(&bill_keys)
                    .as_ref()
                    .unwrap()
            )
        )
    }

    #[test]
    fn test_holder_is_mint() {
        let bill = empty_bitcredit_bill();
        let bill_id = bill.id.clone();
        let bill_keys = get_bill_keys();
        let identity = get_baseline_identity();
        let mut chain = BillBlockchain::new(
            &BillIssueBlockData::try_from_bill(bill, None, test_ts(), signed_identity_proof_test())
                .unwrap(),
            identity.1.clone(),
            None,
            BcrKeys::from_private_key(&bill_keys.get_private_key()),
            test_ts(),
        )
        .unwrap();
        let signer = bill_identified_participant_only_node_id(NodeId::new(
            identity.1.pub_key(),
            bitcoin::Network::Testnet,
        ));
        let other_party = bill_identified_participant_only_node_id(NodeId::new(
            BcrKeys::new().pub_key(),
            bitcoin::Network::Testnet,
        ));

        let mint = BillBlock::create_block_for_mint(
            bill_id.clone(),
            chain.get_latest_block(),
            &BillMintBlockData {
                endorser: BillParticipant::Ident(signer.clone()).into(),
                endorsee: BillParticipant::Ident(other_party.clone()).into(),
                sum: Sum::new_sat(5000).expect("sat works"),
                signatory: None,
                signing_timestamp: test_ts() + 1,
                signing_address: Some(signer.postal_address.clone()),
                signer_identity_proof: Some(signed_identity_proof_test().into()),
            },
            &identity.1,
            None,
            &BcrKeys::from_private_key(&bill_keys.get_private_key()),
            test_ts() + 1,
        )
        .unwrap();
        assert!(chain.try_add_block(mint.clone()));

        let him = chain.holder_is_mint(&bill_keys).expect("call works");
        // mint last endorse block
        assert_eq!(him.map(|h| h.node_id()), Some(other_party.node_id.clone()));

        let endorse = BillBlock::create_block_for_endorse(
            bill_id.clone(),
            chain.get_latest_block(),
            &BillEndorseBlockData {
                endorser: BillParticipant::Ident(other_party.clone()).into(),
                endorsee: BillParticipant::Ident(signer.clone()).into(),
                signatory: None,

                signing_timestamp: test_ts() + 2,
                signing_address: Some(signer.postal_address.clone()),
                signer_identity_proof: Some(signed_identity_proof_test().into()),
            },
            &identity.1,
            None,
            &BcrKeys::from_private_key(&bill_keys.get_private_key()),
            test_ts() + 2,
        )
        .unwrap();
        assert!(chain.try_add_block(endorse.clone()));

        let him = chain.holder_is_mint(&bill_keys).expect("call works");
        assert!(him.is_none());
    }

    #[test]
    fn test_get_all_ident_nodes_with_added_block_height_filters_anon() {
        let bill = empty_bitcredit_bill();
        let bill_id = bill.id.clone();
        let bill_keys = get_bill_keys();
        let identity = get_baseline_identity();
        let mut chain = BillBlockchain::new(
            &BillIssueBlockData::try_from_bill(bill, None, test_ts(), signed_identity_proof_test())
                .unwrap(),
            identity.1.clone(),
            None,
            BcrKeys::from_private_key(&bill_keys.get_private_key()),
            test_ts(),
        )
        .unwrap();

        let signer = bill_identified_participant_only_node_id(NodeId::new(
            identity.1.pub_key(),
            bitcoin::Network::Testnet,
        ));
        let other_party = bill_identified_participant_only_node_id(NodeId::new(
            BcrKeys::new().pub_key(),
            bitcoin::Network::Testnet,
        ));

        let endorse = BillBlock::create_block_for_endorse(
            bill_id.clone(),
            chain.get_latest_block(),
            &BillEndorseBlockData {
                endorser: BillParticipant::Ident(signer.clone()).into(),
                endorsee: BillParticipantBlockData::Anon(BillAnonParticipantBlockData {
                    node_id: other_party.node_id.clone(),
                }),
                signatory: None,
                signing_timestamp: test_ts() + 1,
                signing_address: Some(signer.postal_address.clone()),
                signer_identity_proof: Some(signed_identity_proof_test().into()),
            },
            &identity.1,
            None,
            &BcrKeys::from_private_key(&bill_keys.get_private_key()),
            test_ts() + 1,
        )
        .unwrap();
        assert!(chain.try_add_block(endorse.clone()));

        let all_nodes = chain
            .get_all_nodes_with_added_block_height(&bill_keys)
            .unwrap();
        let ident_nodes = chain
            .get_all_ident_nodes_with_added_block_height(&bill_keys)
            .unwrap();

        assert!(all_nodes.contains_key(&other_party.node_id));
        assert!(!ident_nodes.contains_key(&other_party.node_id));
        assert!(ident_nodes.contains_key(&signer.node_id));
    }
}
