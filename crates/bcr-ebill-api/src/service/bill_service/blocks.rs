use super::{BillAction, Result, error::Error, service::BillService};
use crate::util::validate_node_id_network;
use bcr_common::core::{BillId, NodeId};
use bcr_ebill_core::protocol::blockchain::bill::validation::validate_legacy_action_money;
use bcr_ebill_core::protocol::money::legacy_sat_sum_for_write;
use bcr_ebill_core::{
    application::identity::IdentityWithAll,
    protocol::{
        BlockId, ProtocolValidationError, Timestamp, Validate,
        blockchain::{
            self, Block, Blockchain,
            bill::{
                BillBlock, BillBlockchain, BillOpCode, BitcreditBill, RecourseReason,
                block::{
                    BillAcceptBlockData, BillEndorseBlockData, BillMintBlockData,
                    BillOfferToSellBlockData, BillPaymentBlockData, BillRecourseBlockData,
                    BillRecourseReasonBlockData, BillRejectBlockData, BillRejectToBuyBlockData,
                    BillRequestRecourseBlockData, BillRequestToAcceptBlockData,
                    BillRequestToPayBlockData, BillSellBlockData, BillSignatoryBlockData,
                    ContactType,
                },
                participant::BillParticipant,
            },
            company::{
                CompanyBlock, CompanyBlockchain, CompanyOpCode, CompanyValidateActionData,
                block::CompanySignCompanyBillBlockData,
            },
            identity::{
                IdentityBlock, IdentityBlockchain, IdentityOpCode,
                IdentitySignCompanyBillBlockData, IdentitySignPersonBillBlockData,
                IdentityValidateActionData,
            },
        },
        crypto::{
            BcrKeys,
            btc::{calculate_tweak_hash_for_payment_request, get_address_to_pay},
        },
    },
};
use log::error;

pub(super) struct PreparedSignerBlocks {
    pub(super) identity_block: IdentityBlock,
    pub(super) company_block: Option<PreparedCompanyBlock>,
}

pub(super) struct PreparedCompanyBlock {
    pub(super) company_id: NodeId,
    pub(super) block: CompanyBlock,
    pub(super) chain: CompanyBlockchain,
    pub(super) company_keys: BcrKeys,
}

impl BillService {
    // create, validate and add the bill block to the bill chain
    pub(super) async fn prepare_bill_action_block(
        &self,
        bill: &BitcreditBill,
        blockchain: &mut BillBlockchain,
        bill_keys: &BcrKeys,
        bill_action: &BillAction,
        signer_public_data: &BillParticipant,
        signer_keys: &BcrKeys,
        identity: &IdentityWithAll,
        timestamp: Timestamp,
    ) -> Result<BillBlock> {
        validate_legacy_action_money(bill_action, &bill.amount)?;
        let bill_id = bill.id.clone();
        let signing_keys = self.get_bill_signing_keys(signer_public_data, signer_keys, identity)?;
        let previous_block = blockchain.get_latest_block();

        let holder = match bill.endorsee {
            None => bill.payee.clone(),
            Some(ref endorsee) => endorsee.clone(),
        };

        let holder_is_anon = match holder {
            BillParticipant::Anon(_) => true,
            BillParticipant::Ident(_) => false,
        };

        let identity_proof = self
            .get_signer_identity_proof(
                signer_public_data,
                identity,
                &self.config.mint_config.default_mint_node_id,
            )
            .await?;

        let block = match bill_action {
            // has to be ident to accept
            BillAction::Accept => {
                if let BillParticipant::Ident(signer) = signer_public_data {
                    let block_data = BillAcceptBlockData {
                        accepter: signer.clone().into(),
                        signatory: signing_keys.signatory_identity,
                        signing_timestamp: timestamp,
                        signing_address: signer.postal_address.clone(),
                        signer_identity_proof: identity_proof
                            .ok_or(Error::Protocol(
                                ProtocolValidationError::NoSignerIdentityProof.into(),
                            ))?
                            .into(),
                    };
                    // nothing to validate - all checked via type system
                    BillBlock::create_block_for_accept(
                        bill_id.to_owned(),
                        previous_block,
                        &block_data,
                        &signing_keys.signatory_keys,
                        signing_keys.company_keys.as_ref(), // company keys
                        &BcrKeys::from_private_key(&bill_keys.get_private_key()),
                        timestamp,
                    )
                    .map_err(|e| Error::Protocol(e.into()))?
                } else {
                    return Err(Error::Validation(
                        ProtocolValidationError::SignerCantBeAnon.into(),
                    ));
                }
            }
            // can req to accept as anon
            BillAction::RequestAcceptance(acceptance_deadline_timestamp) => {
                let block_data = BillRequestToAcceptBlockData {
                    requester: if holder_is_anon {
                        // if holder is anon, we need to continue as anon
                        signer_public_data.as_anon().into()
                    } else {
                        signer_public_data.clone().into()
                    },
                    signatory: signatory_for_signer(
                        holder_is_anon,
                        signing_keys.signatory_identity,
                    ),
                    signing_timestamp: timestamp,
                    signing_address: if holder_is_anon {
                        None
                    } else {
                        signer_public_data.postal_address()
                    },
                    signer_identity_proof: if holder_is_anon {
                        None
                    } else {
                        identity_proof.map(|sp| sp.into())
                    },
                    acceptance_deadline_timestamp: *acceptance_deadline_timestamp,
                };
                block_data.validate()?;
                BillBlock::create_block_for_request_to_accept(
                    bill_id.to_owned(),
                    previous_block,
                    &block_data,
                    &signing_keys.signatory_keys,
                    signing_keys.company_keys.as_ref(),
                    &BcrKeys::from_private_key(&bill_keys.get_private_key()),
                    timestamp,
                )
                .map_err(|e| Error::Protocol(e.into()))?
            }
            // can req to pay as anon
            BillAction::RequestToPay(
                _rate,
                payment_deadline_timestamp,
                optional_mint_payment_address,
            ) => {
                let address_to_pay = if let Some(_mint_holder) = blockchain
                    .holder_is_mint(bill_keys)
                    .map_err(|e| Error::Protocol(e.into()))?
                {
                    // Holder is Mint - use a custom payment address
                    if let Some(mint_payment_address) = optional_mint_payment_address {
                        if !mint_payment_address.is_valid_for_network(self.config.bitcoin_network())
                        {
                            return Err(Error::Protocol(
                                ProtocolValidationError::InvalidBitcoinAddress.into(),
                            ));
                        }

                        self.mint_client
                            .validate_payment_address_from_mint(
                                &self.config.mint_config.default_mint_url,
                                mint_payment_address,
                                &bill.id,
                                BlockId::next_from_previous_block_id(&previous_block.id()),
                                previous_block.hash(),
                            )
                            .await
                            .map_err(|e| {
                                error!("Invalid mint payment address: {e}");
                                ProtocolValidationError::InvalidBitcoinAddress
                            })?;
                        mint_payment_address.to_owned()
                    } else {
                        return Err(Error::Protocol(
                            ProtocolValidationError::MintRequestToPayWithoutCustomAddress.into(),
                        ));
                    }
                } else {
                    // Standard request to pay - derive payment address
                    get_address_to_pay(
                        &bill_keys.pub_key(),
                        &signer_public_data.node_id().pub_key(),
                        &calculate_tweak_hash_for_payment_request(
                            BillOpCode::RequestToPay,
                            &BlockId::next_from_previous_block_id(&previous_block.id()),
                            previous_block.hash(),
                        )
                        .map_err(|e| Error::Protocol(e.into()))?,
                        self.config.bitcoin_network(),
                    )?
                };
                let legacy_issue_sum = blockchain
                    .get_legacy_issue_sum(bill_keys)
                    .map_err(|e| Error::Protocol(e.into()))?;
                // calculate payment address with unique tweak
                let block_data = BillRequestToPayBlockData {
                    requester: if holder_is_anon {
                        // if holder is anon, we need to continue as anon
                        signer_public_data.as_anon().into()
                    } else {
                        signer_public_data.clone().into()
                    },
                    payment_data: BillPaymentBlockData {
                        sum: legacy_issue_sum,
                        payment_address: address_to_pay,
                        payment_deadline: *payment_deadline_timestamp,
                    },
                    signatory: signatory_for_signer(
                        holder_is_anon,
                        signing_keys.signatory_identity,
                    ),
                    signing_timestamp: timestamp,
                    signing_address: if holder_is_anon {
                        None
                    } else {
                        signer_public_data.postal_address()
                    },
                    signer_identity_proof: if holder_is_anon {
                        None
                    } else {
                        identity_proof.map(|sp| sp.into())
                    },
                };
                block_data.validate()?;
                BillBlock::create_block_for_request_to_pay(
                    bill_id.to_owned(),
                    previous_block,
                    &block_data,
                    &signing_keys.signatory_keys,
                    signing_keys.company_keys.as_ref(),
                    &BcrKeys::from_private_key(&bill_keys.get_private_key()),
                    timestamp,
                )
                .map_err(|e| Error::Protocol(e.into()))?
            }
            // can be anon to req recourse
            BillAction::RequestRecourse(
                recoursee,
                recourse_reason,
                _rate,
                recourse_deadline_timestamp,
            ) => {
                validate_node_id_network(&recoursee.node_id, self.config.bitcoin_network())?;
                let (sum, reason) = match recourse_reason {
                    RecourseReason::Accept => {
                        let legacy_issue_sum = blockchain
                            .get_legacy_issue_sum(bill_keys)
                            .map_err(|e| Error::Protocol(e.into()))?;
                        (legacy_issue_sum, BillRecourseReasonBlockData::Accept)
                    }
                    RecourseReason::Pay(amount) => (
                        legacy_sat_sum_for_write(amount)?,
                        BillRecourseReasonBlockData::Pay,
                    ),
                };
                // calculate payment address with unique tweak
                let address_to_pay = get_address_to_pay(
                    &bill_keys.pub_key(),
                    &signer_public_data.node_id().pub_key(),
                    &calculate_tweak_hash_for_payment_request(
                        BillOpCode::RequestRecourse,
                        &BlockId::next_from_previous_block_id(&previous_block.id()),
                        previous_block.hash(),
                    )
                    .map_err(|e| Error::Protocol(e.into()))?,
                    self.config.bitcoin_network(),
                )?;

                let block_data = BillRequestRecourseBlockData {
                    recourser: if holder_is_anon {
                        // if holder is anon, we need to continue as anon
                        signer_public_data.as_anon().into()
                    } else {
                        signer_public_data.clone().into()
                    },
                    recoursee: recoursee.clone().into(),
                    payment_data: BillPaymentBlockData {
                        sum,
                        payment_address: address_to_pay,
                        payment_deadline: *recourse_deadline_timestamp,
                    },
                    recourse_reason: reason,
                    signatory: signatory_for_signer(
                        holder_is_anon,
                        signing_keys.signatory_identity,
                    ),
                    signing_timestamp: timestamp,
                    signing_address: if holder_is_anon {
                        None
                    } else {
                        signer_public_data.postal_address()
                    },
                    signer_identity_proof: if holder_is_anon {
                        None
                    } else {
                        identity_proof.map(|sp| sp.into())
                    },
                };
                block_data.validate()?;
                BillBlock::create_block_for_request_recourse(
                    bill_id.to_owned(),
                    previous_block,
                    &block_data,
                    &signing_keys.signatory_keys,
                    signing_keys.company_keys.as_ref(),
                    &BcrKeys::from_private_key(&bill_keys.get_private_key()),
                    timestamp,
                )
                .map_err(|e| Error::Protocol(e.into()))?
            }
            // can be anon to recourse
            BillAction::Recourse(recoursee) => {
                validate_node_id_network(&recoursee.node_id, self.config.bitcoin_network())?;
                let block_data = BillRecourseBlockData {
                    recourser: if holder_is_anon {
                        // if holder is anon, we need to continue as anon
                        signer_public_data.as_anon().into()
                    } else {
                        signer_public_data.clone().into()
                    },
                    recoursee: recoursee.clone().into(),
                    signatory: signatory_for_signer(
                        holder_is_anon,
                        signing_keys.signatory_identity,
                    ),
                    signing_timestamp: timestamp,
                    signing_address: if holder_is_anon {
                        None
                    } else {
                        signer_public_data.postal_address()
                    },
                    signer_identity_proof: if holder_is_anon {
                        None
                    } else {
                        identity_proof.map(|sp| sp.into())
                    },
                };
                block_data.validate()?;
                BillBlock::create_block_for_recourse(
                    bill_id.to_owned(),
                    previous_block,
                    &block_data,
                    &signing_keys.signatory_keys,
                    signing_keys.company_keys.as_ref(),
                    &BcrKeys::from_private_key(&bill_keys.get_private_key()),
                    timestamp,
                )
                .map_err(|e| Error::Protocol(e.into()))?
            }
            // can be anon to mint
            BillAction::Mint(mint, amount) => {
                validate_node_id_network(&mint.node_id(), self.config.bitcoin_network())?;
                let block_data = BillMintBlockData {
                    endorser: if holder_is_anon {
                        // if holder is anon, we need to continue as anon
                        signer_public_data.as_anon().into()
                    } else {
                        signer_public_data.clone().into()
                    },
                    endorsee: mint.clone().into(),
                    sum: legacy_sat_sum_for_write(amount)?,
                    signatory: signatory_for_signer(
                        holder_is_anon,
                        signing_keys.signatory_identity,
                    ),
                    signing_timestamp: timestamp,
                    signing_address: if holder_is_anon {
                        None
                    } else {
                        signer_public_data.postal_address()
                    },
                    signer_identity_proof: if holder_is_anon {
                        None
                    } else {
                        identity_proof.map(|sp| sp.into())
                    },
                };
                block_data.validate()?;
                BillBlock::create_block_for_mint(
                    bill_id.to_owned(),
                    previous_block,
                    &block_data,
                    &signing_keys.signatory_keys,
                    signing_keys.company_keys.as_ref(),
                    &BcrKeys::from_private_key(&bill_keys.get_private_key()),
                    timestamp,
                )
                .map_err(|e| Error::Protocol(e.into()))?
            }
            // can be anon to offer to sell
            BillAction::OfferToSell(buyer, rated_amount, buying_deadline_timestamp) => {
                validate_node_id_network(&buyer.node_id(), self.config.bitcoin_network())?;
                // calculate payment address with unique tweak
                let address_to_pay = get_address_to_pay(
                    &bill_keys.pub_key(),
                    &signer_public_data.node_id().pub_key(),
                    &calculate_tweak_hash_for_payment_request(
                        BillOpCode::OfferToSell,
                        &BlockId::next_from_previous_block_id(&previous_block.id()),
                        previous_block.hash(),
                    )
                    .map_err(|e| Error::Protocol(e.into()))?,
                    self.config.bitcoin_network(),
                )?;
                let block_data = BillOfferToSellBlockData {
                    seller: if holder_is_anon {
                        // if holder is anon, we need to continue as anon
                        signer_public_data.as_anon().into()
                    } else {
                        signer_public_data.clone().into()
                    },
                    buyer: buyer.clone().into(),
                    payment_data: BillPaymentBlockData {
                        sum: legacy_sat_sum_for_write(&rated_amount.amount())?,
                        payment_address: address_to_pay,
                        payment_deadline: *buying_deadline_timestamp,
                    },
                    signatory: signatory_for_signer(
                        holder_is_anon,
                        signing_keys.signatory_identity,
                    ),
                    signing_timestamp: timestamp,
                    signing_address: if holder_is_anon {
                        None
                    } else {
                        signer_public_data.postal_address()
                    },
                    signer_identity_proof: if holder_is_anon {
                        None
                    } else {
                        identity_proof.map(|sp| sp.into())
                    },
                };
                block_data.validate()?;
                BillBlock::create_block_for_offer_to_sell(
                    bill_id.to_owned(),
                    previous_block,
                    &block_data,
                    &signing_keys.signatory_keys,
                    signing_keys.company_keys.as_ref(),
                    &BcrKeys::from_private_key(&bill_keys.get_private_key()),
                    timestamp,
                )
                .map_err(|e| Error::Protocol(e.into()))?
            }
            // can be anon to sell
            BillAction::Sell(buyer) => {
                validate_node_id_network(&buyer.node_id(), self.config.bitcoin_network())?;
                let block_data = BillSellBlockData {
                    seller: if holder_is_anon {
                        // if holder is anon, we need to continue as anon
                        signer_public_data.as_anon().into()
                    } else {
                        signer_public_data.clone().into()
                    },
                    buyer: buyer.clone().into(),
                    signatory: signatory_for_signer(
                        holder_is_anon,
                        signing_keys.signatory_identity,
                    ),
                    signing_timestamp: timestamp,
                    signing_address: if holder_is_anon {
                        None
                    } else {
                        signer_public_data.postal_address()
                    },
                    signer_identity_proof: if holder_is_anon {
                        None
                    } else {
                        identity_proof.map(|sp| sp.into())
                    },
                };
                block_data.validate()?;
                BillBlock::create_block_for_sell(
                    bill_id.to_owned(),
                    previous_block,
                    &block_data,
                    &signing_keys.signatory_keys,
                    signing_keys.company_keys.as_ref(),
                    &BcrKeys::from_private_key(&bill_keys.get_private_key()),
                    timestamp,
                )
                .map_err(|e| Error::Protocol(e.into()))?
            }
            // can be anon to endorse
            BillAction::Endorse(endorsee) => {
                validate_node_id_network(&endorsee.node_id(), self.config.bitcoin_network())?;
                let block_data = BillEndorseBlockData {
                    endorser: if holder_is_anon {
                        // if holder is anon, we need to continue as anon
                        signer_public_data.as_anon().into()
                    } else {
                        signer_public_data.clone().into()
                    },
                    endorsee: endorsee.clone().into(),
                    signatory: signatory_for_signer(
                        holder_is_anon,
                        signing_keys.signatory_identity,
                    ),
                    signing_timestamp: timestamp,
                    signing_address: if holder_is_anon {
                        None
                    } else {
                        signer_public_data.postal_address()
                    },
                    signer_identity_proof: if holder_is_anon {
                        None
                    } else {
                        identity_proof.map(|sp| sp.into())
                    },
                };
                block_data.validate()?;
                BillBlock::create_block_for_endorse(
                    bill_id.to_owned(),
                    previous_block,
                    &block_data,
                    &signing_keys.signatory_keys,
                    signing_keys.company_keys.as_ref(),
                    &BcrKeys::from_private_key(&bill_keys.get_private_key()),
                    timestamp,
                )
                .map_err(|e| Error::Protocol(e.into()))?
            }
            // has to be ident to reject acceptance
            BillAction::RejectAcceptance => {
                if let BillParticipant::Ident(signer) = signer_public_data {
                    let block_data = BillRejectBlockData {
                        rejecter: signer.clone().into(),
                        signatory: signing_keys.signatory_identity,
                        signing_timestamp: timestamp,
                        signing_address: signer.postal_address.clone(),
                        signer_identity_proof: identity_proof
                            .ok_or(Error::Protocol(
                                ProtocolValidationError::NoSignerIdentityProof.into(),
                            ))?
                            .into(),
                    };
                    // nothing to validate - all checked via type system
                    BillBlock::create_block_for_reject_to_accept(
                        bill_id.to_owned(),
                        previous_block,
                        &block_data,
                        &signing_keys.signatory_keys,
                        signing_keys.company_keys.as_ref(),
                        &BcrKeys::from_private_key(&bill_keys.get_private_key()),
                        timestamp,
                    )
                    .map_err(|e| Error::Protocol(e.into()))?
                } else {
                    return Err(Error::Validation(
                        ProtocolValidationError::SignerCantBeAnon.into(),
                    ));
                }
            }
            // can be anon to reject buying
            BillAction::RejectBuying => {
                let block_data = BillRejectToBuyBlockData {
                    rejecter: if holder_is_anon {
                        // if holder is anon, we need to continue as anon
                        signer_public_data.as_anon().into()
                    } else {
                        signer_public_data.clone().into()
                    },
                    signatory: signatory_for_signer(
                        holder_is_anon,
                        signing_keys.signatory_identity,
                    ),
                    signing_timestamp: timestamp,
                    signing_address: if holder_is_anon {
                        None
                    } else {
                        signer_public_data.postal_address()
                    },
                    signer_identity_proof: if holder_is_anon {
                        None
                    } else {
                        identity_proof.map(|sp| sp.into())
                    },
                };
                // nothing to validate - all checked via type system
                BillBlock::create_block_for_reject_to_buy(
                    bill_id.to_owned(),
                    previous_block,
                    &block_data,
                    &signing_keys.signatory_keys,
                    signing_keys.company_keys.as_ref(),
                    &BcrKeys::from_private_key(&bill_keys.get_private_key()),
                    timestamp,
                )
                .map_err(|e| Error::Protocol(e.into()))?
            }
            // has to be ident to reject payment
            BillAction::RejectPayment => {
                if let BillParticipant::Ident(signer) = signer_public_data {
                    let block_data = BillRejectBlockData {
                        rejecter: signer.clone().into(),
                        signatory: signing_keys.signatory_identity,
                        signing_timestamp: timestamp,
                        signing_address: signer.postal_address.clone(),
                        signer_identity_proof: identity_proof
                            .ok_or(Error::Protocol(
                                ProtocolValidationError::NoSignerIdentityProof.into(),
                            ))?
                            .into(),
                    };
                    // nothing to validate - all checked via type system
                    BillBlock::create_block_for_reject_to_pay(
                        bill_id.to_owned(),
                        previous_block,
                        &block_data,
                        &signing_keys.signatory_keys,
                        signing_keys.company_keys.as_ref(),
                        &BcrKeys::from_private_key(&bill_keys.get_private_key()),
                        timestamp,
                    )
                    .map_err(|e| Error::Protocol(e.into()))?
                } else {
                    return Err(Error::Validation(
                        ProtocolValidationError::SignerCantBeAnon.into(),
                    ));
                }
            }
            // has to be ident to reject recourse
            BillAction::RejectPaymentForRecourse => {
                if let BillParticipant::Ident(signer) = signer_public_data {
                    let block_data = BillRejectBlockData {
                        rejecter: signer.clone().into(),
                        signatory: signing_keys.signatory_identity,
                        signing_timestamp: timestamp,
                        signing_address: signer.postal_address.clone(),
                        signer_identity_proof: identity_proof
                            .ok_or(Error::Protocol(
                                ProtocolValidationError::NoSignerIdentityProof.into(),
                            ))?
                            .into(),
                    };
                    // nothing to validate - all checked via type system
                    BillBlock::create_block_for_reject_to_pay_recourse(
                        bill_id.to_owned(),
                        previous_block,
                        &block_data,
                        &signing_keys.signatory_keys,
                        signing_keys.company_keys.as_ref(),
                        &BcrKeys::from_private_key(&bill_keys.get_private_key()),
                        timestamp,
                    )
                    .map_err(|e| Error::Protocol(e.into()))?
                } else {
                    return Err(Error::Validation(
                        ProtocolValidationError::SignerCantBeAnon.into(),
                    ));
                }
            }
        };

        block
            .validate_money_for_bill(&bill.amount, bill_keys)
            .map_err(|e| Error::Protocol(e.into()))?;
        validate_and_append_bill_block(blockchain, block.clone())?;

        Ok(block)
    }

    // create, validate and add signer blocks to their respective chains
    pub(super) fn prepare_signer_blocks(
        &self,
        signer_public_data: &BillParticipant,
        bill_id: &BillId,
        bill_block: &BillBlock,
        identity: &IdentityWithAll,
        signer_keys: &BcrKeys,
        identity_chain: &mut IdentityBlockchain,
        company_chain: Option<&mut CompanyBlockchain>,
        timestamp: Timestamp,
        bill_keys: Option<BcrKeys>,
    ) -> Result<PreparedSignerBlocks> {
        Ok(match signer_public_data {
            BillParticipant::Ident(identified) => {
                match identified.t {
                    ContactType::Person | ContactType::Anon => {
                        let identity_block = prepare_identity_block_for_signed_person_bill_action(
                            bill_id,
                            bill_block,
                            identity,
                            identity_chain,
                            timestamp,
                            bill_keys,
                        )?;
                        PreparedSignerBlocks {
                            identity_block,
                            company_block: None,
                        }
                    }
                    ContactType::Company => {
                        let Some(company_chain) = company_chain else {
                            return Err(Error::Internal(format!(
                                "No company chain for signing bill with company {}",
                                identified.node_id
                            )));
                        };
                        let company_keys =
                            BcrKeys::from_private_key(&signer_keys.get_private_key());
                        let company_block = prepare_company_block_for_signed_bill_action(
                            &identified.node_id, // company id
                            bill_id,
                            bill_block,
                            identity,
                            &company_keys,
                            company_chain,
                            timestamp,
                            bill_keys,
                        )?;

                        let identity_block = prepare_identity_block_for_signed_company_bill_action(
                            &identified.node_id, // company id
                            bill_id,
                            bill_block,
                            identity,
                            identity_chain,
                            timestamp,
                        )?;
                        PreparedSignerBlocks {
                            identity_block,
                            company_block: Some(PreparedCompanyBlock {
                                company_id: identified.node_id.clone(),
                                block: company_block,
                                chain: company_chain.to_owned(),
                                company_keys,
                            }),
                        }
                    }
                }
            }
            // for anon, we only add to our identity chain, since we're no company
            BillParticipant::Anon(_) => {
                let identity_block = prepare_identity_block_for_signed_person_bill_action(
                    bill_id,
                    bill_block,
                    identity,
                    identity_chain,
                    timestamp,
                    bill_keys,
                )?;
                PreparedSignerBlocks {
                    identity_block,
                    company_block: None,
                }
            }
        })
    }
}

/// if the signer is anonymous, the signatory also needs to be anonymous
fn signatory_for_signer(
    signer_is_anon: bool,
    signatory_data: Option<BillSignatoryBlockData>,
) -> Option<BillSignatoryBlockData> {
    signatory_data.map(|mut d| {
        if signer_is_anon {
            d.name = None;
        }
        d
    })
}

// create, validate and add identity block to the identity chain
fn prepare_identity_block_for_signed_person_bill_action(
    bill_id: &BillId,
    block: &BillBlock,
    identity: &IdentityWithAll,
    chain: &mut IdentityBlockchain,
    timestamp: Timestamp,
    bill_keys: Option<BcrKeys>,
) -> Result<IdentityBlock> {
    IdentityValidateActionData {
        blockchain: chain.clone(),
        id: identity.identity.node_id.clone(),
        op: IdentityOpCode::SignPersonBill,
        keys: identity.key_pair.clone(),
        identity_proof_data: None,
    }
    .validate()?;
    let new_block = IdentityBlock::create_block_for_sign_person_bill(
        chain.get_latest_block(),
        &IdentitySignPersonBillBlockData {
            bill_id: bill_id.clone(),
            block_id: block.id,
            block_hash: block.hash.clone(),
            operation: block.op_code.clone(),
            bill_key: bill_keys.map(|k| k.get_private_key()),
        },
        &identity.key_pair,
        timestamp,
    )
    .map_err(|e| Error::Protocol(e.into()))?;
    validate_and_append_identity_block(chain, new_block.clone())?;
    Ok(new_block)
}

// create, validate and add identity block to the identity chain
fn prepare_identity_block_for_signed_company_bill_action(
    company_id: &NodeId,
    bill_id: &BillId,
    block: &BillBlock,
    identity: &IdentityWithAll,
    chain: &mut IdentityBlockchain,
    timestamp: Timestamp,
) -> Result<IdentityBlock> {
    IdentityValidateActionData {
        blockchain: chain.clone(),
        id: identity.identity.node_id.clone(),
        op: IdentityOpCode::SignCompanyBill,
        keys: identity.key_pair.clone(),
        identity_proof_data: None,
    }
    .validate()?;
    let new_block = IdentityBlock::create_block_for_sign_company_bill(
        chain.get_latest_block(),
        &IdentitySignCompanyBillBlockData {
            bill_id: bill_id.to_owned(),
            block_id: block.id,
            block_hash: block.hash.to_owned(),
            company_id: company_id.to_owned(),
            operation: block.op_code.clone(),
        },
        &identity.key_pair,
        timestamp,
    )
    .map_err(|e| Error::Protocol(e.into()))?;
    validate_and_append_identity_block(chain, new_block.clone())?;
    Ok(new_block)
}

// create, validate and add company block to the company chain
fn prepare_company_block_for_signed_bill_action(
    company_id: &NodeId,
    bill_id: &BillId,
    block: &BillBlock,
    identity: &IdentityWithAll,
    company_keys: &BcrKeys,
    chain: &mut CompanyBlockchain,
    timestamp: Timestamp,
    bill_keys: Option<BcrKeys>,
) -> Result<CompanyBlock> {
    CompanyValidateActionData {
        blockchain: chain.clone(),
        company_id: company_id.to_owned(),
        signer_node_id: identity.identity.node_id.clone(),
        op: CompanyOpCode::SignCompanyBill,
        company_keys: company_keys.clone(),
        invitee: None,
        removee: None,
        identity_proof_data: None,
    }
    .validate()?;
    let new_block = CompanyBlock::create_block_for_sign_company_bill(
        company_id.to_owned(),
        chain.get_latest_block(),
        &CompanySignCompanyBillBlockData {
            bill_id: bill_id.to_owned(),
            block_id: block.id,
            block_hash: block.hash.to_owned(),
            operation: block.op_code.clone(),
            bill_key: bill_keys.map(|k| k.get_private_key()),
        },
        &identity.key_pair,
        company_keys,
        timestamp,
    )
    .map_err(|e| Error::Protocol(e.into()))?;
    validate_and_append_company_block(chain, new_block.clone())?;
    Ok(new_block)
}

fn validate_and_append_bill_block(
    blockchain: &mut BillBlockchain,
    new_block: BillBlock,
) -> Result<()> {
    let try_add_block = blockchain.try_add_block(new_block.clone());
    if try_add_block && blockchain.is_chain_valid() {
        Ok(())
    } else {
        Err(Error::Protocol(blockchain::Error::BlockchainInvalid.into()))
    }
}

fn validate_and_append_identity_block(
    chain: &mut IdentityBlockchain,
    new_block: IdentityBlock,
) -> Result<()> {
    let try_add_block = chain.try_add_block(new_block.clone());
    if try_add_block && chain.is_chain_valid() {
        Ok(())
    } else {
        Err(Error::Protocol(blockchain::Error::BlockchainInvalid.into()))
    }
}

fn validate_and_append_company_block(
    chain: &mut CompanyBlockchain,
    new_block: CompanyBlock,
) -> Result<()> {
    let try_add_block = chain.try_add_block(new_block.clone());
    if try_add_block && chain.is_chain_valid() {
        Ok(())
    } else {
        Err(Error::Protocol(blockchain::Error::BlockchainInvalid.into()))
    }
}
