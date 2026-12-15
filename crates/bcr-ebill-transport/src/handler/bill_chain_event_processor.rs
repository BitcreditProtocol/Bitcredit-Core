use super::inbound_file_anchor::{anchor_important_file, bill_file_context};
use super::{BillChainEventProcessorApi, NostrContactProcessorApi};
use crate::handler::IncomingChainApplyResult;
use crate::handler::incoming_chain_application::{
    BlockPosition, block_position, classify_verified_application_result, deferred_position,
    map_block_signer_error, map_chain_action_validation_error, map_remote_block_data_error,
    preferred_extension, valid_fork_step, validate_incoming_block_integrity,
    validate_remote_plaintext,
};
use crate::handler::public_chain_helpers::{
    BlockData, compare_block_chains, find_first_difference, resolve_event_chains,
    restore_publishing_metadata,
};
use crate::{Error, Result};
use async_trait::async_trait;
use bcr_common::core::BillId;
use bcr_ebill_api::Config;
use bcr_ebill_api::external::mint::MintClientApi;
use bcr_ebill_api::external::{Error as ExternalError, mint::Error as MintError};
use bcr_ebill_api::service::transport_service::transport_client::TransportClientApi;
use bcr_ebill_api::service::transport_service::{InvalidIncomingBlock, ResyncMode};
use bcr_ebill_core::application::ServiceTraitBounds;
use bcr_ebill_core::protocol::Validate;
use bcr_ebill_core::protocol::blockchain::bill::BillOpCode;
use bcr_ebill_core::protocol::blockchain::bill::participant::BillParticipant;
use bcr_ebill_core::protocol::blockchain::bill::payload_v2::{
    BillIssueBlockDataV2, BillOfferToSellBlockDataV2, BillRequestRecourseBlockDataV2,
    BillRequestToPayBlockDataV2,
};
use bcr_ebill_core::protocol::blockchain::bill::{BillBlock, BillBlockchain};
use bcr_ebill_core::protocol::blockchain::bill::{
    BillValidateActionData, BillValidationActionMode,
};
use bcr_ebill_core::protocol::blockchain::{Block, Blockchain, BlockchainType};
use bcr_ebill_core::protocol::crypto::{BcrKeys, btc};
use bcr_ebill_core::protocol::{BitcoinAddress, BlockId, Sha256Hash};
use bcr_ebill_persistence::Error as PersistenceError;
use bcr_ebill_persistence::traits::transaction::TransactionManagerApi;
use bcr_ebill_persistence::{
    FileReferenceStoreApi, NostrChainEventStoreApi, traits::bill::BillChainStoreApi,
    traits::bill::BillStoreApi,
};
use bitcoin::secp256k1::PublicKey;
use log::{debug, error};
use std::sync::Arc;

impl ServiceTraitBounds for BillChainEventProcessor {}

#[async_trait]
impl BillChainEventProcessorApi for BillChainEventProcessor {
    async fn validate_chain_event_and_sender(
        &self,
        bill_id: &BillId,
        sender: nostr::key::PublicKey,
    ) -> Result<bool> {
        if let (Ok(bill_keys), Ok(chain)) = (
            self.bill_store.get_keys(bill_id).await,
            self.bill_blockchain_store.get_chain(bill_id).await,
        ) {
            let participants = chain
                .get_all_nodes_from_bill(&bill_keys)
                .map_err(|e| Error::Blockchain(e.to_string()))?
                .iter()
                .map(|p| p.npub())
                .collect::<Vec<nostr::key::PublicKey>>();

            Ok(participants.contains(&sender))
        } else {
            Ok(false)
        }
    }

    async fn resync_chain(
        &self,
        bill_id: &BillId,
        from_nostr: bool,
        mode: ResyncMode,
    ) -> Result<()> {
        if !from_nostr {
            debug!("invalidating cache for {bill_id} without Nostr refetch");
            return self.invalidate_cache_for_bill(bill_id).await;
        }

        if matches!(mode, ResyncMode::Normal) {
            return Err(Error::Blockchain(
                "Normal bill resync uses the durable incoming catch-up pipeline".into(),
            ));
        }

        match (
            self.bill_blockchain_store.get_chain(bill_id).await,
            self.bill_store.get_keys(bill_id).await,
        ) {
            (Ok(existing_chain), Ok(bill_keys)) => {
                debug!("starting bill chain resync for {bill_id} with mode {mode:?}");
                let bcr_keys = BcrKeys::from_private_key(&bill_keys.get_private_key());
                if let ResyncMode::OnlyMissingMetadata { ref up_to_hash } = mode {
                    return restore_publishing_metadata(
                        self.transport.as_ref(),
                        self.chain_event_store.as_ref(),
                        &bill_id.to_string(),
                        BlockchainType::Bill,
                        &bcr_keys,
                        existing_chain.blocks(),
                        up_to_hash,
                    )
                    .await;
                }
                // Pre-fetch validation data needed for all chain candidates
                let is_paid = self.bill_store.is_paid(bill_id).await.map_err(|e| {
                    error!("Could not resync bill {bill_id} because getting paid status failed");
                    Error::Persistence(e.to_string())
                })?;
                let bill_first_version = existing_chain
                    .get_first_version_bill(&bill_keys)
                    .map_err(|e| {
                        error!("Could not resync bill {bill_id} because getting first version bill data failed");
                        Error::Blockchain(e.to_string())
                    })?;

                let expected_local_tip = existing_chain.get_latest_block().clone();

                let Ok(chain_data) = resolve_event_chains(
                    self.transport.clone(),
                    &bill_id.to_string(),
                    BlockchainType::Bill,
                    &Some(bcr_keys.to_owned()),
                )
                .await
                else {
                    let message = format!("Could not refetch chain data from Nostr for {bill_id}");
                    error!("{message}");
                    return Err(Error::Network(message));
                };

                let mut candidates: Vec<(usize, BillBlockchain, Option<BlockId>)> = Vec::new();
                let mut saw_authoritative_genesis_mismatch = false;

                for (data_index, data) in chain_data.iter().enumerate() {
                    let blocks: Vec<BillBlock> = data
                        .iter()
                        .filter_map(|d| match d.block.clone() {
                            BlockData::Bill(block) => Some(block),
                            _ => None,
                        })
                        .collect();
                    if blocks.is_empty() {
                        continue;
                    }
                    let Some(remote_genesis) = blocks.first() else {
                        continue;
                    };
                    let local_genesis = existing_chain.get_first_block();
                    if remote_genesis.id != local_genesis.id
                        || remote_genesis.hash != local_genesis.hash
                    {
                        if matches!(mode, ResyncMode::NostrAuthoritative) {
                            saw_authoritative_genesis_mismatch = true;
                        }
                        continue;
                    }

                    let prepared_chain = match self
                        .prepare_bill_resync_valid_prefix(
                            bill_id,
                            &existing_chain,
                            &blocks,
                            &bill_keys,
                            &bill_first_version,
                            is_paid,
                        )
                        .await
                    {
                        Ok(chain) => chain,
                        Err(e) if e.is_unsupported_block_version() => {
                            return Err(e);
                        }
                        Err(e) => {
                            debug!(
                                "Bill chain candidate could not produce a valid prefix for {bill_id}: {e}"
                            );
                            continue;
                        }
                    };

                    let replace_from =
                        find_first_difference(existing_chain.blocks(), prepared_chain.blocks());

                    if replace_from == Some(BlockId::first()) {
                        saw_authoritative_genesis_mismatch = true;
                        continue;
                    }

                    candidates.push((data_index, prepared_chain, replace_from));
                }

                // sort candidates by their protocol-valid chains
                candidates
                    .sort_by(|(_, a, _), (_, b, _)| compare_block_chains(a.blocks(), b.blocks()));

                // select the best chain
                let Some((selected_data_index, prepared_chain, replace_from)) =
                    candidates.into_iter().next()
                else {
                    if saw_authoritative_genesis_mismatch {
                        return Err(Error::Blockchain("Nostr-authoritative resync could not find a valid bill chain with matching genesis".to_string()));
                    }
                    debug!(
                        "finished bill chain resync for {bill_id} - no valid remote chain found"
                    );
                    return Ok(());
                };

                let data = &chain_data[selected_data_index];
                // the point from which the chain is different
                // normal:
                // local:   1 2 3
                // remote:  1 2 3 4 5
                // replace_from = None
                // changed_from = 4
                //
                // fork:
                // local:   1 2 3A 4A
                // remote:  1 2 3B 4B 5B
                // replace_from = Some(3)
                // changed_from = 3
                let changed_from = replace_from.unwrap_or_else(|| {
                    BlockId::next_from_previous_block_id(&expected_local_tip.id)
                });

                let replacement_blocks: Vec<BillBlock> = prepared_chain
                    .blocks()
                    .iter()
                    .filter(|block| block.id >= changed_from)
                    .cloned()
                    .collect();

                let canonical_chain_changed = replace_from.is_some()
                    || prepared_chain.blocks().len() != existing_chain.blocks().len();

                // persist atomically
                if canonical_chain_changed {
                    let mut tx = self
                        .transaction_mgr
                        .begin()
                        .await
                        .map_err(|e| Error::Persistence(e.to_string()))?;

                    if let Some(replace_from) = replace_from {
                        tx.replace_bill_blocks_from_height(
                            bill_id,
                            &expected_local_tip,
                            replace_from,
                            &replacement_blocks,
                        )
                        .await
                        .map_err(|e| Error::Persistence(e.to_string()))?;
                    } else {
                        tx.append_bill_blocks(
                            bill_id,
                            Some(&expected_local_tip),
                            &replacement_blocks,
                        )
                        .await
                        .map_err(|e| Error::Persistence(e.to_string()))?;
                    }

                    tx.commit()
                        .await
                        .map_err(|e| Error::Persistence(e.to_string()))?;
                }

                // nostr-event updates
                let accepted_block_count = prepared_chain.blocks().len();
                if let Err(e) = self
                    .chain_event_store
                    .remove_chain_events(&bill_id.to_string(), BlockchainType::Bill)
                    .await
                {
                    error!("Failed to invalidate old bill chain events during resync: {e}");
                }

                // only save nostr events up to the last valid event
                for event_container in data
                    .iter()
                    .filter(|event_container| matches!(event_container.block, BlockData::Bill(_)))
                    .take(accepted_block_count)
                {
                    let event = event_container.as_chain_store_event(
                        &bill_id.to_string(),
                        BlockchainType::Bill,
                        event_container.block.get_block_height() as usize,
                    );
                    if let Err(e) = self.chain_event_store.add_chain_event(event).await {
                        error!("Failed to store bill chain event during resync: {e}");
                    }
                }

                // effects

                if let Err(e) = self.invalidate_cache_for_bill(bill_id).await {
                    error!("Failed to invalidate cache for bill {bill_id}: {e}");
                }

                if canonical_chain_changed {
                    for node_id in prepared_chain
                        .get_all_nodes_from_bill(&bill_keys)
                        .unwrap_or_default()
                    {
                        self.nostr_contact_processor
                            .ensure_nostr_contact(&node_id)
                            .await;
                    }
                }

                debug!(
                    "finished bill chain resync for {bill_id} to valid remote block height {} from {} raw remote events",
                    prepared_chain.get_latest_block().id,
                    data.len(),
                );
                Ok(())
            }
            _ => {
                let message = format!(
                    "Could not refetch chain for {bill_id} because the bill keys or chain could not be fetched"
                );
                error!("{message}");
                Err(Error::Persistence(message))
            }
        }
    }

    async fn invalidate_cache_for_bill(&self, bill_id: &BillId) -> Result<()> {
        if let Err(e) = self.bill_store.invalidate_bill_in_cache(bill_id).await {
            error!("Failed to invalidate cache for bill {bill_id}: {e}");
            return Err(Error::Persistence(
                "Failed to invalidate cache for bill".to_string(),
            ));
        }
        Ok(())
    }

    async fn persist_invite_keys(&self, bill_id: &BillId, keys: &BcrKeys) -> Result<()> {
        if bill_id.network() != self.bitcoin_network
            || *bill_id != BillId::new(keys.pub_key(), self.bitcoin_network)
        {
            return Err(Error::Blockchain(
                "Invalid bill invite id or keys".to_string(),
            ));
        }

        let mut tx = self
            .transaction_mgr
            .begin()
            .await
            .map_err(|e| Error::Persistence(e.to_string()))?;
        tx.save_bill_keys(bill_id, keys)
            .await
            .map_err(|e| Error::Persistence(e.to_string()))?;
        tx.commit()
            .await
            .map_err(|e| Error::Persistence(e.to_string()))?;
        Ok(())
    }

    async fn apply_verified_block(
        &self,
        bill_id: &BillId,
        block: BillBlock,
        keys: BcrKeys,
    ) -> Result<IncomingChainApplyResult> {
        if bill_id.network() != self.bitcoin_network {
            return Ok(IncomingChainApplyResult::Rejected(
                "Bill belongs to another network".into(),
            ));
        }
        if &block.bill_id != bill_id {
            return classify_verified_application_result(Err(
                InvalidIncomingBlock::WrongChain.into()
            ));
        }
        if let Err(e) = validate_incoming_block_integrity(&block) {
            return classify_verified_application_result(Err(e));
        }
        // get chain
        let existing = match self.bill_blockchain_store.get_chain(bill_id).await {
            Ok(chain) => Some(chain),
            Err(PersistenceError::NoSuchEntity(_, _)) => None,
            Err(e) => return Err(Error::Persistence(e.to_string())),
        };
        // calculate status of the block
        let position = block_position(existing.as_ref(), &block);
        if position == BlockPosition::AlreadyApplied {
            self.invalidate_cache_for_bill(bill_id).await?;
        }
        // if it's not "Next" - return status
        if let Some(outcome) = deferred_position(position) {
            return Ok(outcome);
        }
        // attempt to apply
        let result = match existing {
            Some(chain) => self.add_bill_blocks(bill_id, chain, vec![block]).await,
            None => {
                if block.op_code != BillOpCode::Issue {
                    return classify_verified_application_result(Err(
                        InvalidIncomingBlock::UnexpectedOperation(
                            "Bill genesis must be Issue".into(),
                        )
                        .into(),
                    ));
                }
                if let Err(e) = validate_remote_plaintext(&block, &keys) {
                    return classify_verified_application_result(Err(e));
                }
                let issue: BillIssueBlockDataV2 = match block.get_decrypted_block(&keys) {
                    Ok(issue) => issue,
                    Err(e) => {
                        return classify_verified_application_result(Err(
                            map_remote_block_data_error(e),
                        ));
                    }
                };
                if &issue.id != bill_id {
                    return classify_verified_application_result(Err(
                        InvalidIncomingBlock::WrongChain.into(),
                    ));
                }
                self.add_new_chain(vec![block], &keys).await
            }
        };
        classify_verified_application_result(result)
    }

    async fn preferred_verified_branch(
        &self,
        bill_id: &BillId,
        blocks: &[(usize, BillBlock)],
        keys: &BcrKeys,
    ) -> Result<Vec<usize>> {
        let local = match self.bill_blockchain_store.get_chain(bill_id).await {
            Ok(chain) => Some(chain),
            Err(PersistenceError::NoSuchEntity(_, _)) => None,
            Err(e) => return Err(Error::Persistence(e.to_string())),
        };
        let is_paid = if local.is_some() {
            self.bill_store
                .is_paid(bill_id)
                .await
                .map_err(|e| Error::Persistence(e.to_string()))?
        } else {
            false
        };
        let local = local.as_ref();
        preferred_extension::<BillBlockchain, _>(local, blocks, |path| async move {
            self.verified_extension_len(bill_id, local, &path, keys, is_paid)
                .await
        })
        .await
    }
}

#[derive(Clone)]
pub struct BillChainEventProcessor {
    bill_blockchain_store: Arc<dyn BillChainStoreApi>,
    bill_store: Arc<dyn BillStoreApi>,
    file_reference_store: Arc<dyn FileReferenceStoreApi>,
    nostr_contact_processor: Arc<dyn NostrContactProcessorApi>,
    chain_event_store: Arc<dyn NostrChainEventStoreApi>,
    transport: Arc<dyn TransportClientApi>,
    mint_client: Arc<dyn MintClientApi>,
    transaction_mgr: Arc<dyn TransactionManagerApi>,
    bitcoin_network: bitcoin::Network,
    config: Arc<Config>,
}

#[derive(Debug, Clone)]
struct PreparedBillChain {
    bill_id: BillId,
    bill_first_version: BillIssueBlockDataV2,
    chain: BillBlockchain,
}

impl BillChainEventProcessor {
    pub fn new(
        bill_blockchain_store: Arc<dyn BillChainStoreApi>,
        bill_store: Arc<dyn BillStoreApi>,
        file_reference_store: Arc<dyn FileReferenceStoreApi>,
        nostr_contact_processor: Arc<dyn NostrContactProcessorApi>,
        chain_event_store: Arc<dyn NostrChainEventStoreApi>,
        transport: Arc<dyn TransportClientApi>,
        mint_client: Arc<dyn MintClientApi>,
        transaction_mgr: Arc<dyn TransactionManagerApi>,
        bitcoin_network: bitcoin::Network,
        config: Arc<Config>,
    ) -> Self {
        Self {
            bill_blockchain_store,
            bill_store,
            file_reference_store,
            nostr_contact_processor,
            chain_event_store,
            transport,
            mint_client,
            transaction_mgr,
            bitcoin_network,
            config,
        }
    }

    async fn add_bill_blocks(
        &self,
        bill_id: &BillId,
        existing: BillBlockchain,
        blocks: Vec<BillBlock>,
    ) -> Result<()> {
        let mut chain = existing;
        let bill_keys = self.bill_store.get_keys(bill_id).await.map_err(|e| {
            error!("Could not process received blocks for {bill_id} because the bill keys could not be fetched");
            Error::Persistence(e.to_string())
        })?;
        if *bill_id != BillId::new(bill_keys.pub_key(), self.bitcoin_network) {
            return Err(Error::Persistence(format!(
                "Stored keys do not match bill {bill_id}"
            )));
        }
        let is_paid = self.bill_store.is_paid(bill_id).await.map_err(|e| {
            error!("Could not process received blocks for bill {bill_id} because getting paid status failed");
            Error::Persistence(e.to_string())
        })?;
        let bill_first_version = chain.get_first_version_bill(&bill_keys).map_err(|e| {
            error!("Could not process received blocks for bill {bill_id} because getting first version bill data failed");
            Error::Blockchain(e.to_string())
        })?;

        let mut block_added = false;
        for block in &blocks {
            let current_height = chain.get_latest_block().id;
            if block.id <= current_height {
                // Exact duplicate: nothing to do
                if chain
                    .blocks()
                    .iter()
                    .any(|existing| existing.id == block.id && existing.hash() == block.hash())
                {
                    continue;
                }

                // Dont silently accept an alternative block at an already occupied height
                return Err(Error::Blockchain(format!(
                    "Conflicting bill block {} for bill {bill_id}",
                    block.id,
                )));
            }

            let expected_latest = chain.get_latest_block().clone();
            match self
                .validate_block_for_chain(
                    bill_id,
                    &chain,
                    &bill_first_version,
                    &bill_keys,
                    block,
                    is_paid,
                )
                .await
            {
                Ok(candidate_chain) => {
                    let mut tx = self
                        .transaction_mgr
                        .begin()
                        .await
                        .map_err(|e| Error::Persistence(e.to_string()))?;
                    tx.append_bill_blocks(
                        bill_id,
                        Some(&expected_latest),
                        std::slice::from_ref(block),
                    )
                    .await
                    .map_err(|e| {
                        error!("Failed to add block to blockchain store: {e}");
                        Error::Persistence(format!("Failed to add block to blockchain store: {e}"))
                    })?;
                    tx.commit()
                        .await
                        .map_err(|e| Error::Persistence(e.to_string()))?;

                    chain = candidate_chain;
                    block_added = true;
                }
                Err(e) => return Err(e),
            }
        }

        // if the bill was changed, we invalidate the cache
        if block_added {
            self.invalidate_cache_for_bill(bill_id).await?;
            // re-anchor files
            for file in &bill_first_version.files {
                anchor_important_file(
                    &self.file_reference_store,
                    file,
                    bill_file_context(bill_id, "files"),
                )
                .await?;
            }
            // ensure that we have all nostr contacts for the bill participants
            for node_id in chain
                .get_all_nodes_from_bill(&bill_keys)
                .unwrap_or_default()
            {
                self.nostr_contact_processor
                    .ensure_nostr_contact(&node_id)
                    .await;
            }
        }

        Ok(())
    }

    /// Validates a single block for a chain.
    /// Returns true if the block was validated and added to the in-memory chain.
    /// Returns false if the block should be skipped (already exists, etc.).
    async fn validate_block_for_chain(
        &self,
        bill_id: &BillId,
        chain: &BillBlockchain,
        bill_first_version: &BillIssueBlockDataV2,
        bill_keys: &BcrKeys,
        block: &BillBlock,
        is_paid: bool,
    ) -> Result<BillBlockchain> {
        let block_id = block.id;

        if block.op_code == BillOpCode::Issue {
            return Err(InvalidIncomingBlock::UnexpectedOperation(format!(
                "Issue block {} received for existing bill {bill_id}",
                block.id,
            ))
            .into());
        }

        validate_remote_plaintext(block, bill_keys)?;

        // keep chain before this block for validation
        let chain_before = chain.clone();

        let holder_is_mint_for_validation = match chain_before.holder_is_mint(bill_keys) {
            Ok(h) => h,
            Err(e) => {
                error!(
                    "Received invalid block {block_id} for bill {bill_id} - could not check if holder is mint for bill {bill_id}"
                );
                return Err(Error::Blockchain(e.to_string()));
            }
        };
        let latest_block_before_add = chain.get_latest_block();

        // validation happens against a candidate
        let mut candidate_chain = chain_before.clone();
        if !candidate_chain.try_add_block(block.clone()) {
            return Err(InvalidIncomingBlock::InvalidAction(format!(
                "Invalid block {block_id} for bill {bill_id}"
            ))
            .into());
        }

        let (signer, bill_action) = block
            .verify_and_get_signer(bill_keys)
            .map_err(map_block_signer_error)?;

        // Validate the signed monetary payload against the amount of the original Issue
        block
            .validate_money_for_bill(&bill_first_version.amount, bill_keys)
            .map_err(map_remote_block_data_error)?;

        // then, validate the bill action
        let bill_parties = chain_before
            .get_bill_parties(bill_keys, bill_first_version)
            .map_err(|e| {
                error!("Received invalid block {block_id} for bill {bill_id}: {e}");
                Error::Blockchain(
                    "Received invalid block for bill - couldn't get bill parties".to_string(),
                )
            })?;

        if let Err(e) = (BillValidateActionData {
            blockchain: chain_before,
            drawee_node_id: bill_parties.drawee.node_id,
            payee_node_id: bill_parties.payee.node_id(),
            endorsee_node_id: bill_parties.endorsee.map(|e| e.node_id()),
            maturity_date: bill_first_version.maturity_date.clone(),
            bill_keys: bill_keys.clone(),
            timestamp: block.timestamp,
            signer_node_id: signer.clone(),
            is_paid,
            mode: BillValidationActionMode::Deep(bill_action.ok_or_else(|| {
                InvalidIncomingBlock::InvalidAction("No valid bill action returned".into())
            })?),
        })
        .validate()
        {
            error!(
                "Received invalid block {block_id} for bill {bill_id}, bill action validation failed: {e}"
            );
            return Err(map_chain_action_validation_error(e));
        }

        // validate payment address for payment requests
        match block.op_code() {
            BillOpCode::RequestToPay => {
                let data: BillRequestToPayBlockDataV2 = block
                    .get_decrypted_block(bill_keys)
                    .map_err(map_remote_block_data_error)?;
                self.validate_payment_address_for_payment_request(
                    bill_id,
                    block.op_code().to_owned(),
                    &block.id(),
                    latest_block_before_add.hash(),
                    &bill_keys.pub_key(),
                    &signer.pub_key(),
                    self.config.bitcoin_network(),
                    &data.payment_data.payment_address,
                    &holder_is_mint_for_validation,
                )
                .await?;
            }
            BillOpCode::OfferToSell => {
                let data: BillOfferToSellBlockDataV2 = block
                    .get_decrypted_block(bill_keys)
                    .map_err(map_remote_block_data_error)?;
                self.validate_payment_address_for_payment_request(
                    bill_id,
                    block.op_code().to_owned(),
                    &block.id(),
                    latest_block_before_add.hash(),
                    &bill_keys.pub_key(),
                    &signer.pub_key(),
                    self.config.bitcoin_network(),
                    &data.payment_data.payment_address,
                    &None,
                )
                .await?;
            }
            BillOpCode::RequestRecourse => {
                let data: BillRequestRecourseBlockDataV2 = block
                    .get_decrypted_block(bill_keys)
                    .map_err(map_remote_block_data_error)?;
                self.validate_payment_address_for_payment_request(
                    bill_id,
                    block.op_code().to_owned(),
                    &block.id(),
                    latest_block_before_add.hash(),
                    &bill_keys.pub_key(),
                    &signer.pub_key(),
                    self.config.bitcoin_network(),
                    &data.payment_data.payment_address,
                    &None,
                )
                .await?;
            }
            _ => {} // nothing to do for non-payment-requests
        };

        Ok(candidate_chain)
    }

    /// Calculates the payment address with the given values and validates it against the given address
    async fn validate_payment_address_for_payment_request(
        &self,
        bill_id: &BillId,
        payment_op: BillOpCode,
        block_id: &BlockId,
        previous_hash: &Sha256Hash,
        bill_pub_key: &PublicKey,
        caller_pub_key: &PublicKey,
        btc_network: bitcoin::Network,
        address_to_check: &BitcoinAddress,
        holder_is_mint: &Option<BillParticipant>,
    ) -> Result<()> {
        if holder_is_mint.is_some() && matches!(payment_op, BillOpCode::RequestToPay) {
            if !address_to_check.is_valid_for_network(btc_network) {
                return Err(InvalidIncomingBlock::InvalidAction(
                    "Wrong network for mint payment address".into(),
                )
                .into());
            }

            self.mint_client
                .validate_payment_address_from_mint(
                    &self.config.mint_config.default_mint_url,
                    address_to_check,
                    bill_id,
                    *block_id,
                    previous_hash,
                )
                .await
                .map_err(|e| {
                    match e {
                        ExternalError::ExternalMintApi(
                            MintError::InvalidMintRequestToPayPaymentAddress,
                        ) => InvalidIncomingBlock::InvalidAction(
                            "Mint payment address does not match".into(),
                        )
                        .into(),
                        // Unavailable mint, no betas, failed lookup, etc. - preserve the external error as retryable.
                        other => Error::ExternalApi(other),
                    }
                })?;

            Ok(())
        } else {
            let addr = btc::get_address_to_pay(
                bill_pub_key,
                caller_pub_key,
                &btc::calculate_tweak_hash_for_payment_request(
                    payment_op,
                    block_id,
                    previous_hash,
                )?,
                btc_network,
            )?;

            if &addr != address_to_check {
                return Err(InvalidIncomingBlock::InvalidAction(format!(
                    "Payment addresses don't match - derived: {}, to check: {}",
                    addr.assume_checked(),
                    address_to_check.clone().assume_checked(),
                ))
                .into());
            }
            Ok(())
        }
    }

    async fn add_new_chain(&self, blocks: Vec<BillBlock>, keys: &BcrKeys) -> Result<()> {
        let prepared = self.prepare_bill_chain_valid_prefix(&blocks, keys).await?;
        let bill_id = prepared.bill_id.clone();
        debug!(
            "adding new valid bill chain prefix for {bill_id} with {} blocks",
            prepared.chain.blocks().len(),
        );

        // persist atomically

        let mut tx = self
            .transaction_mgr
            .begin()
            .await
            .map_err(|e| Error::Persistence(e.to_string()))?;
        tx.append_bill_blocks(&bill_id, None, prepared.chain.blocks())
            .await
            .map_err(|e| {
                error!("Failed to add block to blockchain store: {e}");
                Error::Persistence(format!("Failed to add block to blockchain store: {e}"))
            })?;
        tx.save_bill_keys(&bill_id, keys)
            .await
            .map_err(|e| Error::Persistence(e.to_string()))?;
        tx.commit()
            .await
            .map_err(|e| Error::Persistence(e.to_string()))?;

        // file refs outside tx
        for file in &prepared.bill_first_version.files {
            anchor_important_file(
                &self.file_reference_store,
                file,
                bill_file_context(&bill_id, "files"),
            )
            .await?;
        }

        // effects

        // ensure that we have all nostr contacts for the bill participants
        for node_id in prepared
            .chain
            .get_all_nodes_from_bill(keys)
            .unwrap_or_default()
        {
            self.nostr_contact_processor
                .ensure_nostr_contact(&node_id)
                .await;
        }

        Ok(())
    }

    fn prepare_bill_issue(
        &self,
        issue_block: &BillBlock,
        keys: &BcrKeys,
    ) -> Result<PreparedBillChain> {
        if issue_block.op_code != BillOpCode::Issue {
            return Err(InvalidIncomingBlock::UnexpectedOperation(
                "Bill genesis must be Issue".into(),
            )
            .into());
        }
        validate_remote_plaintext(issue_block, keys)?;
        let chain = BillBlockchain::new_from_blocks(vec![issue_block.clone()])
            .map_err(map_remote_block_data_error)?;
        if !chain.is_chain_valid() {
            return Err(
                InvalidIncomingBlock::InvalidAction("Invalid bill genesis block".into()).into(),
            );
        }
        let bill_first_version = chain
            .get_first_version_bill(keys)
            .map_err(map_remote_block_data_error)?;
        issue_block
            .verify_and_get_signer(keys)
            .map_err(map_block_signer_error)?;
        Ok(PreparedBillChain {
            bill_id: bill_first_version.id.clone(),
            bill_first_version,
            chain,
        })
    }

    async fn prepare_bill_chain_valid_prefix(
        &self,
        blocks: &[BillBlock],
        keys: &BcrKeys,
    ) -> Result<PreparedBillChain> {
        let Some(issue_block) = blocks.first() else {
            return Err(Error::Blockchain("Received empty bill chain".to_string()));
        };
        let mut prepared = self.prepare_bill_issue(issue_block, keys)?;
        for block in blocks.iter().skip(1) {
            match self
                .validate_block_for_chain(
                    &prepared.bill_id,
                    &prepared.chain,
                    &prepared.bill_first_version,
                    keys,
                    block,
                    false,
                )
                .await
            {
                Ok(candidate_chain) => {
                    prepared.chain = candidate_chain;
                }
                Err(e) if e.is_unsupported_block_version() => {
                    return Err(e);
                }
                Err(e) => {
                    debug!(
                        "Ignoring invalid bill chain tail starting at block {} for {}: {e}",
                        block.id, prepared.bill_id,
                    );
                    break;
                }
            }
        }
        Ok(prepared)
    }

    async fn prepare_bill_resync_valid_prefix(
        &self,
        bill_id: &BillId,
        existing_chain: &BillBlockchain,
        remote_blocks: &[BillBlock],
        bill_keys: &BcrKeys,
        bill_first_version: &BillIssueBlockDataV2,
        is_paid: bool,
    ) -> Result<BillBlockchain> {
        let Some(remote_genesis) = remote_blocks.first() else {
            return Err(Error::Blockchain(
                "Received empty remote bill chain".to_string(),
            ));
        };
        let local_genesis = existing_chain.get_first_block();
        if remote_genesis.id != local_genesis.id || remote_genesis.hash != local_genesis.hash {
            return Err(Error::Blockchain(
                "Remote bill chain has different genesis".to_string(),
            ));
        }
        let first_difference = find_first_difference(existing_chain.blocks(), remote_blocks);
        let mut candidate_chain = existing_chain.clone();

        let (start_index, truncate_from) = if let Some(difference) = first_difference {
            let index = existing_chain
                .blocks()
                .iter()
                .position(|block| block.id == difference)
                .ok_or_else(|| {
                    Error::Blockchain(format!(
                        "Could not find bill fork point {difference} in local chain for {bill_id}"
                    ))
                })?;

            (index, Some(difference))
        } else {
            // remote is an extension of local
            (existing_chain.blocks().len(), None)
        };

        let remote_prefix = remote_blocks.get(..start_index).ok_or_else(|| {
            Error::Blockchain(format!(
                "Remote bill chain is shorter than expected canonical prefix for {bill_id}"
            ))
        })?;
        let local_prefix = &existing_chain.blocks()[..start_index];
        if remote_prefix != local_prefix {
            return Err(Error::Blockchain(format!(
                "Remote bill chain prefix does not exactly match the local canonical chain for {bill_id}"
            )));
        }

        if let Some(difference) = truncate_from {
            candidate_chain.truncate_from(difference);
        }

        // start iterating from the divergence position
        for block in remote_blocks.iter().skip(start_index) {
            match self
                .validate_block_for_chain(
                    bill_id,
                    &candidate_chain,
                    bill_first_version,
                    bill_keys,
                    block,
                    is_paid,
                )
                .await
            {
                Ok(next_chain) => {
                    candidate_chain = next_chain;
                }
                Err(e) if e.is_unsupported_block_version() => {
                    return Err(e);
                }
                Err(e) => {
                    debug!(
                        "Ignoring invalid remote bill chain tail starting at block {} for {bill_id}: {e}",
                        block.id
                    );
                    break;
                }
            }
        }
        Ok(candidate_chain)
    }

    async fn verified_extension_len(
        &self,
        bill_id: &BillId,
        existing: Option<&BillBlockchain>,
        blocks: &[BillBlock],
        keys: &BcrKeys,
        is_paid: bool,
    ) -> Result<usize> {
        let Some(first) = blocks.first() else {
            return Ok(0);
        };
        let (mut chain, first_version, mut len) = match existing {
            Some(chain) => {
                let first_version = chain
                    .get_first_version_bill(keys)
                    .map_err(|e| Error::Blockchain(e.to_string()))?;
                (chain.clone(), first_version, 0)
            }
            None => {
                if first.op_code != BillOpCode::Issue || &first.bill_id != bill_id {
                    return Ok(0);
                }
                let Some(prepared) = valid_fork_step(self.prepare_bill_issue(first, keys))? else {
                    return Ok(0);
                };
                if &prepared.bill_id != bill_id {
                    return Ok(0);
                }
                (prepared.chain, prepared.bill_first_version, 1)
            }
        };

        for block in blocks.iter().skip(len) {
            if &block.bill_id != bill_id || !block.validate_with_previous(chain.get_latest_block())
            {
                break;
            }

            let Some(next_chain) = valid_fork_step(
                self.validate_block_for_chain(
                    bill_id,
                    &chain,
                    &first_version,
                    keys,
                    block,
                    is_paid,
                )
                .await,
            )?
            else {
                break;
            };

            chain = next_chain;
            len += 1;
        }

        Ok(len)
    }
}

#[cfg(test)]
mod tests {
    use super::*;
    use crate::handler::public_chain_helpers::EventContainer;
    use crate::{
        handler::{
            IncomingChainDependency, MockNostrContactProcessorApi,
            test_utils::{
                MockBillChainStore, MockBillStore, MockMintClient, MockNostrChainEventStore,
                MockPersistenceTransactionApiMock, MockTransactionManagerApiMock, bill_id_test,
                empty_address, get_baseline_bill, get_baseline_identity, get_bill_keys,
                get_genesis_chain, get_test_bitcredit_bill, node_id_test_other, private_key_test,
                transaction_manager_with,
            },
        },
        test_utils::{
            MockFileReferenceStore, MockNotificationJsonTransport, signed_identity_proof_test,
            test_cfg, valid_payment_address_testnet,
        },
        transport::create_public_chain_event,
    };
    use bcr_common::core::NodeId;
    use bcr_common::rust_decimal::Decimal;
    use bcr_ebill_core::protocol::SumV1;
    use bcr_ebill_core::protocol::blockchain::bill::block::{
        BillAnonParticipantBlockData, BillMintBlockData, BillPaymentBlockData,
        BillRequestToPayBlockData,
    };
    use bcr_ebill_core::protocol::blockchain::bill::payload_v2::BillPaymentBlockDataV2;
    use bcr_ebill_core::protocol::constants::PAYMENT_DEADLINE_SECONDS;
    use bcr_ebill_core::protocol::money::legacy_sat_sum_for_write;
    use bcr_ebill_core::protocol::money::{Amount, CurrencyUnit, ExchangeRate, sat_identity_rate};
    use bcr_ebill_core::protocol::{
        File, Name, Sha256Hash, Timestamp,
        blockchain::bill::{
            block::{
                BillAcceptBlockData, BillEndorseBlockData, BillParticipantBlockData,
                BillRejectBlockData, BillRequestToAcceptBlockData,
            },
            participant::BillIdentParticipant,
        },
        constants::ACCEPT_DEADLINE_SECONDS,
        crypto::BcrKeys,
        event::{BillBlockEvent, Event, EventEnvelope},
        file_reference::{FileReference, FileReferenceContext},
    };
    use bitcoin::PrivateKey;
    use bitcoin::secp256k1::{SECP256K1, SecretKey};
    use mockall::predicate::eq;
    use nostr::event::FinalizeEvent;
    use std::str::FromStr;

    #[tokio::test]
    async fn test_validate_chain_event_and_sender_invalid_on_no_keys_or_chain() {
        let keys = BcrKeys::new().get_nostr_keys();
        let (mut bill_chain_store, mut bill_store, contact, transport, _) = create_mocks();

        bill_store
            .expect_get_keys()
            .with(eq(bill_id_test()))
            .returning(move |_| {
                Err(bcr_ebill_persistence::Error::NoSuchEntity(
                    "bill block".to_string(),
                    bill_id_test().to_string(),
                ))
            });

        bill_chain_store
            .expect_get_chain()
            .with(eq(bill_id_test()))
            .returning(move |_| {
                Err(bcr_ebill_persistence::Error::NoSuchEntity(
                    "bill block".to_string(),
                    bill_id_test().to_string(),
                ))
            });

        let handler = BillChainEventProcessor::new(
            Arc::new(bill_chain_store),
            Arc::new(bill_store),
            Arc::new(MockFileReferenceStore::new()),
            Arc::new(contact),
            Arc::new(MockNostrChainEventStore::new()),
            Arc::new(transport),
            Arc::new(MockMintClient::new()),
            Arc::new(MockTransactionManagerApiMock::new()),
            bitcoin::Network::Testnet,
            Arc::new(test_cfg()),
        );

        let valid = handler
            .validate_chain_event_and_sender(&bill_id_test(), keys.public_key())
            .await
            .expect("Event should be handled");
        assert!(!valid);
    }

    #[tokio::test]
    async fn test_validate_chain_event_and_sender_valid() {
        let baseline = get_baseline_identity();
        let npub = baseline.key_pair.get_nostr_keys().public_key();
        let (mut bill_chain_store, mut bill_store, contact, transport, _) = create_mocks();

        let payer = BillIdentParticipant::new(baseline.identity.clone()).unwrap();
        let payee = BillIdentParticipant::new(baseline.identity.clone()).unwrap();
        let bill = get_test_bitcredit_bill(&bill_id_test(), &payer, &payee, None, None);

        bill_store
            .expect_get_keys()
            .with(eq(bill_id_test()))
            .returning(move |_| Ok(get_bill_keys()));

        let chain = get_genesis_chain(Some(bill.clone()));
        bill_chain_store
            .expect_get_chain()
            .with(eq(bill_id_test()))
            .returning(move |_| Ok(chain.clone()));

        let handler = BillChainEventProcessor::new(
            Arc::new(bill_chain_store),
            Arc::new(bill_store),
            Arc::new(MockFileReferenceStore::new()),
            Arc::new(contact),
            Arc::new(MockNostrChainEventStore::new()),
            Arc::new(transport),
            Arc::new(MockMintClient::new()),
            Arc::new(MockTransactionManagerApiMock::new()),
            bitcoin::Network::Testnet,
            Arc::new(test_cfg()),
        );

        let valid = handler
            .validate_chain_event_and_sender(&bill_id_test(), npub)
            .await
            .expect("Event should be handled");

        assert!(valid);
    }

    #[tokio::test]
    async fn test_creates_new_chain_for_new_chain_event() {
        let payer = BillIdentParticipant::new(get_baseline_identity().identity).unwrap();
        let mut payee = BillIdentParticipant::new(get_baseline_identity().identity).unwrap();
        payee.node_id = node_id_test_other();
        let drawer = BillIdentParticipant::new(get_baseline_identity().identity).unwrap();
        let bill = get_test_bitcredit_bill(&bill_id_test(), &payer, &payee, Some(&drawer), None);
        let chain = get_genesis_chain(Some(bill.clone()));
        let keys = get_bill_keys();

        let (mut bill_chain_store, bill_store, mut contact, transport, _) = create_mocks();

        bill_chain_store
            .expect_get_chain()
            .with(eq(bill_id_test()))
            .times(1)
            .returning(move |_| {
                Err(bcr_ebill_persistence::Error::NoSuchEntity(
                    "bill block".to_string(),
                    bill_id_test().to_string(),
                ))
            });

        let expected_bill_id = bill_id_test();
        let expected_issue_hash = chain.blocks()[0].hash.clone();
        let expected_key_pub = keys.pub_key();
        let mut tx = MockPersistenceTransactionApiMock::new();
        tx.expect_append_bill_blocks()
            .withf(move |bill_id, expected_latest, blocks| {
                bill_id == &expected_bill_id
                    && expected_latest.is_none()
                    && blocks.len() == 1
                    && blocks[0].hash == expected_issue_hash
            })
            .once()
            .returning(|_, _, _| Ok(()));
        let expected_bill_id = bill_id_test();
        tx.expect_save_bill_keys()
            .withf(move |bill_id, keys| {
                bill_id == &expected_bill_id && keys.pub_key() == expected_key_pub
            })
            .once()
            .returning(|_, _| Ok(()));
        tx.expect_commit().once().return_once(|| Ok(()));
        let transaction_mgr = transaction_manager_with(tx);

        // Store new contact
        contact.expect_ensure_nostr_contact().returning(|_| ());

        let handler = BillChainEventProcessor::new(
            Arc::new(bill_chain_store),
            Arc::new(bill_store),
            Arc::new(MockFileReferenceStore::new()),
            Arc::new(contact),
            Arc::new(MockNostrChainEventStore::new()),
            Arc::new(transport),
            Arc::new(MockMintClient::new()),
            Arc::new(transaction_mgr),
            bitcoin::Network::Testnet,
            Arc::new(test_cfg()),
        );

        let result = handler
            .apply_verified_block(&bill_id_test(), chain.blocks()[0].clone(), get_bill_keys())
            .await
            .unwrap();

        assert_eq!(result, IncomingChainApplyResult::Applied);
    }

    #[tokio::test]
    async fn test_adds_block_for_existing_chain_event() {
        let payer = BillIdentParticipant::new(get_baseline_identity().identity).unwrap();
        let payee = BillIdentParticipant::new(get_baseline_identity().identity).unwrap();
        let mut endorsee = BillIdentParticipant::new(get_baseline_identity().identity).unwrap();
        endorsee.node_id = node_id_test_other();
        let bill = get_test_bitcredit_bill(&bill_id_test(), &payer, &payee, None, None);
        let chain = get_genesis_chain(Some(bill.clone()));
        let block = BillBlock::create_legacy_block_for_endorse(
            bill_id_test(),
            chain.get_latest_block(),
            &BillEndorseBlockData {
                endorsee: BillParticipantBlockData::Ident(endorsee.clone().into()),
                // endorsed by payee
                endorser: BillParticipantBlockData::Ident(
                    BillIdentParticipant::new(get_baseline_identity().identity)
                        .unwrap()
                        .into(),
                ),
                signatory: None,
                signing_timestamp: chain.get_latest_block().timestamp + 1000,
                signing_address: Some(empty_address()),
                signer_identity_proof: Some(signed_identity_proof_test().into()),
            },
            &BcrKeys::from_private_key(&private_key_test()),
            None,
            &BcrKeys::from_private_key(&private_key_test()),
            chain.get_latest_block().timestamp + 1000,
        )
        .unwrap();

        let (mut bill_chain_store, mut bill_store, mut contact, transport, _) = create_mocks();

        let chain_clone = chain.clone();
        bill_store
            .expect_invalidate_bill_in_cache()
            .returning(|_| Ok(()));
        bill_store.expect_is_paid().returning(|_| Ok(false));
        bill_store
            .expect_get_keys()
            .returning(|_| Ok(BcrKeys::from_private_key(&private_key_test())));
        bill_chain_store
            .expect_get_chain()
            .with(eq(bill_id_test()))
            .times(1)
            .returning(move |_| Ok(chain_clone.clone()));

        let expected_bill_id = bill_id_test();
        let expected_tip_hash = chain.get_latest_block().hash.clone();
        let expected_block_hash = block.hash.clone();

        let mut tx = MockPersistenceTransactionApiMock::new();
        tx.expect_append_bill_blocks()
            .withf(move |bill_id, expected_latest, blocks| {
                bill_id == &expected_bill_id
                    && expected_latest
                        .as_ref()
                        .is_some_and(|latest| latest.hash == expected_tip_hash)
                    && blocks.len() == 1
                    && blocks[0].hash == expected_block_hash
            })
            .once()
            .returning(|_, _, _| Ok(()));
        tx.expect_save_bill_keys().never();
        tx.expect_commit().once().return_once(|| Ok(()));
        let transaction_mgr = transaction_manager_with(tx);

        contact.expect_ensure_nostr_contact().returning(|_| ());

        let handler = BillChainEventProcessor::new(
            Arc::new(bill_chain_store),
            Arc::new(bill_store),
            Arc::new(MockFileReferenceStore::new()),
            Arc::new(contact),
            Arc::new(MockNostrChainEventStore::new()),
            Arc::new(transport),
            Arc::new(MockMintClient::new()),
            Arc::new(transaction_mgr),
            bitcoin::Network::Testnet,
            Arc::new(test_cfg()),
        );

        let result = handler
            .apply_verified_block(&bill_id_test(), block.clone(), get_bill_keys())
            .await
            .unwrap();

        assert_eq!(result, IncomingChainApplyResult::Applied);
    }

    #[tokio::test]
    async fn test_rejects_missing_blocks_without_resync() {
        let payer = BillIdentParticipant::new(get_baseline_identity().identity).unwrap();
        let payee = BillIdentParticipant::new(get_baseline_identity().identity).unwrap();
        let mut endorsee = BillIdentParticipant::new(get_baseline_identity().identity).unwrap();
        endorsee.node_id = node_id_test_other();
        let bcr_keys = BcrKeys::from_private_key(&private_key_test());
        let bill_id = BillId::new(bcr_keys.pub_key(), bitcoin::Network::Testnet);
        let bill = get_test_bitcredit_bill(&bill_id, &payer, &payee, None, None);
        let chain = get_genesis_chain(Some(bill.clone()));

        let ts = chain.get_latest_block().timestamp + 1000;
        let block1 = BillBlock::create_legacy_block_for_request_to_accept(
            bill_id.clone(),
            chain.get_latest_block(),
            &BillRequestToAcceptBlockData {
                requester: BillParticipantBlockData::Ident(payer.clone().into()),
                signatory: None,
                signing_timestamp: ts,
                signing_address: Some(empty_address()),
                signer_identity_proof: Some(signed_identity_proof_test().into()),
                acceptance_deadline_timestamp: ts + 2 * ACCEPT_DEADLINE_SECONDS,
            },
            &bcr_keys,
            None,
            &bcr_keys,
            chain.get_latest_block().timestamp + 1000,
        )
        .unwrap();

        let block2 = BillBlock::create_legacy_block_for_accept(
            bill_id.clone(),
            &block1,
            &BillAcceptBlockData {
                accepter: payer.clone().into(),
                signatory: None,
                signing_timestamp: block1.timestamp + 1000,
                signing_address: empty_address(),
                signer_identity_proof: signed_identity_proof_test().into(),
            },
            &bcr_keys,
            None,
            &bcr_keys,
            block1.timestamp + 1000,
        )
        .unwrap();

        let (
            mut bill_chain_store,
            mut bill_store,
            mut contact,
            mut transport,
            mut chain_event_store,
        ) = create_mocks();

        let chain_clone = chain.clone();
        bill_chain_store
            .expect_get_chain()
            .with(eq(bill_id.clone()))
            .once()
            .returning(move |_| Ok(chain_clone.clone()));

        let apply_keys = bcr_keys.clone();

        bill_store.expect_invalidate_bill_in_cache().never();

        transport.expect_resolve_public_chain().never();

        chain_event_store.expect_remove_chain_events().never();
        chain_event_store.expect_add_chain_event().never();

        contact.expect_ensure_nostr_contact().returning(|_| ());

        let handler = BillChainEventProcessor::new(
            Arc::new(bill_chain_store),
            Arc::new(bill_store),
            Arc::new(MockFileReferenceStore::new()),
            Arc::new(contact),
            Arc::new(chain_event_store),
            Arc::new(transport),
            Arc::new(MockMintClient::new()),
            Arc::new(MockTransactionManagerApiMock::new()),
            bitcoin::Network::Testnet,
            Arc::new(test_cfg()),
        );

        let outcome = handler
            .apply_verified_block(&bill_id, block2, apply_keys)
            .await
            .unwrap();

        assert_eq!(
            outcome,
            IncomingChainApplyResult::Deferred(IncomingChainDependency::MissingPredecessor,),
        );
    }

    fn as_event_payload(id: &BillId, block: &BillBlock) -> EventEnvelope {
        Event::new_bill_chain(BillBlockEvent {
            bill_id: id.clone(),
            block_height: block.id.inner() as usize,
            block: block.clone(),
        })
        .try_into()
        .expect("could not create envelope")
    }

    fn generate_test_event(
        keys: &BcrKeys,
        previous: Option<nostr::event::Event>,
        root: Option<nostr::event::Event>,
        data: EventEnvelope,
        bill_id: &BillId,
    ) -> nostr::event::Event {
        create_public_chain_event(
            &bill_id.to_string(),
            data,
            Timestamp::new(1000).unwrap(),
            BlockchainType::Bill,
            previous,
            root,
        )
        .expect("could not create chain event")
        .finalize(&keys.get_nostr_keys())
        .expect("could not sign event")
    }

    #[tokio::test]
    async fn test_add_new_chain_persists_valid_prefix_before_invalid_tail() {
        let payer = BillIdentParticipant::new(get_baseline_identity().identity).unwrap();
        let mut payee = BillIdentParticipant::new(get_baseline_identity().identity).unwrap();
        payee.node_id = node_id_test_other();
        let drawer = BillIdentParticipant::new(get_baseline_identity().identity).unwrap();
        let bill = get_test_bitcredit_bill(&bill_id_test(), &payer, &payee, Some(&drawer), None);
        let mut chain = get_genesis_chain(Some(bill));
        let keys = get_bill_keys();

        // appendable, but invalid bill action
        let invalid_block = BillBlock::create_legacy_block_for_reject_to_pay(
            bill_id_test(),
            chain.get_latest_block(),
            &BillRejectBlockData {
                rejecter: payer.clone().into(),
                signatory: None,
                signing_timestamp: chain.get_latest_block().timestamp + 1000,
                signing_address: empty_address(),
                signer_identity_proof: signed_identity_proof_test().into(),
            },
            &BcrKeys::from_private_key(&private_key_test()),
            None,
            &BcrKeys::from_private_key(&private_key_test()),
            chain.get_latest_block().timestamp + 1000,
        )
        .unwrap();
        assert!(chain.try_add_block(invalid_block.clone()));
        let issue_block = chain.get_first_block().clone();
        let (bill_chain_store, bill_store, mut contact, transport, _) = create_mocks();

        let expected_bill_id = bill_id_test();
        let issue_hash = issue_block.hash.clone();
        let invalid_hash = invalid_block.hash.clone();
        let expected_key_pub = keys.pub_key();

        let mut tx = MockPersistenceTransactionApiMock::new();

        tx.expect_append_bill_blocks()
            .withf(move |bill_id, expected_latest, blocks| {
                bill_id == &expected_bill_id
                    && expected_latest.is_none()
                    && blocks.len() == 1
                    && blocks[0].hash == issue_hash
                    && blocks[0].hash != invalid_hash
            })
            .once()
            .returning(|_, _, _| Ok(()));

        let expected_bill_id = bill_id_test();

        tx.expect_save_bill_keys()
            .withf(move |bill_id, keys| {
                bill_id == &expected_bill_id && keys.pub_key() == expected_key_pub
            })
            .once()
            .returning(|_, _| Ok(()));

        tx.expect_commit().once().return_once(|| Ok(()));

        let transaction_mgr = transaction_manager_with(tx);

        contact.expect_ensure_nostr_contact().returning(|_| ());
        let handler = BillChainEventProcessor::new(
            Arc::new(bill_chain_store),
            Arc::new(bill_store),
            Arc::new(MockFileReferenceStore::new()),
            Arc::new(contact),
            Arc::new(MockNostrChainEventStore::new()),
            Arc::new(transport),
            Arc::new(MockMintClient::new()),
            Arc::new(transaction_mgr),
            bitcoin::Network::Testnet,
            Arc::new(test_cfg()),
        );
        let result = handler.add_new_chain(chain.blocks().clone(), &keys).await;
        assert!(
            result.is_ok(),
            "invalid tail must not poison a valid bill prefix"
        );
    }

    #[tokio::test]
    async fn test_fails_to_create_new_chain_for_new_chain_event_if_block_signing_check_fails() {
        let payer = BillIdentParticipant::new(get_baseline_identity().identity).unwrap();
        let payee = BillIdentParticipant::new(get_baseline_identity().identity).unwrap();
        // drawer has a different key than signer, signing check will fail
        let mut drawer = BillIdentParticipant::new(get_baseline_identity().identity).unwrap();
        drawer.node_id = NodeId::new(BcrKeys::new().pub_key(), bitcoin::Network::Testnet);
        let bill = get_test_bitcredit_bill(&bill_id_test(), &payer, &payee, Some(&drawer), None);
        let chain = get_genesis_chain(Some(bill.clone()));

        let (mut bill_chain_store, bill_store, contact, transport, _) = create_mocks();

        bill_chain_store
            .expect_get_chain()
            .with(eq(bill_id_test()))
            .times(1)
            .returning(move |_| {
                Err(bcr_ebill_persistence::Error::NoSuchEntity(
                    "bill block".to_string(),
                    bill_id_test().to_string(),
                ))
            });

        let handler = BillChainEventProcessor::new(
            Arc::new(bill_chain_store),
            Arc::new(bill_store),
            Arc::new(MockFileReferenceStore::new()),
            Arc::new(contact),
            Arc::new(MockNostrChainEventStore::new()),
            Arc::new(transport),
            Arc::new(MockMintClient::new()),
            Arc::new(MockTransactionManagerApiMock::new()),
            bitcoin::Network::Testnet,
            Arc::new(test_cfg()),
        );

        let outcome = handler
            .apply_verified_block(&bill_id_test(), chain.blocks()[0].clone(), get_bill_keys())
            .await;

        assert!(
            matches!(&outcome, Ok(IncomingChainApplyResult::Rejected(_)) | Err(_)),
            "Invalid block must not be applied: {outcome:?}"
        );
    }

    #[tokio::test]
    async fn test_fails_to_add_block_for_invalid_bill_action() {
        let payer = BillIdentParticipant::new(get_baseline_identity().identity).unwrap();
        let payee = BillIdentParticipant::new(get_baseline_identity().identity).unwrap();
        let bill = get_test_bitcredit_bill(&bill_id_test(), &payer, &payee, None, None);
        let chain = get_genesis_chain(Some(bill.clone()));

        // reject to pay without a request to accept will fail
        let block = BillBlock::create_legacy_block_for_reject_to_pay(
            bill_id_test(),
            chain.get_latest_block(),
            &BillRejectBlockData {
                rejecter: payer.clone().into(),
                signatory: None,
                signing_timestamp: chain.get_latest_block().timestamp + 1000,
                signing_address: empty_address(),
                signer_identity_proof: signed_identity_proof_test().into(),
            },
            &BcrKeys::from_private_key(&private_key_test()),
            None,
            &BcrKeys::from_private_key(&private_key_test()),
            chain.get_latest_block().timestamp + 1000,
        )
        .unwrap();

        let (mut bill_chain_store, mut bill_store, contact, transport, _) = create_mocks();

        let chain_clone = chain.clone();
        bill_store
            .expect_get_keys()
            .returning(|_| Ok(BcrKeys::from_private_key(&private_key_test())));

        bill_store.expect_is_paid().returning(|_| Ok(false));
        bill_chain_store
            .expect_get_chain()
            .with(eq(bill_id_test()))
            .times(1)
            .returning(move |_| Ok(chain_clone.clone()));

        let handler = BillChainEventProcessor::new(
            Arc::new(bill_chain_store),
            Arc::new(bill_store),
            Arc::new(MockFileReferenceStore::new()),
            Arc::new(contact),
            Arc::new(MockNostrChainEventStore::new()),
            Arc::new(transport),
            Arc::new(MockMintClient::new()),
            Arc::new(MockTransactionManagerApiMock::new()),
            bitcoin::Network::Testnet,
            Arc::new(test_cfg()),
        );

        let outcome = handler
            .apply_verified_block(&bill_id_test(), block, get_bill_keys())
            .await;

        assert!(
            matches!(&outcome, Ok(IncomingChainApplyResult::Rejected(_)) | Err(_)),
            "Invalid block must not be applied: {outcome:?}"
        );
    }

    #[tokio::test]
    async fn test_fails_to_add_block_for_invalidly_signed_blocks() {
        let payer = BillIdentParticipant::new(get_baseline_identity().identity).unwrap();
        let payee = BillIdentParticipant::new(get_baseline_identity().identity).unwrap();
        let endorsee = BillIdentParticipant::new(get_baseline_identity().identity).unwrap();
        // endorser is different than block signer - signature won't be able to be validated
        let mut endorser = BillIdentParticipant::new(get_baseline_identity().identity).unwrap();
        endorser.node_id = NodeId::new(BcrKeys::new().pub_key(), bitcoin::Network::Testnet);
        let bill = get_test_bitcredit_bill(&bill_id_test(), &payer, &payee, None, None);
        let chain = get_genesis_chain(Some(bill.clone()));

        let block = BillBlock::create_legacy_block_for_endorse(
            bill_id_test(),
            chain.get_latest_block(),
            &BillEndorseBlockData {
                endorsee: BillParticipantBlockData::Ident(endorsee.clone().into()),
                // endorsed by payee
                endorser: BillParticipantBlockData::Ident(endorser.clone().into()),
                signatory: None,
                signing_timestamp: chain.get_latest_block().timestamp + 1000,
                signing_address: Some(empty_address()),
                signer_identity_proof: Some(signed_identity_proof_test().into()),
            },
            &BcrKeys::from_private_key(&private_key_test()),
            None,
            &BcrKeys::from_private_key(&private_key_test()),
            chain.get_latest_block().timestamp + 1000,
        )
        .unwrap();

        let (mut bill_chain_store, mut bill_store, contact, transport, _) = create_mocks();

        let chain_clone = chain.clone();
        bill_store
            .expect_get_keys()
            .returning(|_| Ok(BcrKeys::from_private_key(&private_key_test())));

        bill_store.expect_is_paid().returning(|_| Ok(false));
        bill_chain_store
            .expect_get_chain()
            .with(eq(bill_id_test()))
            .times(1)
            .returning(move |_| Ok(chain_clone.clone()));

        let handler = BillChainEventProcessor::new(
            Arc::new(bill_chain_store),
            Arc::new(bill_store),
            Arc::new(MockFileReferenceStore::new()),
            Arc::new(contact),
            Arc::new(MockNostrChainEventStore::new()),
            Arc::new(transport),
            Arc::new(MockMintClient::new()),
            Arc::new(MockTransactionManagerApiMock::new()),
            bitcoin::Network::Testnet,
            Arc::new(test_cfg()),
        );

        let outcome = handler
            .apply_verified_block(&bill_id_test(), block, get_bill_keys())
            .await;

        assert!(
            matches!(&outcome, Ok(IncomingChainApplyResult::Rejected(_)) | Err(_)),
            "Invalid block must not be applied: {outcome:?}"
        );
    }

    #[tokio::test]
    async fn test_fails_to_add_block_for_unknown_chain() {
        let payer = BillIdentParticipant::new(get_baseline_identity().identity).unwrap();
        let payee = BillIdentParticipant::new(get_baseline_identity().identity).unwrap();
        let endorsee = BillIdentParticipant::new(get_baseline_identity().identity).unwrap();
        let bill = get_test_bitcredit_bill(&bill_id_test(), &payer, &payee, None, None);
        let chain = get_genesis_chain(Some(bill.clone()));

        let block = BillBlock::create_legacy_block_for_endorse(
            bill_id_test(),
            chain.get_latest_block(),
            &BillEndorseBlockData {
                endorsee: BillParticipantBlockData::Ident(endorsee.clone().into()),
                // endorsed by payee
                endorser: BillParticipantBlockData::Ident(
                    BillIdentParticipant::new(get_baseline_identity().identity)
                        .unwrap()
                        .into(),
                ),
                signatory: None,
                signing_timestamp: chain.get_latest_block().timestamp + 1000,
                signing_address: Some(empty_address()),
                signer_identity_proof: Some(signed_identity_proof_test().into()),
            },
            &BcrKeys::from_private_key(&private_key_test()),
            None,
            &BcrKeys::from_private_key(&private_key_test()),
            chain.get_latest_block().timestamp + 1000,
        )
        .unwrap();

        let (mut bill_chain_store, bill_store, contact, transport, _) = create_mocks();

        bill_chain_store
            .expect_get_chain()
            .with(eq(bill_id_test()))
            .times(1)
            .returning(move |_| {
                Err(bcr_ebill_persistence::Error::NoSuchEntity(
                    "bill block".to_string(),
                    bill_id_test().to_string(),
                ))
            });

        let handler = BillChainEventProcessor::new(
            Arc::new(bill_chain_store),
            Arc::new(bill_store),
            Arc::new(MockFileReferenceStore::new()),
            Arc::new(contact),
            Arc::new(MockNostrChainEventStore::new()),
            Arc::new(transport),
            Arc::new(MockMintClient::new()),
            Arc::new(MockTransactionManagerApiMock::new()),
            bitcoin::Network::Testnet,
            Arc::new(test_cfg()),
        );

        let outcome = handler
            .apply_verified_block(&bill_id_test(), block, get_bill_keys())
            .await
            .unwrap();

        assert_eq!(
            outcome,
            IncomingChainApplyResult::Deferred(IncomingChainDependency::ChainNotInitialized,),
        );
    }

    #[tokio::test]
    async fn test_fails_to_add_block_for_bill_id_from_different_network() {
        let (bill_chain_store, bill_store, contact, transport, _) = create_mocks();
        let handler = BillChainEventProcessor::new(
            Arc::new(bill_chain_store),
            Arc::new(bill_store),
            Arc::new(MockFileReferenceStore::new()),
            Arc::new(contact),
            Arc::new(MockNostrChainEventStore::new()),
            Arc::new(transport),
            Arc::new(MockMintClient::new()),
            Arc::new(MockTransactionManagerApiMock::new()),
            bitcoin::Network::Testnet,
            Arc::new(test_cfg()),
        );
        let mainnet_bill_id = BillId::new(BcrKeys::new().pub_key(), bitcoin::Network::Bitcoin);

        let outcome = handler
            .apply_verified_block(
                &mainnet_bill_id,
                get_genesis_chain(None).get_first_block().clone(),
                get_bill_keys(),
            )
            .await
            .unwrap();

        assert!(matches!(outcome, IncomingChainApplyResult::Rejected(_)));
    }

    #[tokio::test]
    async fn test_conflicting_bill_block_never_triggers_resync() {
        // Setup: Create a scenario where a single block would trigger split chain detection
        let payer = BillIdentParticipant::new(get_baseline_identity().identity).unwrap();
        let payee = BillIdentParticipant::new(get_baseline_identity().identity).unwrap();
        let bill = get_test_bitcredit_bill(&bill_id_test(), &payer, &payee, None, None);
        let chain = get_genesis_chain(Some(bill.clone()));

        // Create a valid block first
        let mut split_block = BillBlock::create_legacy_block_for_request_to_accept(
            bill_id_test(),
            chain.get_latest_block(),
            &BillRequestToAcceptBlockData {
                requester: BillParticipantBlockData::Ident(payer.clone().into()),
                signatory: None,
                signing_timestamp: chain.get_latest_block().timestamp + 1000,
                signing_address: Some(empty_address()),
                signer_identity_proof: Some(signed_identity_proof_test().into()),
                acceptance_deadline_timestamp: chain.get_latest_block().timestamp
                    + 1000
                    + 2 * ACCEPT_DEADLINE_SECONDS,
            },
            &BcrKeys::from_private_key(&private_key_test()),
            None,
            &BcrKeys::from_private_key(&private_key_test()),
            chain.get_latest_block().timestamp + 1000,
        )
        .unwrap();

        // Manually modify the block to simulate split chain conditions:
        // Same height as latest, different hash, earlier timestamp
        split_block.id = chain.get_latest_block().id; // Same height
        split_block.timestamp = chain.get_latest_block().timestamp - 1000; // Earlier timestamp
        split_block.hash = Sha256Hash::new("different_hash"); // Different hash

        let (mut bill_chain_store, mut bill_store, contact, mut transport, _) = create_mocks();

        // Setup existing chain
        let chain_clone = chain.clone();
        bill_store
            .expect_get_keys()
            .returning(|_| Ok(BcrKeys::from_private_key(&private_key_test())));
        bill_store.expect_is_paid().returning(|_| Ok(false));
        bill_chain_store
            .expect_get_chain()
            .returning(move |_| Ok(chain_clone.clone()));

        transport
            .expect_resolve_public_chain()
            .times(0)
            .returning(|_, _| Ok(vec![]));

        let handler = BillChainEventProcessor::new(
            Arc::new(bill_chain_store),
            Arc::new(bill_store),
            Arc::new(MockFileReferenceStore::new()),
            Arc::new(contact),
            Arc::new(MockNostrChainEventStore::new()),
            Arc::new(transport),
            Arc::new(MockMintClient::new()),
            Arc::new(MockTransactionManagerApiMock::new()),
            bitcoin::Network::Testnet,
            Arc::new(test_cfg()),
        );

        // Should return Ok without calling resync_chain even though conditions would normally trigger it
        let result = handler
            .add_bill_blocks(&bill_id_test(), chain, vec![split_block])
            .await;

        // Should fail without triggering resync (block is skipped/ignored)
        assert!(result.is_err());
    }

    #[tokio::test]
    async fn test_missing_bill_block_never_triggers_resync() {
        // Setup: Create a scenario where validation fails due to missing predecessor
        let payer = BillIdentParticipant::new(get_baseline_identity().identity).unwrap();
        let payee = BillIdentParticipant::new(get_baseline_identity().identity).unwrap();
        let bill = get_test_bitcredit_bill(&bill_id_test(), &payer, &payee, None, None);
        let chain = get_genesis_chain(Some(bill.clone()));

        // Create a block at height 2 (we only have block 1, so gap of 1 block)
        // Create an intermediate block first to establish proper chain
        let prev_block = chain.get_latest_block();
        let intermediate_block = BillBlock::create_legacy_block_for_request_to_accept(
            bill_id_test(),
            prev_block,
            &BillRequestToAcceptBlockData {
                requester: BillParticipantBlockData::Ident(payer.clone().into()),
                signatory: None,
                signing_timestamp: prev_block.timestamp + 500,
                signing_address: Some(empty_address()),
                signer_identity_proof: Some(signed_identity_proof_test().into()),
                acceptance_deadline_timestamp: prev_block.timestamp
                    + 500
                    + 2 * ACCEPT_DEADLINE_SECONDS,
            },
            &BcrKeys::from_private_key(&private_key_test()),
            None,
            &BcrKeys::from_private_key(&private_key_test()),
            prev_block.timestamp + 500,
        )
        .unwrap();

        // Now create a gapped block at height 3, but we'll try to add it without intermediate_block
        // This creates a gap (we have block 1, but trying to add block 3)
        let gapped_block = BillBlock::create_legacy_block_for_accept(
            bill_id_test(),
            &intermediate_block,
            &BillAcceptBlockData {
                accepter: payer.clone().into(),
                signatory: None,
                signing_timestamp: intermediate_block.timestamp + 1000,
                signing_address: empty_address(),
                signer_identity_proof: signed_identity_proof_test().into(),
            },
            &BcrKeys::from_private_key(&private_key_test()),
            None,
            &BcrKeys::from_private_key(&private_key_test()),
            intermediate_block.timestamp + 1000,
        )
        .unwrap();

        let (mut bill_chain_store, mut bill_store, contact, mut transport, _) = create_mocks();

        // Setup existing chain
        let chain_clone = chain.clone();
        bill_store
            .expect_get_keys()
            .returning(|_| Ok(BcrKeys::from_private_key(&private_key_test())));
        bill_store.expect_is_paid().returning(|_| Ok(false));
        bill_chain_store
            .expect_get_chain()
            .returning(move |_| Ok(chain_clone.clone()));

        transport
            .expect_resolve_public_chain()
            .times(0)
            .returning(|_, _| Ok(vec![]));

        let handler = BillChainEventProcessor::new(
            Arc::new(bill_chain_store),
            Arc::new(bill_store),
            Arc::new(MockFileReferenceStore::new()),
            Arc::new(contact),
            Arc::new(MockNostrChainEventStore::new()),
            Arc::new(transport),
            Arc::new(MockMintClient::new()),
            Arc::new(MockTransactionManagerApiMock::new()),
            bitcoin::Network::Testnet,
            Arc::new(test_cfg()),
        );

        // Should return error, NOT call resync_chain
        let result = handler
            .add_bill_blocks(&bill_id_test(), chain, vec![gapped_block])
            .await;

        // Should return an error (validation failed), but NOT trigger resync
        assert!(result.is_err());
    }

    #[tokio::test]
    async fn test_resync_chain_selects_best_valid_prefix_not_longest_raw_branch() {
        let payer = BillIdentParticipant::new(get_baseline_identity().identity).unwrap();
        let payee = BillIdentParticipant::new(get_baseline_identity().identity).unwrap();
        let bcr_keys = BcrKeys::from_private_key(&private_key_test());
        let bill_id = BillId::new(bcr_keys.pub_key(), bitcoin::Network::Testnet);
        let bill = get_test_bitcredit_bill(&bill_id, &payer, &payee, None, None);
        let genesis_chain = get_genesis_chain(Some(bill));
        let genesis = genesis_chain.get_first_block().clone();

        // Candidate A
        // raw:   1 A2 A2 A2
        // valid: 1 A2
        let a_ts = genesis.timestamp + 1000;
        let a2 = BillBlock::create_legacy_block_for_request_to_accept(
            bill_id.clone(),
            &genesis,
            &BillRequestToAcceptBlockData {
                requester: BillParticipantBlockData::Ident(payer.clone().into()),
                signatory: None,
                signing_timestamp: a_ts,
                signing_address: Some(empty_address()),
                signer_identity_proof: Some(signed_identity_proof_test().into()),
                acceptance_deadline_timestamp: a_ts + 2 * ACCEPT_DEADLINE_SECONDS,
            },
            &bcr_keys,
            None,
            &bcr_keys,
            a_ts,
        )
        .unwrap();

        // Candidate B
        // raw + valid: 1 B2 B3
        let b_ts = genesis.timestamp + 2000;
        let b2 = BillBlock::create_legacy_block_for_request_to_accept(
            bill_id.clone(),
            &genesis,
            &BillRequestToAcceptBlockData {
                requester: BillParticipantBlockData::Ident(payer.clone().into()),
                signatory: None,
                signing_timestamp: b_ts,
                signing_address: Some(empty_address()),
                signer_identity_proof: Some(signed_identity_proof_test().into()),
                acceptance_deadline_timestamp: b_ts + 2 * ACCEPT_DEADLINE_SECONDS,
            },
            &bcr_keys,
            None,
            &bcr_keys,
            b_ts,
        )
        .unwrap();
        let b3 = BillBlock::create_legacy_block_for_accept(
            bill_id.clone(),
            &b2,
            &BillAcceptBlockData {
                accepter: payer.clone().into(),
                signatory: None,
                signing_timestamp: b2.timestamp + 1000,
                signing_address: empty_address(),
                signer_identity_proof: signed_identity_proof_test().into(),
            },
            &bcr_keys,
            None,
            &bcr_keys,
            b2.timestamp + 1000,
        )
        .unwrap();

        {
            let (mut chain_store, mut bill_store, contact, transport, chain_event_store) =
                create_mocks();
            let local = genesis_chain.clone();
            chain_store
                .expect_get_chain()
                .times(2)
                .returning(move |_| Ok(local.clone()));
            bill_store
                .expect_is_paid()
                .times(2)
                .returning(|_| Ok(false));
            let selector = BillChainEventProcessor::new(
                Arc::new(chain_store),
                Arc::new(bill_store),
                Arc::new(MockFileReferenceStore::new()),
                Arc::new(contact),
                Arc::new(chain_event_store),
                Arc::new(transport),
                Arc::new(MockMintClient::new()),
                Arc::new(MockTransactionManagerApiMock::new()),
                bitcoin::Network::Testnet,
                Arc::new(test_cfg()),
            );
            let selected = selector
                .preferred_verified_branch(
                    &bill_id,
                    &[
                        (2, b3.clone()),
                        (0, a2.clone()),
                        (1, b2.clone()),
                        (3, a2.clone()),
                    ],
                    &bcr_keys,
                )
                .await
                .unwrap();
            assert_eq!(selected, vec![1, 2]);

            // Build a structurally valid but protocol-invalid tail: another request to accept while B2's request is active
            let invalid_ts = b2.timestamp + 1000;
            let invalid_b3 = BillBlock::create_legacy_block_for_request_to_accept(
                bill_id.clone(),
                &b2,
                &BillRequestToAcceptBlockData {
                    requester: BillParticipantBlockData::Ident(payer.clone().into()),
                    signatory: None,
                    signing_timestamp: invalid_ts,
                    signing_address: Some(empty_address()),
                    signer_identity_proof: Some(signed_identity_proof_test().into()),
                    acceptance_deadline_timestamp: invalid_ts + 2 * ACCEPT_DEADLINE_SECONDS,
                },
                &bcr_keys,
                None,
                &bcr_keys,
                invalid_ts,
            )
            .unwrap();
            let mut structural_chain = genesis_chain.clone();
            assert!(structural_chain.try_add_block(b2.clone()));
            assert!(structural_chain.try_add_block(invalid_b3.clone()));
            // B -> invalid B3 must be truncated to B
            // A then wins the earlier-timestamp tiebreak
            let selected = selector
                .preferred_verified_branch(
                    &bill_id,
                    &[(0, a2.clone()), (1, b2.clone()), (2, invalid_b3)],
                    &bcr_keys,
                )
                .await
                .unwrap();
            assert_eq!(selected, vec![0]);
        }

        let root = generate_test_event(
            &bcr_keys,
            None,
            None,
            as_event_payload(&bill_id, &genesis),
            &bill_id,
        );
        // longer RAW branch A
        let event_a2 = generate_test_event(
            &bcr_keys,
            Some(root.clone()),
            Some(root.clone()),
            as_event_payload(&bill_id, &a2),
            &bill_id,
        );
        let event_bad_a3 = generate_test_event(
            &bcr_keys,
            Some(event_a2.clone()),
            Some(root.clone()),
            // A2 is replayed
            as_event_payload(&bill_id, &a2),
            &bill_id,
        );
        let event_bad_a4 = generate_test_event(
            &bcr_keys,
            Some(event_bad_a3.clone()),
            Some(root.clone()),
            as_event_payload(&bill_id, &a2),
            &bill_id,
        );
        // shorter RAW but longer VALID branch B
        let event_b2 = generate_test_event(
            &bcr_keys,
            Some(root.clone()),
            Some(root.clone()),
            as_event_payload(&bill_id, &b2),
            &bill_id,
        );
        let event_b3 = generate_test_event(
            &bcr_keys,
            Some(event_b2.clone()),
            Some(root.clone()),
            as_event_payload(&bill_id, &b3),
            &bill_id,
        );
        let nostr_events = vec![
            root.clone(),
            event_a2,
            event_bad_a3,
            event_bad_a4,
            event_b2,
            event_b3,
        ];
        let (
            mut bill_chain_store,
            mut bill_store,
            mut contact,
            mut transport,
            mut chain_event_store,
        ) = create_mocks();

        let local_chain = genesis_chain.clone();
        bill_chain_store
            .expect_get_chain()
            .once()
            .returning(move |_| Ok(local_chain.clone()));

        let keys = bcr_keys.clone();
        bill_store
            .expect_get_keys()
            .once()
            .returning(move |_| Ok(keys.clone()));
        bill_store.expect_is_paid().once().returning(|_| Ok(false));
        bill_store
            .expect_invalidate_bill_in_cache()
            .once()
            .returning(|_| Ok(()));
        transport
            .expect_resolve_public_chain()
            .with(eq(bill_id.to_string()), eq(BlockchainType::Bill))
            .once()
            .returning(move |_, _| Ok(nostr_events.clone()));
        contact.expect_ensure_nostr_contact().returning(|_| ());
        chain_event_store
            .expect_remove_chain_events()
            .once()
            .returning(|_, _| Ok(()));

        let selected_hashes = [genesis.hash.clone(), b2.hash.clone(), b3.hash.clone()];
        chain_event_store
            .expect_add_chain_event()
            .withf(move |event| selected_hashes.contains(&event.block_hash))
            .times(3)
            .returning(|_| Ok(()));
        let expected_bill_id = bill_id.clone();
        let expected_tip_hash = genesis.hash.clone();

        let b2_hash = b2.hash.clone();
        let b3_hash = b3.hash.clone();
        let a2_hash = a2.hash.clone();

        let mut tx = MockPersistenceTransactionApiMock::new();

        tx.expect_append_bill_blocks()
            .withf(move |bill_id, expected_latest, blocks| {
                bill_id == &expected_bill_id
                    && expected_latest
                        .as_ref()
                        .is_some_and(|latest| latest.hash == expected_tip_hash)
                    && blocks.len() == 2
                    && blocks[0].hash == b2_hash
                    && blocks[1].hash == b3_hash
                    && blocks.iter().all(|block| block.hash != a2_hash)
            })
            .once()
            .returning(|_, _, _| Ok(()));

        tx.expect_commit().once().return_once(|| Ok(()));

        let transaction_mgr = transaction_manager_with(tx);

        let handler = BillChainEventProcessor::new(
            Arc::new(bill_chain_store),
            Arc::new(bill_store),
            Arc::new(MockFileReferenceStore::new()),
            Arc::new(contact),
            Arc::new(chain_event_store),
            Arc::new(transport),
            Arc::new(MockMintClient::new()),
            Arc::new(transaction_mgr),
            bitcoin::Network::Testnet,
            Arc::new(test_cfg()),
        );
        handler
            .resync_chain(&bill_id, true, ResyncMode::NostrAuthoritative)
            .await
            .expect("best protocol-valid prefix must win");
    }

    #[tokio::test]
    async fn test_resync_chain_recovers_valid_prefix_and_does_not_store_repeated_tip_event() {
        let payer = BillIdentParticipant::new(get_baseline_identity().identity).unwrap();
        let payee = BillIdentParticipant::new(get_baseline_identity().identity).unwrap();
        let bcr_keys = BcrKeys::from_private_key(&private_key_test());
        let bill_id = BillId::new(bcr_keys.pub_key(), bitcoin::Network::Testnet);
        let bill = get_test_bitcredit_bill(&bill_id, &payer, &payee, None, None);
        let local_chain = get_genesis_chain(Some(bill));
        let genesis = local_chain.get_first_block().clone();
        let ts = genesis.timestamp + 1000;
        let block2 = BillBlock::create_legacy_block_for_request_to_accept(
            bill_id.clone(),
            &genesis,
            &BillRequestToAcceptBlockData {
                requester: BillParticipantBlockData::Ident(payer.clone().into()),
                signatory: None,
                signing_timestamp: ts,
                signing_address: Some(empty_address()),
                signer_identity_proof: Some(signed_identity_proof_test().into()),
                acceptance_deadline_timestamp: ts + 2 * ACCEPT_DEADLINE_SECONDS,
            },
            &bcr_keys,
            None,
            &bcr_keys,
            ts,
        )
        .unwrap();

        let block3 = BillBlock::create_legacy_block_for_accept(
            bill_id.clone(),
            &block2,
            &BillAcceptBlockData {
                accepter: payer.clone().into(),
                signatory: None,
                signing_timestamp: block2.timestamp + 1000,
                signing_address: empty_address(),
                signer_identity_proof: signed_identity_proof_test().into(),
            },
            &bcr_keys,
            None,
            &bcr_keys,
            block2.timestamp + 1000,
        )
        .unwrap();

        let event1 = generate_test_event(
            &bcr_keys,
            None,
            None,
            as_event_payload(&bill_id, &genesis),
            &bill_id,
        );
        let event2 = generate_test_event(
            &bcr_keys,
            Some(event1.clone()),
            Some(event1.clone()),
            as_event_payload(&bill_id, &block2),
            &bill_id,
        );
        let event3 = generate_test_event(
            &bcr_keys,
            Some(event2.clone()),
            Some(event1.clone()),
            as_event_payload(&bill_id, &block3),
            &bill_id,
        );

        // Invalid tail: replay block #3 as a child of accepted block #3
        let replay_event = generate_test_event(
            &bcr_keys,
            Some(event3.clone()),
            Some(event1.clone()),
            as_event_payload(&bill_id, &block3),
            &bill_id,
        );

        let replay_event_id = replay_event.id.to_string();
        let nostr_events = vec![event1, event2, event3, replay_event];
        let (
            mut bill_chain_store,
            mut bill_store,
            mut contact,
            mut transport,
            mut chain_event_store,
        ) = create_mocks();

        let chain_clone = local_chain.clone();
        bill_chain_store
            .expect_get_chain()
            .once()
            .returning(move |_| Ok(chain_clone.clone()));
        let keys = bcr_keys.clone();
        bill_store
            .expect_get_keys()
            .once()
            .returning(move |_| Ok(keys.clone()));
        bill_store.expect_is_paid().once().returning(|_| Ok(false));
        bill_store
            .expect_invalidate_bill_in_cache()
            .once()
            .returning(|_| Ok(()));
        transport
            .expect_resolve_public_chain()
            .once()
            .returning(move |_, _| Ok(nostr_events.clone()));
        contact.expect_ensure_nostr_contact().returning(|_| ());
        chain_event_store
            .expect_remove_chain_events()
            .once()
            .returning(|_, _| Ok(()));

        // only 3 accepted events - check by id, because valid and invalid #3 have same hash
        chain_event_store
            .expect_add_chain_event()
            .withf(move |event| event.event_id != replay_event_id)
            .times(3)
            .returning(|_| Ok(()));

        let expected_bill_id = bill_id.clone();
        let expected_tip_hash = genesis.hash.clone();

        let block2_hash = block2.hash.clone();
        let block3_hash = block3.hash.clone();

        let mut tx = MockPersistenceTransactionApiMock::new();

        tx.expect_append_bill_blocks()
            .withf(move |bill_id, expected_latest, blocks| {
                bill_id == &expected_bill_id
                    && expected_latest
                        .as_ref()
                        .is_some_and(|latest| latest.hash == expected_tip_hash)
                    && blocks.len() == 2
                    && blocks[0].hash == block2_hash
                    && blocks[1].hash == block3_hash
            })
            .once()
            .returning(|_, _, _| Ok(()));

        tx.expect_commit().once().return_once(|| Ok(()));

        let transaction_mgr = transaction_manager_with(tx);

        let handler = BillChainEventProcessor::new(
            Arc::new(bill_chain_store),
            Arc::new(bill_store),
            Arc::new(MockFileReferenceStore::new()),
            Arc::new(contact),
            Arc::new(chain_event_store),
            Arc::new(transport),
            Arc::new(MockMintClient::new()),
            Arc::new(transaction_mgr),
            bitcoin::Network::Testnet,
            Arc::new(test_cfg()),
        );
        handler
            .resync_chain(&bill_id, true, ResyncMode::NostrAuthoritative)
            .await
            .expect("invalid tail must not poison valid bill prefix");
    }

    #[tokio::test]
    async fn test_failed_bill_block_does_not_mutate_chain() {
        let payer = BillIdentParticipant::new(get_baseline_identity().identity).unwrap();
        let payee = BillIdentParticipant::new(get_baseline_identity().identity).unwrap();
        let bill = get_test_bitcredit_bill(&bill_id_test(), &payer, &payee, None, None);
        let chain = get_genesis_chain(Some(bill));
        let bill_keys = BcrKeys::from_private_key(&private_key_test());
        let bill_first_version = chain.get_first_version_bill(&bill_keys).unwrap();
        let invalid_block = BillBlock::create_legacy_block_for_reject_to_pay(
            bill_id_test(),
            chain.get_latest_block(),
            &BillRejectBlockData {
                rejecter: payer.into(),
                signatory: None,
                signing_timestamp: chain.get_latest_block().timestamp + 1000,
                signing_address: empty_address(),
                signer_identity_proof: signed_identity_proof_test().into(),
            },
            &bill_keys,
            None,
            &bill_keys,
            chain.get_latest_block().timestamp + 1000,
        )
        .unwrap();

        let before_len = chain.blocks().len();
        let before_tip = chain.get_latest_block().hash.clone();
        let handler = BillChainEventProcessor::new(
            Arc::new(MockBillChainStore::new()),
            Arc::new(MockBillStore::new()),
            Arc::new(MockFileReferenceStore::new()),
            Arc::new(MockNostrContactProcessorApi::new()),
            Arc::new(MockNostrChainEventStore::new()),
            Arc::new(MockNotificationJsonTransport::new()),
            Arc::new(MockMintClient::new()),
            Arc::new(MockTransactionManagerApiMock::new()),
            bitcoin::Network::Testnet,
            Arc::new(test_cfg()),
        );

        let result = handler
            .validate_block_for_chain(
                &bill_id_test(),
                &chain,
                &bill_first_version,
                &bill_keys,
                &invalid_block,
                false,
            )
            .await;

        assert!(result.is_err());
        assert_eq!(chain.blocks().len(), before_len,);
        assert_eq!(chain.get_latest_block().hash, before_tip,);
    }

    #[tokio::test]
    async fn test_resync_chain_resolves_fork_with_truncation() {
        let payer = BillIdentParticipant::new(get_baseline_identity().identity).unwrap();
        let payee = BillIdentParticipant::new(get_baseline_identity().identity).unwrap();
        let bcr_keys = BcrKeys::from_private_key(&private_key_test());
        let bill_id = BillId::new(bcr_keys.pub_key(), bitcoin::Network::Testnet);
        let bill = get_test_bitcredit_bill(&bill_id, &payer, &payee, None, None);

        let genesis_chain = get_genesis_chain(Some(bill.clone()));

        let ts = genesis_chain.get_latest_block().timestamp + 1000;

        let local_block = BillBlock::create_legacy_block_for_request_to_accept(
            bill_id.clone(),
            genesis_chain.get_latest_block(),
            &BillRequestToAcceptBlockData {
                requester: BillParticipantBlockData::Ident(payer.clone().into()),
                signatory: None,
                signing_timestamp: ts,
                signing_address: Some(empty_address()),
                signer_identity_proof: Some(signed_identity_proof_test().into()),
                acceptance_deadline_timestamp: ts + 2 * ACCEPT_DEADLINE_SECONDS,
            },
            &bcr_keys,
            None,
            &bcr_keys,
            ts + 2000,
        )
        .unwrap();

        let mut local_chain = genesis_chain.clone();
        local_chain.try_add_block(local_block.clone());

        let remote_block = BillBlock::create_legacy_block_for_request_to_accept(
            bill_id.clone(),
            genesis_chain.get_latest_block(),
            &BillRequestToAcceptBlockData {
                requester: BillParticipantBlockData::Ident(payer.clone().into()),
                signatory: None,
                signing_timestamp: ts,
                signing_address: Some(empty_address()),
                signer_identity_proof: Some(signed_identity_proof_test().into()),
                acceptance_deadline_timestamp: ts + 2 * ACCEPT_DEADLINE_SECONDS,
            },
            &bcr_keys,
            None,
            &bcr_keys,
            ts + 1000,
        )
        .unwrap();

        let mut remote_chain = genesis_chain.clone();
        remote_chain.try_add_block(remote_block.clone());

        let fork_height = local_block.id;

        let event0 = generate_test_event(
            &bcr_keys,
            None,
            None,
            as_event_payload(&bill_id, genesis_chain.get_latest_block()),
            &bill_id,
        );

        let event_remote = generate_test_event(
            &bcr_keys,
            Some(event0.clone()),
            Some(event0.clone()),
            as_event_payload(&bill_id, &remote_block),
            &bill_id,
        );

        let nostr_events = vec![event0.clone(), event_remote.clone()];

        let (
            mut bill_chain_store,
            mut bill_store,
            mut contact,
            mut transport,
            mut chain_event_store,
        ) = create_mocks();

        bill_store
            .expect_invalidate_bill_in_cache()
            .returning(|_| Ok(()));
        bill_store.expect_is_paid().returning(|_| Ok(false));
        bill_store
            .expect_get_keys()
            .returning(move |_| Ok(bcr_keys.clone()));

        let local_chain_clone = local_chain.clone();
        bill_chain_store
            .expect_get_chain()
            .returning(move |_| Ok(local_chain_clone.clone()));

        transport
            .expect_resolve_public_chain()
            .with(eq(bill_id.to_string()), eq(BlockchainType::Bill))
            .returning(move |_, _| Ok(nostr_events.clone()))
            .once();

        contact.expect_ensure_nostr_contact().returning(|_| ());

        chain_event_store
            .expect_remove_chain_events()
            .returning(|_, _| Ok(()));

        chain_event_store
            .expect_add_chain_event()
            .returning(|_| Ok(()))
            .times(0..);

        let expected_bill_id = bill_id.clone();
        let expected_tip_hash = local_block.hash.clone();
        let expected_fork_height = fork_height;
        let expected_remote_hash = remote_block.hash.clone();

        let mut tx = MockPersistenceTransactionApiMock::new();

        tx.expect_replace_bill_blocks_from_height()
            .withf(move |bill_id, expected_latest, from, replacement| {
                bill_id == &expected_bill_id
                    && expected_latest.hash == expected_tip_hash
                    && *from == expected_fork_height
                    && replacement.len() == 1
                    && replacement[0].hash == expected_remote_hash
            })
            .once()
            .returning(|_, _, _, _| Ok(()));

        tx.expect_commit().once().return_once(|| Ok(()));

        let transaction_mgr = transaction_manager_with(tx);

        let handler = BillChainEventProcessor::new(
            Arc::new(bill_chain_store),
            Arc::new(bill_store),
            Arc::new(MockFileReferenceStore::new()),
            Arc::new(contact),
            Arc::new(chain_event_store),
            Arc::new(transport),
            Arc::new(MockMintClient::new()),
            Arc::new(transaction_mgr),
            bitcoin::Network::Testnet,
            Arc::new(test_cfg()),
        );

        handler
            .resync_chain(&bill_id, true, ResyncMode::NostrAuthoritative)
            .await
            .expect("resync should succeed with fork resolution");
    }

    #[tokio::test]
    async fn test_processor_normal_resync_is_disabled() {
        let (chain_store, store, contact, mut transport, event_store) = create_mocks();
        transport.expect_resolve_public_chain().never();
        let handler = BillChainEventProcessor::new(
            Arc::new(chain_store),
            Arc::new(store),
            Arc::new(MockFileReferenceStore::new()),
            Arc::new(contact),
            Arc::new(event_store),
            Arc::new(transport),
            Arc::new(MockMintClient::new()),
            Arc::new(MockTransactionManagerApiMock::new()),
            bitcoin::Network::Testnet,
            Arc::new(test_cfg()),
        );
        let result = handler
            .resync_chain(&bill_id_test(), true, ResyncMode::Normal)
            .await;
        assert!(matches!(result, Err(Error::Blockchain(_))));
    }

    #[tokio::test]
    async fn test_resync_chain_nostr_authoritative_removes_local_only_block() {
        let payer = BillIdentParticipant::new(get_baseline_identity().identity).unwrap();
        let payee = BillIdentParticipant::new(get_baseline_identity().identity).unwrap();
        let bcr_keys = BcrKeys::from_private_key(&private_key_test());
        let bill_id = BillId::new(bcr_keys.pub_key(), bitcoin::Network::Testnet);
        let bill = get_test_bitcredit_bill(&bill_id, &payer, &payee, None, None);

        let genesis_chain = get_genesis_chain(Some(bill.clone()));

        // Local chain has a block that was not published to Nostr
        let ts = genesis_chain.get_latest_block().timestamp + 1000;
        let local_only_block = BillBlock::create_legacy_block_for_request_to_accept(
            bill_id.clone(),
            genesis_chain.get_latest_block(),
            &BillRequestToAcceptBlockData {
                requester: BillParticipantBlockData::Ident(payer.clone().into()),
                signatory: None,
                signing_timestamp: ts,
                signing_address: Some(empty_address()),
                signer_identity_proof: Some(signed_identity_proof_test().into()),
                acceptance_deadline_timestamp: ts + 2 * ACCEPT_DEADLINE_SECONDS,
            },
            &bcr_keys,
            None,
            &bcr_keys,
            ts,
        )
        .unwrap();

        let mut local_chain = genesis_chain.clone();
        assert!(local_chain.try_add_block(local_only_block.clone()));

        let event0 = generate_test_event(
            &bcr_keys,
            None,
            None,
            as_event_payload(&bill_id, genesis_chain.get_latest_block()),
            &bill_id,
        );
        let nostr_events = vec![event0];

        let (
            mut bill_chain_store,
            mut bill_store,
            mut contact,
            mut transport,
            mut chain_event_store,
        ) = create_mocks();
        contact.expect_ensure_nostr_contact().returning(|_| ());

        bill_store
            .expect_get_keys()
            .returning(move |_| Ok(bcr_keys.clone()));

        bill_store.expect_is_paid().returning(|_| Ok(false));

        bill_store
            .expect_invalidate_bill_in_cache()
            .times(1)
            .returning(|_| Ok(()));

        let local_chain_clone = local_chain.clone();
        bill_chain_store
            .expect_get_chain()
            .with(eq(bill_id.clone()))
            .returning(move |_| Ok(local_chain_clone.clone()));

        transport
            .expect_resolve_public_chain()
            .with(eq(bill_id.to_string()), eq(BlockchainType::Bill))
            .returning(move |_, _| Ok(nostr_events.clone()))
            .once();

        let expected_bill_id = bill_id.clone();
        let expected_tip_hash = local_only_block.hash.clone();
        let expected_from = local_only_block.id;

        let mut tx = MockPersistenceTransactionApiMock::new();

        tx.expect_replace_bill_blocks_from_height()
            .withf(move |bill_id, expected_latest, from, replacement| {
                bill_id == &expected_bill_id
                    && expected_latest.hash == expected_tip_hash
                    && *from == expected_from
                    && replacement.is_empty()
            })
            .once()
            .returning(|_, _, _, _| Ok(()));

        tx.expect_commit().once().return_once(|| Ok(()));

        let transaction_mgr = transaction_manager_with(tx);

        chain_event_store
            .expect_remove_chain_events()
            .with(eq(bill_id.to_string()), eq(BlockchainType::Bill))
            .times(1)
            .returning(|_, _| Ok(()));

        chain_event_store
            .expect_add_chain_event()
            .times(1)
            .returning(|_| Ok(()));

        let handler = BillChainEventProcessor::new(
            Arc::new(bill_chain_store),
            Arc::new(bill_store),
            Arc::new(MockFileReferenceStore::new()),
            Arc::new(contact),
            Arc::new(chain_event_store),
            Arc::new(transport),
            Arc::new(MockMintClient::new()),
            Arc::new(transaction_mgr),
            bitcoin::Network::Testnet,
            Arc::new(test_cfg()),
        );

        handler
            .resync_chain(&bill_id, true, ResyncMode::NostrAuthoritative)
            .await
            .expect("Nostr-authoritative resync should remove local-only blocks");
    }

    #[tokio::test]
    async fn test_resync_chain_nostr_authoritative_rebuilds_chain_events_with_identical_blocks() {
        let payer = BillIdentParticipant::new(get_baseline_identity().identity).unwrap();
        let payee = BillIdentParticipant::new(get_baseline_identity().identity).unwrap();
        let bcr_keys = BcrKeys::from_private_key(&private_key_test());
        let bill_id = BillId::new(bcr_keys.pub_key(), bitcoin::Network::Testnet);
        let bill = get_test_bitcredit_bill(&bill_id, &payer, &payee, None, None);

        let local_chain = get_genesis_chain(Some(bill.clone()));

        let event0 = generate_test_event(
            &bcr_keys,
            None,
            None,
            as_event_payload(&bill_id, local_chain.get_latest_block()),
            &bill_id,
        );
        let nostr_events = vec![event0];

        let (mut bill_chain_store, mut bill_store, contact, mut transport, mut chain_event_store) =
            create_mocks();

        bill_store
            .expect_get_keys()
            .returning(move |_| Ok(bcr_keys.clone()));

        bill_store.expect_is_paid().returning(|_| Ok(false));

        bill_store
            .expect_invalidate_bill_in_cache()
            .times(1)
            .returning(|_| Ok(()));

        let local_chain_clone = local_chain.clone();
        bill_chain_store
            .expect_get_chain()
            .with(eq(bill_id.clone()))
            .returning(move |_| Ok(local_chain_clone.clone()));

        transport
            .expect_resolve_public_chain()
            .with(eq(bill_id.to_string()), eq(BlockchainType::Bill))
            .returning(move |_, _| Ok(nostr_events.clone()))
            .once();

        // Chain events ARE refreshed, even if the chain doesn't change
        chain_event_store
            .expect_remove_chain_events()
            .with(eq(bill_id.to_string()), eq(BlockchainType::Bill))
            .times(1)
            .returning(|_, _| Ok(()));

        chain_event_store
            .expect_add_chain_event()
            .times(1)
            .returning(|_| Ok(()));

        let handler = BillChainEventProcessor::new(
            Arc::new(bill_chain_store),
            Arc::new(bill_store),
            Arc::new(MockFileReferenceStore::new()),
            Arc::new(contact),
            Arc::new(chain_event_store),
            Arc::new(transport),
            Arc::new(MockMintClient::new()),
            Arc::new(MockTransactionManagerApiMock::new()),
            bitcoin::Network::Testnet,
            Arc::new(test_cfg()),
        );

        handler
            .resync_chain(&bill_id, true, ResyncMode::NostrAuthoritative)
            .await
            .expect("Nostr-authoritative resync should rebuild chain events");
    }

    #[tokio::test]
    async fn test_resync_chain_nostr_authoritative_adds_remote_blocks() {
        let payer = BillIdentParticipant::new(get_baseline_identity().identity).unwrap();
        let payee = BillIdentParticipant::new(get_baseline_identity().identity).unwrap();
        let bcr_keys = BcrKeys::from_private_key(&private_key_test());
        let bill_id = BillId::new(bcr_keys.pub_key(), bitcoin::Network::Testnet);
        let bill = get_test_bitcredit_bill(&bill_id, &payer, &payee, None, None);

        let local_chain = get_genesis_chain(Some(bill.clone()));

        let ts = local_chain.get_latest_block().timestamp + 1000;
        let remote_block = BillBlock::create_legacy_block_for_request_to_accept(
            bill_id.clone(),
            local_chain.get_latest_block(),
            &BillRequestToAcceptBlockData {
                requester: BillParticipantBlockData::Ident(payer.clone().into()),
                signatory: None,
                signing_timestamp: ts,
                signing_address: Some(empty_address()),
                signer_identity_proof: Some(signed_identity_proof_test().into()),
                acceptance_deadline_timestamp: ts + 2 * ACCEPT_DEADLINE_SECONDS,
            },
            &bcr_keys,
            None,
            &bcr_keys,
            ts,
        )
        .unwrap();

        let event0 = generate_test_event(
            &bcr_keys,
            None,
            None,
            as_event_payload(&bill_id, local_chain.get_latest_block()),
            &bill_id,
        );

        let event1 = generate_test_event(
            &bcr_keys,
            Some(event0.clone()),
            Some(event0.clone()),
            as_event_payload(&bill_id, &remote_block),
            &bill_id,
        );

        let nostr_events = vec![event0, event1];

        let (
            mut bill_chain_store,
            mut bill_store,
            mut contact,
            mut transport,
            mut chain_event_store,
        ) = create_mocks();

        bill_store
            .expect_get_keys()
            .returning(move |_| Ok(bcr_keys.clone()));

        bill_store.expect_is_paid().returning(|_| Ok(false));

        bill_store
            .expect_invalidate_bill_in_cache()
            .returning(|_| Ok(()));

        let local_chain_clone = local_chain.clone();
        bill_chain_store
            .expect_get_chain()
            .with(eq(bill_id.clone()))
            .returning(move |_| Ok(local_chain_clone.clone()));

        transport
            .expect_resolve_public_chain()
            .with(eq(bill_id.to_string()), eq(BlockchainType::Bill))
            .returning(move |_, _| Ok(nostr_events.clone()))
            .once();

        let expected_bill_id = bill_id.clone();
        let expected_tip_hash = local_chain.get_latest_block().hash.clone();
        let expected_remote_hash = remote_block.hash.clone();

        let mut tx = MockPersistenceTransactionApiMock::new();

        tx.expect_append_bill_blocks()
            .withf(move |bill_id, expected_latest, blocks| {
                bill_id == &expected_bill_id
                    && expected_latest
                        .as_ref()
                        .is_some_and(|latest| latest.hash == expected_tip_hash)
                    && blocks.len() == 1
                    && blocks[0].hash == expected_remote_hash
            })
            .once()
            .returning(|_, _, _| Ok(()));

        tx.expect_commit().once().return_once(|| Ok(()));

        let transaction_mgr = transaction_manager_with(tx);

        contact.expect_ensure_nostr_contact().returning(|_| ());

        chain_event_store
            .expect_remove_chain_events()
            .with(eq(bill_id.to_string()), eq(BlockchainType::Bill))
            .times(1)
            .returning(|_, _| Ok(()));

        // new chain events are added
        chain_event_store
            .expect_add_chain_event()
            .times(2)
            .returning(|_| Ok(()));

        let handler = BillChainEventProcessor::new(
            Arc::new(bill_chain_store),
            Arc::new(bill_store),
            Arc::new(MockFileReferenceStore::new()),
            Arc::new(contact),
            Arc::new(chain_event_store),
            Arc::new(transport),
            Arc::new(MockMintClient::new()),
            Arc::new(transaction_mgr),
            bitcoin::Network::Testnet,
            Arc::new(test_cfg()),
        );

        handler
            .resync_chain(&bill_id, true, ResyncMode::NostrAuthoritative)
            .await
            .expect("Nostr-authoritative resync should append missing remote blocks");
    }

    #[tokio::test]
    async fn test_resync_chain_nostr_authoritative_replaces_non_preferred_remote_fork() {
        let payer = BillIdentParticipant::new(get_baseline_identity().identity).unwrap();
        let payee = BillIdentParticipant::new(get_baseline_identity().identity).unwrap();
        let bcr_keys = BcrKeys::from_private_key(&private_key_test());
        let bill_id = BillId::new(bcr_keys.pub_key(), bitcoin::Network::Testnet);
        let bill = get_test_bitcredit_bill(&bill_id, &payer, &payee, None, None);

        let genesis_chain = get_genesis_chain(Some(bill.clone()));
        let ts = genesis_chain.get_latest_block().timestamp + 1000;

        // Local block has the earlier timestamp and would therefore normally win
        let local_block = BillBlock::create_legacy_block_for_request_to_accept(
            bill_id.clone(),
            genesis_chain.get_latest_block(),
            &BillRequestToAcceptBlockData {
                requester: BillParticipantBlockData::Ident(payer.clone().into()),
                signatory: None,
                signing_timestamp: ts,
                signing_address: Some(empty_address()),
                signer_identity_proof: Some(signed_identity_proof_test().into()),
                acceptance_deadline_timestamp: ts + 2 * ACCEPT_DEADLINE_SECONDS,
            },
            &bcr_keys,
            None,
            &bcr_keys,
            ts + 1000,
        )
        .unwrap();

        let mut local_chain = genesis_chain.clone();
        assert!(local_chain.try_add_block(local_block.clone()));

        // Remote fork has a later timestamp, so Normal mode would reject it
        let remote_block = BillBlock::create_legacy_block_for_request_to_accept(
            bill_id.clone(),
            genesis_chain.get_latest_block(),
            &BillRequestToAcceptBlockData {
                requester: BillParticipantBlockData::Ident(payer.clone().into()),
                signatory: None,
                signing_timestamp: ts,
                signing_address: Some(empty_address()),
                signer_identity_proof: Some(signed_identity_proof_test().into()),
                acceptance_deadline_timestamp: ts + 2 * ACCEPT_DEADLINE_SECONDS,
            },
            &bcr_keys,
            None,
            &bcr_keys,
            ts + 2000,
        )
        .unwrap();

        let event0 = generate_test_event(
            &bcr_keys,
            None,
            None,
            as_event_payload(&bill_id, genesis_chain.get_latest_block()),
            &bill_id,
        );

        let event_remote = generate_test_event(
            &bcr_keys,
            Some(event0.clone()),
            Some(event0.clone()),
            as_event_payload(&bill_id, &remote_block),
            &bill_id,
        );

        let nostr_events = vec![event0, event_remote];

        let (
            mut bill_chain_store,
            mut bill_store,
            mut contact,
            mut transport,
            mut chain_event_store,
        ) = create_mocks();

        bill_store
            .expect_get_keys()
            .returning(move |_| Ok(bcr_keys.clone()));

        bill_store.expect_is_paid().returning(|_| Ok(false));

        bill_store
            .expect_invalidate_bill_in_cache()
            .returning(|_| Ok(()));

        let local_chain_clone = local_chain.clone();
        bill_chain_store
            .expect_get_chain()
            .with(eq(bill_id.clone()))
            .returning(move |_| Ok(local_chain_clone.clone()));

        transport
            .expect_resolve_public_chain()
            .with(eq(bill_id.to_string()), eq(BlockchainType::Bill))
            .returning(move |_, _| Ok(nostr_events.clone()))
            .once();

        contact.expect_ensure_nostr_contact().returning(|_| ());

        chain_event_store
            .expect_remove_chain_events()
            .with(eq(bill_id.to_string()), eq(BlockchainType::Bill))
            .times(1)
            .returning(|_, _| Ok(()));

        chain_event_store
            .expect_add_chain_event()
            .times(2)
            .returning(|_| Ok(()));

        let expected_bill_id = bill_id.clone();
        let expected_tip_hash = local_block.hash.clone();
        let expected_from = local_block.id;
        let expected_remote_hash = remote_block.hash.clone();

        let mut tx = MockPersistenceTransactionApiMock::new();

        tx.expect_replace_bill_blocks_from_height()
            .withf(move |bill_id, expected_latest, from, replacement| {
                bill_id == &expected_bill_id
                    && expected_latest.hash == expected_tip_hash
                    && *from == expected_from
                    && replacement.len() == 1
                    && replacement[0].hash == expected_remote_hash
            })
            .once()
            .returning(|_, _, _, _| Ok(()));

        tx.expect_commit().once().return_once(|| Ok(()));

        let transaction_mgr = transaction_manager_with(tx);

        let handler = BillChainEventProcessor::new(
            Arc::new(bill_chain_store),
            Arc::new(bill_store),
            Arc::new(MockFileReferenceStore::new()),
            Arc::new(contact),
            Arc::new(chain_event_store),
            Arc::new(transport),
            Arc::new(MockMintClient::new()),
            Arc::new(transaction_mgr),
            bitcoin::Network::Testnet,
            Arc::new(test_cfg()),
        );

        handler
            .resync_chain(&bill_id, true, ResyncMode::NostrAuthoritative)
            .await
            .expect("Nostr-authoritative resync should replace local fork");
    }

    #[tokio::test]
    async fn test_add_new_chain_anchors_inbound_bill_files() {
        let mut bill = get_baseline_bill(&bill_id_test());
        let attachment = File {
            name: Name::new("attachment.pdf").unwrap(),
            hash: Sha256Hash::new("bill_attachment_file_hash_1234567890"),
            nostr_hash: "0123456789abcdef0123456789abcdef0123456789abcdef0123456789abcdef"
                .parse()
                .unwrap(),
        };
        bill.files = vec![attachment.clone()];

        let chain = get_genesis_chain(Some(bill));
        let issue_block = chain.get_first_block().clone();
        let keys = get_bill_keys();

        let bill_chain_store = MockBillChainStore::new();
        let bill_store = MockBillStore::new();
        let mut file_reference_store = MockFileReferenceStore::new();
        let mut contact = MockNostrContactProcessorApi::new();

        let expected_bill_id = bill_id_test();
        let expected_issue_hash = issue_block.hash.clone();
        let expected_key_pub = keys.pub_key();

        let mut tx = MockPersistenceTransactionApiMock::new();

        tx.expect_append_bill_blocks()
            .withf(move |bill_id, expected_latest, blocks| {
                bill_id == &expected_bill_id
                    && expected_latest.is_none()
                    && blocks.len() == 1
                    && blocks[0].hash == expected_issue_hash
            })
            .once()
            .returning(|_, _, _| Ok(()));

        let expected_bill_id = bill_id_test();

        tx.expect_save_bill_keys()
            .withf(move |bill_id, keys| {
                bill_id == &expected_bill_id && keys.pub_key() == expected_key_pub
            })
            .once()
            .returning(|_, _| Ok(()));

        tx.expect_commit().once().return_once(|| Ok(()));

        let transaction_mgr = transaction_manager_with(tx);

        contact
            .expect_ensure_nostr_contact()
            .returning(|_| ())
            .times(2);

        file_reference_store
            .expect_upsert()
            .withf(
                move |hash: &Sha256Hash,
                      _nostr_hash: &bitcoin::hashes::sha256::Hash,
                      name: &Option<Name>,
                      server_urls: &Vec<url::Url>,
                      is_important: &Option<bool>,
                      context: &Vec<FileReferenceContext>| {
                    *hash == attachment.hash
                        && *name == Some(attachment.name.clone())
                        && server_urls.is_empty()
                        && *is_important == Some(true)
                        && context
                            == &vec![FileReferenceContext::Bill {
                                bill_id: bill_id_test().to_string(),
                                field: "files".to_string(),
                            }]
                },
            )
            .returning(
                |hash: &Sha256Hash,
                 nostr_hash: &bitcoin::hashes::sha256::Hash,
                 name: Option<Name>,
                 _: Vec<url::Url>,
                 is_important: Option<bool>,
                 context: Vec<FileReferenceContext>| {
                    let mut file_ref = FileReference::new(hash.clone(), *nostr_hash, name);
                    file_ref.is_important = is_important.unwrap_or(false);
                    file_ref.context = context;
                    Ok(file_ref)
                },
            )
            .once();

        let handler = BillChainEventProcessor::new(
            Arc::new(bill_chain_store),
            Arc::new(bill_store),
            Arc::new(file_reference_store),
            Arc::new(contact),
            Arc::new(MockNostrChainEventStore::new()),
            Arc::new(MockNotificationJsonTransport::new()),
            Arc::new(MockMintClient::new()),
            Arc::new(transaction_mgr),
            bitcoin::Network::Testnet,
            Arc::new(test_cfg()),
        );

        let result = handler.add_new_chain(vec![issue_block], &keys).await;

        assert!(result.is_ok());
    }

    fn create_mocks() -> (
        MockBillChainStore,
        MockBillStore,
        MockNostrContactProcessorApi,
        MockNotificationJsonTransport,
        MockNostrChainEventStore,
    ) {
        (
            MockBillChainStore::new(),
            MockBillStore::new(),
            MockNostrContactProcessorApi::new(),
            MockNotificationJsonTransport::new(),
            MockNostrChainEventStore::new(),
        )
    }

    fn test_privkeys(network: bitcoin::Network) -> (PrivateKey, PrivateKey) {
        let sk1 = SecretKey::from_slice(&[1u8; 32]).unwrap();
        let sk2 = SecretKey::from_slice(&[2u8; 32]).unwrap();

        (PrivateKey::new(sk1, network), PrivateKey::new(sk2, network))
    }

    fn test_pubkeys(network: bitcoin::Network) -> (PublicKey, PublicKey) {
        let (pk1, pk2) = test_privkeys(network);
        (
            pk1.public_key(SECP256K1).inner,
            pk2.public_key(SECP256K1).inner,
        )
    }

    #[tokio::test]
    async fn test_validate_payment_address_accepts_matching_address() {
        let (bill_chain_store, _, _, _, _) = create_mocks();
        let network = bitcoin::Network::Testnet;
        let handler = BillChainEventProcessor::new(
            Arc::new(bill_chain_store),
            Arc::new(MockBillStore::new()),
            Arc::new(MockFileReferenceStore::new()),
            Arc::new(MockNostrContactProcessorApi::new()),
            Arc::new(MockNostrChainEventStore::new()),
            Arc::new(MockNotificationJsonTransport::new()),
            Arc::new(MockMintClient::new()),
            Arc::new(MockTransactionManagerApiMock::new()),
            network,
            Arc::new(test_cfg()),
        );

        let block_id = BlockId::first().add(6);
        let previous_hash =
            Sha256Hash::new("aaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaa");
        let (bill_pub, holder_pub) = test_pubkeys(network);

        let tweak_hash = btc::calculate_tweak_hash_for_payment_request(
            BillOpCode::RequestToPay,
            &block_id,
            &previous_hash,
        )
        .unwrap();

        let address =
            btc::get_address_to_pay(&bill_pub, &holder_pub, &tweak_hash, network).unwrap();

        let result = handler
            .validate_payment_address_for_payment_request(
                &bill_id_test(),
                BillOpCode::RequestToPay,
                &block_id,
                &previous_hash,
                &bill_pub,
                &holder_pub,
                network,
                &address,
                &None,
            )
            .await;

        assert!(result.is_ok());
    }

    #[tokio::test]
    async fn test_validate_payment_address_mint_case() {
        let (bill_chain_store, _, _, _, _) = create_mocks();
        let network = bitcoin::Network::Testnet;
        let mut mock_mint_client = MockMintClient::new();
        mock_mint_client
            .expect_validate_payment_address_from_mint()
            .returning(|_, _, _, _, _| Ok(()))
            .times(1);
        let handler = BillChainEventProcessor::new(
            Arc::new(bill_chain_store),
            Arc::new(MockBillStore::new()),
            Arc::new(MockFileReferenceStore::new()),
            Arc::new(MockNostrContactProcessorApi::new()),
            Arc::new(MockNostrChainEventStore::new()),
            Arc::new(MockNotificationJsonTransport::new()),
            Arc::new(mock_mint_client),
            Arc::new(MockTransactionManagerApiMock::new()),
            bitcoin::Network::Testnet,
            Arc::new(test_cfg()),
        );

        let block_id = BlockId::first().add(6);
        let previous_hash =
            Sha256Hash::new("aaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaa");
        let (bill_pub, holder_pub) = test_pubkeys(network);

        let address = valid_payment_address_testnet();

        let result = handler
            .validate_payment_address_for_payment_request(
                &bill_id_test(),
                BillOpCode::RequestToPay,
                &block_id,
                &previous_hash,
                &bill_pub,
                &holder_pub,
                network,
                &address,
                &Some(BillParticipant::Ident(
                    BillIdentParticipant::new(get_baseline_identity().identity).unwrap(),
                )),
            )
            .await;

        assert!(result.is_ok());
    }

    #[tokio::test]
    async fn test_validate_payment_address_rejects_non_matching_address() {
        let (bill_chain_store, _, _, _, _) = create_mocks();
        let network = bitcoin::Network::Testnet;
        let handler = BillChainEventProcessor::new(
            Arc::new(bill_chain_store),
            Arc::new(MockBillStore::new()),
            Arc::new(MockFileReferenceStore::new()),
            Arc::new(MockNostrContactProcessorApi::new()),
            Arc::new(MockNostrChainEventStore::new()),
            Arc::new(MockNotificationJsonTransport::new()),
            Arc::new(MockMintClient::new()),
            Arc::new(MockTransactionManagerApiMock::new()),
            network,
            Arc::new(test_cfg()),
        );

        let block_id = BlockId::first().add(6);
        let previous_hash =
            Sha256Hash::new("aaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaa");
        let (bill_pub, holder_pub) = test_pubkeys(network);

        let wrong_address = BitcoinAddress::from_str(
            "tb1p98hgytlecct3qzfmd9qnf05q03ql032xvpdg9kpwfftej2t95t8s0eyx5k",
        )
        .unwrap();

        let err = handler
            .validate_payment_address_for_payment_request(
                &bill_id_test(),
                BillOpCode::RequestToPay,
                &block_id,
                &previous_hash,
                &bill_pub,
                &holder_pub,
                network,
                &wrong_address,
                &None,
            )
            .await
            .expect_err("wrong address should fail");

        match err {
            Error::InvalidIncomingBlock(InvalidIncomingBlock::InvalidAction(msg)) => {
                assert!(msg.contains("don't match"))
            }
            other => panic!("unexpected error: {other:?}"),
        }
    }

    #[tokio::test]
    async fn test_validate_payment_address_rejects_when_op_changes() {
        let (bill_chain_store, _, _, _, _) = create_mocks();
        let network = bitcoin::Network::Testnet;
        let handler = BillChainEventProcessor::new(
            Arc::new(bill_chain_store),
            Arc::new(MockBillStore::new()),
            Arc::new(MockFileReferenceStore::new()),
            Arc::new(MockNostrContactProcessorApi::new()),
            Arc::new(MockNostrChainEventStore::new()),
            Arc::new(MockNotificationJsonTransport::new()),
            Arc::new(MockMintClient::new()),
            Arc::new(MockTransactionManagerApiMock::new()),
            network,
            Arc::new(test_cfg()),
        );

        let block_id = BlockId::first().add(6);
        let previous_hash =
            Sha256Hash::new("aaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaa");
        let (bill_pub, holder_pub) = test_pubkeys(network);

        let tweak_hash = btc::calculate_tweak_hash_for_payment_request(
            BillOpCode::RequestToPay,
            &block_id,
            &previous_hash,
        )
        .unwrap();

        let address =
            btc::get_address_to_pay(&bill_pub, &holder_pub, &tweak_hash, network).unwrap();

        let err = handler
            .validate_payment_address_for_payment_request(
                &bill_id_test(),
                BillOpCode::OfferToSell,
                &block_id,
                &previous_hash,
                &bill_pub,
                &holder_pub,
                network,
                &address,
                &None,
            )
            .await
            .expect_err("different op should fail");

        match err {
            Error::InvalidIncomingBlock(InvalidIncomingBlock::InvalidAction(msg)) => {
                assert!(msg.contains("don't match"))
            }
            other => panic!("unexpected error: {other:?}"),
        }
    }

    #[tokio::test]
    async fn test_resync_chain_only_missing_metadata_restores_missing_event() {
        let payer = BillIdentParticipant::new(get_baseline_identity().identity).unwrap();
        let payee = BillIdentParticipant::new(get_baseline_identity().identity).unwrap();

        let bcr_keys = BcrKeys::from_private_key(&private_key_test());
        let bill_id = BillId::new(bcr_keys.pub_key(), bitcoin::Network::Testnet);
        let bill = get_test_bitcredit_bill(&bill_id, &payer, &payee, None, None);

        let genesis_chain = get_genesis_chain(Some(bill));

        let ts = genesis_chain.get_latest_block().timestamp + 1000;
        let block1 = BillBlock::create_legacy_block_for_request_to_accept(
            bill_id.clone(),
            genesis_chain.get_latest_block(),
            &BillRequestToAcceptBlockData {
                requester: BillParticipantBlockData::Ident(payer.clone().into()),
                signatory: None,
                signing_timestamp: ts,
                signing_address: Some(empty_address()),
                signer_identity_proof: Some(signed_identity_proof_test().into()),
                acceptance_deadline_timestamp: ts + 2 * ACCEPT_DEADLINE_SECONDS,
            },
            &bcr_keys,
            None,
            &bcr_keys,
            ts,
        )
        .unwrap();

        let mut local_chain = genesis_chain.clone();
        assert!(local_chain.try_add_block(block1.clone()));

        let genesis_block = genesis_chain.get_latest_block().clone();

        let event0 = generate_test_event(
            &bcr_keys,
            None,
            None,
            as_event_payload(&bill_id, &genesis_block),
            &bill_id,
        );

        let event1 = generate_test_event(
            &bcr_keys,
            Some(event0.clone()),
            Some(event0.clone()),
            as_event_payload(&bill_id, &block1),
            &bill_id,
        );

        let nostr_events = vec![event0.clone(), event1.clone()];

        // Genesis metadata already exists locally.
        let existing_genesis_event = EventContainer::new(
            event0.clone(),
            None,
            None,
            BlockData::Bill(genesis_block.clone()),
        )
        .as_chain_store_event(
            &bill_id.to_string(),
            BlockchainType::Bill,
            genesis_block.id.inner() as usize,
        );

        let (mut bill_chain_store, mut bill_store, contact, mut transport, mut chain_event_store) =
            create_mocks();

        let local_chain_clone = local_chain.clone();
        bill_chain_store
            .expect_get_chain()
            .with(eq(bill_id.clone()))
            .times(1)
            .returning(move |_| Ok(local_chain_clone.clone()));

        let keys_for_store = bcr_keys.clone();
        bill_store
            .expect_get_keys()
            .times(1)
            .returning(move |_| Ok(keys_for_store.clone()));

        // Metadata changes don't affect cached bill state
        bill_store.expect_invalidate_bill_in_cache().times(0);

        transport
            .expect_resolve_public_chain()
            .with(eq(bill_id.to_string()), eq(BlockchainType::Bill))
            .times(1)
            .returning(move |_, _| Ok(nostr_events.clone()));

        chain_event_store
            .expect_find_chain_events()
            .with(eq(bill_id.to_string()), eq(BlockchainType::Bill))
            .times(1)
            .returning(move |_, _| Ok(vec![existing_genesis_event.clone()]));

        // Metadata-only recovery never clear existing metadata
        chain_event_store.expect_remove_chain_events().times(0);

        let expected_hash = block1.hash.clone();
        let expected_height = block1.id.inner() as usize;

        chain_event_store
            .expect_add_chain_event()
            .withf(move |event| {
                event.block_hash == expected_hash && event.block_height == expected_height
            })
            .times(1)
            .returning(|_| Ok(()));

        let handler = BillChainEventProcessor::new(
            Arc::new(bill_chain_store),
            Arc::new(bill_store),
            Arc::new(MockFileReferenceStore::new()),
            Arc::new(contact),
            Arc::new(chain_event_store),
            Arc::new(transport),
            Arc::new(MockMintClient::new()),
            Arc::new(MockTransactionManagerApiMock::new()),
            bitcoin::Network::Testnet,
            Arc::new(test_cfg()),
        );

        handler
            .resync_chain(
                &bill_id,
                true,
                ResyncMode::OnlyMissingMetadata {
                    up_to_hash: local_chain.get_latest_block().hash().to_owned(),
                },
            )
            .await
            .expect("missing Nostr metadata should be restored");
    }

    #[tokio::test]
    async fn test_resync_chain_only_missing_metadata_does_not_rewrite_existing_event() {
        let payer = BillIdentParticipant::new(get_baseline_identity().identity).unwrap();
        let payee = BillIdentParticipant::new(get_baseline_identity().identity).unwrap();

        let bcr_keys = BcrKeys::from_private_key(&private_key_test());
        let bill_id = BillId::new(bcr_keys.pub_key(), bitcoin::Network::Testnet);
        let bill = get_test_bitcredit_bill(&bill_id, &payer, &payee, None, None);

        let local_chain = get_genesis_chain(Some(bill));
        let genesis = local_chain.get_latest_block().clone();

        let event0 = generate_test_event(
            &bcr_keys,
            None,
            None,
            as_event_payload(&bill_id, &genesis),
            &bill_id,
        );

        let existing_event =
            EventContainer::new(event0.clone(), None, None, BlockData::Bill(genesis.clone()))
                .as_chain_store_event(
                    &bill_id.to_string(),
                    BlockchainType::Bill,
                    genesis.id.inner() as usize,
                );

        let (mut bill_chain_store, mut bill_store, contact, mut transport, mut chain_event_store) =
            create_mocks();

        let local_chain_clone = local_chain.clone();
        bill_chain_store
            .expect_get_chain()
            .times(1)
            .returning(move |_| Ok(local_chain_clone.clone()));

        let keys_for_store = bcr_keys.clone();
        bill_store
            .expect_get_keys()
            .times(1)
            .returning(move |_| Ok(keys_for_store.clone()));

        bill_store.expect_invalidate_bill_in_cache().times(0);

        transport
            .expect_resolve_public_chain()
            .returning(move |_, _| Ok(vec![event0.clone()]))
            .times(1);

        chain_event_store
            .expect_find_chain_events()
            .times(1)
            .returning(move |_, _| Ok(vec![existing_event.clone()]));

        chain_event_store.expect_add_chain_event().times(0);

        chain_event_store.expect_remove_chain_events().times(0);

        let handler = BillChainEventProcessor::new(
            Arc::new(bill_chain_store),
            Arc::new(bill_store),
            Arc::new(MockFileReferenceStore::new()),
            Arc::new(contact),
            Arc::new(chain_event_store),
            Arc::new(transport),
            Arc::new(MockMintClient::new()),
            Arc::new(MockTransactionManagerApiMock::new()),
            bitcoin::Network::Testnet,
            Arc::new(test_cfg()),
        );

        handler
            .resync_chain(
                &bill_id,
                true,
                ResyncMode::OnlyMissingMetadata {
                    up_to_hash: genesis.hash().to_owned(),
                },
            )
            .await
            .expect("should be a no-op");
    }

    #[tokio::test]
    async fn test_resync_chain_only_missing_metadata_ignores_remote_tail() {
        let payer = BillIdentParticipant::new(get_baseline_identity().identity).unwrap();
        let payee = BillIdentParticipant::new(get_baseline_identity().identity).unwrap();

        let bcr_keys = BcrKeys::from_private_key(&private_key_test());
        let bill_id = BillId::new(bcr_keys.pub_key(), bitcoin::Network::Testnet);
        let bill = get_test_bitcredit_bill(&bill_id, &payer, &payee, None, None);

        let local_chain = get_genesis_chain(Some(bill));
        let genesis = local_chain.get_latest_block().clone();

        let ts = genesis.timestamp + 1000;
        let remote_block = BillBlock::create_legacy_block_for_request_to_accept(
            bill_id.clone(),
            &genesis,
            &BillRequestToAcceptBlockData {
                requester: BillParticipantBlockData::Ident(payer.clone().into()),
                signatory: None,
                signing_timestamp: ts,
                signing_address: Some(empty_address()),
                signer_identity_proof: Some(signed_identity_proof_test().into()),
                acceptance_deadline_timestamp: ts + 2 * ACCEPT_DEADLINE_SECONDS,
            },
            &bcr_keys,
            None,
            &bcr_keys,
            ts,
        )
        .unwrap();

        let event0 = generate_test_event(
            &bcr_keys,
            None,
            None,
            as_event_payload(&bill_id, &genesis),
            &bill_id,
        );

        let event1 = generate_test_event(
            &bcr_keys,
            Some(event0.clone()),
            Some(event0.clone()),
            as_event_payload(&bill_id, &remote_block),
            &bill_id,
        );

        let (mut bill_chain_store, mut bill_store, contact, mut transport, mut chain_event_store) =
            create_mocks();

        let local_chain_clone = local_chain.clone();
        bill_chain_store
            .expect_get_chain()
            .times(1)
            .returning(move |_| Ok(local_chain_clone.clone()));

        let keys_for_store = bcr_keys.clone();
        bill_store
            .expect_get_keys()
            .times(1)
            .returning(move |_| Ok(keys_for_store.clone()));

        bill_store.expect_invalidate_bill_in_cache().times(0);

        transport
            .expect_resolve_public_chain()
            .returning(move |_, _| Ok(vec![event0.clone(), event1.clone()]))
            .times(1);

        chain_event_store
            .expect_find_chain_events()
            .times(1)
            .returning(|_, _| Ok(vec![]));

        chain_event_store.expect_remove_chain_events().times(0);

        let genesis_hash = genesis.hash.clone();

        // The remote-only second block must not be added
        chain_event_store
            .expect_add_chain_event()
            .withf(move |event| event.block_hash == genesis_hash)
            .times(1)
            .returning(|_| Ok(()));

        let handler = BillChainEventProcessor::new(
            Arc::new(bill_chain_store),
            Arc::new(bill_store),
            Arc::new(MockFileReferenceStore::new()),
            Arc::new(contact),
            Arc::new(chain_event_store),
            Arc::new(transport),
            Arc::new(MockMintClient::new()),
            Arc::new(MockTransactionManagerApiMock::new()),
            bitcoin::Network::Testnet,
            Arc::new(test_cfg()),
        );

        handler
            .resync_chain(
                &bill_id,
                true,
                ResyncMode::OnlyMissingMetadata {
                    up_to_hash: local_chain.get_latest_block().hash().to_owned(),
                },
            )
            .await
            .expect("works");
    }

    #[tokio::test]
    async fn test_resync_chain_only_missing_metadata_skips_non_matching_candidate() {
        let payer = BillIdentParticipant::new(get_baseline_identity().identity).unwrap();
        let payee = BillIdentParticipant::new(get_baseline_identity().identity).unwrap();

        let bcr_keys = BcrKeys::from_private_key(&private_key_test());
        let bill_id = BillId::new(bcr_keys.pub_key(), bitcoin::Network::Testnet);
        let bill = get_test_bitcredit_bill(&bill_id, &payer, &payee, None, None);

        let genesis_chain = get_genesis_chain(Some(bill));
        let genesis = genesis_chain.get_latest_block().clone();

        // Invalid chain - local branch has later timestamp
        let matching_ts = genesis.timestamp + 2000;
        let matching_block = BillBlock::create_legacy_block_for_request_to_accept(
            bill_id.clone(),
            &genesis,
            &BillRequestToAcceptBlockData {
                requester: BillParticipantBlockData::Ident(payer.clone().into()),
                signatory: None,
                signing_timestamp: matching_ts,
                signing_address: Some(empty_address()),
                signer_identity_proof: Some(signed_identity_proof_test().into()),
                acceptance_deadline_timestamp: matching_ts + 2 * ACCEPT_DEADLINE_SECONDS,
            },
            &bcr_keys,
            None,
            &bcr_keys,
            matching_ts,
        )
        .unwrap();

        let mut local_chain = genesis_chain.clone();
        assert!(local_chain.try_add_block(matching_block.clone()));

        // Remote Nostr branch sorts before the matching branch because
        // its tip timestamp is earlier
        let competing_ts = genesis.timestamp + 1000;
        let competing_block = BillBlock::create_legacy_block_for_request_to_accept(
            bill_id.clone(),
            &genesis,
            &BillRequestToAcceptBlockData {
                requester: BillParticipantBlockData::Ident(payer.clone().into()),
                signatory: None,
                signing_timestamp: competing_ts,
                signing_address: Some(empty_address()),
                signer_identity_proof: Some(signed_identity_proof_test().into()),
                acceptance_deadline_timestamp: competing_ts + 2 * ACCEPT_DEADLINE_SECONDS,
            },
            &bcr_keys,
            None,
            &bcr_keys,
            competing_ts,
        )
        .unwrap();

        let event0 = generate_test_event(
            &bcr_keys,
            None,
            None,
            as_event_payload(&bill_id, &genesis),
            &bill_id,
        );

        let competing_event = generate_test_event(
            &bcr_keys,
            Some(event0.clone()),
            Some(event0.clone()),
            as_event_payload(&bill_id, &competing_block),
            &bill_id,
        );

        let matching_event = generate_test_event(
            &bcr_keys,
            Some(event0.clone()),
            Some(event0.clone()),
            as_event_payload(&bill_id, &matching_block),
            &bill_id,
        );

        let existing_genesis =
            EventContainer::new(event0.clone(), None, None, BlockData::Bill(genesis.clone()))
                .as_chain_store_event(
                    &bill_id.to_string(),
                    BlockchainType::Bill,
                    genesis.id.inner() as usize,
                );

        let (mut bill_chain_store, mut bill_store, contact, mut transport, mut chain_event_store) =
            create_mocks();

        let local_chain_clone = local_chain.clone();
        bill_chain_store
            .expect_get_chain()
            .times(1)
            .returning(move |_| Ok(local_chain_clone.clone()));

        let keys_for_store = bcr_keys.clone();
        bill_store
            .expect_get_keys()
            .times(1)
            .returning(move |_| Ok(keys_for_store.clone()));

        bill_store.expect_invalidate_bill_in_cache().times(0);

        transport
            .expect_resolve_public_chain()
            .returning(move |_, _| {
                Ok(vec![
                    event0.clone(),
                    competing_event.clone(),
                    matching_event.clone(),
                ])
            })
            .times(1);

        // once, because non-matching candidate gets skipped
        chain_event_store
            .expect_find_chain_events()
            .times(1)
            .returning(move |_, _| Ok(vec![existing_genesis.clone()]));

        let matching_hash = matching_block.hash.clone();

        chain_event_store
            .expect_add_chain_event()
            .withf(move |event| event.block_hash == matching_hash)
            .times(1)
            .returning(|_| Ok(()));

        chain_event_store.expect_remove_chain_events().times(0);

        let handler = BillChainEventProcessor::new(
            Arc::new(bill_chain_store),
            Arc::new(bill_store),
            Arc::new(MockFileReferenceStore::new()),
            Arc::new(contact),
            Arc::new(chain_event_store),
            Arc::new(transport),
            Arc::new(MockMintClient::new()),
            Arc::new(MockTransactionManagerApiMock::new()),
            bitcoin::Network::Testnet,
            Arc::new(test_cfg()),
        );

        handler
            .resync_chain(
                &bill_id,
                true,
                ResyncMode::OnlyMissingMetadata {
                    up_to_hash: local_chain.get_latest_block().hash().to_owned(),
                },
            )
            .await
            .expect("matching Nostr branch should be found");
    }

    #[tokio::test]
    async fn test_resync_chain_only_missing_metadata_matches_up_to_hash() {
        let payer = BillIdentParticipant::new(get_baseline_identity().identity).unwrap();
        let payee = BillIdentParticipant::new(get_baseline_identity().identity).unwrap();

        let bcr_keys = BcrKeys::from_private_key(&private_key_test());
        let bill_id = BillId::new(bcr_keys.pub_key(), bitcoin::Network::Testnet);
        let bill = get_test_bitcredit_bill(&bill_id, &payer, &payee, None, None);

        let genesis_chain = get_genesis_chain(Some(bill));
        let genesis = genesis_chain.get_latest_block().clone();

        // #2: this is the missing block whose Nostr metadata we want to recover
        let ts = genesis.timestamp + 1000;
        let predecessor = BillBlock::create_legacy_block_for_request_to_accept(
            bill_id.clone(),
            &genesis,
            &BillRequestToAcceptBlockData {
                requester: BillParticipantBlockData::Ident(payer.clone().into()),
                signatory: None,
                signing_timestamp: ts,
                signing_address: Some(empty_address()),
                signer_identity_proof: Some(signed_identity_proof_test().into()),
                acceptance_deadline_timestamp: ts + 2 * ACCEPT_DEADLINE_SECONDS,
            },
            &bcr_keys,
            None,
            &bcr_keys,
            ts,
        )
        .unwrap();

        // #3: already persisted locally, but not published to Nostr yet
        let new_local_block = BillBlock::create_legacy_block_for_accept(
            bill_id.clone(),
            &predecessor,
            &BillAcceptBlockData {
                accepter: payer.clone().into(),
                signatory: None,
                signing_timestamp: ts + 1000,
                signing_address: empty_address(),
                signer_identity_proof: signed_identity_proof_test().into(),
            },
            &bcr_keys,
            None,
            &bcr_keys,
            ts + 1000,
        )
        .unwrap();

        let mut local_chain = genesis_chain.clone();
        assert!(local_chain.try_add_block(predecessor.clone()));
        assert!(local_chain.try_add_block(new_local_block.clone()));

        // Nostr only has #1 and #2
        let event0 = generate_test_event(
            &bcr_keys,
            None,
            None,
            as_event_payload(&bill_id, &genesis),
            &bill_id,
        );

        let event1 = generate_test_event(
            &bcr_keys,
            Some(event0.clone()),
            Some(event0.clone()),
            as_event_payload(&bill_id, &predecessor),
            &bill_id,
        );

        let nostr_events = vec![event0.clone(), event1];

        let existing_genesis_event = EventContainer {
            event: event0,
            block: BlockData::Bill(genesis.clone()),
            root_id: None,
            reply_id: None,
            children: vec![],
            block_height: 1,
        }
        .as_chain_store_event(
            &bill_id.to_string(),
            BlockchainType::Bill,
            genesis.id.inner() as usize,
        );

        let (mut bill_chain_store, mut bill_store, contact, mut transport, mut chain_event_store) =
            create_mocks();

        let local_chain_clone = local_chain.clone();
        bill_chain_store
            .expect_get_chain()
            .with(eq(bill_id.clone()))
            .times(1)
            .returning(move |_| Ok(local_chain_clone.clone()));

        let keys = bcr_keys.clone();
        bill_store
            .expect_get_keys()
            .times(1)
            .returning(move |_| Ok(keys.clone()));

        bill_store.expect_invalidate_bill_in_cache().times(0);

        transport
            .expect_resolve_public_chain()
            .with(eq(bill_id.to_string()), eq(BlockchainType::Bill))
            .times(1)
            .returning(move |_, _| Ok(nostr_events.clone()));

        // Genesis metadata exists, prev block metadata is missing
        chain_event_store
            .expect_find_chain_events()
            .with(eq(bill_id.to_string()), eq(BlockchainType::Bill))
            .times(1)
            .returning(move |_, _| Ok(vec![existing_genesis_event.clone()]));

        chain_event_store.expect_remove_chain_events().times(0);

        let predecessor_hash = predecessor.hash.clone();
        let new_local_block_hash = new_local_block.hash.clone();

        // Only #2 should be restored, #3 should not be considered since it's only local
        chain_event_store
            .expect_add_chain_event()
            .withf(move |event| {
                event.block_hash == predecessor_hash && event.block_hash != new_local_block_hash
            })
            .times(1)
            .returning(|_| Ok(()));

        let handler = BillChainEventProcessor::new(
            Arc::new(bill_chain_store),
            Arc::new(bill_store),
            Arc::new(MockFileReferenceStore::new()),
            Arc::new(contact),
            Arc::new(chain_event_store),
            Arc::new(transport),
            Arc::new(MockMintClient::new()),
            Arc::new(MockTransactionManagerApiMock::new()),
            bitcoin::Network::Testnet,
            Arc::new(test_cfg()),
        );

        handler
            .resync_chain(
                &bill_id,
                true,
                ResyncMode::OnlyMissingMetadata {
                    up_to_hash: predecessor.hash.clone(),
                },
            )
            .await
            .expect(
                "metadata recovery should only compare the local chain \
             through the requested predecessor",
            );
    }

    #[tokio::test]
    async fn test_resync_rejects_tampered_remote_prefix_with_same_declared_hash() {
        let payer = BillIdentParticipant::new(get_baseline_identity().identity).unwrap();
        let payee = BillIdentParticipant::new(get_baseline_identity().identity).unwrap();
        let bill = get_test_bitcredit_bill(&bill_id_test(), &payer, &payee, None, None);
        let existing_chain = get_genesis_chain(Some(bill));
        let bill_keys = BcrKeys::from_private_key(&private_key_test());
        let bill_first_version = existing_chain.get_first_version_bill(&bill_keys).unwrap();
        let canonical_issue = existing_chain.get_first_block().clone();

        // clone block so id/hash still match, then alter some other block content
        let mut tampered_issue = canonical_issue.clone();
        tampered_issue.data.push(0x42);
        assert_eq!(tampered_issue.id, canonical_issue.id);
        assert_eq!(tampered_issue.hash, canonical_issue.hash);
        assert_ne!(tampered_issue, canonical_issue);
        let handler = BillChainEventProcessor::new(
            Arc::new(MockBillChainStore::new()),
            Arc::new(MockBillStore::new()),
            Arc::new(MockFileReferenceStore::new()),
            Arc::new(MockNostrContactProcessorApi::new()),
            Arc::new(MockNostrChainEventStore::new()),
            Arc::new(MockNotificationJsonTransport::new()),
            Arc::new(MockMintClient::new()),
            Arc::new(MockTransactionManagerApiMock::new()),
            bitcoin::Network::Testnet,
            Arc::new(test_cfg()),
        );
        let result = handler
            .prepare_bill_resync_valid_prefix(
                &bill_id_test(),
                &existing_chain,
                &[tampered_issue],
                &bill_keys,
                &bill_first_version,
                false,
            )
            .await;

        assert!(
            result.is_err(),
            "remote prefix with matching id/hash but different block contents must be rejected"
        );
    }

    #[tokio::test]
    async fn bill_mint_fork_distinguishes_invalid_address_from_lookup_failure() {
        let network = bitcoin::Network::Testnet;
        let payer = BillIdentParticipant::new(get_baseline_identity().identity).unwrap();
        let payee = payer.clone();
        let bill_keys = get_bill_keys();
        let bill_id = BillId::new(bill_keys.pub_key(), network);
        let bill = get_test_bitcredit_bill(&bill_id, &payer, &payee, None, None);
        let maturity = bill.maturity_date.to_timestamp().start_of_day();
        let sum = legacy_sat_sum_for_write(&bill.amount).unwrap();
        let mut local = get_genesis_chain(Some(bill));
        let accept_ts = local.get_latest_block().timestamp + 1000;
        let accept = BillBlock::create_legacy_block_for_accept(
            bill_id.clone(),
            local.get_latest_block(),
            &BillAcceptBlockData {
                accepter: payer.clone().into(),
                signatory: None,
                signing_timestamp: accept_ts,
                signing_address: empty_address(),
                signer_identity_proof: signed_identity_proof_test().into(),
            },
            &bill_keys,
            None,
            &bill_keys,
            accept_ts,
        )
        .unwrap();
        assert!(local.try_add_block(accept));
        let mint_keys = BcrKeys::new();
        let mint = BillParticipantBlockData::Anon(BillAnonParticipantBlockData {
            node_id: NodeId::new(mint_keys.pub_key(), network),
        });
        let mint_block = |ts| {
            BillBlock::create_legacy_block_for_mint(
                bill_id.clone(),
                local.get_latest_block(),
                &BillMintBlockData {
                    endorser: BillParticipantBlockData::Ident(payee.clone().into()),
                    endorsee: mint.clone(),
                    sum: sum.clone(),
                    signatory: None,
                    signing_timestamp: ts,
                    signing_address: Some(empty_address()),
                    signer_identity_proof: Some(signed_identity_proof_test().into()),
                },
                &bill_keys,
                None,
                &bill_keys,
                ts,
            )
            .unwrap()
        };

        // Both are valid competing mint operations
        // A wins the equal-length timestamp tiebreaker
        let a = mint_block(accept_ts + 1000);
        let b = mint_block(accept_ts + 2000);
        let c_ts = std::cmp::max(b.timestamp + 1000, maturity);
        let c = BillBlock::create_legacy_block_for_request_to_pay(
            bill_id.clone(),
            &b,
            &BillRequestToPayBlockData {
                requester: mint,
                payment_data: BillPaymentBlockData {
                    sum,
                    payment_address: valid_payment_address_testnet(),
                    payment_deadline: c_ts + 2 * PAYMENT_DEADLINE_SECONDS,
                },
                signatory: None,
                signing_timestamp: c_ts,
                signing_address: None,
                signer_identity_proof: None,
            },
            &mint_keys,
            None,
            &bill_keys,
            c_ts,
        )
        .unwrap();
        let mut structural_chain = local.clone();
        assert!(structural_chain.try_add_block(b.clone()));
        assert!(structural_chain.try_add_block(c.clone()));
        assert!(
            structural_chain
                .holder_is_mint(&bill_keys)
                .unwrap()
                .is_some()
        );

        let (mut chain_store, mut bill_store, contact, transport, chain_event_store) =
            create_mocks();
        chain_store
            .expect_get_chain()
            .times(3)
            .returning(move |_| Ok(local.clone()));
        bill_store
            .expect_is_paid()
            .times(3)
            .returning(|_| Ok(false));

        let mut mint_client = MockMintClient::new();
        let mut sequence = mockall::Sequence::new();

        // First selection: the mint successfully derives an address, but it does not match
        mint_client
            .expect_validate_payment_address_from_mint()
            .once()
            .in_sequence(&mut sequence)
            .returning(
                |_, _, _, _, _| Err(MintError::InvalidMintRequestToPayPaymentAddress.into()),
            );

        // Second selection: the mint lookup fails
        mint_client
            .expect_validate_payment_address_from_mint()
            .once()
            .in_sequence(&mut sequence)
            .returning(|_, _, _, _, _| {
                Err(MintError::MintClient {
                    operation: "err",
                    message: "err".to_string(),
                    source: bcr_common::client::mint::Error::Internal("Clowder".to_string()),
                }
                .into())
            });

        // Third selection: the mint confirms the address
        mint_client
            .expect_validate_payment_address_from_mint()
            .once()
            .in_sequence(&mut sequence)
            .returning(|_, _, _, _, _| Ok(()));

        let processor = BillChainEventProcessor::new(
            Arc::new(chain_store),
            Arc::new(bill_store),
            Arc::new(MockFileReferenceStore::new()),
            Arc::new(contact),
            Arc::new(chain_event_store),
            Arc::new(transport),
            Arc::new(mint_client),
            Arc::new(MockTransactionManagerApiMock::new()),
            network,
            Arc::new(test_cfg()),
        );

        let candidates = vec![(0, a), (1, b), (2, c)];
        // Confirmed mismatch: C is invalid, so A wins against B's one-block valid prefix
        let selected = processor
            .preferred_verified_branch(&bill_id, &candidates, &bill_keys)
            .await
            .unwrap();
        assert_eq!(selected, vec![0]);
        // Lookup failure: do not truncate B -> C and incorrectly select A
        let result = processor
            .preferred_verified_branch(&bill_id, &candidates, &bill_keys)
            .await;
        assert!(matches!(
            result,
            Err(Error::ExternalApi(ExternalError::ExternalMintApi(
                MintError::MintClient { .. }
            ),)),
        ));
        // Once validation succeeds, B -> C wins
        let selected = processor
            .preferred_verified_branch(&bill_id, &candidates, &bill_keys)
            .await
            .unwrap();
        assert_eq!(selected, vec![1, 2]);
    }

    #[tokio::test]
    async fn bill_retries_cache_invalidation_for_committed_block() {
        let (mut chain_store, mut bill_store, contact, transport, chain_event_store) =
            create_mocks();
        let chain = get_genesis_chain(None);
        let block = chain.get_latest_block().clone();
        let bill_id = block.bill_id.clone();
        let keys = get_bill_keys();
        chain_store
            .expect_get_chain()
            .times(2)
            .returning(move |_| Ok(chain.clone()));
        let mut sequence = mockall::Sequence::new();
        bill_store
            .expect_invalidate_bill_in_cache()
            .once()
            .in_sequence(&mut sequence)
            .returning(|_| {
                Err(bcr_ebill_persistence::Error::InvalidData(
                    "Simulated cache invalidation failure".into(),
                ))
            });
        bill_store
            .expect_invalidate_bill_in_cache()
            .once()
            .in_sequence(&mut sequence)
            .returning(|_| Ok(()));
        let processor = BillChainEventProcessor::new(
            Arc::new(chain_store),
            Arc::new(bill_store),
            Arc::new(MockFileReferenceStore::new()),
            Arc::new(contact),
            Arc::new(chain_event_store),
            Arc::new(transport),
            Arc::new(MockMintClient::new()),
            Arc::new(MockTransactionManagerApiMock::new()),
            bitcoin::Network::Testnet,
            Arc::new(test_cfg()),
        );
        let result = processor
            .apply_verified_block(&bill_id, block.clone(), keys.clone())
            .await;
        assert!(matches!(result, Err(Error::Persistence(_))));
        let result = processor
            .apply_verified_block(&bill_id, block, keys)
            .await
            .unwrap();
        assert_eq!(result, IncomingChainApplyResult::AlreadyApplied,);
    }

    #[tokio::test]
    async fn fiat_incoming_payment_validation() {
        let keys = get_bill_keys();
        let network = bitcoin::Network::Testnet;
        let bill_id = BillId::new(keys.pub_key(), network);
        let holder = BillIdentParticipant::new(get_baseline_identity().identity).unwrap();
        let mut drawee = holder.clone();
        drawee.node_id = node_id_test_other();
        let mut bill = get_test_bitcredit_bill(&bill_id, &drawee, &holder, Some(&holder), None);
        let usd = CurrencyUnit::new("usd").unwrap();
        let sat = CurrencyUnit::new("sat").unwrap();
        let face_amount = Amount {
            amount: 10_000,
            unit: usd,
        };
        bill.amount = face_amount;
        let issue_timestamp = bill.issue_date.to_timestamp().start_of_day();
        let timestamp = bill.maturity_date.to_timestamp().start_of_day();
        let issue = BillIssueBlockDataV2::try_from_bill(
            bill,
            None,
            issue_timestamp,
            signed_identity_proof_test(),
        )
        .unwrap();
        let chain =
            BillBlockchain::new(&issue, keys.clone(), None, keys.clone(), issue_timestamp).unwrap();
        let previous = chain.get_latest_block();
        let next_id = BlockId::next_from_previous_block_id(&previous.id());
        let tweak = btc::calculate_tweak_hash_for_payment_request(
            BillOpCode::RequestToPay,
            &next_id,
            previous.hash(),
        )
        .unwrap();
        let address =
            btc::get_address_to_pay(&keys.pub_key(), &keys.pub_key(), &tweak, network).unwrap();
        let rate = ExchangeRate {
            rate: Decimal::new(1_005_005, 3),
            base: usd,
            quote: sat,
        };
        let deadline = timestamp + 2 * PAYMENT_DEADLINE_SECONDS;
        let request = BillRequestToPayBlockDataV2 {
            requester: BillParticipantBlockData::Ident(holder.clone().into()),
            payment_data: BillPaymentBlockDataV2::new(face_amount, rate, address.clone(), deadline)
                .unwrap(),
            signatory: None,
            signing_timestamp: timestamp,
            signing_address: Some(holder.postal_address.clone()),
            signer_identity_proof: Some(signed_identity_proof_test().into()),
            files: Vec::new(),
        };
        let create = |data: &BillRequestToPayBlockDataV2| {
            BillBlock::create_block_for_request_to_pay(
                bill_id.clone(),
                previous,
                data,
                &keys,
                None,
                &keys,
                timestamp,
            )
            .unwrap()
        };
        let valid_block = create(&request);
        let mut wrong_nominal = request.clone();
        wrong_nominal.payment_data = BillPaymentBlockDataV2::new(
            Amount {
                amount: 5000,
                unit: usd,
            },
            rate,
            address.clone(),
            deadline,
        )
        .unwrap();
        let wrong_nominal_block = create(&wrong_nominal);
        let mut wrong_currency = request.clone();
        wrong_currency.payment_data = BillPaymentBlockDataV2::new(
            Amount {
                amount: 5000,
                unit: sat,
            },
            sat_identity_rate(),
            address.clone(),
            deadline,
        )
        .unwrap();
        let wrong_currency_block = create(&wrong_currency);
        let mut wrong_settlement = request.clone();
        wrong_settlement.payment_data.settlement_amount.amount -= 1;
        let wrong_settlement_block = create(&wrong_settlement);
        let legacy_request = BillRequestToPayBlockData {
            requester: request.requester.clone(),
            payment_data: BillPaymentBlockData {
                sum: SumV1::new_sat(1500).unwrap(),
                payment_address: address,
                payment_deadline: deadline,
            },
            signatory: None,
            signing_timestamp: timestamp,
            signing_address: request.signing_address.clone(),
            signer_identity_proof: request.signer_identity_proof.clone(),
        };
        let legacy_block = BillBlock::create_legacy_block_for_request_to_pay(
            bill_id.clone(),
            previous,
            &legacy_request,
            &keys,
            None,
            &keys,
            timestamp,
        )
        .unwrap();

        for block in [
            &valid_block,
            &wrong_nominal_block,
            &wrong_currency_block,
            &wrong_settlement_block,
            &legacy_block,
        ] {
            assert!(block.validate_hash());
            assert!(block.verify());

            assert!(
                block
                    .try_validate_plaintext_hash(&keys.get_private_key(),)
                    .unwrap()
            );
        }

        for block in [
            &valid_block,
            &wrong_nominal_block,
            &wrong_currency_block,
            &legacy_block,
        ] {
            assert!(block.verify_and_get_signer(&keys).is_ok());
        }

        let (mut chain_store, mut bill_store, contact, transport, chain_event_store) =
            create_mocks();
        let chain_clone = chain.clone();
        chain_store
            .expect_get_chain()
            .times(1)
            .returning(move |_| Ok(chain_clone.clone()));
        bill_store
            .expect_is_paid()
            .times(1)
            .returning(|_| Ok(false));
        let mint_client = MockMintClient::new();

        let processor = BillChainEventProcessor::new(
            Arc::new(chain_store),
            Arc::new(bill_store),
            Arc::new(MockFileReferenceStore::new()),
            Arc::new(contact),
            Arc::new(chain_event_store),
            Arc::new(transport),
            Arc::new(mint_client),
            Arc::new(MockTransactionManagerApiMock::new()),
            network,
            Arc::new(test_cfg()),
        );

        let prepared = processor
            .prepare_bill_issue(chain.get_first_block(), &keys)
            .unwrap();

        assert_eq!(prepared.bill_first_version.amount, face_amount,);

        processor
            .validate_block_for_chain(
                &bill_id,
                &chain,
                &prepared.bill_first_version,
                &keys,
                &valid_block,
                false,
            )
            .await
            .unwrap();

        for block in [
            &wrong_nominal_block,
            &wrong_currency_block,
            &wrong_settlement_block,
            &legacy_block,
        ] {
            let result = processor
                .validate_block_for_chain(
                    &bill_id,
                    &chain,
                    &prepared.bill_first_version,
                    &keys,
                    block,
                    false,
                )
                .await;

            assert!(
                matches!(result, Err(Error::InvalidIncomingBlock(_)),),
                "Unexpected validation result: {result:?}",
            );
        }

        let selected = processor
            .preferred_verified_branch(
                &bill_id,
                &[(0, wrong_nominal_block), (1, valid_block)],
                &keys,
            )
            .await
            .unwrap();

        assert_eq!(selected, vec![1]);
    }
}
