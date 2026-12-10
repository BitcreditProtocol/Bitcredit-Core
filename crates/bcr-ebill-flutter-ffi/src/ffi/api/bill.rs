use crate::ffi::data::money::parse_bill_currency;
use crate::ffi::{
    api::identity::{get_current_identity, get_current_identity_node_id},
    context::Context,
    data::{
        Base64FileResponse, BinaryFileResponse, IncomingChainQueueStatusFfi, PropagationStatusFfi,
        UploadFile, UploadFileResponse,
        bill::{
            AcceptBitcreditBillPayload, BillCheckSweepBTCFundsPayload, BillCombinedBitcoinKeyFfi,
            BillHistoryResponse, BillIdResponse, BillResetMintQuoteState, BillSweepBTCEstimateFfi,
            BillSweepBTCFundsPayload, BillSweepBTCFundsResultFfi, BillsResponse,
            BillsSearchFilterPayload, BitcreditBillFfi, BitcreditBillPayload,
            EndorseBitcreditBillPayload, EndorsementsResponse, LightBillsResponse,
            OfferToSellBitcreditBillPayload, OverrideBillFromNostrPayload, PastEndorseesResponse,
            PastPaymentsResponse, RejectActionBillPayload, RequestRecourseForAcceptancePayload,
            RequestRecourseForPaymentPayload, RequestToAcceptBitcreditBillPayload,
            RequestToMintBitcreditBillPayload, RequestToPayAsMintBitcreditBillPayload,
            RequestToPayBitcreditBillPayload, ResyncBillPayload, ShareBillWithCourtPayload,
        },
        mint::MintRequestStateResponse,
        parse_deadline_string,
    },
    error::EbillFfiError,
    get_active_ctx,
};
use base64::{Engine as _, engine::general_purpose::STANDARD};
use bcr_common::core::amount::{ExchangeRate, RatedAmount};
use bcr_common::core::{BillId, NodeId};
use bcr_ebill_api::service::transport_service::propagation::BLOCK_PROPAGATION_THRESHOLD;
use bcr_ebill_api::service::{
    Error,
    bill_service::Error as BillServiceError,
    file_upload_service::{UploadFileHandler, detect_content_type_for_bytes},
    transport_service::ResyncMode,
};
use bcr_ebill_core::{
    application::{
        ValidationError,
        bill::{BillsFilterRole, LightBitcreditBillResult},
        nostr::PropagationBlockInfo,
    },
    protocol::{
        BitcoinAddress, City, Country, Date, Name, ProtocolValidationError, Timestamp,
        blockchain::{
            bill::{
                BillAction, BillIssueData, RecourseReason,
                participant::{BillAnonParticipant, BillIdentParticipant, BillParticipant},
            },
            identity::IdentityType,
        },
        crypto::BcrKeys,
    },
};
use flutter_rust_bridge::frb;
use log::error;
use std::{str::FromStr, sync::Arc};
use uuid::Uuid;

async fn get_attachment(
    bill_id: &str,
    file_name: &Name,
) -> Result<(Vec<u8>, String), EbillFfiError> {
    let parsed_bill_id = BillId::from_str(bill_id).map_err(ProtocolValidationError::from)?;
    let current_timestamp = Timestamp::now();
    let ctx = get_active_ctx().await?;
    let identity = ctx.identity_service.get_identity().await?;
    let (caller_public_data, caller_keys) = get_signer_public_data_and_keys(ctx.clone()).await?;
    // get bill
    let bill = ctx
        .bill_service
        .get_detail(
            &parsed_bill_id,
            &identity,
            &caller_public_data,
            &caller_keys,
            current_timestamp,
        )
        .await?;

    // check if this file even exists on the bill
    let file = match bill.data.files.iter().find(|f| &f.name == file_name) {
        Some(f) => f,
        None => {
            return Err(bcr_ebill_api::service::bill_service::Error::NotFound.into());
        }
    };

    // fetch the attachment
    let keys = ctx.bill_service.get_bill_keys(&parsed_bill_id).await?;
    let file_bytes = ctx
        .bill_service
        .open_and_decrypt_attached_file(&parsed_bill_id, file, &keys.get_private_key())
        .await?;

    let content_type = detect_content_type_for_bytes(&file_bytes).ok_or(Error::Validation(
        ProtocolValidationError::InvalidContentType.into(),
    ))?;
    Ok((file_bytes, content_type))
}

#[frb]
pub async fn endorsements(id: &str) -> Result<EndorsementsResponse, EbillFfiError> {
    let bill_id = BillId::from_str(id).map_err(ProtocolValidationError::from)?;
    let current_timestamp = Timestamp::now();
    let ctx = get_active_ctx().await?;
    let identity = ctx.identity_service.get_identity().await?;
    let (caller_public_data, caller_keys) = get_signer_public_data_and_keys(ctx.clone()).await?;
    let result = ctx
        .bill_service
        .get_endorsements(
            &bill_id,
            &identity,
            &caller_public_data,
            &caller_keys,
            current_timestamp,
        )
        .await?;
    Ok(EndorsementsResponse {
        endorsements: result.into_iter().map(|e| e.into()).collect(),
    })
}

#[frb]
pub async fn past_payments(id: &str) -> Result<PastPaymentsResponse, EbillFfiError> {
    let bill_id = BillId::from_str(id).map_err(ProtocolValidationError::from)?;
    let ctx = get_active_ctx().await?;
    let (caller_public_data, caller_keys) = get_signer_public_data_and_keys(ctx.clone()).await?;
    let result = ctx
        .bill_service
        .get_past_payments(
            &bill_id,
            &caller_public_data,
            &caller_keys,
            Timestamp::now(),
        )
        .await?;
    Ok(PastPaymentsResponse {
        past_payments: result.into_iter().map(|e| e.into()).collect(),
    })
}

#[frb]
pub async fn past_endorsees(id: &str) -> Result<PastEndorseesResponse, EbillFfiError> {
    let bill_id = BillId::from_str(id).map_err(ProtocolValidationError::from)?;
    let ctx = get_active_ctx().await?;
    let result = ctx
        .bill_service
        .get_past_endorsees(&bill_id, &get_current_identity_node_id(ctx.clone()).await?)
        .await?;
    Ok(PastEndorseesResponse {
        past_endorsees: result.into_iter().map(|e| e.into()).collect(),
    })
}

#[frb]
pub async fn bitcoin_keys(id: &str) -> Result<Vec<BillCombinedBitcoinKeyFfi>, EbillFfiError> {
    let bill_id = BillId::from_str(id).map_err(ProtocolValidationError::from)?;
    let ctx = get_active_ctx().await?;
    let (caller_public_data, caller_keys) = get_signer_public_data_and_keys(ctx.clone()).await?;
    let combined_keys = ctx
        .bill_service
        .get_combined_bitcoin_keys_for_bill(&bill_id, &caller_public_data, &caller_keys)
        .await?;
    Ok(combined_keys.into_iter().map(|ck| ck.into()).collect())
}

#[frb]
pub async fn attachment(
    bill_id: &str,
    file_name: &str,
) -> Result<BinaryFileResponse, EbillFfiError> {
    let name = Name::new(file_name)?;
    let (file_bytes, content_type) = get_attachment(bill_id, &name).await?;
    Ok(BinaryFileResponse {
        data: file_bytes,
        name: name.to_string(),
        content_type,
    })
}

#[frb]
pub async fn attachment_base64(
    bill_id: &str,
    file_name: &str,
) -> Result<Base64FileResponse, EbillFfiError> {
    let name = Name::new(file_name)?;
    let (file_bytes, content_type) = get_attachment(bill_id, &name).await?;
    Ok(Base64FileResponse {
        data: STANDARD.encode(&file_bytes),
        name: name.to_string(),
        content_type,
    })
}

#[frb]
pub async fn upload(upload_file: UploadFile) -> Result<UploadFileResponse, EbillFfiError> {
    let upload_file_handler: &dyn UploadFileHandler = &upload_file as &dyn UploadFileHandler;
    let ctx = get_active_ctx().await?;

    ctx.file_upload_service
        .validate_attached_file(upload_file_handler)
        .await?;

    let file_upload_response = ctx
        .file_upload_service
        .upload_file(upload_file_handler)
        .await?;

    Ok(file_upload_response.into())
}

#[frb]
pub async fn search(
    filter_payload: BillsSearchFilterPayload,
) -> Result<LightBillsResponse, EbillFfiError> {
    let filter = filter_payload.filter;
    let ctx = get_active_ctx().await?;

    let (from, to) = match filter.date_range {
        None => (None, None),
        Some(date_range) => {
            let from = Date::new(&date_range.from)?.to_timestamp();
            // Change the date to the end of the day, so we collect bills during the day as well
            let to = Date::new(&date_range.to)
                .map(|d| d.to_timestamp())
                .map(|ts| ts.end_of_day())?;
            (Some(from), Some(to))
        }
    };
    let (caller_public_data, caller_keys) = get_signer_public_data_and_keys(ctx.clone()).await?;
    let parts: Vec<NodeId> = filter
        .participants
        .into_iter()
        .map(|n| NodeId::from_str(&n))
        .collect::<Result<_, _>>()
        .map_err(ProtocolValidationError::from)?;
    let currency = parse_bill_currency(&filter.currency)?;
    let bills = ctx
        .bill_service
        .search_bills(
            &currency,
            &filter.search_term,
            from,
            to,
            &BillsFilterRole::from(filter.role),
            &parts,
            &caller_public_data,
            &caller_keys,
        )
        .await?;

    Ok(LightBillsResponse {
        bills: bills.into_iter().map(|b| b.into()).collect(),
    })
}

#[frb]
pub async fn list_light() -> Result<LightBillsResponse, EbillFfiError> {
    let ctx = get_active_ctx().await?;
    let (caller_public_data, caller_keys) = get_signer_public_data_and_keys(ctx.clone()).await?;
    let bills: Vec<LightBitcreditBillResult> = ctx
        .bill_service
        .get_bills(&caller_public_data, &caller_keys)
        .await?
        .into_iter()
        .map(|b| b.into())
        .collect();
    Ok(LightBillsResponse {
        bills: bills.into_iter().map(|b| b.into()).collect(),
    })
}

#[frb]
pub async fn list() -> Result<BillsResponse, EbillFfiError> {
    let ctx = get_active_ctx().await?;
    let (caller_public_data, caller_keys) = get_signer_public_data_and_keys(ctx.clone()).await?;
    let bills = ctx
        .bill_service
        .get_bills(&caller_public_data, &caller_keys)
        .await?;
    Ok(BillsResponse {
        bills: bills.into_iter().map(|b| b.into()).collect(),
    })
}

#[frb]
pub async fn detail(id: &str) -> Result<BitcreditBillFfi, EbillFfiError> {
    let bill_id = BillId::from_str(id).map_err(ProtocolValidationError::from)?;
    let ctx = get_active_ctx().await?;
    let current_timestamp = Timestamp::now();
    let identity = ctx.identity_service.get_identity().await?;

    let (caller_public_data, caller_keys) = get_signer_public_data_and_keys(ctx.clone()).await?;
    let bill_detail = ctx
        .bill_service
        .get_detail(
            &bill_id,
            &identity,
            &caller_public_data,
            &caller_keys,
            current_timestamp,
        )
        .await?;

    Ok(bill_detail.into())
}

#[frb]
pub async fn check_payment_for_bill(id: &str) -> Result<(), EbillFfiError> {
    let bill_id = BillId::from_str(id).map_err(ProtocolValidationError::from)?;
    let ctx = get_active_ctx().await?;
    let identity = ctx.identity_service.get_full_identity().await?;
    if let Err(e) = ctx
        .bill_service
        .check_payment_for_bill(&bill_id, &identity.identity)
        .await
    {
        error!("Error while checking bill payment for {id}: {e}");
    }

    if let Err(e) = ctx
        .bill_service
        .check_offer_to_sell_payment_for_bill(&bill_id, &identity)
        .await
    {
        error!("Error while checking bill offer to sell payment for {id}: {e}");
    }

    if let Err(e) = ctx
        .bill_service
        .check_recourse_payment_for_bill(&bill_id, &identity)
        .await
    {
        error!("Error while checking bill recourse payment for {id}: {e}");
    }
    Ok(())
}

#[frb]
pub async fn check_payment() -> Result<(), EbillFfiError> {
    let ctx = get_active_ctx().await?;
    if let Err(e) = ctx.bill_service.check_bills_payment().await {
        error!("Error while checking bills payment: {e}");
    }

    if let Err(e) = ctx.bill_service.check_bills_offer_to_sell_payment().await {
        error!("Error while checking bills offer to sell payment: {e}");
    }

    if let Err(e) = ctx.bill_service.check_bills_in_recourse_payment().await {
        error!("Error while checking bills recourse payment: {e}");
    }
    Ok(())
}

#[frb]
pub async fn issue(bill_payload: BitcreditBillPayload) -> Result<BillIdResponse, EbillFfiError> {
    let timestamp = Timestamp::now();
    let bill_id = issue_bill(bill_payload, timestamp, false).await?;
    Ok(BillIdResponse {
        id: bill_id.to_string(),
    })
}

#[frb]
pub async fn issue_blank(
    bill_payload: BitcreditBillPayload,
) -> Result<BillIdResponse, EbillFfiError> {
    let timestamp = Timestamp::now();
    let bill_id = issue_bill(bill_payload, timestamp, true).await?;
    Ok(BillIdResponse {
        id: bill_id.to_string(),
    })
}

async fn issue_bill(
    bill_payload: BitcreditBillPayload,
    timestamp: Timestamp,
    blank_issue: bool,
) -> Result<BillId, EbillFfiError> {
    let ctx = get_active_ctx().await?;
    let (drawer_public_data, drawer_keys) = get_signer_public_data_and_keys(ctx.clone()).await?;

    let mut parsed_file_upload_ids: Vec<Uuid> =
        Vec::with_capacity(bill_payload.file_upload_ids.len());

    for file_upload_id in bill_payload.file_upload_ids.iter() {
        parsed_file_upload_ids.push(
            Uuid::from_str(file_upload_id)
                .map_err(|_| ProtocolValidationError::InvalidFileUploadId)?,
        );
    }

    let bill = ctx
        .bill_service
        .issue_new_bill(BillIssueData {
            t: bill_payload.t,
            country_of_issuing: Country::parse(&bill_payload.country_of_issuing)?,
            city_of_issuing: City::new(bill_payload.city_of_issuing)?,
            issue_date: Date::new(bill_payload.issue_date)?,
            maturity_date: Date::new(bill_payload.maturity_date)?,
            drawee: NodeId::from_str(&bill_payload.drawee)
                .map_err(ProtocolValidationError::from)?,
            payee: NodeId::from_str(&bill_payload.payee).map_err(ProtocolValidationError::from)?,
            amount: bill_payload.amount.try_into()?,
            country_of_payment: Country::parse(&bill_payload.country_of_payment)?,
            city_of_payment: City::new(bill_payload.city_of_payment)?,
            file_upload_ids: parsed_file_upload_ids,
            drawer_public_data: drawer_public_data.clone(),
            drawer_keys: drawer_keys.clone(),
            timestamp,
            blank_issue,
        })
        .await?;

    Ok(bill.id)
}

async fn offer_to_sell_bill(
    ctx: Arc<Context>,
    payload: OfferToSellBitcreditBillPayload,
    buyer: BillParticipant,
    timestamp: Timestamp,
    rated_amount: RatedAmount,
    buying_deadline_timestamp: Timestamp,
) -> Result<(), EbillFfiError> {
    let (signer_public_data, signer_keys) = get_signer_public_data_and_keys(ctx.clone()).await?;

    ctx.bill_service
        .execute_bill_action(
            &BillId::from_str(&payload.bill_id).map_err(ProtocolValidationError::from)?,
            BillAction::OfferToSell(buyer.clone(), rated_amount, buying_deadline_timestamp),
            &signer_public_data,
            &signer_keys,
            timestamp,
        )
        .await?;

    Ok(())
}

#[frb]
pub async fn offer_to_sell(
    offer_to_sell_payload: OfferToSellBitcreditBillPayload,
) -> Result<(), EbillFfiError> {
    let ctx = get_active_ctx().await?;
    let public_data_buyer = match ctx
        .contact_service
        .get_identity_by_node_id(
            &NodeId::from_str(&offer_to_sell_payload.buyer)
                .map_err(ProtocolValidationError::from)?,
        )
        .await
    {
        Ok(Some(buyer)) => buyer,
        Ok(None) | Err(_) => {
            return Err(BillServiceError::Validation(ValidationError::BuyerNotInContacts).into());
        }
    };

    let rated_amount: RatedAmount = offer_to_sell_payload.rated_amount.clone().try_into()?;
    let timestamp = Timestamp::now();
    let deadline_ts = Date::new(&offer_to_sell_payload.buying_deadline)?.to_timestamp();
    offer_to_sell_bill(
        ctx,
        offer_to_sell_payload,
        public_data_buyer,
        timestamp,
        rated_amount,
        deadline_ts,
    )
    .await
}

#[frb]
pub async fn offer_to_sell_blank(
    offer_to_sell_payload: OfferToSellBitcreditBillPayload,
) -> Result<(), EbillFfiError> {
    let ctx = get_active_ctx().await?;
    let public_data_buyer: BillAnonParticipant = match ctx
        .contact_service
        .get_identity_by_node_id(
            &NodeId::from_str(&offer_to_sell_payload.buyer)
                .map_err(ProtocolValidationError::from)?,
        )
        .await
    {
        Ok(Some(buyer)) => buyer.into(), // turn contact into anonymous participant
        Ok(None) | Err(_) => {
            return Err(BillServiceError::Validation(ValidationError::BuyerNotInContacts).into());
        }
    };

    let rated_amount: RatedAmount = offer_to_sell_payload.rated_amount.clone().try_into()?;
    let timestamp = Timestamp::now();
    let deadline_ts = parse_deadline_string(&offer_to_sell_payload.buying_deadline)?;
    offer_to_sell_bill(
        ctx,
        offer_to_sell_payload,
        BillParticipant::Anon(public_data_buyer),
        timestamp,
        rated_amount,
        deadline_ts,
    )
    .await
}

async fn endorse(
    ctx: Arc<Context>,
    payload: EndorseBitcreditBillPayload,
    endorsee: BillParticipant,
    timestamp: Timestamp,
) -> Result<(), EbillFfiError> {
    let (signer_public_data, signer_keys) = get_signer_public_data_and_keys(ctx.clone()).await?;
    ctx.bill_service
        .execute_bill_action(
            &BillId::from_str(&payload.bill_id).map_err(ProtocolValidationError::from)?,
            BillAction::Endorse(endorsee),
            &signer_public_data,
            &signer_keys,
            timestamp,
        )
        .await?;
    Ok(())
}

#[frb]
pub async fn endorse_bill(
    endorse_bill_payload: EndorseBitcreditBillPayload,
) -> Result<(), EbillFfiError> {
    let ctx = get_active_ctx().await?;
    let public_data_endorsee = match ctx
        .contact_service
        .get_identity_by_node_id(
            &NodeId::from_str(&endorse_bill_payload.endorsee)
                .map_err(ProtocolValidationError::from)?,
        )
        .await
    {
        Ok(Some(endorsee)) => endorsee,
        Ok(None) | Err(_) => {
            return Err(
                BillServiceError::Validation(ValidationError::EndorseeNotInContacts).into(),
            );
        }
    };
    let timestamp = Timestamp::now();
    endorse(ctx, endorse_bill_payload, public_data_endorsee, timestamp).await
}

#[frb]
pub async fn endorse_bill_blank(
    endorse_bill_payload: EndorseBitcreditBillPayload,
) -> Result<(), EbillFfiError> {
    let ctx = get_active_ctx().await?;
    let public_data_endorsee_blank: BillAnonParticipant = match ctx
        .contact_service
        .get_identity_by_node_id(
            &NodeId::from_str(&endorse_bill_payload.endorsee)
                .map_err(ProtocolValidationError::from)?,
        )
        .await
    {
        Ok(Some(endorsee)) => endorsee.into(), // turn contact into anonymous participant
        Ok(None) | Err(_) => {
            return Err(
                BillServiceError::Validation(ValidationError::EndorseeNotInContacts).into(),
            );
        }
    };
    let timestamp = Timestamp::now();
    endorse(
        ctx,
        endorse_bill_payload,
        BillParticipant::Anon(public_data_endorsee_blank),
        timestamp,
    )
    .await
}

#[frb]
pub async fn request_to_pay(
    request_to_pay_bill_payload: RequestToPayBitcreditBillPayload,
) -> Result<(), EbillFfiError> {
    let timestamp = Timestamp::now();
    let ctx = get_active_ctx().await?;
    let (signer_public_data, signer_keys) = get_signer_public_data_and_keys(ctx.clone()).await?;

    ctx.bill_service
        .execute_bill_action(
            &BillId::from_str(&request_to_pay_bill_payload.bill_id)
                .map_err(ProtocolValidationError::from)?,
            BillAction::RequestToPay(
                request_to_pay_bill_payload.exchange_rate.try_into()?,
                parse_deadline_string(&request_to_pay_bill_payload.payment_deadline)?,
                None,
            ),
            &signer_public_data,
            &signer_keys,
            timestamp,
        )
        .await?;

    Ok(())
}

#[frb]
pub async fn request_to_pay_as_mint(
    request_to_pay_bill_payload: RequestToPayAsMintBitcreditBillPayload,
) -> Result<(), EbillFfiError> {
    let timestamp = Timestamp::now();
    let ctx = get_active_ctx().await?;
    let (signer_public_data, signer_keys) = get_signer_public_data_and_keys(ctx.clone()).await?;

    ctx.bill_service
        .execute_bill_action(
            &BillId::from_str(&request_to_pay_bill_payload.bill_id)
                .map_err(ProtocolValidationError::from)?,
            BillAction::RequestToPay(
                request_to_pay_bill_payload.exchange_rate.try_into()?,
                parse_deadline_string(&request_to_pay_bill_payload.payment_deadline)?,
                Some(
                    BitcoinAddress::from_str(&request_to_pay_bill_payload.payment_address)
                        .map_err(|_| ProtocolValidationError::InvalidBitcoinAddress)?,
                ),
            ),
            &signer_public_data,
            &signer_keys,
            timestamp,
        )
        .await?;

    Ok(())
}

#[frb]
pub async fn request_to_accept(
    request_to_accept_bill_payload: RequestToAcceptBitcreditBillPayload,
) -> Result<(), EbillFfiError> {
    let timestamp = Timestamp::now();
    let ctx = get_active_ctx().await?;
    let (signer_public_data, signer_keys) = get_signer_public_data_and_keys(ctx.clone()).await?;

    ctx.bill_service
        .execute_bill_action(
            &BillId::from_str(&request_to_accept_bill_payload.bill_id)
                .map_err(ProtocolValidationError::from)?,
            BillAction::RequestAcceptance(parse_deadline_string(
                &request_to_accept_bill_payload.acceptance_deadline,
            )?),
            &signer_public_data,
            &signer_keys,
            timestamp,
        )
        .await?;

    Ok(())
}

#[frb]
pub async fn accept(accept_bill_payload: AcceptBitcreditBillPayload) -> Result<(), EbillFfiError> {
    let timestamp = Timestamp::now();
    let ctx = get_active_ctx().await?;
    let (signer_public_data, signer_keys) = get_signer_public_data_and_keys(ctx.clone()).await?;

    ctx.bill_service
        .execute_bill_action(
            &BillId::from_str(&accept_bill_payload.bill_id)
                .map_err(ProtocolValidationError::from)?,
            BillAction::Accept,
            &signer_public_data,
            &signer_keys,
            timestamp,
        )
        .await?;

    Ok(())
}

#[frb]
pub async fn request_to_mint(
    request_to_mint_bill_payload: RequestToMintBitcreditBillPayload,
) -> Result<(), EbillFfiError> {
    let timestamp = Timestamp::now();
    let ctx = get_active_ctx().await?;
    let (signer_public_data, signer_keys) = get_signer_public_data_and_keys(ctx.clone()).await?;
    ctx.bill_service
        .request_to_mint(
            &BillId::from_str(&request_to_mint_bill_payload.bill_id)
                .map_err(ProtocolValidationError::from)?,
            &NodeId::from_str(&request_to_mint_bill_payload.mint_node)
                .map_err(ProtocolValidationError::from)?,
            &signer_public_data,
            &signer_keys,
            timestamp,
        )
        .await?;

    Ok(())
}

#[frb]
pub async fn mint_state(id: &str) -> Result<MintRequestStateResponse, EbillFfiError> {
    let bill_id = BillId::from_str(id).map_err(ProtocolValidationError::from)?;
    let ctx = get_active_ctx().await?;
    let result = ctx
        .bill_service
        .get_mint_state(&bill_id, &get_current_identity_node_id(ctx.clone()).await?)
        .await?;
    Ok(MintRequestStateResponse {
        request_states: result.into_iter().map(|e| e.into()).collect(),
    })
}

#[frb]
pub async fn check_mint_state(id: &str) -> Result<(), EbillFfiError> {
    let bill_id = BillId::from_str(id).map_err(ProtocolValidationError::from)?;
    let ctx = get_active_ctx().await?;
    ctx.bill_service
        .check_mint_state(&bill_id, &get_current_identity_node_id(ctx.clone()).await?)
        .await?;
    Ok(())
}

#[frb]
pub async fn cancel_request_to_mint(mint_request_id: &str) -> Result<(), EbillFfiError> {
    let parsed_id = Uuid::from_str(mint_request_id)
        .map_err(|_| ProtocolValidationError::InvalidMintRequestId)?;
    let ctx = get_active_ctx().await?;
    ctx.bill_service
        .cancel_request_to_mint(
            &parsed_id,
            &get_current_identity_node_id(ctx.clone()).await?,
        )
        .await?;
    Ok(())
}

#[frb]
pub async fn accept_mint_offer(mint_request_id: &str) -> Result<(), EbillFfiError> {
    let timestamp = Timestamp::now();
    let ctx = get_active_ctx().await?;
    let (signer_public_data, signer_keys) = get_signer_public_data_and_keys(ctx.clone()).await?;
    let parsed_id = Uuid::from_str(mint_request_id)
        .map_err(|_| ProtocolValidationError::InvalidMintRequestId)?;
    ctx.bill_service
        .accept_mint_offer(&parsed_id, &signer_public_data, &signer_keys, timestamp)
        .await?;
    Ok(())
}

#[frb]
pub async fn reject_mint_offer(mint_request_id: &str) -> Result<(), EbillFfiError> {
    let parsed_id = Uuid::from_str(mint_request_id)
        .map_err(|_| ProtocolValidationError::InvalidMintRequestId)?;
    let ctx = get_active_ctx().await?;
    ctx.bill_service
        .reject_mint_offer(
            &parsed_id,
            &get_current_identity_node_id(ctx.clone()).await?,
        )
        .await?;
    Ok(())
}

#[frb]
pub async fn reject_to_accept(
    reject_payload: RejectActionBillPayload,
) -> Result<(), EbillFfiError> {
    let timestamp = Timestamp::now();
    let ctx = get_active_ctx().await?;
    let (signer_public_data, signer_keys) = get_signer_public_data_and_keys(ctx.clone()).await?;

    ctx.bill_service
        .execute_bill_action(
            &BillId::from_str(&reject_payload.bill_id).map_err(ProtocolValidationError::from)?,
            BillAction::RejectAcceptance,
            &signer_public_data,
            &signer_keys,
            timestamp,
        )
        .await?;

    Ok(())
}

#[frb]
pub async fn reject_to_pay(reject_payload: RejectActionBillPayload) -> Result<(), EbillFfiError> {
    let timestamp = Timestamp::now();
    let ctx = get_active_ctx().await?;
    let (signer_public_data, signer_keys) = get_signer_public_data_and_keys(ctx.clone()).await?;

    ctx.bill_service
        .execute_bill_action(
            &BillId::from_str(&reject_payload.bill_id).map_err(ProtocolValidationError::from)?,
            BillAction::RejectPayment,
            &signer_public_data,
            &signer_keys,
            timestamp,
        )
        .await?;

    Ok(())
}

#[frb]
pub async fn reject_to_buy(reject_payload: RejectActionBillPayload) -> Result<(), EbillFfiError> {
    let timestamp = Timestamp::now();
    let ctx = get_active_ctx().await?;
    let (signer_public_data, signer_keys) = get_signer_public_data_and_keys(ctx.clone()).await?;

    ctx.bill_service
        .execute_bill_action(
            &BillId::from_str(&reject_payload.bill_id).map_err(ProtocolValidationError::from)?,
            BillAction::RejectBuying,
            &signer_public_data,
            &signer_keys,
            timestamp,
        )
        .await?;

    Ok(())
}

#[frb]
pub async fn reject_to_pay_recourse(
    reject_payload: RejectActionBillPayload,
) -> Result<(), EbillFfiError> {
    let timestamp = Timestamp::now();
    let ctx = get_active_ctx().await?;
    let (signer_public_data, signer_keys) = get_signer_public_data_and_keys(ctx.clone()).await?;

    ctx.bill_service
        .execute_bill_action(
            &BillId::from_str(&reject_payload.bill_id).map_err(ProtocolValidationError::from)?,
            BillAction::RejectPaymentForRecourse,
            &signer_public_data,
            &signer_keys,
            timestamp,
        )
        .await?;

    Ok(())
}

#[frb]
pub async fn request_to_recourse_bill_payment(
    request_recourse_payload: RequestRecourseForPaymentPayload,
) -> Result<(), EbillFfiError> {
    request_recourse(
        RecourseReason::Pay(request_recourse_payload.amount.try_into()?),
        request_recourse_payload.exchange_rate.try_into()?,
        &BillId::from_str(&request_recourse_payload.bill_id)
            .map_err(ProtocolValidationError::from)?,
        &NodeId::from_str(&request_recourse_payload.recoursee)
            .map_err(ProtocolValidationError::from)?,
        parse_deadline_string(&request_recourse_payload.recourse_deadline)?,
    )
    .await
}

#[frb]
pub async fn request_to_recourse_bill_acceptance(
    request_recourse_payload: RequestRecourseForAcceptancePayload,
) -> Result<(), EbillFfiError> {
    request_recourse(
        RecourseReason::Accept,
        request_recourse_payload.exchange_rate.try_into()?,
        &BillId::from_str(&request_recourse_payload.bill_id)
            .map_err(ProtocolValidationError::from)?,
        &NodeId::from_str(&request_recourse_payload.recoursee)
            .map_err(ProtocolValidationError::from)?,
        parse_deadline_string(&request_recourse_payload.recourse_deadline)?,
    )
    .await
}

#[frb]
pub async fn clear_bill_cache() -> Result<(), EbillFfiError> {
    let ctx = get_active_ctx().await?;
    ctx.bill_service.clear_bill_cache().await?;
    Ok(())
}

#[frb]
pub async fn sync_bill_chain(payload: ResyncBillPayload) -> Result<(), EbillFfiError> {
    let bill_id = BillId::from_str(&payload.bill_id).map_err(ProtocolValidationError::from)?;
    let ctx = get_active_ctx().await?;
    ctx.transport_service
        .block_transport()
        .resync_bill_chain(
            &bill_id,
            payload.from_nostr.unwrap_or(false),
            ResyncMode::Normal,
        )
        .await?;
    Ok(())
}

/// Given a bill id, override the bill chain with the state from nostr
#[frb]
pub async fn dev_mode_override_bill_chain_from_nostr(
    payload: OverrideBillFromNostrPayload,
) -> Result<(), EbillFfiError> {
    let bill_id = BillId::from_str(&payload.bill_id).map_err(ProtocolValidationError::from)?;
    let ctx = get_active_ctx().await?;
    ctx.transport_service
        .block_transport()
        .resync_bill_chain(&bill_id, true, ResyncMode::NostrAuthoritative)
        .await?;
    Ok(())
}

/// Given a bill id, reset the local mint quote state for this bill
#[frb]
pub async fn dev_mode_reset_bill_mint_quote_state(
    payload: BillResetMintQuoteState,
) -> Result<(), EbillFfiError> {
    let bill_id = BillId::from_str(&payload.bill_id).map_err(ProtocolValidationError::from)?;
    let ctx = get_active_ctx().await?;
    ctx.bill_service
        .dev_mode_reset_bill_mint_quote_state(&bill_id)
        .await?;
    Ok(())
}

#[frb]
pub async fn dev_mode_get_full_bill_chain(bill_id: &str) -> Result<Vec<String>, EbillFfiError> {
    let parsed_bill_id = BillId::from_str(bill_id).map_err(ProtocolValidationError::from)?;
    let ctx = get_active_ctx().await?;
    let plaintext_chain = ctx
        .bill_service
        .dev_mode_get_full_bill_chain(
            &parsed_bill_id,
            &get_current_identity_node_id(ctx.clone()).await?,
        )
        .await?;
    let json_string_chain: Result<Vec<String>, EbillFfiError> = plaintext_chain
        .into_iter()
        .map(|plaintext_block| {
            plaintext_block
                .to_json_text()
                .map_err(|e| EbillFfiError::from(Error::Protocol(e.into())))
        })
        .collect();

    json_string_chain
}

#[frb]
pub async fn share_bill_with_court(
    payload: ShareBillWithCourtPayload,
) -> Result<(), EbillFfiError> {
    let ctx = get_active_ctx().await?;
    let parsed_bill_id =
        BillId::from_str(&payload.bill_id).map_err(ProtocolValidationError::from)?;
    let parsed_node_id =
        NodeId::from_str(&payload.court_node_id).map_err(ProtocolValidationError::from)?;
    let (signer_public_data, signer_keys) = get_signer_public_data_and_keys(ctx.clone()).await?;
    ctx.bill_service
        .share_bill_with_court(
            &parsed_bill_id,
            &signer_public_data,
            &signer_keys,
            &parsed_node_id,
        )
        .await?;
    Ok(())
}

#[frb]
pub async fn bill_history(bill_id: &str) -> Result<BillHistoryResponse, EbillFfiError> {
    let parsed_bill_id = BillId::from_str(bill_id).map_err(ProtocolValidationError::from)?;
    let current_timestamp = Timestamp::now();
    let ctx = get_active_ctx().await?;
    let identity = ctx.identity_service.get_identity().await?;
    let (caller_public_data, caller_keys) = get_signer_public_data_and_keys(ctx.clone()).await?;
    let res: BillHistoryResponse = ctx
        .bill_service
        .get_bill_history(
            &parsed_bill_id,
            &identity,
            &caller_public_data,
            &caller_keys,
            current_timestamp,
        )
        .await?
        .into();
    Ok(res)
}

#[frb]
pub async fn check_and_estimate_btc_sweep(
    payload: BillCheckSweepBTCFundsPayload,
) -> Result<BillSweepBTCEstimateFfi, EbillFfiError> {
    let ctx = get_active_ctx().await?;
    let (caller_public_data, caller_keys) = get_signer_public_data_and_keys(ctx.clone()).await?;
    let parsed_bill_id =
        BillId::from_str(&payload.bill_id).map_err(ProtocolValidationError::from)?;
    let estimate = ctx
        .bill_service
        .check_and_estimate_btc_sweep(
            &parsed_bill_id,
            &caller_public_data,
            &caller_keys,
            &BitcoinAddress::from_str(&payload.source_address)
                .map_err(|_| ProtocolValidationError::InvalidBitcoinAddress)?,
            &BitcoinAddress::from_str(&payload.destination_address)
                .map_err(|_| ProtocolValidationError::InvalidBitcoinAddress)?,
        )
        .await?;
    Ok(estimate.into())
}

#[frb]
pub async fn sweep_btc_funds(
    payload: BillSweepBTCFundsPayload,
) -> Result<BillSweepBTCFundsResultFfi, EbillFfiError> {
    let ctx = get_active_ctx().await?;
    let parsed_bill_id =
        BillId::from_str(&payload.bill_id).map_err(ProtocolValidationError::from)?;
    let (caller_public_data, caller_keys) = get_signer_public_data_and_keys(ctx.clone()).await?;
    let res = ctx
        .bill_service
        .btc_sweep(
            &parsed_bill_id,
            &caller_public_data,
            &caller_keys,
            &BitcoinAddress::from_str(&payload.source_address)
                .map_err(|_| ProtocolValidationError::InvalidBitcoinAddress)?,
            &BitcoinAddress::from_str(&payload.destination_address)
                .map_err(|_| ProtocolValidationError::InvalidBitcoinAddress)?,
            payload.fee,
        )
        .await?;
    Ok(res.into())
}

#[frb(ignore)]
pub(super) async fn get_signer_public_data_and_keys(
    ctx: Arc<Context>,
) -> Result<(BillParticipant, BcrKeys), EbillFfiError> {
    let current_identity = get_current_identity(ctx.clone()).await?;
    let local_node_id = current_identity.personal;
    let identity = ctx.identity_service.get_full_identity().await?;
    let (signer_public_data, signer_keys) = match current_identity.company {
        None => {
            match identity.identity.t {
                IdentityType::Ident => {
                    match BillIdentParticipant::new(identity.identity) {
                        Ok(identity_public_data) => (
                            BillParticipant::Ident(identity_public_data),
                            identity.key_pair,
                        ),
                        Err(_) => {
                            // only non-anon bill issuers can sign a bill
                            return Err(Error::Validation(
                                ProtocolValidationError::SignerCantBeAnon.into(),
                            )
                            .into());
                        }
                    }
                }
                IdentityType::Anon => (
                    BillParticipant::Anon(BillAnonParticipant::new(identity.identity)),
                    identity.key_pair,
                ),
            }
        }
        Some(company_node_id) => {
            let (company, keys) = ctx
                .company_service
                .get_company_and_keys_by_id(&company_node_id)
                .await?;
            if !company
                .signatories
                .iter()
                .any(|s| s.node_id == local_node_id)
            {
                return Err(Error::Validation(
                    ProtocolValidationError::NotASignatory(local_node_id.to_string()).into(),
                )
                .into());
            }
            let mut as_ident = BillIdentParticipant::from(company);
            // use nostr relays from personal identity
            as_ident.nostr_relays = identity.identity.nostr_relays;
            (
                BillParticipant::Ident(as_ident),
                BcrKeys::from_private_key(&keys.get_private_key()),
            )
        }
    };
    Ok((signer_public_data, signer_keys))
}

async fn request_recourse(
    recourse_reason: RecourseReason,
    exchange_rate: ExchangeRate,
    bill_id: &BillId,
    recoursee_node_id: &NodeId,
    recourse_deadline_timestamp: Timestamp,
) -> Result<(), EbillFfiError> {
    let timestamp = Timestamp::now();
    let ctx = get_active_ctx().await?;
    let (signer_public_data, signer_keys) = get_signer_public_data_and_keys(ctx.clone()).await?;

    // we fetch the nostr contact first to know where we have to send
    let nostr_contact = match ctx
        .contact_service
        .get_nostr_contact_by_node_id(recoursee_node_id)
        .await
    {
        Ok(Some(nc)) => nc,
        Ok(None) | Err(_) => {
            return Err(
                BillServiceError::Validation(ValidationError::RecourseeNotInContacts).into(),
            );
        }
    };

    // fetch past endorsees to validate the recoursee is in there and to get their data
    let past_endorsees = ctx
        .bill_service
        .get_past_endorsees(bill_id, &get_current_identity_node_id(ctx.clone()).await?)
        .await?;

    // create public recourse data from past endorsees and our nostr contacts
    let mut public_data_recoursee = match past_endorsees
        .iter()
        .find(|pe| &pe.pay_to_the_order_of.node_id == recoursee_node_id)
    {
        Some(found_pe) => found_pe.pay_to_the_order_of.clone(),
        None => {
            return Err(BillServiceError::Validation(
                ProtocolValidationError::RecourseeNotPastHolder.into(),
            )
            .into());
        }
    };
    public_data_recoursee.nostr_relays = nostr_contact.relays;

    ctx.bill_service
        .execute_bill_action(
            bill_id,
            BillAction::RequestRecourse(
                public_data_recoursee,
                recourse_reason,
                exchange_rate,
                recourse_deadline_timestamp,
            ),
            &signer_public_data,
            &signer_keys,
            timestamp,
        )
        .await?;

    Ok(())
}

#[frb]
pub async fn propagation_status(id: &str) -> Result<Option<PropagationStatusFfi>, EbillFfiError> {
    let bill_id = BillId::from_str(id).map_err(ProtocolValidationError::from)?;
    let ctx = get_active_ctx().await?;
    let status = ctx
        .bill_service
        .get_latest_propagation_status(&bill_id)
        .await?;

    let Some(status) = status else {
        return Ok(None);
    };
    let mut last_block: Option<PropagationBlockInfo> = None;
    for message in &status.messages {
        if message.chain_id.as_deref() != Some(status.subject_id.as_str()) {
            continue;
        }
        let Some(hash) = message.block_hash.as_ref() else {
            continue;
        };
        if let Ok(Some(info)) = ctx
            .bill_service
            .propagation_block_info(&bill_id, hash)
            .await
        {
            if last_block
                .as_ref()
                .is_none_or(|current| info.block_height > current.block_height)
            {
                last_block = Some(info);
            }
        }
    }
    let mut response = PropagationStatusFfi::with_quorum(
        status,
        &ctx.cfg.nostr_config.relays,
        BLOCK_PROPAGATION_THRESHOLD,
    )?;
    response.last_block = last_block.map(Into::into);
    Ok(Some(response))
}

#[frb]
pub async fn incoming_queue_status(id: &str) -> Result<IncomingChainQueueStatusFfi, EbillFfiError> {
    let bill_id = BillId::from_str(id).map_err(ProtocolValidationError::from)?;
    let ctx = get_active_ctx().await?;
    let status = ctx
        .transport_service
        .block_transport()
        .get_incoming_bill_queue_status(&bill_id)
        .await?;
    Ok(status.into())
}
