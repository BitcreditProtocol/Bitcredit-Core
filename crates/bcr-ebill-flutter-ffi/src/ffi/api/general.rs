use crate::ffi::data::money::parse_bill_currency;
use crate::ffi::{
    api::bill::get_signer_public_data_and_keys,
    data::{
        BalanceResponse, BinaryFileResponse, BtcAddressAndSumPayload, BtcAddressPayload,
        CurrenciesResponse, CurrencyResponse, GeneralSearchFilterPayload, GeneralSearchResponse,
        LinkToPayResponse, MempoolLinkResponse, MnemonicResponse, OverviewBalanceResponse,
        OverviewResponse, StatusResponse,
    },
    error::{EbillFfiError, EbillFfiErrorCode, EbillFfiErrorKind},
    get_active_ctx, get_active_instance_snapshot,
};
use bcr_common::core::BillId;
use bcr_ebill_api::service::{Error, file_upload_service::detect_content_type_for_bytes};
use bcr_ebill_core::protocol::money::supported_bill_currencies;
use bcr_ebill_core::protocol::money::{Amount, as_sat, validate_bill_amount};
use bcr_ebill_core::{
    application::GeneralSearchFilterItemType,
    protocol::{BitcoinAddress, ProtocolValidationError, crypto::BIP39_WORD_COUNT},
};
use flutter_rust_bridge::frb;
use std::str::FromStr;
use uuid::Uuid;

pub const VERSION: &str = env!("CRATE_VERSION");

#[frb]
pub async fn get_status() -> Result<StatusResponse, EbillFfiError> {
    // use snapshot to avoid races when switching instances
    let instance = get_active_instance_snapshot().await?;
    Ok(StatusResponse {
        app_version: VERSION.to_owned(),
        bitcoin_network: instance.ctx.cfg.bitcoin_network.clone(),
        connected: instance.state.is_transport_connected()
            && instance
                .ctx
                .transport_service
                .ensure_publish_ready()
                .await
                .is_ok(),
    })
}

#[frb]
pub async fn currencies() -> Result<CurrenciesResponse, EbillFfiError> {
    Ok(CurrenciesResponse {
        currencies: supported_bill_currencies()
            .into_iter()
            .map(|unit| CurrencyResponse {
                code: unit.to_string(),
            })
            .collect(),
    })
}

#[frb]
pub async fn temp_file(file_upload_id: &str) -> Result<BinaryFileResponse, EbillFfiError> {
    let ctx = get_active_ctx().await?;
    if file_upload_id.is_empty() {
        return Err(Error::Validation(ProtocolValidationError::InvalidFileUploadId.into()).into());
    }
    let parsed_id =
        Uuid::from_str(file_upload_id).map_err(|_| ProtocolValidationError::InvalidFileUploadId)?;
    match ctx.file_upload_service.get_temp_file(&parsed_id).await {
        Ok(Some((file_name, file_bytes))) => {
            let content_type = detect_content_type_for_bytes(&file_bytes).ok_or(
                Error::Validation(ProtocolValidationError::InvalidContentType.into()),
            )?;

            Ok(BinaryFileResponse {
                data: file_bytes,
                name: file_name.to_string(),
                content_type,
            })
        }
        Ok(None) => Err(Error::NotFound.into()),
        Err(e) => Err(e.into()),
    }
}

#[frb]
pub async fn overview(currency: &str) -> Result<OverviewResponse, EbillFfiError> {
    let ctx = get_active_ctx().await?;
    let parsed_currency = parse_bill_currency(&currency)?;
    let (caller_public_data, caller_keys) = get_signer_public_data_and_keys(ctx.clone()).await?;
    let result = ctx
        .bill_service
        .get_bill_balances(&parsed_currency, &caller_public_data, &caller_keys)
        .await?;

    Ok(OverviewResponse {
        currency: parsed_currency.to_string(),
        balances: OverviewBalanceResponse {
            payee: BalanceResponse {
                amount: result.payee.amount.into(),
            },
            payer: BalanceResponse {
                amount: result.payer.amount.into(),
            },
            contingent: BalanceResponse {
                amount: result.contingent.amount.into(),
            },
        },
    })
}

#[frb]
pub async fn search(
    search_filter: GeneralSearchFilterPayload,
) -> Result<GeneralSearchResponse, EbillFfiError> {
    let ctx = get_active_ctx().await?;
    let filters: Vec<GeneralSearchFilterItemType> = search_filter
        .filter
        .clone()
        .item_types
        .into_iter()
        .map(GeneralSearchFilterItemType::from)
        .collect();
    let (caller_public_data, caller_keys) = get_signer_public_data_and_keys(ctx.clone()).await?;
    let currency = parse_bill_currency(&search_filter.filter.currency)?;
    let result = ctx
        .search_service
        .search(
            &search_filter.filter.search_term,
            &currency,
            &filters,
            &caller_public_data,
            &caller_keys,
        )
        .await?;

    Ok(result.into())
}

#[frb]
pub async fn link_to_pay(pl: BtcAddressAndSumPayload) -> Result<LinkToPayResponse, EbillFfiError> {
    let ctx = get_active_ctx().await?;
    let parsed_addr = BitcoinAddress::from_str(&pl.address)
        .map_err(|_| ProtocolValidationError::InvalidBitcoinAddress)?;
    let settlement_amount: Amount = pl.settlement_amount.try_into()?;
    let settlement_sats = as_sat(&settlement_amount)?;
    validate_bill_amount(&settlement_amount)?;
    let parsed_bill_id = BillId::from_str(&pl.bill_id).map_err(ProtocolValidationError::from)?;
    let result = ctx.bill_service.link_to_pay(
        &parsed_addr,
        bitcoin::Amount::from_sat(settlement_sats),
        &parsed_bill_id,
    );
    Ok(LinkToPayResponse {
        link_to_pay: result,
    })
}

#[frb]
pub async fn mempool_link(pl: BtcAddressPayload) -> Result<MempoolLinkResponse, EbillFfiError> {
    let ctx = get_active_ctx().await?;
    let parsed_addr = BitcoinAddress::from_str(&pl.address)
        .map_err(|_| ProtocolValidationError::InvalidBitcoinAddress)?;
    Ok(MempoolLinkResponse {
        mempool_link: ctx.bill_service.mempool_link(&parsed_addr),
    })
}

#[frb]
pub async fn generate_random_mnemonic() -> Result<MnemonicResponse, EbillFfiError> {
    let mnemonic = bip39::Mnemonic::generate_in(bip39::Language::English, BIP39_WORD_COUNT)
        .map_err(|e| EbillFfiError {
            kind: EbillFfiErrorKind::Initialization,
            code: EbillFfiErrorCode::Init,
            msg: format!("Could not generate mnemonic: {e}"),
        })?;

    Ok(MnemonicResponse {
        mnemonic: mnemonic.to_string(),
    })
}

#[frb]
pub async fn retry_pending_propagations_now() -> Result<(), EbillFfiError> {
    let ctx = get_active_ctx().await?;
    ctx.transport_service
        .retry_pending_propagations_now()
        .await?;
    Ok(())
}
