use crate::protocol::Timestamp;
use crate::protocol::money::Amount;
use bcr_common::core::{BillId, NodeId};
use strum::{AsRefStr, EnumDiscriminants, EnumString, IntoStaticStr};
use uuid::Uuid;

/// A request to mint
#[derive(Debug, Clone)]
pub struct MintRequest {
    /// The requester
    pub requester_node_id: NodeId,
    /// The bill to request to mint
    pub bill_id: BillId,
    /// The mint to be requested against
    pub mint_node_id: NodeId,
    /// The id returned from the mint
    pub mint_request_id: Uuid,
    /// The time of the request
    pub timestamp: Timestamp,
    /// The status of the request to mint
    pub status: MintRequestStatus,
}

// WARNING: IF YOU CHANGE A VARIANT NAME HERE, THIS HAS SERIALIZATION IMPLICATIONS
// FOR WIRE AND PERSISTENCE MODELS
#[derive(Debug, Clone, PartialEq, Eq, EnumDiscriminants)]
#[strum_discriminants(
    name(MintRequestStatusKind),
    derive(AsRefStr, EnumString, IntoStaticStr)
)]
#[strum_discriminants(strum(serialize_all = "snake_case"))]
pub enum MintRequestStatus {
    /// Waiting for an answer from the mint
    Pending,
    /// Denied by the mint
    Denied { timestamp: Timestamp },
    /// Offer was made
    Offered,
    /// Offer was accepted
    Accepted,
    /// Offer was enabled to mint
    MintingEnabled,
    /// The offer was rejected by the requester
    Rejected { timestamp: Timestamp },
    /// The request was cancelled by the requester
    Cancelled { timestamp: Timestamp },
    /// The offer expired
    Expired { timestamp: Timestamp },
}

/// An offer from a mint as a response to a request to mint
#[derive(Debug, Clone)]
pub struct MintOffer {
    /// The request id on the mint side
    pub mint_request_id: Uuid,
    /// The keyset id returned from the mint
    pub keyset_id: String,
    /// The expiration of the offer
    pub expiration_timestamp: Timestamp,
    /// The discounted nominal amount offered by the mint denominated in the currency of the bill
    pub discounted_amount: Amount,
    /// The proofs, encoded as a bitcrB token
    pub proofs: Option<String>,
    /// Whether the proofs were spent according to the mint
    pub proofs_spent: bool,
    /// The recovery data, if something goes wrong between minting and token generation
    pub recovery_data: Option<MintOfferRecoveryData>,
}

/// Mint offer recovery data
#[derive(Debug, Clone)]
pub struct MintOfferRecoveryData {
    /// The secrets of the blinds we used
    pub secrets: Vec<String>,
    /// The rs of the blinds we used
    pub rs: Vec<String>,
}

/// The state of a mint request
#[derive(Debug, Clone)]
pub struct MintRequestState {
    /// There always is a request
    pub request: MintRequest,
    /// There might be an offer
    pub offer: Option<MintOffer>,
}
