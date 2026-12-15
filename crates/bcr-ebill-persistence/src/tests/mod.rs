pub mod bill;
pub mod bill_chain;
pub mod bill_transaction;
pub mod company;
pub mod company_chain;
pub mod company_transaction;
pub mod contact;
pub mod email_notification;
pub mod file_reference;
pub mod identity;
pub mod identity_chain;
pub mod identity_transaction;
pub mod mint;
pub mod monetary_upgrade;
pub mod nostr_chain_event;
pub mod nostr_contact_store;
pub mod nostr_event_offset;
pub mod nostr_incoming_propagation;
pub mod nostr_propagation;
pub mod nostr_transaction;
pub mod notification;
pub mod propagation_transaction;
pub mod transaction_test_utils;
#[cfg(test)]
#[allow(clippy::module_inception)]
pub mod tests {
    use std::str::FromStr;

    use bcr_common::{
        core::{BillId, NodeId, amount::Amount},
        ecash::DEFAULT_CURRENCY_UNIT,
    };
    use bcr_ebill_core::{
        application::{
            bill::{
                BillAcceptState, BillAcceptanceStatus, BillCallerActions, BillData, BillMintState,
                BillMintStatus, BillParticipants, BillPaymentState, BillPaymentStatus,
                BillRecourseStatus, BillSellStatus, BillState, BillStatus, BitcreditBillResult,
            },
            identity::Identity,
        },
        protocol::{
            Address, BitcoinAddress, City, Country, Date, Email, EmailIdentityProofData, Name,
            OptionalPostalAddress, PostalAddress, PublicKey, SecretKey, SignedIdentityProof,
            Timestamp,
            blockchain::{
                bill::{
                    BillHistory, BitcreditBill, ContactType,
                    participant::{BillIdentParticipant, BillParticipant},
                },
                identity::IdentityType,
            },
            crypto::BcrKeys,
        },
    };

    pub fn empty_address() -> PostalAddress {
        PostalAddress {
            country: Country::AT,
            city: City::new("Vienna").unwrap(),
            zip: None,
            address: Address::new("Praterstrasse 1").unwrap(),
        }
    }

    pub fn empty_optional_address() -> OptionalPostalAddress {
        OptionalPostalAddress {
            country: None,
            city: None,
            zip: None,
            address: None,
        }
    }

    pub fn empty_identity() -> Identity {
        Identity {
            t: IdentityType::Ident,
            node_id: node_id_test(),
            name: Name::new("Minka").unwrap(),
            email: Some(Email::new("test@example.com").unwrap()),
            postal_address: empty_optional_address(),
            date_of_birth: None,
            country_of_birth: None,
            city_of_birth: None,
            identification_number: None,
            nostr_relays: vec![],
            profile_picture_file: None,
            identity_document_file: None,
        }
    }

    pub fn empty_bill_identified_participant() -> BillIdentParticipant {
        BillIdentParticipant {
            t: ContactType::Person,
            node_id: node_id_test(),
            name: Name::new("Minka").unwrap(),
            postal_address: empty_address(),
            email: None,
            nostr_relays: vec![],
        }
    }

    pub fn bill_identified_participant_only_node_id(node_id: NodeId) -> BillIdentParticipant {
        BillIdentParticipant {
            t: ContactType::Person,
            node_id,
            name: Name::new("Minka").unwrap(),
            postal_address: empty_address(),
            email: None,
            nostr_relays: vec![],
        }
    }

    pub fn empty_bitcredit_bill() -> BitcreditBill {
        BitcreditBill {
            id: bill_id_test(),
            country_of_issuing: Country::AT,
            city_of_issuing: City::new("Vienna").unwrap(),
            drawee: empty_bill_identified_participant(),
            drawer: empty_bill_identified_participant(),
            payee: BillParticipant::Ident(bill_identified_participant_only_node_id(NodeId::new(
                BcrKeys::new().pub_key(),
                bitcoin::Network::Testnet,
            ))),
            endorsee: None,
            amount: Amount {
                amount: 1500,
                unit: DEFAULT_CURRENCY_UNIT,
            },
            maturity_date: Date::new("2025-03-15").unwrap(),
            issue_date: Date::new("2025-01-15").unwrap(),
            city_of_payment: City::new("Vienna").unwrap(),
            country_of_payment: Country::AT,
            files: vec![],
        }
    }

    pub fn cached_bill(id: BillId) -> BitcreditBillResult {
        BitcreditBillResult {
            id,
            participants: BillParticipants {
                drawee: bill_identified_participant_only_node_id(node_id_test()),
                drawer: bill_identified_participant_only_node_id(node_id_test_other()),
                payee: BillParticipant::Ident(bill_identified_participant_only_node_id(
                    node_id_test_other2(),
                )),
                endorsee: None,
                endorsements: vec![],
                endorsements_count: 5,
                all_participant_node_ids: vec![],
            },
            data: BillData {
                time_of_drawing: test_ts(),
                issue_date: Date::new("2024-05-01").unwrap(),
                time_of_maturity: test_ts(),
                maturity_date: Date::new("2024-07-01").unwrap(),
                country_of_issuing: Country::AT,
                city_of_issuing: City::new("Vienna").unwrap(),
                country_of_payment: Country::AT,
                city_of_payment: City::new("Vienna").unwrap(),
                amount: Amount {
                    amount: 15000,
                    unit: DEFAULT_CURRENCY_UNIT,
                },
                files: vec![],
                active_notification: None,
            },
            status: BillStatus {
                acceptance: BillAcceptanceStatus {
                    time_of_request_to_accept: None,
                    requested_to_accept: false,
                    accepted: false,
                    request_to_accept_timed_out: false,
                    rejected_to_accept: false,
                    acceptance_deadline_timestamp: None,
                },
                payment: BillPaymentStatus {
                    time_of_request_to_pay: None,
                    requested_to_pay: false,
                    paid: false,
                    request_to_pay_timed_out: false,
                    rejected_to_pay: false,
                    payment_deadline_timestamp: None,
                },
                sell: BillSellStatus {
                    time_of_last_offer_to_sell: None,
                    sold: false,
                    offered_to_sell: false,
                    offer_to_sell_timed_out: false,
                    rejected_offer_to_sell: false,
                    buying_deadline_timestamp: None,
                },
                recourse: BillRecourseStatus {
                    time_of_last_request_to_recourse: None,
                    recoursed: false,
                    requested_to_recourse: false,
                    request_to_recourse_timed_out: false,
                    rejected_request_to_recourse: false,
                    recourse_deadline_timestamp: None,
                },
                mint: BillMintStatus {
                    has_mint_requests: false,
                },
                redeemed_funds_available: false,
                has_requested_funds: false,
                last_block_time: test_ts(),
                is_mature: false,
            },
            state: BillState {
                mint: BillMintState::None,
                accept: BillAcceptState::None,
                payment: BillPaymentState::None,
            },
            current_waiting_state: None,
            history: BillHistory { blocks: vec![] },
            actions: BillCallerActions {
                bill_actions: vec![],
                payment_actions: vec![],
            },
        }
    }

    pub fn get_bill_keys() -> BcrKeys {
        BcrKeys::from_private_key(&private_key_test())
    }

    pub fn private_key_test() -> SecretKey {
        SecretKey::from_str("d1ff7427912d3b81743d3b67ffa1e65df2156d3dab257316cbc8d0f35eeeabe9")
            .unwrap()
    }

    pub fn node_id_test() -> NodeId {
        NodeId::from_str("bitcrt02295fb5f4eeb2f21e01eaf3a2d9a3be10f39db870d28f02146130317973a40ac0")
            .unwrap()
    }

    pub fn node_id_test_other() -> NodeId {
        NodeId::from_str("bitcrt03f9f94d1fdc2090d46f3524807e3f58618c36988e69577d70d5d4d1e9e9645a4f")
            .unwrap()
    }

    pub fn node_id_test_other2() -> NodeId {
        NodeId::from_str("bitcrt039180c169e5f6d7c579cf1cefa37bffd47a2b389c8125601f4068c87bea795943")
            .unwrap()
    }

    pub fn valid_payment_address_testnet() -> BitcoinAddress {
        BitcoinAddress::from_str("tb1qteyk7pfvvql2r2zrsu4h4xpvju0nz7ykvguyk0").unwrap()
    }

    pub fn signed_identity_proof_test() -> (SignedIdentityProof, EmailIdentityProofData) {
        let data = EmailIdentityProofData {
            node_id: node_id_test(),
            company_node_id: None,
            email: Email::new("test@example.com").unwrap(),
            created_at: test_ts(),
        };
        let proof = data.sign(&node_id_test(), &private_key_test()).unwrap();
        (proof, data)
    }

    // bitcrt285psGq4Lz4fEQwfM3We5HPznJq8p1YvRaddszFaU5dY
    pub fn bill_id_test() -> BillId {
        BillId::new(
            PublicKey::from_str(
                "026423b7d36d05b8d50a89a1b4ef2a06c88bcd2c5e650f25e122fa682d3b39686c",
            )
            .unwrap(),
            bitcoin::Network::Testnet,
        )
    }

    // bitcrt76LWp9iFregj9Lv1awLSfQAmjtDDinBR4GSCbNrEtqEe
    pub fn bill_id_test_other() -> BillId {
        BillId::new(
            PublicKey::from_str(
                "027a233c85a8f98e276e949ab94bba8bbc07b21946e50e388da767bcc6c95603ce",
            )
            .unwrap(),
            bitcoin::Network::Testnet,
        )
    }

    pub fn test_ts() -> Timestamp {
        Timestamp::new(1731593928).unwrap()
    }
}
