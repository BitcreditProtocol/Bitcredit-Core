use super::NostrContactProcessorApi;
use async_trait::async_trait;
use bcr_common::core::NodeId;
use bcr_ebill_api::service::transport_service::TransportClientApi;
use bcr_ebill_core::{
    application::ServiceTraitBounds,
    application::nostr_contact::{HandshakeStatus, NostrContact, TrustLevel},
    protocol::Name,
};
use bcr_ebill_persistence::traits::nostr::NostrContactStoreApi;
use log::{error, info, warn};
use std::collections::HashSet;
use std::sync::Arc;
use tokio::sync::Mutex;

pub struct NostrContactProcessor {
    transport: Arc<dyn TransportClientApi>,
    nostr_contact_store: Arc<dyn NostrContactStoreApi>,
    bitcoin_network: bitcoin::Network,
    nostr_client: Option<Arc<crate::nostr::NostrClient>>,
    restored_contacts: Option<Mutex<HashSet<NodeId>>>,
}

impl NostrContactProcessor {
    pub fn new(
        transport: Arc<dyn TransportClientApi>,
        nostr_contact_store: Arc<dyn NostrContactStoreApi>,
        bitcoin_network: bitcoin::Network,
        nostr_client: Option<Arc<crate::nostr::NostrClient>>,
    ) -> Self {
        Self {
            transport,
            nostr_contact_store,
            bitcoin_network,
            nostr_client,
            restored_contacts: None,
        }
    }
}

#[async_trait]
impl NostrContactProcessorApi for NostrContactProcessor {
    async fn ensure_nostr_contact(&self, node_id: &NodeId) {
        // check that the given node id is from the configured network
        if node_id.network() != self.bitcoin_network {
            warn!("Tried to ensure nostr contact for a different network {node_id}");
            return;
        }

        // During restoration, resolve each contact only once
        if let Some(restored_contacts) = &self.restored_contacts
            && restored_contacts.lock().await.contains(node_id)
        {
            return;
        }

        let existing_contact = self
            .nostr_contact_store
            .by_node_id(node_id)
            .await
            .ok()
            .flatten();
        // Let's try to get some details and add the contact
        if let Ok(Some(contact)) = self.transport.resolve_contact(node_id).await {
            let relays = contact.relays.iter().map(|r| r.to_owned().into()).collect();
            self.upsert_contact(
                node_id,
                &NostrContact {
                    npub: node_id.npub(),
                    node_id: node_id.clone(),
                    name: contact
                        .metadata
                        .name
                        .and_then(|n| Name::new(&n).ok())
                        .or_else(|| {
                            existing_contact
                                .as_ref()
                                .and_then(|existing| existing.name.clone())
                        }),
                    relays,
                    blossom_servers: if contact.blossom_servers.is_empty() {
                        existing_contact
                            .as_ref()
                            .map(|existing| existing.blossom_servers.clone())
                            .unwrap_or_default()
                    } else {
                        contact.blossom_servers.clone()
                    },
                    trust_level: existing_contact
                        .as_ref()
                        .map(|existing| existing.trust_level.clone())
                        .unwrap_or(TrustLevel::Participant),
                    handshake_status: existing_contact
                        .as_ref()
                        .map(|existing| existing.handshake_status.clone())
                        .unwrap_or(HandshakeStatus::None),
                    contact_private_key: existing_contact
                        .as_ref()
                        .and_then(|existing| existing.contact_private_key),
                    mint_url: existing_contact.and_then(|existing| existing.mint_url),
                },
            )
            .await;
        } else {
            info!("Could not resolve nostr contact information for node_id {node_id}");
        }
    }
}

impl NostrContactProcessor {
    async fn upsert_contact(&self, node_id: &NodeId, contact: &NostrContact) {
        if let Err(e) = self.nostr_contact_store.upsert(contact).await {
            error!("Failed to save nostr contact information for node_id {node_id}: {e}");
            return;
        }

        // During restoration, contacts only need to be persisted
        // The runtime establishes subscriptions and refreshes the relay set after restoration
        if let Some(restored_contacts) = &self.restored_contacts {
            // Metadata may arrive before the relay list - in that case, keep the contact eligible for resolution
            if !contact.relays.is_empty() {
                restored_contacts.lock().await.insert(node_id.clone());
            }
            return;
        }

        if let Err(e) = self.transport.add_contact_subscription(node_id).await {
            error!("Failed to add nostr contact subscription for contact node_id {node_id}: {e}");
        }

        // Trigger relay refresh to include new contact's relays
        if let Some(ref client) = self.nostr_client
            && let Err(e) = client.refresh_relays().await
        {
            warn!("Failed to refresh relays after contact update for {node_id}: {e}");
        }
    }

    pub fn with_restore_mode(mut self) -> Self {
        self.restored_contacts = Some(Mutex::new(HashSet::new()));
        self
    }
}

impl ServiceTraitBounds for NostrContactProcessor {}

#[cfg(test)]
mod tests {
    use super::*;
    use crate::test_utils::{
        MockNostrContactStore, MockNotificationJsonTransport, node_id_test, node_id_test_other,
    };
    use bcr_ebill_api::service::transport_service::NostrContactData;
    use nostr::nips::nip01::Metadata;

    fn resolved_contact() -> NostrContactData {
        NostrContactData {
            metadata: Metadata::new().name("Test Contact"),
            relays: vec![nostr::types::url::RelayUrl::parse("wss://relay.example.com").unwrap()],
            blossom_servers: vec![],
        }
    }

    #[tokio::test]
    async fn restore_ensures_each_contact_only_once() {
        let first = node_id_test();
        let second = node_id_test_other();
        let mut transport = MockNotificationJsonTransport::new();
        transport
            .expect_resolve_contact()
            .times(2)
            .returning(|_| Ok(Some(resolved_contact())));

        transport.expect_add_contact_subscription().never();
        let mut store = MockNostrContactStore::new();
        store.expect_by_node_id().times(2).returning(|_| Ok(None));
        store.expect_upsert().times(2).returning(|_| Ok(()));
        let processor = NostrContactProcessor::new(
            Arc::new(transport),
            Arc::new(store),
            bitcoin::Network::Testnet,
            None,
        )
        .with_restore_mode();
        processor.ensure_nostr_contact(&first).await;
        processor.ensure_nostr_contact(&second).await;
        processor.ensure_nostr_contact(&first).await;
        processor.ensure_nostr_contact(&second).await;
        processor.ensure_nostr_contact(&first).await;
    }

    #[tokio::test]
    async fn restore_retries_failed_contact_resolution_and_persistence() {
        let node_id = node_id_test();
        let mut transport = MockNotificationJsonTransport::new();
        let mut resolution_attempts = 0;
        transport
            .expect_resolve_contact()
            .times(3)
            .returning(move |_| {
                resolution_attempts += 1;

                if resolution_attempts == 1 {
                    Ok(None)
                } else {
                    Ok(Some(resolved_contact()))
                }
            });
        transport.expect_add_contact_subscription().never();

        let mut store = MockNostrContactStore::new();
        store.expect_by_node_id().times(3).returning(|_| Ok(None));

        let mut persistence_attempts = 0;
        store.expect_upsert().times(2).returning(move |_| {
            persistence_attempts += 1;
            if persistence_attempts == 1 {
                Err(bcr_ebill_persistence::Error::Persistence(
                    "temporary persistence failure".into(),
                ))
            } else {
                Ok(())
            }
        });

        let processor = NostrContactProcessor::new(
            Arc::new(transport),
            Arc::new(store),
            bitcoin::Network::Testnet,
            None,
        )
        .with_restore_mode();
        // Resolution fails
        processor.ensure_nostr_contact(&node_id).await;
        // Resolution succeeds, persistence fails
        processor.ensure_nostr_contact(&node_id).await;
        // Both succeed
        processor.ensure_nostr_contact(&node_id).await;
        // No further work needed
        processor.ensure_nostr_contact(&node_id).await;
    }

    #[tokio::test]
    async fn normal_contact_processing_is_unchanged() {
        let node_id = node_id_test();
        let mut transport = MockNotificationJsonTransport::new();
        transport
            .expect_resolve_contact()
            .times(2)
            .returning(|_| Ok(Some(resolved_contact())));
        transport
            .expect_add_contact_subscription()
            .times(2)
            .returning(|_| Ok(()));
        let mut store = MockNostrContactStore::new();
        store.expect_by_node_id().times(2).returning(|_| Ok(None));
        store.expect_upsert().times(2).returning(|_| Ok(()));
        let processor = NostrContactProcessor::new(
            Arc::new(transport),
            Arc::new(store),
            bitcoin::Network::Testnet,
            None,
        );
        processor.ensure_nostr_contact(&node_id).await;
        processor.ensure_nostr_contact(&node_id).await;
    }

    #[tokio::test]
    async fn restore_retries_contact_without_relay_list() {
        let node_id = node_id_test();
        let mut transport = MockNotificationJsonTransport::new();
        let mut resolution_attempts = 0;
        transport
            .expect_resolve_contact()
            .times(2)
            .returning(move |_| {
                resolution_attempts += 1;
                let mut contact = resolved_contact();
                if resolution_attempts == 1 {
                    contact.relays.clear();
                }
                Ok(Some(contact))
            });
        transport.expect_add_contact_subscription().never();

        let mut store = MockNostrContactStore::new();
        store.expect_by_node_id().times(2).returning(|_| Ok(None));
        let mut persistence_attempts = 0;
        store.expect_upsert().times(2).returning(move |contact| {
            assert_eq!(contact.relays.is_empty(), persistence_attempts == 0,);
            persistence_attempts += 1;
            Ok(())
        });
        let processor = NostrContactProcessor::new(
            Arc::new(transport),
            Arc::new(store),
            bitcoin::Network::Testnet,
            None,
        )
        .with_restore_mode();

        // Metadata available, relay list missing
        // Persist the contact, but do not cache it
        processor.ensure_nostr_contact(&node_id).await;

        // Relay list now available. Persist and cache
        processor.ensure_nostr_contact(&node_id).await;

        // Complete contact is now cached
        processor.ensure_nostr_contact(&node_id).await;
    }
}
