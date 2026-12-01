# 0.7.0

* Upgrade bcr-common
* Add shared monetary types from bcr-common
* Add E-Bill v2 payloads for bills
    * Add `arbitration_offer_text` to `BillIssueBlockDataV2`
    * Add `bill_text` to `BillIssueBlockDataV2`
    * Use new `Amount` type in `BillIssueBlockDataV2`
    * Use new `BillPaymentBlockDataV2` using the new `RatedAmount` and add `settlement_amount` for the calculated settlement amount in 
        * `BillRequestToPayBlockDataV2`
        * `BillOfferToSellBlockDataV2`
        * `BillRequestRecourseBlockDataV2`
        * `BillMintBlockDataV2`
    * Add `files` to all v2 bill blocks except `Issues`, which already has it
* Freeze legacy v1 payloads and monetary types
* breaking API changes
    * New monetary types:
        * `AmountFfi`: An integer amount in the smallest currency unit, together with a lowercase currency identifier
        * `ExchangeRateFfi`: A decimal string representing quote currency units per base currency unit
        * `RatedAmountFfi`: A nominal amount together with its associated exchange rate
    * `currency` and `sum` were replaced with `rated_amount: RatedAmountFfi` and `settlement_amount: AmountFfi`
        * `rated_amount` is for displaying the nominal amount and exchange rate
        * `settlement_amount` is for bitcoin payment URLs, QR codes etc.
    * Bill Actions
        * RequestToPay, OfferToSell and both recourse payloads now require `exchange_rate` / `rated_amount` / `amount`
* Bill Notifications V2
    * Bill notifications now contain `Option<Amount>` instead of `Option<Sum>` with this JSON
        * `"amount": { "amount": 1500, "unit": "sat" }`
* New versioned E-Bill Blockchain Format
    * Introduced a new, versioned Block envelope and payload for identity/company/bill chains
    * Newly authored blocks use encrypted envelope version 1
        * Bill payloads: version 2
        * Company payloads: version 1
        * Identity payloads: version 1
    * Historical unversioned blocks remain readable
        * Historical signed bytes, hashes and signatures are not rewritten
    * Bill chains may contain both V1 and V2 payloads
    * Legacy V1 ordinary payment requests retain their Issue-based settlement interpretation
     * V2 requests use an explicitly recorded SAT settlement amount
    * Bill issuance supports `sat` and `usd`
* Fix a regression that made restoration slower with the new propagation
    * Optimized restore to process private events in parallel, only handle nostr contacts once and not subscribe during restoration
* `ebill_flutter_ffi` builds its Rust library with a Dart build hook (native assets) instead of Cargokit, so it is no longer a Flutter plugin and needs neither CocoaPods nor Swift Package Manager (#1050)
    * Consuming apps must use Flutter 3.50 or newer
    * Consuming apps can remove `ebill_flutter_ffi` from their Podfiles; if no other plugin needs CocoaPods, they can drop CocoaPods and migrate to Swift Package Manager
    * On iOS and macOS the library is bundled as the dynamic framework `bcr_ebill_flutter_ffi.framework` instead of a statically linked pod; Flutter embeds it without linking it, so apps must call `RustLib.init()` without `ExternalLibrary.process()`
    * Local builds need rustup; the hook uses the toolchain pinned in `crates/bcr-ebill-flutter-ffi/rust-toolchain.toml` (1.100.0)
    * Precompiled binaries: opt in with `hooks: user_defines: ebill_flutter_ffi: use_precompiled_binaries: true` in the app `pubspec.yaml`; `cargokit_options.yaml` and `CARGOKIT_USE_PRECOMPILED_BINARIES` no longer have any effect
    * Precompiled binaries target Android API 24, iOS 15 and macOS 13, and the Apple binaries are now dylibs, so earlier `precompiled_*` releases are not reused; `i686-linux-android` is no longer published, since Flutter does not build it
    * The precompiled crate hash covers every file of every workspace crate (Cargokit's covered only each crate's `src/`, manifests, lockfiles and `build.rs`), byte for byte except that CRLF counts as LF in UTF-8 text, so changes such as a new SQL migration or a removed final newline select new binaries
    * A local cargo build re-runs when any hashed file changes, including the root `Cargo.toml`, `Cargo.lock`, `.cargo/config.toml` or another crate's manifest, so a release-profile change no longer leaves the previous library in place
    * Downloads reject a signature over 4 KiB or a library over 256 MiB; the hook's last log line says where the library came from: `Using precompiled binary <url>, downloaded now (...)`, `... reused from the verified cache (...)` or `Built bcr_ebill_flutter_ffi for <target> with cargo (...)`
    * `dart run` runs the hook for the host whenever the program's dependency graph includes `ebill_flutter_ffi`: any script in an app that depends on it does, a package executable only if its package depends on `ebill_flutter_ffi` (`build_runner` does not)
    * Release builds strip only debug info (`strip = "debuginfo"`), so the library keeps function names for crash symbolication; Flutter (iOS, macOS) and the Android Gradle plugin strip the packaged copy, but Linux bundles ship it as built (about +4.5 MB)

# 0.6.3

* Adds serialization infrastructure for the new versioned Block Data
  * Add a prefix `const ENVELOPE_PREFIX: &[u8] = &[0, 0, 0, 0, 0xff];`, which can't happen in the current legacy model, which identifies the new, versioned model
  * Add 1 byte for the envelope version
  * Add 2 bytes for the payload version
* Add a shared payload codec for Blocks (identity/company/bill) that enables us to develop the versioned data model in a backwards compatible way
    * e.g. Issue van be V2, but Accept stays V1
    * The codec detects IssueV1 and migrates it to V2, so the current internal `IssueBlockData` can be used across the application
    * Provide a macro to conveniently register payload types for a chain
    * e.g. when adding an IssueV2, we can
        * register `custom BillIssueBlockData => BillOpCode::Issue`
        * Freeze the legacy wire representation as `BillIssueBlockDataV1`
        * Implement the `BlockPayloadCodec` for `BillIssueBlockData`, supporting versions [1, 2] and using `BillIssueBlockDataV2`
        * Then we can decode the legacy and current models and upcast the old ones to the same `BillIssueBlockData`
* Add handling for blocks with an unsupported version
    * If we detect a block that looks structurally valid, but that has an unsupported version, we don't permanently reject it, but rather temporarily reject it as transient, so it can be applied after the user upgrades to the latest version (if it's a valid block then)

# 0.6.2

* Dependency upgrades
* Add `catch_up_recent_private_events` to the `NostrConsumer` API to more regularly catch up on recent private events
* Improve parsing of Mint errors
* Add HK as a valid country
* Improved the catch-up for a propagation race condition with many relays, where the invitation arrived well before events were propagated

# 0.6.1

* Fixes for Nostr propagation
    * When we attempted to send a lot blocks at once, we ran into the SQLite connection limit - increased limit and serialized using a lock
    * For incoming chain invites, if we get an invite, there was a race where if we got the chain event at the same time as the invite, it could be that we didn't process the chain
        * Added a retry mechanism for the case where we get the chain invite second
* Fully rebuild the Nostr Consumer system
    * The goal is to have transparency and eventual consistency and to introduce that only events that are on a minimum amount of relays are taken into account
    * Incoming Chain Events have to be available on a quorum of relays (> half), to be verified events.
        * They are enqueued and checked for verification until they reach the quorum
        * Once they are verified, they can be applied (i.e. added to local chains)
        * When verified events are applied, it either works, or it fails with a reason (e.g. MissingPredecessor, MissingKeys) and the get requeued for later application
        * Resync also uses this new queuing mechanism, except for `dev_mode_override_*_chain_from_nostr`, which still hard overrides the local state with the canonical state from Nostr
    * Incoming Chain Invites persist their keys and wake up application of chain events of this chain (in case they were waiting for keys)
    * There are asynchronous catch-up mechanisms for private messages and chain events, which regularly run and make sure we don't drop events
    * Add `incoming_queue_status` for identity/company/bills, which gives an overview of the incoming queue stats for the given identity/company/bill
    * Added two catch-up jobs that run regularly (every 5 minutes) and at startup
        * Catch up chain events
        * Catch up private events (invites)
    * The catch-up mechanisms (including restore) also uses paging and has no fixed limits anymore
* Changed the way `restore` works for the Flutter API
    * Removed `seedRecover` from the API
    * The process is now: (can be seen in the example app)
        * Reset the old instance & delete/clear the DB
        * Replace the mnemonic on the client side
        * Call `restoreEbillInstance` with the new config
        * Call `setActiveInstance` to use this instance

# 0.6.0

* Remove `bcr-ebill-wasm` - the PWA version of this is now deprecated, the last published version is 0.5.16 (and potential hotfixes)
* Add `bcr-ebill-flutter-ffi` - the Native Flutter FFI Library version, which will be the main entry point going forward
* Create a flutter test harness in the `example` folder
* Docs: use the eBills (product) and e-bill (instrument) names
* Adapted CI/CD away from wasm to Flutter
* CI: the Flutter example and podspecs are excluded from language detection, so Code Quality no longer analyses Ruby and Kotlin
* Precompiled binaries: new `public_key` in `cargokit.yaml`, one parallel job per target, a pinned Android NDK, and binaries for macOS, Windows and Linux (x64 and arm64)
* `libc` is pinned to `=0.2.189` in `bcr-ebill-flutter-ffi`: 0.2.190 made the dyld image functions macOS-only, so `backtrace` no longer compiled for iOS (rust-lang/libc#5601)
* Precompiled binaries: the Android jobs install the pinned NDK themselves, since runner images no longer ship 28.2
* Add `sqlite` and `postgres` persistence implementation baseline (using `sqlx`)
* Add `temp_files_path` config option and replace DB-based temp upload files with a file-based version.
* `Cargo.lock` is committed for reproducible binaries (#1026); AGENTS.md now says how to update it
* CI: Rust caches are saved only on `master`, and development builds skip debuginfo
* Remove `files_db_config` and `db_config` configuration options, which were used for SurrealDB
* Add `db_conf` config option with the `temp_files_path` and `connection` string 
* Add `sqlite_db_path` to flutter ffi config - the path to the sqlite database file
* Add `mnemonic` to the ffi configuration, which is the seed phrase of the personal identity
    * This needs to match the current personal identity's mnemonic, otherwise initialization fails
    * The private key of this mnemonic is used for local persistence encryption
* Add endpoint `generate_random_mnemonic`, which returns a random mnemonic
* Add encryption for sensitive persistence models
    * Identity Keys
    * Company Keys
    * Bill Keys
    * Mint Proofs
    * Mint Recovery Data
    * Contact Share private Key
    * Nostr re-send queue
* Refactor `bcr_ebill_api::Config` to not be a global, but injected
* Added an `Instance Manager` mechanism to E-Bill, which enables an app to run both a `testnet` and a `mainnet` instance of the library
    * `initEbillFfi` is replaced by `initEbillInstance`, which takes a config (same as before) and an instance id
        * The `InstanceId` can be `testnet`, or `mainnet`
        * The active instance can be set via `setActiveInstance`
            * Background jobs and nostr subscriptions continue to run, even for non-active instances
        * The active instance can be gotten via `getActiveInstance`
        * An instance can be reset using `resetEbillInstance` and can then be initialized again
* Remove SurrealDB
* Improved chain selection for identity resync-chain and recovery in the cases of longer chains with invalid tails
* Implement clean shutdown, so after recovery, calling `resetEbillInstance` and `initEbillInstance` followed by `setActiveInstance` cleanly recover and set up the identity
* Add check for block-operations (identity, company, bill), before persistence/effects, if we're connected to at least one write-relay, if not, the operation fails
    * This decreases the likelihood for inconsistent states
* Add full transactional persistence handling for identity, company and bill blocks
* Remove `only_known_contacts` setting, since it's unused everywhere
* Fully Rework Nostr Propagation
    * Remove `nostr_send_queue` (with a DB migration)
    * Remove `fetch_resend_queue_entries` and `requeue_failed_resend_queue_entry` from the API
    * Introduced a durable, retrying propagation queue for outgoing Nostr events (chain events, chain invites, notifications)
        * Checks and runs every 10 seconds with increasing back-off to 15 minutes per message, if it's retried (can be reset with an API mentioned below)
        * Propagation is tracked per subject (e.g. bill/company/identity) and within that per action (e.g. Issue + Accept)
            * Block-dependence is considered - e.g. for promissory note, we wait for Issue to be propagated, then we propagate Accept
    * Add a new mechanism, where we prepare and validate all events to be sent before transaction persistence
        * During transaction persistence, the queue entries are also persisted and afterwards tried once
    * Added `propagation_status` to bill/company/identity API to get the last propagation status for the given identity/company/bill
        * Added `retry_pending_propagations_now` for users to trigger retry immediately after getting back online

# 0.5.16-hotfix-1

* When deanonymyzing an identity, also deanonymize the self-contact, if there was one
    * This fixes fetching signatories for a company created after deanonymizing

# 0.5.16

* Upgrade Dependencies
    * especially Nostr 0.45 which had a lot of breaking changes
    * upgrade bcr-common with more custom ecash types
* Fix flaky test
* Remove deprecated nip04 code
* Migrate from `chrono` to `time`
* Fix backwards-compat issue introduced by the Nostr 0.45 upgrade - `nostr::event::Signature` on `nostr::event::Event` is serialized differently. We use a custom serialization type now.
* Add functionality for viewing and requeuing resend queue entries
    * Add endpoint `fetch_resend_queue_entries` to view a list of pending, or failed resend queue messages
    * Add endpoint `requeue_failed_resend_queue_entry` to requeue a failed resend queue message
* Add dev-mode endpoint `dev_mode_override_identity_chain_from_nostr` that syncs a local identity, overriding it with the state on Nostr
* Add dev-mode endpoint `dev_mode_override_company_chain_from_nostr` that syncs a local company, overriding it with the state on Nostr
* Add a re-sync fallback mode, if we're trying to publish a block and missing the previous block as a chain event
    * For bills, companies and identity, if we detect this, we re-sync with `OnlyMissingMetadata` mode, which attempts to fetch and persist missing chain events from nostr and re-trys the block publish
    

# 0.5.15-hotfix1

* Add dev-mode endpoint `dev_mode_override_bill_chain_from_nostr` that syncs a local bill, overriding it with the state on Nostr
    * This is helpful if e.g. a bug prevented a local block from propagating, or chains diverged between clients - if all sides do this, they have the same state
* Add dev-mode endpoint `dev_mode_reset_bill_mint_quote_state` that resets a bill's local mint quote state

# 0.5.15

* Use latest bcr-common with new bitcr Token format including the btc network
* Adapt `bitcoin network` parsing - `bitcoin` is now a valid value for `mainnet`

# 0.5.14

* When creating a company, or being invited to a company, it's added to the contact book (if it hasn't been there before), but without files
* When creating an identity, or restoring, our own identity is added to the contact book (if it hasn't been there before), but without files
* Add identity block validation for block creation and incoming blocks
* Removed unused `app_url` from config
* Use latest bcr-common

# 0.5.13

* Removed an encryption layer on the nostr public events
    * This is implemented backwards-compatible in that new apps can still process old chains, but old apps won't be able to process new chains
        * Cases to Test:
            * Old client with identity/companies/bills
                * => continuiing works on new clients (add blocks to bills/companies/identitiy)
                * => restore works on new clients (before/after adding new blocks to existing things)
                * => fresh new clients work with data from old clients
    * The block metadata (e.g. block id, hash, signature etc.) will now be unencrypted in the chains on Nostr - just the block data will be encrypted with the corresponding key (e.g. bill key)
* Add bill-service function to get the bill chain
* Add block transport function to check a set of blocks against a published set of nostr public chain events for a given bill
* Optimistically publish to Nostr relays - once we successfully publish to a configured threshold (e.g. 1), the other relays are pushed to asynchronously, so it's not blocked by the slowest relay anymore

# 0.5.12

* Upgrade bcr-common
* Add strum Display/EnumString for block op codes
* Add functionality for getting bill history for a shared bill
* Fix Recourse block sending

# 0.5.11

* Update to latest bcr-common and cashu 0.16
* Improve Bill Cache clearing and improved sync-bills
    * Added a flag `from_nostr` to `sync_bill_chain`, which is `false` by default
        * if set to `false` - it just clears the bill cache
            * this should be used by default when "polling"
        * if set to `true` - it actually goes to nostr and attempts to fetch blocks from the network
            * this should be used when it's a deliberate action (e.g. pressing a refresh button)

# 0.5.10

* Fix company creation with identity upload and missing nostr node id during block propagation
* rename `disable_mandatory_email_confirmations` to `mandatory_email_confirmations` with default = `true` (breaking CONFIG change)
* Fix that when a company invite gets accepted, sometimes the invited party wouldn't see previous company bills
* Notifications Rework

# 0.5.9

* Fix wrong signer for contact file upload

# 0.5.8

* Fix an issue with the new orphaned-block validation

# 0.5.7

* Add Mint-specific `RequestToPay`
    * Add endpoint `request_to_pay_as_mint`, which takes a `payment_address`
    * Add logic for setting this custom payment address for mint-req to pays
    * Add placeholders for validating this payment address for the mint payment
    * Adapt past payment and check payment logic (`private_descriptor_to_spend` is now an `Option<T>`)
* Add filter for participants to bill `search` endpoint
    * Added a field `pub participants: Vec<NodeId>`, which defaults to empty and which, if set, filters for bills that contain all participants in the list
* Update to latest bcr-common
* Add bill service function `get_address_derivation_metadata_for_payment_request` to get address derivation metadata for mint req to pay
* Implement file mirroring and automatic file reference tracking
* Fixed a bug in identity change, where only changing identity proof document and nothing else didn't lead to a change

# 0.5.6

* Fix that request to pay can happen from maturity day 00:00:00 onwards
* Fix a bug where bill cache didn't update when ticking over to maturity date

# 0.5.5

* Request to pay can only be done after maturity date end-of-day
* Add payment data to payment blocks (RequestToPay, OfferToSell, RequestRecourse) (breaking DB & breaking bill chain change)
    * These blocks now have `payment_data: BillPaymentBlockData`
    * Remove payment data from `Sell` and `Recourse` endorsement blocks
* Add `Option<payment_data>` to `BillHistoryBlock` for payment request blocks (breaking DB change)
* Remove `mempool_link_for_address_to_pay` and `link_to_pay` from data models (breaking DB and API change)
* Add endpoints to get `mempool_link` and `link_to_pay` to general API
* Fix a bug where contingent balance was calculated wrongly, for a `payee` that was not endorsee anymore
* Use taproot Addresses
* Use and validate unique payment addresses per payment request (breaking Bills on a protocol level)
* Changed `get_combined_bitcoin_key_for_bill` to `get_combined_bitcoin_keys_for_bill`, returning all bitcoin keys for payments within this bill for the caller
* Update local dev defaults for relay
* Implement endpoints to withdraw funds from a payment address
    * `check_and_estimate_btc_sweep` to get an estimate of fees with economic and fast options
    * `sweep_btc_funds` to actually sweep the funds with the given fee

# 0.5.4

* If the bill holder is anon, the `signing_address` needs to not be set
* If the bill holder is anon and a company, the `signatory` shouldn't have a `name` set (breaking DB and bill block change)
* Adapt actions and status implementation for `BitcreditBillResult` (breaking DB change - bill cache clear is enough
    * Add `payment_actions` and `state` to `BitcreditBillResult` 
    * Rename `PastPaymentStatus` to `PaymentStatus` (breaking API change)
* Add bill id in minted user token
* Add option to un-set optional fields (breaking DB change, breaking identity and company block change)
    * Approach: If a field is not there, we ignore it, if it's set to undefined explicitly, we remove it
    * Example (Unset): `{ "zip": undefined, "name": "Minka" }` => Removes `zip`
    * Example (Ignore): `{ "name": "Minka" }` => Ignores `zip`
    * Example (Set): `{ "zip": "1020", "name": "Minka" }` => Sets `zip` to 1020

# 0.5.3

* Fix minting URL and use new bcr-common

# 0.5.2

* Add proper block validation for Company blocks
* Add basic, deterministic algorithm for chain consensus for testing/dev
* Add basic offline mode and improve nostr reliability

# 0.5.1-1 (Hotfix)

* Fix Mint Offer display for MintingEnabled state

# 0.5.1

* Use one Nostr client for multiple identities
* Handshake - share back without contacts
* Multi-Relay Support
* Fix mempool link for mainnet
* Fix string length validation to use character count for UTF-8 support
* Fix contact shares to work bi-directional simultaneously
* Fix currency validation to be case-insensitive
* Add Esplora URL fallback support with automatic retry on errors
* Serialize `Sum` amounts as strings to prevent precision loss in JavaScript (breaking change for UI)
* Remove `numbers_to_words` endpoint
* Upgrade to newest bcr_common with breaking changes for minting endpoints
  * Add `MintingEnabled` state to `MintRequestStatusWeb` and `QuoteStatusReply` (breaking DB and API change)
* Add deterministic chain reordering for bill, company, and identity blockchains (temporary/non-production-grade - TODO: replace with proper consensus before mainnet)

# 0.5.0-2 (Hotfix)

* Wait for Minting Status to be enabled before attempting to Mint
  * Don't fail on setting recovery data again

# 0.5.0-1 (Hotfix)

* Fix validation for deleting the last signatory of a company
* Fix plain text identity chain bug when accepting/rejecting an invite
* Fix company logo and file upload to use company key instead of personal key
* Fix switching to personal identity when deleting oneself from company

# 0.5.0

* Stabilise Identity Proof Implementation

# 0.4.13

* Document versioning scheme
* Rework WASM API to return `TSResult<T> =  { Success: T } | { Error: JsErrorData }` without triggering exceptions
* Rework `sum` and `currency` into a coherent `Sum` type that's ready for multi-currency and exchange rates (breaking DB change)
* Refactor the transport layer to distinguish between protocol and the rest and to use `borsh` for serialization on our side
* Add strong types for `SchnorrSignature`, `Sha256Hash`, `BlockId`, `File` types, `Mint` types and use `PublicKey` and `SecretKey` in protocol types (breaking DB change)
* Use bytes without encoding for bill data (breaking DB change)
* Fix plaintext-chain rendering - the nesting of `data` now works properly and one `JSON.parse` call is enough (breaking API change)
* Add `IdentityType` to `IdentityCreateBlockData` and `IdentityUpdateBlockData`
* Remove `BackupService` and `BackupStore` since it's unused
* Remove file-based `FileUpload` - we use surreal/nostr-based everywhere
* Refactoring & Restructuring, removing cross-crate exports (breaking for Library dependents)
* Properly separate `protocol` parts from `application` in `bcr-ebill-core` (breaking for Library dependents, breaking DB change)
* Remove email from anon identities and contacts
* Change document max file size to 10 MB and max files on bill to 20
* Add request deadlines to BillHistoryBlock
* Remove `identity_proof` API and adapt and move to new email confirmation API
* Add dev mode flag `disable_mandatory_email_confirmations`, to make it easier for testing
* Identity Confirmation via Email
  * Add persistence
  * Adapt `create_identity` and `deanonymize` to require a confirmed email for identified users
  * Add endpoints to `confirm`, `verify` an email address and to `get_email_confirmations`
  * Adapt `IdentityProof` Block to include the email confirmation signed by the mint
  * Split up `update_identity` and `update_email` for identity and create identity proof block on email update
  * Change flow for company creation to first call `create_company_keys` to get a key pair and node id, then confirm email of creator, then create company
    * Add `email` to signatory and use a data structure for signatories (breaking API and DB change)
  * Adapt signatory handling for companies
    * API for inviting signatories
    * API to accept/reject company invites
    * Restructured company persistence - `company` table is now a cache, calculated from the chain (similar to bills)
    * Added possibility to locally hide past invites
  * Add notification when being invited to a company
  * Add `signer_identity_proof` to bill block data and verify it
* Add Contact Handshake

# 0.4.12

* Added `actions` to `BitcreditBillResult`, with `bill_actions`, that are calculated based on which bill actions the caller is currently allowed to do (breaking DB and API change)
* Fix an edge case for request to recourse if the payer == holder - they should not have past endorsees and if the payer is a contingent holder, they should not show up in past endorsees
* Fix TS types for urls
* Fix `restore from seed` where the Nostr client wasn't connected properly
* Upgrade `bcr-common` to 0.5.0

# 0.4.11

* Fix a bug where it was possible to reject recourse, even though it was already rejected
* Fixed an issue where it could happen that identity and company contacts weren't propagated to Nostr, leading to block propagation inconsistencies
* Fail with an error, if we have to connect to Nostr, but the client is not connected

# 0.4.10

* Recoursee in a request to recourse does not have to be in the contact book anymore
* Add explicit deadlines for the following actions (breaking API and DB change)
  * Request to Accept (acceptance_deadline) - min. 48 hours after block timestamp (UTC end of day)
  * Request to Pay (payment_deadline) - min. 48 hours after block timestamp (UTC end of day)
  * Request to Recourse (recourse_deadline) - min. 48 hours after block timestamp (UTC end of day)
  * Offer to Sell (buying_deadline) - min. UTC end of day of the block timestamp
* Add basic input validation and sanitization
  * removed `language` from bills (breaking DB change)
  * added `Country` type that validates against a list of valid countries (breaking DB change)
* Change config url values to `url::Url`
* Print bech32 npub at startup
* Use strongly typed `url::Url` for nostr relays
* Use strong types for Date, Name, City, Address, Zip, Country, Identification, Email (breaking API change)
* Re-Fetch Identity and Company chain endpoints
* Add endpoint to fetch bill history `billApi.bill_history(bill_id)`
* Fixed a bug where an anon user could request to recourse, but not actually do the recourse

# 0.4.9

* Identity Proof now requests URLs via nostr-relay HTTP proxy
* Added identity and company blocks for identity proofs (breaking DB change)
* Add job to regularly check identity proofs
* Add `default_court_url` to config and add API to share a bill with a court
* Add API to share company and identity details with an external party
* Removed the concept of an `Authorized Signer`
* Fix it so that Anon holders of a bill can do recourse (breaking DB and API change)
  * `recourser` went from `BillIdentParticipant` to `BillParticipant`
* Added endpoints `identityApi.dev_mode_get_full_identity_chain()` and `companyApi.dev_mode_get_full_company_chain(company_id)` to show the full identity and company chains as JSON in dev mode
* Fixed request to recourse validation
  * The bill is not blocked, if a req to recourse expired, or was rejected
  * It's now possible to recourse against the same person again
  * The last person in the chain can now reject a recourse (was broken before)
  * `get_past_endorsees` is calculated differently now - holders can only recourse against parties before the first block where they became a holder in the bill, even if they have multiple endorsement blocks in the bill
* Cleanup deps, replace `bcr-wdc-*` deps with `bcr-common`, improve Github workflows
* Implement the concept of `logical contacts`, which combine nostr contacts and contacts from the contact book (breaking DB change)
  * Added a `contactApi.search` call, where callers can search and filter for contacts from contact book, logical, or both

# 0.4.8

* Fix reject block propagation
* Add `last_block_time` to `LightBitcreditBillResult`

# 0.4.7

* Added basic Dev Mode
  * Can be activated using the config flag `dev_mode: true`
  * If activated, it's possible to fetch a full JSON Bill Chain by ID with the bill data decrypted for debugging
    * Endpoint: `dev_mode_get_full_bill_chain(bill_id: string): Promise<string[]>` on `Bill` api
    * The resulting nested list of JSON strings can be consumed like this:

        ```javascript
        await billApi.dev_mode_get_full_bill_chain(bill_id).map((b) => {
          const block = JSON.parse(b);
          return { ...block, data: JSON.parse(block.data) };
        })
        ```

# 0.4.6

* Add basic logic for implementing (social) identity proofs
* Add persistence, basic service layer and WASM API for identity proofs
* Fix block propagation inconsistencies with company identities
* Changed default relay to `wss://bcr-relay-dev.minibill.tech`
* Change `endorsements` endpoint, making sure all endorsees (also anon) are displayed (breaking for API because of the return type)
* Add `last_block_time` to `status` of `BitcreditBillResult` (breaking DB and API), so bill responses can be ordered by their last change
* For the balance endpoint, don't add to `contingency`, if the current user is only in the guarantee chain as an anon endorsee (breaking DB change)

# 0.4.5

* Add handling for `RemoveSignatory` from company, which flags the company as not active
* Email Notifications
  * Add email notifications API
  * Add email notifications registration API
  * Add email notifications sending logic
* Fix issue where the notification sender defaulted to the personal identity instead of the signer identity
* Added `app_url` property to config - defaults to `https://bitcredit-dev.minibill.tech` (config break)
* Small fix to WASM build addressing the rustwasm organization archiving
* Added an API call `sync_bill_chain`, which re-synchronizes a bill via Nostr

# 0.4.4

* Add `num_confirmations_for_payment` config flag and a `payment_config` part of the api config, to configure the amount of confirmations needed until an on-chain payment is considered `paid`
* Rewrite payment logic to iterate transactions and calculate payment state based on the first transaction that covers the amount
  * We now are also able to differentiate between a payment not being sent, being in the mem pool, being paid and unconfirmed and paid and confirmed
  * Add payment state for sell, recourse and bill payments to DB (breaking DB change - reset IndexedDB)
  * Restructure `BillCurrentWaitingState` to remove duplication (breaking API change - check `index.d.ts`)
    * Add info for if a payment is in the mempool with it's transaction id, as well as how many confirmations it has, in the bill data (breaking DB change - reset IndexedDB)
* Removed the `gloo` dependency, since it's going to be archived
* Add chain propagation for company chains and identity chain
* Implement recovery for personal identity, company identities and bills

# 0.4.3

* Add endpoints to fetch files as base64 for identity, contacts, companies and bills
* Add option to remove files for identity, contacts and companies - if the file upload id in the payload is missing, it's ignored, if it's explicitly set to undefined, the file is removed
* Fix blank email validation for contacts and identities
* Add different file size limits for pictures (avatar/logo - 20k) and documents (invoices, registration, passport - 1mb) as well as an upper limit for bill files (100)
  * This limit is checked at creation/update time, not at the time of uploading a temporary file
* Add the address of the signer for the calls to `endorsements` and `past_endorsees`
* Add api call `active_notifications_for_node_ids` on `notification` API, which returns for a set of node ids, whether they have active notifications
  * If the set of node ids is empty, only the node ids that have active notifications are returned

# 0.4.2

* Add logic to get endorsees from plaintext chain
* Use new payload for requesting to mint (Breaking - has to be coordinated with Wildcat deployment of [this PR](https://github.com/BitcreditProtocol/Wildcat/pull/260))

# 0.4.1

* Add file and pub key to bill to share with external party and add accessors to extract data
* Upgrade wildcat and wallet-core dependencies

# 0.4.0

* Switch to new chain transport leveraging public Nostr threads
* Add `plaintext_hash` to Identity, Company and Bill Blocks, which is a hash over the plaintext data
  * (breaks all chains in the DB)
* Add functionality for sharing a bill with an external party, encrypted, hashed, and signed, with the plaintext block data
* Change visibility of `bill_service::error` and `bill_service::service` to private, moving the used types to `bill_service`
* Add cargo deny

# 0.3.17

* Changed minted proofs token format from cashu Token v3 to BitcrB (v4)
* Use NodeId, PublicKey, SecretKey and BillId types internally instead of strings (fully breaking)
  * This breaks all existing databases, since the node ids and bill ids now have the format `prefix|network|pubkey`- example: `bitcrt03f9f94d1fdc2090d46f3524807e3f58618c36988e69577d70d5d4d1e9e9645a4f`
  * The `prefix` is `bitcr`
  * The `network` character is as follows:
    * m => Mainnet
    * t => Testnet
    * T => Testnet4
    * r => Regtest
  * The `pubkey` is a stringified secp256k1 public key
  * Existing apps need to a.) delete their IndexedDB and b.) their localhost (because the mint ID might be in there)
* Removed `NodeId` trait and replaced it with a concrete method on the corresponding types (breaking API change)
* Rename `BillId` TS type to `BillIdResponse` (breaking TS type)

# 0.3.16

* Set the BTC network in the identity and check, if the persisted network is the same as the one configured in the application, failing if it doesn't.
* Nostr npub as primary key in Nostr contacts (breaking DB change)
* Add default mint to nostr contacts as default, so it doesn't have to be added to contacts anymore

# 0.3.15-hotfix1

* Fix Bill Caching issue between multiple identities

# 0.3.15

* Upload and download files to and from Nostr using Blossom
  * Add `nostr_hash` to `File` (breaking DB change)
* Fix MintRequestResponse return type
* Bill Caching for multiple identities (breaking DB change)

# 0.3.14

* Minting
  * Added notifications and offers
  * Added timestamps for status
  * Call mint endpoint for cancelling
  * Use mint nostr relays from network and fall back to identity ones
  * Add endpoints to accept, or reject an offer from a mint
  * Add logic to check keyset info, mint and create proofs
  * Add logic to recover proofs if something goes wrong
  * Add logic to check if proofs were spent

# 0.3.13

* Minting
  * Add default mint configuration options
    * `default_mint_url`
    * `default_mint_node_id`
  * Implement `request_to_mint`
  * Add minting status flag to bill
  * Add endpoint to fetch minting status for a bill
  * Add logic for checking mint request status on the mint
  * Add cronjob to check mint requests
  * Add endpoint to cancel mint requests
* Change bitcoin addresses and descriptor to p2wpkh
* Suppress logging from crates we don't control

# 0.3.12

* impl Default for BillParticipant and BillAnonParticipant
* Expose Receiver type for the PushApi trait
* Fix SurrealDB Memory leak for WASM

# 0.3.11

* Add LICENSE to crates
* Remove the `bcr-ebill-web` crate
* Use a list of Nostr relays everywhere, instead of a single one, including in the config
* Add Blank Endorse Bill data model implementation
  * Rename `IdentityPublicData` to `BillIdentParticipant`
    * same for `LightIdentityPublicData`
  * Introduce the concept of `BillParticipant`, with the variants `Ident` and `Anon`
    * `Anon` includes a `BillAnonParticipant`
    * `Ident` includes a `BillIdentParticipant`
  * Use `BillParticipant` in parts of the bill where a participant can be anonymous
* Add the possibility to add anonymous contacts
  * They only have Node Id, Name and E-Mail as fields
  * E-Mail is optional
  * This changes the data model for contacts, `email` and `postal_address` are now optional
    * Additional validation rules ensure the fields can only be set for non-anon contacts
  * Adds an endpoint `Api.contact().deanonymize()` to de-anonymize a contact by adding all necessary fields for a personal, or company contact
    * It takes the same payload as creating a contact and fails for non-anon contacts
* Add the possibility to add an anonymous identity
  * They only have Node Id, (nick)name and E-Mail as fields
  * E-Mail is optional
  * Adds an endpoint `Api.identity().deanonymize()` to de-anonymize an identity by adding all necessary fields for a personal identity
    * It takes the same payload as creating an identity and fails for a non-anon identity
  * Anon identity can't issue bills, or create a company
* Add the possibility to issue and endorse blank
  * New `Api.bill()` methods for blank endorsements
    * `issue_blank`
    * `offer_to_sell_blank`
    * `endorse_bill_blank`
    * `mint_bill_blank`
  * Can issue (non-self-drafted) blank bills (payee is anon)
  * Can endorse/mint/offer to sell to anon endorsee/mint/buyer
  * If caller of a bill action is anonymous in the bill, any action they take stay anonymous (e.g. endorse)
* Add endpoint to check payment for singular bill
  * `Api.bill().check_payment_for_bill(id)`
* Fix TS type for identity detail
* Return identity on `create` and `deanonymize` identity for consistency

# 0.3.10

* Change default testnet block explorer to `https://esplora.minibill.tech`
* Add LICENSE to npm package
* Reduce size of the WASM binary
* Fix a small issue, where bills were recalculated instead of taken from cache, once their payment/sell/recourse/accept requests expired
* Change behaviour of request to pay
  * it's now possible to req to pay before the maturity date
  * The actual payment expiry still only happens 2 workdays after the end of the maturity date,
    or end of the req to pay end of day if that was after the maturity date
  * the `request_to_pay_timed_out` flag is set after payment expired, not after the req to pay expired
  * The waiting state for payment is only active during the req to pay (while it's blocked)
    * Afterwards, the bill is not blocked anymore, can still be rejected to pay and paid
    * But recourse is only possible after the payment expired (after maturity date)
  * An expired req to pay, which expired before the maturity date does not show up in `past_payments`

# 0.3.9

* Add possibility to use a local regtest esplora setup for payment

# 0.3.8

* Add `esplora_base_url` as config parameter to be able to use a custom esplora based block explorer
* Add `node_ids` filter to `list` notifications endpoint
* Fixed an issue where events weren't propagated if no one was subscribed to the push notifications
* Run payment checks on startup

# 0.3.7

* Fix request recourse to accept validation - does not require a request to accept anymore

# 0.3.6

* Add validation for maturity date
* Add docs for testing
* Fix reject to accept not showing correctly without req to accept
* Add endpoint `clear_bill_cache` to clear the bill cache

# 0.3.5

* Properly propagate and log errors when getting a file (e.g. an avatar)
* Several fixes to recourse bill action validation
* Add in-depth tests for bill validation
* Fix not checking contact for company files

# 0.3.4

* Add in-depth tests for bill validation
* Add recourse reason to `Recourse` block data
  * (breaks existing persisted bills, if they had a recourse block)
* Added `has_requested_funds` flag to `BillStatusWeb`, indicating the caller has requested funds (req to pay, req to recourse, offer to sell) at some point
* Added `past_payments` endpoint to `Api.bill()`, which returns data about past payments and payment requests where the caller was the beneficiary

# 0.3.3

* Use Nip-04 as a default for Nostr communication
* Add incoming bill validation
* Add block data validation
* Add bill action validation for incoming blocks
* Add signer verification for incoming blocks
* Add recourse reason to `RequestRecourse` block data
  * (breaks existing persisted bills, if they had a request recourse block)
* Move bill validation logic to `bcr-ebill-core`

# 0.3.2

* Fixed `request_to_accept` calling the correct action
* Multi-identity Nostr consumer and currently-active-identity-sending
* Added more thorough logging, especially debug logging
* Expose Error types to TS
* Use string for `log_level` in config

# 0.3.1

* Persist active Identity to DB for WASM
* Change indexed-db name to "data"
* Use a different indexed-db collection for files, named "files"
* Create a new indexeddb database connection for each query to avoid transaction overlapping
* Removed timezone db api
* Persist base64 string instead of bytes for images, for more efficiency
* Added Retry-sending for Nostr block events
* Added block propagation via Nostr
* Added a caching layer for bills, heavily improving performance
* Added `error` logs for all errors returned from the API for the WASM version
* Added `log_level` to Config, which defaults to `info`
* Changed the API for uploading files to bill to use `file` instead of `files`.
So files can only be uploaded individually, but for `issue()`, `file_upload_ids`
can be passed - a list of file upload ids, to upload multiple files for one bill.
* Restructured `BitcreditBillWeb` to a more structured approach, separating `status`,
`data` and `participants` and adding the concept of `current_waiting_state`, to
have all data available, if the bill is in a waiting state.
  * Added the concept of `redeemed_funds_available` on `status`, to indicate if
    the caller has funds available (e.g. from a sale, or a paid bill)

# 0.3.0

* First version exposing a WASM API
