# Legacy V1 blockchain compatibility fixtures

See `origin.txt` for the immutable Core source revision
used for capture.

These are testnet blocks generated using the production
constructors before adding version framing.

They are structurally valid chains covering all existing
opcodes, not legal complete business-action histories.

## Format

The `.borsh` chain files contain the original signed and
encrypted blocks and the exact original decrypted bytes
in the existing plaintext wrapper format.

The `.json` files contain the original signed and encrypted
blocks for JSON-reader compatibility.

`bill_share.borsh` contains an original encrypted and signed
external bill share.

## Test keys

Each secret consists of one byte repeated 32 times:

- 01: Identity Alice
- 02: Identity Bob
- 03: Bill keys
- 04: Company keys
- 05: Identity proof witness
- 06: External share recipient

Encryption and signatures may use random inputs
Reproducing the generator need not yield identical bytes

## Maintenance

Do not regenerate these fixtures to fix a reader test after
protocol evolution.

Add fixtures for new protocol versions separately.

Reader tests must continue checking original signed bytes
and historical semantics, even when the current decoded
business model changes.

`generator.rs.txt` documents the original capture source.

## Coverage

- All 14 legacy bill opcodes
- All 8 legacy company opcodes
- All 10 legacy identity opcodes
- Nested participants, signatories, proofs, file references,
  relay URLs and optional fields
- Embedded child-chain keys and encrypted recipient keys
- Legacy SAT reference exchange rate of 1.25, which must not
  alter the historical settlement amount
- External bill sharing

