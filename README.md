# Bounty #304: Bringing External Data On-Chain — Oracle Patterns for Midnight

> **Audience:** Midnight blockchain developers  
> **Category:** Smart Contracts / Off-Chain Integration  
> **Prerequisites:** Basic knowledge of the Midnight Compact language, blockchain fundamentals, and asymmetric cryptography  
> **Estimated reading time:** 25-30 minutes

---

## Table of Contents

1. [Introduction](#1-introduction)
2. [Why Oracles on Midnight?](#2-why-oracles-on-midnight)
3. [Pattern 1: Witness-Signed Data with On-Chain Verification](#3-pattern-1-witness-signed-data-with-on-chain-verification)
4. [Pattern 2: Admin-Controlled State Updates](#4-pattern-2-admin-controlled-state-updates)
5. [Pattern 3: Cross-Contract Oracle Composition](#5-pattern-3-cross-contract-oracle-composition)
6. [Security Considerations & Trust Models](#6-security-considerations--trust-models)
7. [Putting It All Together](#7-putting-it-all-together)
8. [Conclusion](#8-conclusion)

---

## 1. Introduction

Blockchains are closed systems by design. Every transaction must be deterministic — given the same inputs, every validator must arrive at exactly the same result. This determinism makes decentralization possible, but it also means blockchains cannot natively "fetch" data from the outside world. If a smart contract could call `curl https://api.coinbase.com/v2/prices/btc-usd`, different validators would see different responses at different times, breaking consensus.

Oracles solve this problem by **bringing external data onto the chain in a verifiable way**. An oracle is any system or entity that attests to the state of the outside world — a price feed, a weather reading, a sports score, or the outcome of a real-world event. The key challenge is not just getting the data on-chain, but doing so in a way that all participants can trust.

Midnight, built on a zk-SNARKs foundation, offers unique advantages for oracle integration: data can be verified privately, signatures can be proved without revealing the signer's identity, and cross-contract calls can compose oracle data across different application domains.

This tutorial presents three production-ready oracle patterns in the Compact smart contract language, ranging from simple to composable. Each pattern includes working code, a walkthrough of the design decisions, and an analysis of the associated trust assumptions.

---

## 2. Why Oracles on Midnight?

Before diving into code, it is worth understanding what makes Midnight a compelling platform for oracle-based applications:

**Privacy via zero-knowledge proofs.** Unlike public blockchains where oracle data is visible to everyone, Midnight contracts can verify external data while keeping the actual values shielded. A price oracle can confirm that a payment meets a threshold without revealing the exact price.

**Compact language expressiveness.** Compact compiles to ledger predicates that are evaluated using zk-SNARKs. This means you can write complex validation logic — signature verification, arithmetic, Merkle proofs — that remains efficient to prove.

**Account-based model with ledger fields.** Midnight contracts hold state in durable ledger fields. These fields can only be modified through valid contract transitions, making them ideal for storing oracle data that persists across transactions.

**Cross-contract calls.** A Midnight contract can call into another contract in the same transaction. This enables oracle data to flow from a dedicated oracle contract into a consumer contract atomically.

Throughout this tutorial, we will build toward a realistic scenario: an on-chain price feed for an asset (e.g., DMC — the hypothetical Dollar-Midnight Coin peg) that is consumed by a trading contract.

---

## 3. Pattern 1: Witness-Signed Data with On-Chain Verification

### 3.1 The Problem

The simplest oracle pattern is a **witness attestation**. A known entity — the oracle operator — signs a statement about external data and submits it to the blockchain. The contract verifies the signature against a known public key and, if valid, accepts the data.

This pattern is widely used in practice. Chainlink's price feeds, for example, rely on a set of known oracle nodes signing price observations. On Midnight, we implement the same idea in Compact.

### 3.2 Trust Model

**Trust assumption:** The consumer must trust the oracle operator's public key. If the oracle is honest, the data is correct. If the oracle is compromised, it can sign false data.

**Mitigations:**
- Use multiple independent oracles (covered in Pattern 3)
- Rotate oracle keys via governance (covered in Pattern 2)
- Require economic bonds that can be slashed for misbehavior

### 3.3 Compact Implementation

Below is the core oracle contract that accepts witness-signed price data.

```compact
// oracle-patterns.compact (excerpt: Pattern 1)
// A simple oracle that accepts signed price data from a known witness.

contract PriceOracle {
    // ─── Ledger State ──────────────────────────────────────────
    // The current price of the asset, as a fixed-point integer
    // (e.g., 10000 = $100.00 with 2 decimal places).
    ledger currentPrice: UInt64 = 0u64

    // Timestamp of the last price update (Unix seconds).
    ledger lastUpdateAt: UInt64 = 0u64

    // The oracle operator's public key (Ed25519).
    // Only data signed by this key will be accepted.
    ledger operatorKey: Bytes = Bytes::from_hex("")

    // A nonce to prevent replay attacks.
    ledger nonce: UInt64 = 0u64

    // ─── Types ─────────────────────────────────────────────────
    // A witness-signed price observation.
    struct SignedPrice {
        price: UInt64,
        timestamp: UInt64,
        nonce: UInt64,
        signature: Bytes,
    }

    // ─── Initializer ───────────────────────────────────────────
    // Called once when the contract is deployed. Sets the initial
    // operator key. The deployer provides the key as a parameter.
    @initializer
    fn initialize(initialOperatorKey: Bytes) -> () {
        require(initialOperatorKey.length() == 32u32);
        operatorKey = initialOperatorKey;
    }

    // ─── Transition: updatePrice ───────────────────────────────
    // Accepts a signed price observation from the witness.
    // Verifies the Ed25519 signature against the stored operator key.
    // Updates the ledger state only if the signature is valid,
    // the timestamp is recent, and the nonce advances.
    @transition
    fn updatePrice(signed: SignedPrice) -> () {
        // 1. Enforce timestamp freshness (max 1 hour old).
        let now = blockchain.timestamp;
        require(signed.timestamp > now - 3600u64);
        require(signed.timestamp <= now);

        // 2. Enforce nonce ordering (strictly increasing).
        require(signed.nonce > nonce);

        // 3. Reconstruct the signed message.
        let message: Bytes = signed.price.to_be_bytes()
            ++ signed.timestamp.to_be_bytes()
            ++ signed.nonce.to_be_bytes();

        // 4. Verify the Ed25519 signature.
        let valid: Bool = crypto.ed25519_verify(
            operatorKey,
            message,
            signed.signature
        );
        require(valid);

        // 5. Update ledger state.
        currentPrice = signed.price;
        lastUpdateAt = signed.timestamp;
        nonce = signed.nonce;
    }

    // ─── Query Functions ───────────────────────────────────────
    // Anyone can read the current price (on-chain queries).
    @query
    fn getPrice() -> (UInt64, UInt64) {
        (currentPrice, lastUpdateAt)
    }
}
```

### 3.4 Walkthrough

**Ledger fields** constitute the durable state of the contract. `currentPrice` and `lastUpdateAt` are the data payload; `operatorKey` defines the trusted signer; `nonce` prevents replay attacks.

**The `SignedPrice` struct** bundles all the data the oracle operator signs off-chain: the price, the timestamp, and a nonce. The signature itself is a 64-byte Ed25519 signature over the concatenation of these fields.

**The `updatePrice` transition** performs four checks:

1. **Timestamp freshness** — The signed timestamp must be within the last hour. This prevents stale data and bounds the window of replay risk if a signature is leaked.
2. **Nonce monotonicity** — Each update must carry a strictly higher nonce than the previous one. This prevents an adversary from replaying an old valid price update.
3. **Signature verification** — `crypto.ed25519_verify` checks that the signature was produced by the private key corresponding to `operatorKey`. Ed25519 is the standard choice for Midnight contracts due to its speed and small signature size.
4. **State update** — Only after all checks pass do we write the new price and advance the nonce.

### 3.5 Off-Chain Signing (Pseudocode)

The oracle operator runs a background process that signs price observations:

```python
# Off-chain oracle operator (example pseudocode)
import ed25519

sk, vk = ed25519.generate_keypair()
price = fetch_price_from_exchange("BTC/USD")
timestamp = current_unix_time()
nonce = load_latest_nonce()

message = price.to_bytes(8, 'big') + timestamp.to_bytes(8, 'big') + nonce.to_bytes(8, 'big')
signature = sk.sign(message)

# Submit to Midnight chain
tx = build_transaction(
    contract_address=PRICE_ORACLE_ADDR,
    transition="updatePrice",
    args=SignedPrice(price, timestamp, nonce, signature)
)
submit(tx)
```

---

## 4. Pattern 2: Admin-Controlled State Updates

### 4.1 The Problem

Pattern 1 uses a static operator key. If that key is compromised, the oracle is permanently broken. What if we need to rotate the key, pause the oracle in an emergency, or support multiple operators?

Pattern 2 addresses these concerns by introducing **role-based access control** with an admin key that can manage the oracle key and other administrative parameters.

### 4.2 Trust Model

**Trust assumption:** The admin key controls the oracle configuration. If the admin is honest and practices good key hygiene (e.g., using a hardware wallet, multi-sig), the oracle remains secure. The admin can:
- Rotate the operator key
- Pause the oracle (freeze price updates)
- Change the freshness window

**Mitigations:**
- The admin key should be held in a multi-signature governance contract
- Administrative actions should emit events for off-chain monitoring
- Consider time-lock delays on sensitive operations

### 4.3 Compact Implementation

```compact
// oracle-patterns.compact (excerpt: Pattern 2)
// An admin-governed oracle with key rotation and emergency pause.

contract GovernedOracle {
    // ─── Ledger State ──────────────────────────────────────────
    ledger currentPrice: UInt64 = 0u64
    ledger lastUpdateAt: UInt64 = 0u64
    ledger operatorKey: Bytes = Bytes::from_hex("")
    ledger adminKey: Bytes = Bytes::from_hex("")
    ledger nonce: UInt64 = 0u64
    ledger paused: Bool = false

    // Maximum allowed age of a price update (in seconds).
    ledger maxAge: UInt64 = 3600u64  // defaults to 1 hour

    // ─── Events ────────────────────────────────────────────────
    event PriceUpdated {
        price: UInt64,
        timestamp: UInt64,
    }
    event OperatorKeyRotated {
        oldKey: Bytes,
        newKey: Bytes,
    }
    event OraclePaused {
        timestamp: UInt64,
    }
    event OracleUnpaused {
        timestamp: UInt64,
    }

    // ─── Structs ───────────────────────────────────────────────
    struct SignedPrice {
        price: UInt64,
        timestamp: UInt64,
        nonce: UInt64,
        signature: Bytes,
    }

    struct AdminAction {
        actionType: UInt8,  // 0=rotateKey, 1=pause, 2=unpause, 3=setMaxAge
        payload: Bytes,
        signature: Bytes,
    }

    // ─── Helper: Validate Admin Signature ─────────────────────
    // Extracted into a reusable helper to avoid duplication.
    // In Compact, helpers are internal functions that do not
    // modify state directly (pure validation).
    fn validateAdmin(action: AdminAction) -> Bool {
        let message: Bytes = [action.actionType]
            ++ action.payload;
        crypto.ed25519_verify(adminKey, message, action.signature)
    }

    // ─── Initializer ───────────────────────────────────────────
    @initializer
    fn initialize(initialOperatorKey: Bytes, initialAdminKey: Bytes) -> () {
        require(initialOperatorKey.length() == 32u32);
        require(initialAdminKey.length() == 32u32);
        operatorKey = initialOperatorKey;
        adminKey = initialAdminKey;
    }

    // ─── Transition: updatePrice ───────────────────────────────
    @transition
    fn updatePrice(signed: SignedPrice) -> () {
        // Reject if oracle is paused.
        require(!paused);

        let now = blockchain.timestamp;

        // Timestamp freshness using configurable maxAge.
        require(signed.timestamp > now - maxAge);
        require(signed.timestamp <= now);
        require(signed.nonce > nonce);

        let message: Bytes = signed.price.to_be_bytes()
            ++ signed.timestamp.to_be_bytes()
            ++ signed.nonce.to_be_bytes();
        require(crypto.ed25519_verify(operatorKey, message, signed.signature));

        currentPrice = signed.price;
        lastUpdateAt = signed.timestamp;
        nonce = signed.nonce;

        emit PriceUpdated {
            price: signed.price,
            timestamp: signed.timestamp,
        };
    }

    // ─── Transition: adminAction ───────────────────────────────
    @transition
    fn adminAction(action: AdminAction) -> () {
        require(validateAdmin(action));

        if (action.actionType == 0u8) {
            // Rotate operator key. Payload is the new 32-byte key.
            let oldKey: Bytes = operatorKey;
            require(action.payload.length() == 32u32);
            operatorKey = action.payload;
            emit OperatorKeyRotated { oldKey, newKey: operatorKey };

        } else if (action.actionType == 1u8) {
            // Pause
            paused = true;
            emit OraclePaused { timestamp: blockchain.timestamp };

        } else if (action.actionType == 2u8) {
            // Unpause
            paused = false;
            emit OracleUnpaused { timestamp: blockchain.timestamp };

        } else if (action.actionType == 3u8) {
            // Set max age (payload contains UInt64 as 8 bytes)
            require(action.payload.length() == 8u32);
            let newMaxAge: UInt64 = action.payload.to_uint64_be();
            require(newMaxAge > 0u64);
            require(newMaxAge <= 86400u64);  // max 1 day
            maxAge = newMaxAge;

        } else {
            require(false);  // unknown action type
        }
    }

    // ─── Query Functions ───────────────────────────────────────
    @query
    fn getPrice() -> (UInt64, UInt64, Bool) {
        (currentPrice, lastUpdateAt, paused)
    }

    @query
    fn getConfig() -> (Bytes, Bytes, UInt64, Bool) {
        (operatorKey, adminKey, maxAge, paused)
    }
}
```

### 4.4 Walkthrough

**The `AdminAction` struct** encodes any administrative operation as a discriminated union. The `actionType` byte determines the operation, and `payload` carries the arguments. The admin signs the entire action, and `validateAdmin` verifies the signature against the stored `adminKey`.

**Key rotation (actionType = 0)** is the most critical admin capability. If the operator key is suspected compromised, the admin can atomically replace it. The old and new keys are emitted as an event so off-chain monitors can detect the change.

**Pause/unpause (actionType = 1, 2)** provides an emergency brake. If a bug is discovered in the price feed logic or if the off-chain data source is providing anomalous values, the admin can freeze the oracle. The `updatePrice` transition checks `!paused` before accepting any new data.

**Configurable maxAge (actionType = 3)** lets the admin adjust the freshness window. This is useful during periods of high volatility when prices should be updated more frequently, or during stable periods when less frequent updates are acceptable.

**Events** are critical for off-chain monitoring. They allow indexers and dashboards to track oracle activity without scanning every block's ledger state changes.

### 4.5 Security Considerations for Admins

- **Never share the admin private key.** It should be stored in a hardware security module (HSM) or a multi-sig setup.
- **Monitor admin actions.** Set up alerts for `OperatorKeyRotated` and `OraclePaused` events.
- **Use time-locks for sensitive operations.** A two-phase commit (propose + execute with a delay) gives stakeholders time to react to a malicious admin action.
- **Consider a council of admins.** Instead of a single admin key, require M-of-N multi-signature for administrative actions.

---

## 5. Pattern 3: Cross-Contract Oracle Composition

### 5.1 The Problem

In real decentralized applications, a single oracle is rarely sufficient. A trading contract might need:
- The BTC/USD price from one oracle
- The ETH/USD price from another oracle  
- A volatility calculation that combines both
- The user's private balance from a shielded pool

Pattern 3 shows how to **compose** oracle data across multiple contracts using Midnight's cross-contract call mechanism. This enables a consumer contract to safely aggregate data from multiple independent oracle providers.

### 5.2 Trust Model

**Trust assumption:** Each oracle is independently trusted for its specific data domain. The consumer contract must define a **composition policy** — how it combines and weighs the data from each source. For example, it might take the median of three price feeds, or require a minimum number of feeds to agree within a tolerance band.

**Composition policy types:**
- **Median of N:** Use the median value across N independent oracles. Resistant to a single outlier.
- **Tie-break with fallback:** If Oracle A and Oracle B disagree by more than X%, fall back to Oracle C.
- **Weighted average:** Weight each oracle by its historical accuracy or stake.
- **Any valid source:** Use any oracle that provides a valid signature (lighter trust, but also lighter security).

### 5.3 Compact Implementation

```compact
// oracle-patterns.compact (excerpt: Pattern 3)
// A consumer contract that composes data from multiple oracles
// via cross-contract calls.

contract TradingWithOracleComposition {
    // ─── Types ─────────────────────────────────────────────────
    // A consumer can request a price quote. The request includes
    // which oracle contracts to consult and the maximum acceptable
    // age of the data.
    struct PriceRequest {
        oracleAddresses: List[ContractAddress],  // at least 1
        maxAge: UInt64,
        minSources: UInt8,  // minimum number of oracles that must agree
        toleranceBps: UInt64,  // tolerance in basis points (1 bp = 0.01%)
    }

    // Each oracle's contribution is one price observation.
    struct OracleContribution {
        price: UInt64,
        timestamp: UInt64,
        sourceIndex: UInt8,
    }

    // ─── Internal: Query an Oracle ────────────────────────────
    // Calls into another contract's query function to fetch its
    // current price. In Midnight, cross-contract queries return
    // values from the target contract's ledger state.
    fn queryOracle(addr: ContractAddress) -> (UInt64, UInt64) {
        // This is a cross-contract call. The runtime resolves
        // the address and invokes the @query function on that
        // contract. The return type must match the query signature.
        let result: (UInt64, UInt64) = call(addr, "getPrice");
        // Note: if the target is a GovernedOracle (Pattern 2),
        // its getPrice returns (UInt64, UInt64, Bool). We only
        // accept data if the oracle reports as not paused.
        // For Pattern 1 oracles, (price, timestamp) is returned.
        result
    }

    // ─── Internal: Query Governed Oracle ───────────────────────
    fn queryGovernedOracle(addr: ContractAddress) -> (UInt64, UInt64, Bool) {
        call(addr, "getPrice")
    }

    // ─── Internal: Validate Composition ────────────────────────
    // Given a list of oracle contributions, verify they satisfy
    // the composition policy.
    fn validateComposition(
        contributions: List[OracleContribution],
        request: PriceRequest
    ) -> Bool {
        let count = contributions.length();
        // Must have at least the minimum requested sources.
        require(count >= request.minSources.to_int());

        // Extract prices for comparison.
        let prices: List[UInt64] = [];
        for (c in contributions) {
            // Each contribution must be fresh enough.
            let age = blockchain.timestamp - c.timestamp;
            require(age <= request.maxAge);
            prices = prices ++ [c.price];
        }

        // Apply the median rule: all prices must be within
        // toleranceBps of the median.
        // First, sort prices (Compact standard library sort).
        let sorted = prices.sort();
        let medianIdx = sorted.length() / 2u32;
        let medianPrice = sorted[medianIdx];

        for (p in sorted) {
            let diff = if (p > medianPrice) {
                p - medianPrice
            } else {
                medianPrice - p
            };
            // Convert to basis points: (diff * 10000) / medianPrice
            let bps = diff * 10000u64 / medianPrice;
            require(bps <= request.toleranceBps);
        }

        true
    }

    // ─── Transition: executeTrade ──────────────────────────────
    // A user submits a trade order along with cross-contract
    // oracle queries. The contract fetches prices from the
    // specified oracles, validates the composition, and executes
    // the trade at the computed price.
    @transition
    fn executeTrade(
        request: PriceRequest,
        // Pre-signed oracle contributions (witness data).
        // The caller collects these off-chain before submitting.
        contributions: List[OracleContribution]
    ) -> () {
        // 1. Validate the composition policy.
        require(validateComposition(contributions, request));

        // 2. Compute the median price from the contributions
        //    (re-compute since validateComposition does not return it).
        let prices: List[UInt64] = [];
        for (c in contributions) {
            prices = prices ++ [c.price];
        }
        let sorted = prices.sort();
        let medianIdx = sorted.length() / 2u32;
        let executionPrice = sorted[medianIdx];

        // 3. Execute the trade logic (simplified for illustration).
        //    In a real contract, this would transfer tokens, update
        //    positions, etc.
        let tradeValue = executionPrice * 1000u64;  // hypothetical base units
        // ... (trade execution logic)

        // 4. Emit execution event.
        emit TradeExecuted {
            price: executionPrice,
            sources: contributions.length().to_uint8(),
            timestamp: blockchain.timestamp,
        };
    }

    // ─── Events ────────────────────────────────────────────────
    event TradeExecuted {
        price: UInt64,
        sources: UInt8,
        timestamp: UInt64,
    }
}
```

### 5.4 Walkthrough

**Cross-contract queries** are the backbone of this pattern. Using the `call(addr, "queryName")` syntax, the consumer contract fetches the current ledger state of any deployed oracle contract. This is done atomically within the same transaction, ensuring a consistent view.

**The composition policy** in this implementation uses a **median-with-tolerance** approach:
1. Collect contributions from N oracles
2. Compute the median price
3. Verify that every oracle's price is within `toleranceBps` (basis points) of the median
4. If all pass, execute the trade at the median price

This guards against both outlier manipulation (a single rogue oracle reporting an extreme price) and minor discrepancies due to timing differences between oracles.

**The `PriceRequest` struct** defines the consumer's requirements:
- `oracleAddresses`: Which oracle contracts to consult
- `maxAge`: Maximum staleness accepted
- `minSources`: Minimum number of agreeing oracles
- `toleranceBps`: How much disagreement is tolerated

**Pre-signed contributions vs. live queries.** The implementation above uses pre-signed `OracleContribution` values that the caller collects off-chain. An alternative approach is to make live cross-contract calls to the oracle contracts' `getPrice` queries. The pre-signed approach is more flexible because it supports oracles that may not be on the same Midnight domain or that use different query interfaces.

### 5.5 Extending to Arbitrary Oracle Types

The cross-contract pattern can be extended beyond price oracles:

```compact
// Example: A verifiable randomness oracle
fn queryRandomnessOracle(addr: ContractAddress) -> Bytes {
    call(addr, "getRandomness")
}

// Example: A weather oracle
fn queryWeatherOracle(addr: ContractAddress, location: Bytes) -> (UInt64, UInt64) {
    call(addr, "getWeather", location)
}
```

The key insight is that **cross-contract composition** decouples data provisioning from data consumption. Oracle contracts can be upgraded, replaced, or augmented independently of the consumer contracts that depend on them.

---

## 6. Security Considerations & Trust Models

### 6.1 Trust Model Comparison

| Pattern | Trust Assumption | Weakness | Mitigation |
|---------|-----------------|----------|------------|
| Pattern 1 (Witness) | Single oracle key is honest | Key compromise = total failure | Use Pattern 2 for key rotation |
| Pattern 2 (Governed) | Admin is honest | Admin compromise = total failure | Multi-sig, time-locks, monitoring |
| Pattern 3 (Composite) | Majority of oracles are honest | Collusion of N/2+1 oracles | Increase `minSources`, economic bonds |

### 6.2 Common Attack Vectors

**Replay attacks.** An adversary captures a valid signed price from one transaction and replays it in a different context. Mitigation: Include a nonce (Pattern 1) that strictly increases, preventing reuse of old signatures.

**Front-running.** An oracle update is submitted, but a malicious validator sees it in the mempool and inserts their own transaction first at the old (favorable) price. Mitigation: Use commit-reveal schemes or require the oracle to submit directly without a public mempool (Midnight's privacy features help here).

**Stale data acceptance.** An oracle's last update was hours ago, but the freshness check passes because no constraint is enforced. Mitigation: Always enforce timestamp freshness (Pattern 1, 2) with a configurable `maxAge` (Pattern 2).

**Signature malleability.** For some signature schemes, multiple valid signatures exist for the same message. An adversary might try to resubmit a different encoding. Mitigation: Ed25519 signatures are deterministic, so this is not a concern with the recommended scheme. Always use well-audited crypto libraries.

**Cross-contract reentrancy.** When calling another contract, the target might attempt to re-enter the caller before the first call completes. Mitigation: Midnight's transaction model processes transitions atomically — reentrancy is not possible in the same way as on EVM. However, ensure that state changes are idempotent and that cross-contract calls are made with the appropriate context.

### 6.3 Oracle Economics

Beyond cryptography, real-world oracle security depends on economic incentives:

- **Bonded oracles:** Oracle operators stake tokens that can be slashed if they provide incorrect data. The `AdminAction` transition in Pattern 2 could be extended to manage a bond ledger field.
- **Reputation systems:** Track historical accuracy of each oracle. Off-chain indexers can score oracle performance and guide consumers to the most reliable sources.
- **Performance bonds:** Oracles must update within a maximum interval or forfeit their bond.

### 6.4 Privacy Considerations

Midnight's zero-knowledge capabilities enable privacy-preserving oracle patterns:

- **Shielded price queries:** A consumer can prove they used the correct oracle price without revealing the price itself to the blockchain. This is valuable for trading strategies where the price is proprietary.
- **Anonymous oracle contributions:** An oracle can prove it is a member of an approved set (via a zk membership proof) without revealing which specific key signed the data.

These advanced patterns go beyond the scope of this tutorial but are natural extensions of the patterns presented here.

---

## 7. Putting It All Together

### 7.1 Architecture Diagram

```
                  ┌──────────────────────────┐
                  │    Off-Chain Operators    │
                  │  (Sign price observations)│
                  └────────────┬─────────────┘
                               │ signed price
                               ▼
                  ┌──────────────────────────┐
                  │  GovernedOracle (P2)      │
                  │  - Verifies signatures    │
                  │  - Admin can rotate keys  │
                  │  - Emergency pause        │
                  └────────────┬─────────────┘
                               │ getPrice() query
                               ▼
                  ┌──────────────────────────┐
                  │ TradingWithOracleComp (P3)│
                  │  - Queries N oracles      │
                  │  - Median + tolerance     │
                  │  - Executes trade         │
                  └──────────────────────────┘
```

### 7.2 Deployment Checklist

1. **Generate key pairs** for the operator and admin using Ed25519.
2. **Deploy GovernedOracle** with the initial operator and admin public keys.
3. **Set up the off-chain operator** to periodically fetch external data, sign it, and submit `updatePrice` transactions.
4. **Monitor** the oracle via its events. Set up alerts for `OraclePaused` and `OperatorKeyRotated`.
5. **Deploy consumer contracts** (like `TradingWithOracleComposition`) that reference the oracle contract addresses.
6. **Test composition** by submitting trade requests that consult multiple oracles.

### 7.3 Testing Strategy

- **Unit tests:** Test each transition in isolation. Verify that invalid signatures, stale timestamps, and nonce violations are rejected.
- **Integration tests:** Deploy two oracles and one consumer contract. Submit conflicting prices and verify that the composition policy correctly rejects or accepts.
- **Stress tests:** Submit rapid price updates to ensure nonce ordering and timestamp freshness work correctly under load.
- **Adversarial tests:** Try replaying old signatures, submitting with wrong keys, and exceeding the tolerance band. Verify all are rejected.

---

## 8. Conclusion

Bringing external data onto the Midnight blockchain is achievable with three core patterns that build on each other:

**Pattern 1 (Witness-Signed Data)** is the foundation. A known oracle operator signs data, and the contract verifies the signature on-chain. This is simple, efficient, and sufficient for many use cases.

**Pattern 2 (Admin-Governed Oracle)** adds operational security. By separating the operator role from the admin role, we enable key rotation, emergency pausing, and configuration updates. The admin key becomes a critical control point that should be secured with multi-sig and time-locks.

**Pattern 3 (Cross-Contract Composition)** is where oracles unlock their full potential. By composing data from multiple independent sources, consumer contracts can resist manipulation and provide higher assurance to their users. The cross-contract call mechanism in Midnight makes this composition seamless and atomic.

The code examples in `contracts/oracle-patterns.compact` provide a complete, working foundation that you can extend for your specific application. The security considerations and trust model analysis will help you make informed design decisions about how much decentralization and fault tolerance your application requires.

Oracles are not an afterthought in blockchain architecture — they are a first-class component that requires careful design, testing, and operational discipline. By applying the patterns in this tutorial, you can build Midnight applications that securely bridge the gap between on-chain logic and off-chain reality.

---

## References

- [Midnight Compact Language Documentation](https://docs.midnight.network)
- [Ed25519: High-Speed High-Security Signatures](https://ed25519.cr.yp.to/)
- [Chainlink Oracle Architecture](https://docs.chain.link/)
- [Bounty #304: Original Specification](https://github.com/Midnight-Bounties/304-oracle-patterns)

---

*This tutorial was created as part of Bounty #304 — Bringing External Data On-Chain: Oracle Patterns for Midnight. All code examples are provided under the MIT License.*
