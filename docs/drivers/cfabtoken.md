# cfabtoken Driver

!!! warning "Experimental"
    This driver lives in [Panurus Labs](../README.md). It is experimental, not audited and not
    production-ready. See the [module README](../../x/token/core/cfabtoken/README.md) for the limits.

The `cfabtoken` driver (`x/token/core/cfabtoken`) gives privacy against the readers of the ledger, not against the endorsers.
It is fabtoken with hash commitments: the validation is transparent, the ledger is not.
The commitments are SHA-256 digests. The driver has no elliptic curve and no discrete logarithm assumption (see [Post-quantum security](#post-quantum-security)).

Paths in this page are relative to `x/token/core/cfabtoken/nogh/v1`. The code is a Go module of its own.
`nogh` stands for "no graph hiding": the inputs of a transfer are public, as in fabtoken.

## Trust model

| Party | Sees |
|-------|------|
| Ledger reader | Commitments, owner commitments, the hash of the token request, the token IDs of inputs and outputs. |
| Endorser, auditor | Everything: types, values, enrollment IDs, certificates. |
| Wallet owner | The openings of its tokens and the `(eid, r, cert)` of its identities. |

There are no zero-knowledge proofs. The action carries the opening of every commitment, and the validator checks them in the clear.
The graph is not hidden: an input is spent by its token ID, so a reader links a spend to the transaction that created the token.

## Model

| Item | On the ledger | In the token request |
|------|---------------|----------------------|
| Token | `C = SHA-256("cfabtoken.token.v1" ‖ type ‖ value ‖ bf)` | opening `(type, value, bf)` |
| Owner | `E = SHA-256("cfabtoken.eid.v1" ‖ eid ‖ r)` | `(eid, r)` and the x509 certificate |
| Signature | none | `{cert, r, sigma}` |

- Each part of the hash input is prefixed by its length (4 bytes, big endian), and the label comes first (`hashcomm.Digest`). The encoding is injective,
  so two different tuples never give the same input, and the two labels separate the token domain from the owner domain.
  The value is a `uint64` (8 bytes). The type is a non-empty string of at most 1024 bytes.
- `bf` and `r` are 32 bytes from `crypto/rand`. They are fresh for each commitment. A commitment is 32 bytes.
- There are no public generators and no curve. The commitment is not homomorphic. The driver never needs it: the balance is checked on the openings.
- The token representation is the typed token `hashcomm` (type `3`), a new token type for the Panurus [tokens service](../services/tokens-hashcomm.md).

### Ledger token

A ledger output is a `hashcomm.Token{Owner, Data}`, wrapped as a Panurus typed token (ASN.1 `{Type: 3, Token}`):

```
TypedToken{ 3, version(1) | len(owner) u32 | owner | len(data) u32 | data }
```

- `Owner` is a typed identity (see below). It is empty for a redeem.
- `Data` is the 32-byte commitment `C`. Any other length is rejected.
- The owner is at most 64 KiB. Deserialization rejects another token type (1 fabtoken, 2 comm), an unknown version and trailing bytes.

The opening is not on the ledger. The parties keep it as the token metadata, wrapped as a typed metadata of type `3`.
The vault returns it with the output (`driver/loader.go`).

### Opening

`Opening{Type, Value, BF, Issuer}` is the `hashcomm.Metadata` (`token/token.go` aliases it). It serializes as a typed metadata of type `3`:

```
TypedMetadata{ 3, version(1) | len(type) u32 | type | value u64 | len(bf) u32 | bf | len(issuer) u32 | issuer }
```

- Deserialization rejects another metadata type, a blinding factor that is not 32 bytes, and trailing bytes. An accepted opening has one encoding only.
- `Issuer` is set only in the metadata of the outputs of an issue action, so that `Deobfuscate` can return it. It is empty everywhere else.
  It is not part of the commitment.
- `Commit` is the SHA-256 digest above. `Verify` recomputes it and compares.
- The same encoding is used in the actions and in the metadata.

### Token format

The token format ID is the SHA-256 digest of: driver name, driver version, the token type `3` of `hashcomm`, quantity precision, and identity type `8`
(`SupportedTokenFormat` in `tokens.go`). Changing any of them changes the format.

## Public parameters

`setup.PublicParams` (`setup/setup.go`):

| Field | Content |
|-------|---------|
| `DriverName`, `DriverVersion` | `cfabtoken`, `1`. The identifier is `cfabtoken.v1`. |
| `QuantityPrecision` | Bits of a quantity, 1 to 64. Default 64. |
| `MaxToken` | Largest token value. At most `2^precision - 1` and greater than 0. |
| `Auditor` | One auditor identity (x509), or none. |
| `IssuerIDs` | Authorized issuers (x509). An empty list means that anyone can issue. |
| `ExtraData` | Owner CAs, plus custom entries. |
| `LegacyDLogPublicParams` | Optional serialized ZKAT-DLOG (`zkatdlognogh.v1`) public parameters for `comm` input token compatibility (any ZKAT-DLOG curve). |

- `Bytes` marshals to JSON. `Serialize` wraps it in the Panurus public parameters container with the driver identifier.
  `Deserialize` rejects another identifier.
- `FromBytes` does not validate. `Validate` checks precision and `MaxToken`. The Panurus public parameters manager calls it
  (`core/common/ppm.go`), and so does `ValidatorDriver.NewValidator`.
- `FromBytes` rejects unknown JSON fields and trailing data.
- The graph is not hidden (`GraphHiding() == false`), the token data is (`TokenDataHiding() == true`), and there is no certification (`CertificationDriver() == ""`).

### Owner CAs

An owner certificate is accepted only if it chains to the owner CAs. They are in the extras of the public parameters, so that every node validates the same way:

| Key | Value |
|-----|-------|
| `x509_owner_roots` | Concatenated PEM `CERTIFICATE` blocks. At least one. |
| `x509_owner_intermediates` | Same, optional. |

`OwnerCAsFromPP` (`driver/ownercas.go`) parses them. Without roots, the driver fails closed and does not start.
`crypto.NewOwnerCAs` (Panurus) checks that each entry is exactly one PEM block, is a CA, has no name constraints and no unhandled critical extension,
and that each intermediate chains to a root. It allows at most 64 entries per list and 8 intermediates per chain.

The tokengen of the labs (`x/integration/cmd/tokengen`, `cfabtoken.v1`) generates the parameters. The flags are `--owner-roots`, `--owner-intermediates`,
`--issuers`, `--auditors`, `--precision`, `--legacy-dlog-pp` and `--extra`. It writes `cfabtokenv1_pp.json`, and it warns when no issuer is set.

## Identity stack

Five layers, from the x509 wallet to the validator.

```
 token request signature   Sig{cert, r, sigma}
 ────────────────────────────────────────────────────────────────────
 validator                 GetOwnerVerifier(owner) → Verifier.Verify
 deserializer (multiplex)  type 8 → committed EID · htlc → script · x509 → issuer, auditor
 membership / wallet       owner role: committed-EID KeyManager · other roles: x509
 key manager               committed-EID KeyManager wraps the x509 KeyManager
 x509 wallet               certificate + private key (ECDSA or ML-DSA), keystore
```

### Identity types

| Type | Used for | Payload |
|------|----------|---------|
| `8` (`CommittedEIDIdentityType`) | Token owners | The 32-byte commitment `E` |
| htlc `ScriptType` | Owners with a hash-time lock | JSON script: sender, recipient, deadline, hash info |
| x509 | Issuers, auditors, certifiers | PEM certificate |

The membership layer wraps the payload in a typed identity. On the ledger, the owner of a token is `TypedIdentity{Type: 8, Identity: E}`.
Panurus uses types `1` to `6` and pqidemix uses `7`. A future collision with `8` is possible.

### x509 wallet

The driver reuses the Panurus x509 wallet (`x509.NewKeyManagerProvider`). The x509 key manager returns the PEM certificate of the wallet as its identity.
The enrollment ID is the subject common name up to the first `@` (`crypto.EnrollmentIDFromCert`).
The key can be ECDSA or ML-DSA (see [Post-quantum security](#post-quantum-security)).

### Committed-EID key manager

`identity.KeyManager` (`identity/km.go`) wraps the x509 key manager. Each call of `Identity`:

1. gets the x509 identity: the PEM certificate and its signer;
2. takes the enrollment ID of the wallet and draws a fresh 32-byte `r`;
3. computes `E = SHA-256("cfabtoken.eid.v1" ‖ eid ‖ r)`;
4. builds the audit info `(eid, r, cert)`;
5. returns the identity `E`, the audit info, a `Signer`, and the signer info. The signer info is the same bytes as the audit info.

Consequences:

- `Anonymous()` is true. Every identity is fresh, so two identities of the same wallet are unlinkable on the ledger.
- The signer info is stored in the identity DB under `E`. `DeserializeSigner` reads it, recomputes `E` from `(eid, r)`, compares it with the identity,
  and rebuilds the signer from the certificate. The wallet recovers `r` this way after a restart.
- A remote key manager (a wallet without secrets) cannot create identities or signers.
- `DeserializeVerifier` is not supported on the key manager. The deserializer below does it, because it needs the owner CAs.
- The key manager provider (`identity/kmp.go`) wraps the x509 provider for the owner role only. The issuer, auditor and certifier roles are plain x509
  (`driver/ws.go`).

### Signature

`identity.Sig` is the DER encoding of three octet strings (`identity/sig.go`):

| Field | Content | Limit |
|-------|---------|-------|
| `Cert` | PEM certificate of the signer | 64 KiB |
| `R` | `r` | exactly 32 bytes |
| `Sigma` | x509 signature of the message | 16 KiB |

Deserialization is strict: canonical DER, no trailing bytes, no empty field, and `R` of 32 bytes.
`Signer.Sign` signs with the x509 signer of the wallet and attaches the certificate and `r`.
The message is the token request with the anchor (`TokenRequest.MarshalToMessageToSign(anchor)`), the same for every signature of the request.

### Verification

`Verifier.Verify(msg, raw)` (`identity/verifier.go`) accepts only if all of these hold:

1. `raw` is a well-formed `Sig`.
2. The certificate is one strict PEM block, with an ECDSA or ML-DSA key, is not a CA, has no unhandled critical extension, and chains to the owner CAs.
   Its enrollment ID is not empty.
3. `r` is 32 bytes.
4. `SHA-256("cfabtoken.eid.v1" ‖ eid of the cert ‖ r) == E`. The enrollment ID is non-empty, valid UTF-8 and at most 1024 bytes.
5. `sigma` is valid for `msg` under the certificate key. ECDSA signs the SHA-256 digest and accepts only low-S. ML-DSA signs the message (pure mode).

The commitment is parsed strictly (`ParseCommitment`): exactly 32 bytes.

The identity binds the enrollment ID, not a key. Any valid certificate of that enrollment ID can sign, if the signer knows `r`.
The check does not look at validity periods and has no revocation.

### Deserializer

`identity.Deserializer` and the multiplex built by `driver.NewDeserializer` (`driver/deserializer.go`):

- A committed-EID identity is accepted as a bare payload (exactly 32 bytes) or as a typed identity. The two forms cannot be confused: the typed form is longer.
- The multiplex maps type `8` to the committed-EID deserializer, `x509` to the x509 deserializer, and (when `LegacyDLogPublicParams` is set) `idemix` and `idemixnym` to the idemix deserializers derived from the embedded ZKAT-DLOG issuer public keys.
  `htlc`, `multisig`, and `boolpolicy` wrap the owner multiplex so legacy inputs owned by those identity types can be verified. New outputs remain strictly restricted to committed-EID (and HTLC scripts over committed-EID) by `checkOwner`.
- The audit info deserializer (`NewEIDRHDeserializer`) knows committed-EID, `x509`, `idemix`, `idemixnym`, `htlc`, `multisig`, and `boolpolicy`. A committed-EID identity has no revocation handle.

### Audit info and matching

`AuditInfo{EID, R, Cert}` is the DER encoding of the opening of an identity plus its certificate.
`Matcher.Match(id)` accepts if the hash commitment of `(EID, R)` equals `id`, the certificate chains to the owner CAs, and the enrollment ID of the certificate equals `EID`.
It is used by the auditor and by `VerifyIssue` and `VerifyTransfer` on the receivers.

### HTLC

An owner can be an HTLC script whose sender and recipient are committed-EID identities (type `8`). Anything else is rejected, at issue and at transfer.

- The script is on the ledger in the clear, except that the sender and the recipient are commitments: deadline and hash are public.
- Before the deadline, the spend is a claim and the output owner must be the recipient. After it, the spend is a reclaim and the output owner must be the sender.
- A script input is spent by a transfer of one input and one output, with the same type and value, and the output is not a redeem.
- The claim carries the preimage in the action metadata. The checks use the Panurus HTLC validators.
- The deadline is compared with the clock of each endorser. The endorsers must have synchronized clocks.

## Actions

Actions are transparent. They carry the ledger form of each output and its opening.
The format is custom and versioned (`actions/`, version byte `1`). Every length is a `u32`, and a field is at most 1 MiB.

| Action | Wire format |
|--------|-------------|
| Output | `len(owner) owner · len(data) data · len(opening) opening` |
| Issue | `1 · len(issuer) issuer · n inputs · (len(txid) txid · index u64 · len(ledgerToken) ledgerToken · len(ledgerMetadata) ledgerMetadata) × n · n outputs · metadata` |
| Transfer | `1 · n inputs · (len(txid) txid · index u64 · kind(1) · (output \| len(ledgerToken) ledgerToken · len(ledgerMetadata) ledgerMetadata)) × n · n outputs · len(issuer) issuer · metadata` |

- A transfer input is a token ID and either a native `hashcomm` output with its opening (`kind = 0`) or verbatim legacy ledger bytes (`kind = 1`, with optional opening metadata for `comm` tokens and empty metadata for `fabtoken`).
- An issue action carries `Inputs` only for burn-and-re-issue upgrades (`TokensUpgradeRequest`), with each redeemed legacy token's verbatim ledger bytes and optional `comm` opening metadata.
- The metadata map is serialized with sorted keys. A duplicate key is rejected.
- The deserializers reject trailing bytes and unknown versions. They check the counts and the metadata limits against the Panurus `ResourceLimits`
  (`MaxInputs`, `MaxOutputs`, `MaxMetadataEntries`, key and value sizes) before they allocate.
- `Validate` of an action checks the structure only: an issuer is set, outputs are not empty and non-zero, every commitment is 32 bytes, the type is the same for all, at most `MaxInputs`
  inputs, and no duplicate input ID. It does not recompute commitments.
- An output with an empty owner is a redeem. An issue cannot contain one.
- `IsGraphHiding()` is false and there are no serial numbers.

## Services

### Issue

`IssueService.Issue` (`issue.go`) builds the action. For every output it:

1. rejects a zero value, a value above `MaxToken`, and an owner that is not a committed-EID identity or an HTLC script over them;
2. draws a fresh opening and computes the commitment;
3. puts the opening, with the issuer, in the output metadata, together with the audit info and the receivers of the owner.

`VerifyIssue` checks that each output opens to the passed metadata and that the receivers match their audit info. Metadata can be absent for outputs filtered by
enrollment ID, as in fabtoken.

### Transfer

`TransferService.Transfer` (`transfer.go`):

1. loads the inputs from the vault with their openings (`VaultTokenLoader`) and checks that each commitment opens;
2. checks one type, and the sum of the inputs without overflow;
3. builds each output with a fresh opening. An empty owner makes it a redeem. All outputs have the type of the inputs, and no value is zero;
4. checks that the sum of the outputs equals the sum of the inputs;
5. gets the audit info of each input owner as the sender metadata;
6. for a redeem, selects an issuer from the public parameters. It fails if there are issuers and no option selects one.

`VerifyTransfer` repeats the balance check on the action and checks the receivers.

### Tokens and Legacy Input Compatibility

`cfabtoken` supports all input token types defined in Panurus under `token/services/tokens/core`:

| Source | In place, during a transfer | Through the issuer (`TokensUpgradeService`) |
|--------|-----------------------------|---------------------------------------------|
| `fabtoken` (type `1`), precision `p <= pp.Precision()` and `2^p - 1 <= pp.MaxTokenValue()` | Yes | No (already spendable) |
| `fabtoken` (type `1`), higher precision or exceeding `MaxTokenValue` | No | Yes |
| `comm` / ZKAT-DLOG (type `2`), `LegacyDLogPublicParams` configured, precision fits in place | Yes | No (already spendable) |
| `comm` / ZKAT-DLOG (type `2`), `LegacyDLogPublicParams` configured, higher precision or exceeding `MaxTokenValue` | No | Yes |
| `comm` / ZKAT-DLOG (type `2`), no `LegacyDLogPublicParams` | No (fails closed) | No (fails closed) |

- **In place.** `TokensService.SupportedTokenFormats()` returns the native `hashcomm` format plus the in-place `fabtoken` and (when configured) `comm` formats. `TransferService.Transfer` loads legacy inputs verbatim (`GetSerializedInputs()` never re-encodes them), verifies `comm` Pedersen commitments against `LegacyDLogPublicParams`, and creates normal `cfabtoken` outputs.
- **Through the issuer.** `TokensUpgradeService` reuses Panurus's ZKAT-DLOG upgrade protocol (32-byte challenge, per-owner signatures over `SHA-256(challenge ‖ tokens)`). It accepts the exact complement of `SupportedTokenFormats()`. `IssueService.Issue` with `TokensUpgradeRequest` splits the redeemed total into outputs of at most `MaxTokenValue`, attaches the redeemed ledger bytes to `IssueAction.Inputs`, and requires registered issuers (refused under an open issuer policy).
- `TokensService.Deobfuscate` and `Recipients` handle native `hashcomm`, `fabtoken`, and (when configured) `comm` outputs.

## Validation

The Panurus common validator parses the request, applies its limits, computes the message to sign, and groups the signatures.
The auditing step takes the auditor signatures. Each action takes the signatures with its action ID. Each signature is consumed once, in order,
and the request is rejected if one is left over.

Then the validator runs the cfabtoken steps of `validator/`:

| Action | Steps, in order |
|--------|-----------------|
| Issue | `IssueValidate`, application data |
| Transfer | `TransferActionValidate`, `TransferSignatureValidate`, `TransferBalanceValidate`, `TransferHTLCValidate`, application data |
| Auditing | `AuditingSignaturesValidate` |

**Issue.** `IssueValidate` opens every output against its commitment (32 bytes, recomputed), checks the value bounds, non-zero values, no redeem,
and the owner type. If issuers are set, the issuer must be in the list. The issuer signature must be valid (x509).

**Transfer signatures.** For each input, in order, the validator gets the verifier of the owner of the input and consumes one signature. A repeated owner
still needs one signature per input. If the action redeems and the public parameters list issuers, the issuer must be listed and must also sign.

**Transfer balance.**

- Each input and output commitment opens to the opening in the action, and its value is at most `MaxToken`.
- All tokens have one type, no output has a zero value, and every non-redeem output owner is supported.
- `sum(inputs) == sum(outputs)`, with overflow checks and a cap at `MaxToken` on each partial sum.

**HTLC.** See above. It also counts the metadata keys, so that unknown metadata is rejected.

**Auditing.** If the public parameters have an auditor, the request must carry a valid signature of a listed auditor. If they have none, no auditor signature is accepted.

### What binds an input to the ledger

The cfabtoken validator opens the input commitment from the action. It does not read the ledger. The binding to the ledger is done when the write set is built,
by the Panurus translator (`services/network/common/rws/translator`):

- Each output is written under its key `(txid, index)`, and also under a serial-number key `SHA-256(prefix, txid, index, serialized ledger token)`.
- A spend (`checkInputs`) requires the serial-number key of the serialized input (the ledger token form, `Output.Serialize`) to exist, and deletes both keys.
- So an input with other bytes than the ledger token has no serial-number key and fails. A spent input fails too.

The validator then checks that the opening in the action opens the commitment in the action. Together: the opening is the opening of the ledger token.
This check relies on the binding of the commitment: SHA-256 collision and preimage resistance (see below).

### Auditing

The auditor (`auditor.go`) receives the token request and its metadata, and the stored tokens of the inputs. For each action it checks:

- the metadata matches the action, and the token types match the stored tokens;
- every output commitment opens to the action opening and to the metadata opening;
- the owner of each output is supported, and the audit info of the owner and of each receiver matches (`Match`: commitment, certificate chain, enrollment ID);
- every input has exactly one sender, whose identity is the stored owner, and whose audit info matches. The opening equals the stored token: owner, type and value;
- the transfer balances, and a redeem names a listed issuer.

## Limits

- The enrollment ID is known to the endorsers and the auditor. The ledger holds only commitments, and the hash of the request, not the request.
- The graph is public: an input is a token ID.
- A certificate is not checked for validity period or revocation.
- Only one legacy ZKAT-DLOG public parameters generation can be embedded in `LegacyDLogPublicParams`. No range proofs: values are bounded by the public parameters.
- The values and sums rely on the endorsers checking the openings. A party that breaks the binding of a commitment breaks the balance.
- The commitments are hiding in the random oracle model, not perfectly. The hiding rests on the 256 bits of `bf` and `r`.

## Post-quantum security

The driver has no elliptic curve and no pairing. It uses SHA-256 for the commitments, and the x509 layer of Panurus for the signatures.
Its security against a quantum adversary is that of these two parts.

| Property | Basis | Against a quantum adversary |
|----------|-------|-----------------------------|
| Hiding of `C` and `E` | SHA-256 as a random oracle, with 256-bit random `bf` and `r` | Holds. Grover leaves about 128 bits. |
| Binding of `C` and `E` | Preimage and collision resistance of SHA-256 | Holds (see the note on collisions below). |
| Owner signature `sigma` | ECDSA, or ML-DSA | ECDSA broken. ML-DSA holds. |
| Issuer and auditor signatures | x509: ECDSA, or ML-DSA | ECDSA broken. ML-DSA holds. |
| Certificate chain | The signature algorithm of the CAs | Same as the signature |

The commitments have no algebraic structure that a quantum algorithm can use. Shor's algorithm has nothing to attack in them.

### Commitments

`C` and `E` are hash commitments with a 256-bit random value.

- **Hiding.** A reader of the ledger sees 32 bytes that are the hash of a secret with 256 bits of entropy. To learn the type, the value or the enrollment ID,
  it must find `bf` or `r`. The best generic quantum attack is Grover's search over the 256 bits: about `2^128` evaluations, which do not parallelize well.
  This is computational hiding, in the random oracle model. It is not perfect hiding.
  It does not depend on the entropy of the enrollment ID: a guessed enrollment ID does not help without `r`.
- **Binding.** To steal a token whose owner is `E`, the adversary must find `(eid', r')` with the same digest: a preimage of a given value, about `2^128` with Grover.
  To inflate an input, it must find another opening of a given `C`: a second preimage, the same cost. Equivocation by the creator of a commitment
  needs a collision. Classically, that is `2^128`. The Brassard-Høyer-Tapp quantum algorithm needs about `2^85` evaluations but as much quantum memory,
  and cost analyses that count the memory are said to find no practical advantage over the classical attack. This is background knowledge, not verified here.
  A deployment that wants more margin should use a longer digest.
- **Injective encoding.** Every part is length-prefixed and the labels separate the domains. The tests check a known answer, the binding to each field, and
  the boundary between the type and the value.
- **The ledger.** The hash of the token request and the owner and token commitments are all that the ledger holds about the contents.
  A recorded ledger gives no advantage to a later quantum adversary, beyond the brute force above.

What is public stays public: the token IDs, the number of inputs and outputs, and the HTLC deadline and hash.

### Signatures: the remaining classical part

The x509 wallets of the driver can use ECDSA or ML-DSA. The Panurus x509 layer accepts both for owners, issuers and auditors
(`crypto.IsSupportedPublicKey`, `mldsa.go`). The default is ECDSA. What a quantum adversary gains from an ECDSA key depends on the role:

- **Issuer and auditor.** Their certificates are in the public parameters, so their public keys are public. With ECDSA, an adversary that breaks the key
  signs as the issuer, and mints any amount, and signs as the auditor. This is a total break of the supply. **A post-quantum deployment needs ML-DSA issuer and auditor certificates.**
- **Owner.** The certificate of an owner is not on the ledger. To spend a token, an adversary needs the certificate, `r`, the opening, and a signature under
  the key of the certificate. `r` and the opening are secret. They travel in the audit info and in the metadata of the request, so they are visible to the
  endorsers, the auditor and the recipient, and to anyone who records that traffic. If the transport uses a classical key exchange, an adversary that
  records it, and later breaks the ECDSA key of the certificate, can spend the tokens that are still unspent. With an ML-DSA owner certificate, it cannot.
  A ledger reader alone cannot: it has neither `r` nor the certificate.

So: for integrity against a quantum adversary, use ML-DSA for all the x509 identities, and a transport with a post-quantum key exchange.
The cfabtoken module has no test with ML-DSA keys, so this path is not exercised here. Two points to check before a deployment:

- Size. A `Sig` holds the PEM certificate and `sigma`. With ML-DSA the certificate and the signature are kilobytes each. The default `MaxSignatureBytes` is 8 KiB
  (`token/token/limits.go`), and it applies to the whole `Sig`. Some combinations of key and CA will not fit. This is an estimate, not a measurement.
  The limits must be the same on all validating peers.
- The chain. Verification of the certificate signature goes through `x509.Certificate.CheckSignatureFrom` of the Go standard library.

### Outside the driver

- The confidentiality of the request in transit depends on the transport, as above.
- The ledger platform signs and endorses with its own keys.
- The scheme is not audited. The hiding and binding claims above are an analysis of the construction, not a proof.
- Legacy `comm` (ZKAT-DLOG) tokens use classical Pedersen commitments and (typically) idemix signatures; their post-quantum migration happens once spent or upgraded into `cfabtoken` outputs.

## Tests

Unit tests run with `make unit-tests`.
The integration suite runs with `make integration-tests-chaguar-cfabtoken TEST_FILTER="T1"`.
It includes a privacy check (T10): the ledger holds only commitments, the owner is a type-`8` identity without the enrollment ID, the request bytes are not in the rwset,
and the auditor records the enrollment IDs of the sender and the recipient.
It also includes legacy-token compatibility scenarios: `T17` (64-bit `fabtoken` → 32-bit `cfabtoken` burn-and-re-issue), `T18` (32-bit `fabtoken` → 32-bit `cfabtoken` in-place transfer),
`T19` (64-bit `zkatdlog` `comm` → 32-bit `cfabtoken` burn-and-re-issue), and `T20` (32-bit `zkatdlog` `comm` → 32-bit `cfabtoken` in-place transfer).
