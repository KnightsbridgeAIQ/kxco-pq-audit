# Changelog

## 1.6.3 (2026-12-23)

Dependencies. No change to the API or its behaviour.

- **`@noble/hashes` 2.5.0 to 2.5.1, pinned exactly** (merged by Dependabot, released here). 2.5.1 fixes BLAKE3 digests for single inputs of 8 GiB or more and BLAKE2 on big-endian platforms; neither is used here.
- **`kxco-post-quantum` floor moves from `^1.15.0` to `^1.16.2`.** 1.16.1 refuses to sign with a `pqKid` that is not its key's fingerprint, and 1.16.2 takes `@noble/post-quantum` 0.8.1 through the NIST ACVP gate. With the floor raised, this package can no longer be installed beside an older core.
- **`fast-check` 4.11.1 to 5.0.1 (development only).** In 5.0, `fc.assert` returns a promise and the default export is gone. `test/property.test.js` now imports the namespace and awaits every assertion; without that, a property that failed would have passed unnoticed. The harness self-test, which requires a false property to fail, now awaits the rejection.
- **CI.** `github/codeql-action/upload-sarif` moves to its current pinned commit.

## 1.6.2 (2026-12-20)

Dependencies. No source file changed and the API is the same.

- `kxco-post-quantum` dependency floor moves from `^1.13.0` to `^1.15.0`, the current release. It pins `@noble/post-quantum` 0.8.0, and its own `verify` functions still return false on a signature of the wrong length.
- Development dependency fast-check 4.11.0 to 4.11.1.

## 1.6.1 (2026-10-29)

Dependencies. No source file changed and the API is the same.

- `kxco-post-quantum` dependency floor moves from `^1.6.0` to `^1.13.0`, the current release.

## 1.6.0 (2026-10-09)

Runtime support. No change to the API or its behaviour.

**Node.js 22.12 or later is required.** `engines.node` moves from `>=20.19`
to `>=22.12`. Node 20 reached end of life on 30 April 2026. 22.12 is the
first Node 22 release that loads ES modules through `require()` without a
flag, the same property the 20.19 floor provided.

**CI tests every change on Node 22, 24 and 26.** It tested Node 20 alone before.

**Releases are built on Node 26**, where they were built on Node 22.
Node 26 ships npm 11.20, which already carries Trusted Publishing, so the
release job no longer downloads npm 11 separately.

## 1.5.2 (2026-10-07)

Documentation. No source change.

ML-DSA-87 is the parameter set KXCO recommends for every new key. The quick
start now makes an ML-DSA-87 keypair with `mlDsa87.ml_dsa87.keygen()`, and its
`key.rotate` example names `ml-dsa-87`. The entry format example is an
ML-DSA-87 entry, with the `alg` field it carries.

"Sealed logs" said every entry carries its own ML-DSA-65 signature by default.
The key decides the set; the default is one signature per entry. It now says
so, and that the figures were measured with an ML-DSA-65 key.
An ML-DSA-87 signature is 4,627 bytes, 6,170 base64url characters against 4,412 for ML-DSA-65, per FIPS 204, table 2.
ASSESSMENT.md and the type declarations name ML-DSA-87 first.

`DEFAULT_ALG` stays `ML-DSA-65`. It is how a record with no `alg` reads, and
every such record predates the field. An ML-DSA-65 key still writes v1 records
with no `alg`, so they verify under 1.4.x. It never picks the set a log signs
with, and its comment now says so.

## 1.5.1
Documentation. No source change.

The npm description and the README lead name ML-DSA-87 beside ML-DSA-65: the
log has signed and verified both since 1.5.0. The description no longer quotes
the sealed-mode rate, which was measured with an ML-DSA-65 key; the README keeps
it with that context.

## 1.5.0
**ML-DSA-87 logs.** A log given an ML-DSA-87 keypair signs its entries, or its
seals, with ML-DSA-87; `log.signingAlg` reports the set. Each such record
carries `alg: 'ML-DSA-87'` and is signed over v1.1 bytes (`kxco-audit-v1.1`,
`kxco-audit-seal-v1.1`) whose second line is the algorithm, so it is inside the
signed bytes. An ML-DSA-65 log writes exactly the v1 records it always has, so
logs from this version still verify under 1.4.x and earlier.

**The verifier takes the algorithm from the key.** A record whose `alg` names
the other set from the key its `kid` selects is refused and the error says so; a
record with no `kid` is tried only against keys of the set it states. A record
with no `alg` is read as ML-DSA-65, and a test verifies a classic and a sealed
log written by 1.4.5. A log that rotated from ML-DSA-65 to ML-DSA-87 verifies
with both keys.

The `kxco-post-quantum` floor is now ^1.6.0.

## 1.4.5

`verify(publicKey, { checkpoint })` takes the `{ count, tip }` an earlier verify
returned, and fails a log that has since lost or replaced its last entry.
Verify results carry `tip`.

A file line that is JSON but not an entry, and a torn or edited `.seals` line,
are refused with KxcoPqAuditError naming the line. The README Security section
says when each kind of removal is caught.

## 1.4.4

Documentation. No source change.

A NOTICE file names the copyright owner, Knightsbridge Financial Ltd, trading
as KXCO, and ships in the package, so anyone who redistributes it carries the
attribution, as section 4(d) of the Apache License requires.

## 1.4.3

Documentation. No source change.

The release-integrity lines now name the version that SLSA provenance and
the CycloneDX SBOM start from, and the keyword list drops `quantum-safe`,
which was removed on purpose in an earlier release.

Every GitHub Action in CI is now pinned by commit SHA, as the page states.

## 1.4.2

Documentation. No source change.

The Knightsbridge Law link now points at knightsbridgelaw.com.

## 1.4.1

Documentation. No source change.

**The npm page leads with what the package proves.** The first screen now leads with the tamper-evidence guarantee, the sealed-mode
throughput, key rotation and the migration dates set by NIST, Executive Order
14412, OMB M-26-15 and the UK NCSC.

A family table maps every KXCO package to the job it does, and a new For
institutions section sets out the operated services and how to reach us. The
evidence documents are unchanged and linked from the page.

## 1.4.0

A log that outlives its signing key can now be verified as one artefact.

**`verify()` accepts several public keys.** It took one, and applied it to every
record, so a log whose key rotated part-way through could not be verified at
all: entries before the rotation were signed by a key `verify` was no longer
being given. Hierarchical credentials exist so that keys can change, which made
this the gap most likely to be hit by the deployments least able to work around
it.

```js
await log.verify([oldKey.publicKey, newKey.publicKey])
// { valid: true, count: 3, kids: ['a1b2…', 'c3d4…'] }
```

**Entries and seals record a `kid`.** Sixteen hex characters naming the key that
signed them, so verification selects the right key instead of forcing one across
the whole file. `log.signingKid` exposes the same value for the key a log is
writing with. `verify()` returns `kids`, every key that actually signed, in the
order first seen; more than one means the log spans a rotation.

**A missing key is now named.** Supplying too few keys reports which one is
absent rather than a generic bad signature:

```
entry 0: signed by kid a1b2c3d4e5f60718, which was not among the 1 key(s) supplied
```

That message replaces `entry N: signature invalid` for this case. A wrong key
that shares no kid with the record is still refused; only the wording changed.

**Compatible in both directions, deliberately.** `kid` is not part of the signed
bytes. Including it would have meant a new signing-message version, and every
log written here would have stopped verifying under an older reader. So logs
written by 1.4.0 verify under 1.3.x, and logs written before 1.4.0 carry no kid
and are checked against each supplied key in turn. Passing a single key keeps
working exactly as before.

As a selector rather than a claim, a tampered `kid` makes verification pick the
wrong key and fail. It cannot make a forged record verify, because that still
needs a key the verifier was given.

**It also makes a log answerable to the rest of the stack.** Before this an
entry named no key, so there was nothing to look up. Every kid is the identifier
`kxco-pq-network` resolves against the registry as `active`, `revoked`,
`rotated` or `expired`, and that `kxco-pq-chain`'s `revokeKid()` writes on
chain; the on-chain credential carries `expiresAt`.

This package still does not make that call. `verify()` proves which key signed
each entry and that the chain is intact, and will not refuse an entry signed by
a since-revoked key because it does not ask. Pairing the two is the caller's,
and as of this release it is possible.

**ASSESSMENT.md.** Where this package's boundary falls, what cryptographic
agility it has beyond what the primitives provide, and what constrains its
lifecycle. It references the `kxco-post-quantum` evidence rather than restating
it, because a second copy of a conformance claim invites the reader to count it
twice.

**An evidence bundle.** `npm run evidence` records identity, this package's own
tests, its SBOM, registry signature verification, and the `kxco-post-quantum`
version actually installed rather than the range declared.

## 1.3.1

Documentation and a dependency refresh. No source change.

**ASSESSMENT.md.** Where this package's boundary falls, what cryptographic
agility it has beyond what the primitives provide, and what constrains its
lifecycle. It references the `kxco-post-quantum` evidence rather than restating
it, because a second copy of a conformance claim invites the reader to count it
twice.

**`npm run evidence` now exists.** The README already told you to run it and
there was no such script, so the command failed for anyone who followed it.
The bundle records identity, this package's own tests, its SBOM, registry
signature verification, and the `kxco-post-quantum` version actually installed
rather than the range declared.

**`kxco-post-quantum` refreshed to 1.7.2**, from 1.4.0 in the previous
lockfile. Within the existing range, so no declared dependency changed. Tests
pass unchanged.

## 1.3.0

### Added

`sealed: true` signs once per run instead of once per entry.

Every entry is still hash-chained, which is what detects an edit, a removal, a
reorder or an insertion. The per-entry signature only bound one entry to the
key, and it was the entire cost of the log. Measured here on ML-DSA-65 over
10,000 entries:

| | entries/s | bytes/entry | verify |
|---|---|---|---|
| per entry | 129 | 4,794 | 20.1 s |
| per run | 46,544 | 367 | 0.11 s |

Of those 4,794 bytes, 4,412 were the signature. Any workload with real entry
volume, agent tool calls being the case this was built for, cannot afford one
signature per entry.

`seal()` returns the run it signed, or null when nothing is unsealed. `seals()`
returns them all. Seals chain to each other by `prevRoot`, so removing an entire
seal breaks the one after it, the same way removing an entry breaks the next
entry's `prevHash`. `FileAuditLog` writes them to `<path>.seals`.

`verify()` on a sealed log reports `sealedThrough` and `unsealed`. Entries
appended since the last seal are chained and unsigned, and that window is
reported rather than counted as proven.

Two things it costs: a single entry can no longer be verified on its own, only
as part of its run, and the unsealed window is real until `seal()` runs.

Default is unchanged. A log built without the option behaves exactly as before,
signature per entry included.

`stream()` yields entries one at a time, and `unsealedCount()` reports the
window without replaying the log.

### Fixed

**Concurrent appends forked the chain.** Every `append()` read the log to find
the next seq, so two in flight together both read the same tail and both claimed
it. Fifty parallel appends produced fifty entries all numbered `seq 0`, and the
resulting log fails its own `verify()`. Writes are now serialised internally, so
the same fifty produce seq 0 to 49 and verify clean. Any log written
concurrently under 1.2.3 or earlier should be checked with `verify()`.

**Appending was quadratic.** `append()` loaded every entry to work out the next
seq and prevHash, and `FileAuditLog` re-read and re-parsed the whole file each
time. A log now loads once and keeps only the tail, so cost per entry no longer
depends on length.

| entries | before | after |
|---|---|---|
| 500 | 1,635 us/entry | 66 us/entry |
| 2,000 | 2,279 us/entry | 66 us/entry |
| 4,000 | 3,262 us/entry | 66 us/entry |
| 50,000 | not measured, still climbing | 66 us/entry |

`FileAuditLog` also holds one write handle rather than reopening the file per
entry, which is ~46us a write against ~421us. It is released after 2 seconds
idle, so forgetting `close()` costs nothing, and `close()` is there for a
deterministic hand-back.

**`verify()` loaded the whole log to check it.** It now streams, so memory is
bounded by one entry and the seal list. 50,000 entries verify in 729 ms.

### Added, smaller

`FileAuditLog` refuses to append to a file that changed size underneath it,
rather than forking the chain and failing much later at `verify()`. One file has
one writer; `assertSoleWriter()` checks it on demand and runs on every seal and
close.

A line that will not parse is now named with its line number and told apart from
a torn final line, instead of surfacing as a bare `SyntaxError`.

## 1.2.3

### Corrected

The README claimed `@noble/post-quantum` was audited by Cure53 in 2024.
It is maintainer-audited (v0.6.1, April 2026), not Cure53-audited.

The other Noble packages were audited separately and at different dates, and
none of those engagements reached the post-quantum package:

| Package | Audited by |
|---|---|
| `@noble/post-quantum` | maintainer-audited |
| `@noble/hashes` | Cure53, Jan 2022, v1.0.0 |
| `@noble/curves` | Trail of Bits Feb 2023; Kudelski Sep 2023; Cure53 Sep 2024 |
| `@noble/ciphers` | Cure53, Sep 2024, v1.0.0 |

Dates from `kxco-post-quantum/audit/dependency-review.json`, which is generated
by `audit/run-audit.mjs` rather than written by hand.

Documentation only. No code changed and no behaviour changed.

`.socket.yml` said `@noble/hashes` was audited by Cure53 in 2024. The audit
was real but the date was wrong: January 2022, at v1.0.0.
