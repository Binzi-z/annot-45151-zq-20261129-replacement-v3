# Seal-recovery audit

Fully offline audit over public commitment tags, fictional seal ids and boolean verification outcomes. No key material is read, stored or reconstructed.

## Findings

- **violation/double-consume** commitment sess-1|g1|v1|src-b1 consumed by 2 distinct seals: seal-200, seal-201 (`g1-b-seal-1`, `g1-b-seal-2`)
- **ambiguity/cross-generation-cancel** cancel g2-cancel-cross recorded under generation 2 (sess-2|g1|v2|src-receipts) targets seal 'seal-100' consumed under generation(s) 1 (sess-1|g0|v1|src-a1) (`g2-cancel-cross`, `g1-a-seal-1`)
- **notice/retry** commitment sess-1|g0|v1|src-a1 retried 1 time(s) on seal(s) seal-100 (`g1-a-seal-1`, `g1-a-seal-1-retry`)
- **notice/retry** commitment sess-1|g0|v1|src-d1 retried 1 time(s) on seal(s) seal-310 (`g1-d-seal-1`, `g1-d-seal-1-retry`)
- **notice/retry** commitment sess-2|g0|v2|src-a2 retried 1 time(s) on seal(s) seal-400 (`g2-a-seal-1`, `g2-a-seal-1-retry`)
- **notice/retry** commitment sess-3|g0|v3|src-a3 retried 1 time(s) on seal(s) seal-500 (`g3-a-seal-1`, `g3-a-seal-1-retry`)
- **notice/retry** commitment sess-5|g0|v5|src-a5 retried 1 time(s) on seal(s) seal-700 (`g5-a-seal-1`, `g5-a-seal-1-retry`)
- **notice/unpublished-seal** seal 'seal-300' on sess-1|g1|v1|src-c1 is not published and therefore invisible to observers (`g1-c-seal-1`)

Clean: **False** -- 1 violation(s), 1 ambiguity(ies).

## Non-reusable commitment sets per generation

- Generation **1**:
  - `sess-1|g0|v1|src-a1`
  - `sess-1|g0|v1|src-d1`
  - `sess-1|g1|v1|src-b1`
  - `sess-1|g1|v1|src-c1`
- Generation **2**:
  - `sess-2|g0|v2|src-a2`
  - `sess-2|g1|v2|src-b2`
- Generation **3**:
  - `sess-3|g0|v3|src-a3`
  - `sess-3|g1|v3|src-c3`
- Generation **4**:
  - `sess-4|g0|v4|src-b4`
  - `sess-4|g1|v4|src-d4`
- Generation **5**:
  - `sess-5|g0|v5|src-a5`

## Shortest ambiguity proof

`cross-generation-cancel` with 2 record(s): `g2-cancel-cross`, `g1-a-seal-1`

> cancel g2-cancel-cross recorded under generation 2 (sess-2|g1|v2|src-receipts) targets seal 'seal-100' consumed under generation(s) 1 (sess-1|g0|v1|src-a1)

This proof is derived from immutable records only and does not depend on any recoverable checkpoint.

## Independence

Independence is decided by shared session scope, participant control group, or same-generation allocation source. Tags are ignored.

- `sess-1|g0|v1|src-a1` vs `sess-1|g0|v1|src-d1`: shared-session, shared-control-group
- `sess-1|g0|v1|src-a1` vs `sess-1|g1|v1|src-b1`: shared-session
- `sess-1|g0|v1|src-a1` vs `sess-1|g1|v1|src-c1`: shared-session
- `sess-1|g0|v1|src-a1` vs `sess-2|g0|v2|src-a2`: shared-control-group
- `sess-1|g0|v1|src-a1` vs `sess-3|g0|v3|src-a3`: shared-control-group
- `sess-1|g0|v1|src-a1` vs `sess-4|g0|v4|src-b4`: shared-control-group
- `sess-1|g0|v1|src-a1` vs `sess-5|g0|v5|src-a5`: shared-control-group
- `sess-1|g0|v1|src-d1` vs `sess-1|g1|v1|src-b1`: shared-session
- `sess-1|g0|v1|src-d1` vs `sess-1|g1|v1|src-c1`: shared-session
- `sess-1|g0|v1|src-d1` vs `sess-2|g0|v2|src-a2`: shared-control-group
- `sess-1|g0|v1|src-d1` vs `sess-3|g0|v3|src-a3`: shared-control-group
- `sess-1|g0|v1|src-d1` vs `sess-4|g0|v4|src-b4`: shared-control-group
- `sess-1|g0|v1|src-d1` vs `sess-5|g0|v5|src-a5`: shared-control-group
- `sess-1|g1|v1|src-b1` vs `sess-1|g1|v1|src-c1`: shared-session, shared-control-group
- `sess-1|g1|v1|src-b1` vs `sess-2|g1|v2|src-b2`: shared-control-group
- `sess-1|g1|v1|src-b1` vs `sess-2|g1|v2|src-receipts`: shared-control-group
- `sess-1|g1|v1|src-b1` vs `sess-3|g1|v3|src-c3`: shared-control-group
- `sess-1|g1|v1|src-b1` vs `sess-4|g1|v4|src-d4`: shared-control-group
- `sess-1|g1|v1|src-c1` vs `sess-2|g1|v2|src-b2`: shared-control-group
- `sess-1|g1|v1|src-c1` vs `sess-2|g1|v2|src-receipts`: shared-control-group
- `sess-1|g1|v1|src-c1` vs `sess-3|g1|v3|src-c3`: shared-control-group
- `sess-1|g1|v1|src-c1` vs `sess-4|g1|v4|src-d4`: shared-control-group
- `sess-2|g0|v2|src-a2` vs `sess-2|g1|v2|src-b2`: shared-session
- `sess-2|g0|v2|src-a2` vs `sess-2|g1|v2|src-receipts`: shared-session
- `sess-2|g0|v2|src-a2` vs `sess-3|g0|v3|src-a3`: shared-control-group
- `sess-2|g0|v2|src-a2` vs `sess-4|g0|v4|src-b4`: shared-control-group
- `sess-2|g0|v2|src-a2` vs `sess-5|g0|v5|src-a5`: shared-control-group
- `sess-2|g1|v2|src-b2` vs `sess-2|g1|v2|src-receipts`: shared-session, shared-control-group
- `sess-2|g1|v2|src-b2` vs `sess-3|g1|v3|src-c3`: shared-control-group
- `sess-2|g1|v2|src-b2` vs `sess-4|g1|v4|src-d4`: shared-control-group
- `sess-2|g1|v2|src-receipts` vs `sess-3|g1|v3|src-c3`: shared-control-group
- `sess-2|g1|v2|src-receipts` vs `sess-4|g1|v4|src-d4`: shared-control-group
- `sess-3|g0|v3|src-a3` vs `sess-3|g1|v3|src-c3`: shared-session
- `sess-3|g0|v3|src-a3` vs `sess-4|g0|v4|src-b4`: shared-control-group
- `sess-3|g0|v3|src-a3` vs `sess-5|g0|v5|src-a5`: shared-control-group
- `sess-3|g1|v3|src-c3` vs `sess-4|g1|v4|src-d4`: shared-control-group
- `sess-4|g0|v4|src-b4` vs `sess-4|g1|v4|src-d4`: shared-session
- `sess-4|g0|v4|src-b4` vs `sess-5|g0|v5|src-a5`: shared-control-group

## Recoverable checkpoints (request binding + visible response)

- **cp-g1-end**: ADMISSIBLE
  - request bound: True; response visible: True
  - claimed state/seal: 'consumed'/'seal-100'; visible state/seal: 'consumed'/'seal-100'
- **cp-g2-end**: ADMISSIBLE
  - request bound: True; response visible: True
  - claimed state/seal: 'consumed'/'seal-400'; visible state/seal: 'consumed'/'seal-400'
- **cp-g3-bad**: INADMISSIBLE
  - request bound: True; response visible: False
  - claimed state/seal: 'available'/None; visible state/seal: 'consumed'/'seal-500'
  - reason: claimed state 'available' != visible state 'consumed' at seq<=22

Jointly consistent: **False**
- checkpoint cp-g3-bad is inadmissible: claimed state 'available' != visible state 'consumed' at seq<=22

Checkpoints are explanatory only: the audit verdict above was computed without them.

## Small-case exhaustive enumeration (two-machine interruption)

### `cancel-before-observe`

Two-station interruption and restore; a late cancel for seal-1 may be observed before or after the consumption claim.

- orderings: 5; auditor sound: 5; misclassified: 0
- safe orderings: 1; unsafe: 4
- safe orderings: the cancel lands after the consumption claim;
- unsafe orderings: the cancel is already visible when 'consumed' is asserted, so the claim is stale.
- example safe order: a-reserve -> a-interrupt -> a-restore -> a-consume -> a-claim-consumed -> cancel-1
- example unsafe order: a-reserve -> a-interrupt -> a-restore -> a-consume -> cancel-1 -> a-claim-consumed

### `shared-allocator`

Stations A and B differ in session and control group but share allocation source src-shared within generation 1: they look independent yet are linked.

- orderings: 56; auditor sound: 56; misclassified: 0
- safe orderings: 0; unsafe: 56
- the shared allocation source links the two commitments in every ordering; differing sessions and groups do not make them independent.
- example unsafe order: a-reserve -> b-reserve -> a-interrupt -> b-interrupt -> a-restore -> b-restore -> a-consume -> a-claim-independent

### `partial-unpublished`

Station B consumes a seal that is never published; an observer cannot see the consumption even after restore.

- orderings: 3; auditor sound: 3; misclassified: 0
- safe orderings: 0; unsafe: 3
- the observer claim is always a violation; the signer claim on the all-records view is always legitimate.
- example unsafe order: b-reserve -> b-interrupt -> b-restore -> b-consume-unpublished -> observer-claim -> signer-claim

## Larger synthetic record: cross-generation cancel replay

### cancel `g2-cancel-cross`

- recorded under generation 2, targets seal `seal-100` consumed under generation 1
- shortest proof: `g2-cancel-cross`, `g1-a-seal-1`
- local replay window: `g1-a-res`, `g1-a-seal-1`, `g2-cancel-cross`
- local finding codes: cross-generation-cancel
- partitions needing re-proof: [1, 2]; unaffected: [3, 4, 5]
  - generation 1: RE-PROVE
  - generation 2: RE-PROVE
  - generation 3: unaffected
  - generation 4: unaffected
  - generation 5: unaffected
