---
title: "oCCAM - TEE support matrix"
excerpt: "Per TEE: what is checked, against which root of trust, and what state it is in"
updated: 2026-12-08
status: built
---

# TEE support matrix

> **Operator files.** A script, a tool or a source file this page names by its
> file name alone (a `.sh`, `.py` or `.rs` file, a runbook's `.md`) belongs to the
> operator: it is in the service's own repository, not in the public
> `occam-sdk` repository. What a customer runs is the SDK and its commands.

Which Trusted Execution Environments oCCAM verifies, every check it applies
to each one's evidence, the root of trust it anchors on, and where a TCB
verdict comes from. Read from `src/`; what the
contract asks for and the service does not do is under
[Not yet available](#not-yet-available).

## Before you start

| You need | Where it comes from |
|---|---|
| Which TEE types a deployment verifies | `GET $OCCAM/.well-known/attestation-service`: `tee_types_verified` (`["SEV_SNP", "TDX"]`), `tee_types_unverified_gpu`, `tee_types_refused`, and `caveats.tcb_status` |
| A host prepared for the TEE | SEV-SNP: an AMD EPYC host with SEV-SNP enabled (see [Enroll a TEE node](../how-to/enroll-a-tee-node.md)). TDX: an Intel Xeon host with TDX and Intel's quote generation service (QGS) |
| The evidence | Produced by the oCCAM agent inside the guest: an SEV-SNP report through the kernel's `sev-guest` / configfs-tsm interface, a TDX quote through configfs-tsm. You never submit evidence by hand |

## Choosing a TEE

1. **Read what the deployment verifies**:

   ```bash
   curl -s "$OCCAM/.well-known/attestation-service" | jq '{tee_types_verified, tee_types_unverified_gpu, tee_types_refused}'
   ```

   Expected:

   ```json
   { "tee_types_verified": ["SEV_SNP", "TDX"],
     "tee_types_unverified_gpu": [],
     "tee_types_refused": ["NVIDIA_B300_CC", "AMD_MI300X"] }
   ```

   `NVIDIA_B300_CC` is the only GPU-only type, and the
   two composites are listed under `tee_types_gpu_not_observed`, accepted
   with GPU evidence verified by NVIDIA's Remote Attestation Service (NRAS).
   `tee_types_unverified_gpu` is empty.

   Only `tee_types_verified` is attested against a manufacturer root. A
   composite node enrols on its CPU quote; with GPU evidence, the CPU quote
   is verified first, then every GPU by NRAS, whose answer is verified
   (`nras_answer_unverified` when it does not) and read into the GPU verdict
   before any policy; NRAS unreachable or air-gap mode is a `503` with
   nothing recorded. A composite result with GPUs carries `gpu_claims` under
   EAT profile v3, and an attestation without GPU evidence is a CPU-only
   result (`gpu_claims` null, profile v2). The policy is handed the GPUs the
   verifier accepted, so that a policy with `gpu_required` passes a
   composite whose GPUs meet it. A GPU whose firmware version has no VBIOS
   RIM published by NVIDIA is refused `gpu_tcb_unknown`; once the vendor's
   firmware has one, the same TD passes, its GPUs verified by NRAS, including
   under a policy with a signed GPU part (verified on hardware: a TD with
   eight NVIDIA HGX B300).

2. **Pick the TCB policy that TEE can satisfy.** SEV-SNP always reports
   `NotPublished`: use `standard` (the default), and ask the operator which
   `OCCAM_SNP_MIN_TCB` floor its verifiers apply (the discovery document's
   `snp_tcb_floor`) - for example `0,0,1,71`, or a level per AMD generation
   (`Turin=0,0,1,71;Genoa=0,0,30,0;Siena=0,0,30,0;Milan=0,0,31,0`), applied by
   the verifier pods and the decision-plane guests alike - or
   apply your own to `cpu_claims.snp_tcb`; `strict` refuses every SEV-SNP attestation. TDX
   carries Intel's verdict: `strict` can pass. See [The TCB lock](#the-tcb-lock).

3. **Register the measurement the way the TEE defines it** - SEV-SNP's
   `MEASUREMENT`, or TDX's TD measurement - observed from a running guest or
   computed from the image with `POST /api/v1/enclaves/mrenclaves/compute`
   (`?tee_type=TDX` for a TD). See [Put the agent inside the
   measurement](../how-to/measure-the-agent.md).

## Summary

| TEE | State | Anchored on | Evidence |
|---|---|---|---|
| **AMD SEV-SNP** | **Verified** | The pinned AMD Root Key of the chip's generation (Milan, Genoa - also Bergamo and Siena - Turin), through the VCEK from AMD KDS | Verified end to end on an AMD EPYC 9135 (Turin): enrolment, periodic attestation, renewal, secret release, disk binding, cVM (Confidential VM) images (`occam-image`, whole and split keys), and the decision-plane guests' own signer evidence. `tcb_status` is `NotPublished`; the control is the operator floor, where the verifier carries one |
| **Intel TDX** | **Verified** | The pinned Intel SGX Root CA (Intel's root for TDX too), through the PCK certificate the quote carries | Verified on an Intel Xeon Gold 6542Y: a TD enrolled through the control plane attests every minute with Intel's verdict `UpToDate`; the whitelist value is the **TD measurement** `SHA-384("occam/tdx-td/v1\0" ‖ MRTD ‖ RTMR0 ‖ RTMR1 ‖ RTMR2)` (an MRTD alone is refused `403 OCCAM_ERR_007`); it can be computed from the image and stored `source = build`; whole-key and split-key `occam-image` TDs boot with their keys released, enrolled with their enrolment credential |
| NVIDIA GPU CC (`NVIDIA_*_CC`) alone | **Refused** | - | Refused by verifier-svc: "… alone is not attested: a GPU report binds no nonce of this service; send it inside a co-attestation". Listed in `tee_types_refused` |
| CPU + GPU co-attestation | **Admitted only with GPU evidence NRAS verified** (verified on hardware: a TD with eight NVIDIA HGX B300, `TDX_WITH_NVIDIA_GPU`, `UpToDate`); without GPU evidence, a CPU-only result | NVIDIA's NRAS for the GPUs, after the CPU half's own root | See [CPU + GPU co-attestation](#cpu--gpu-co-attestation): a composite result with GPUs carries `gpu_claims` under EAT profile v3; the agent reads its GPUs through NVML and sets their ready state through a root helper; the service's own verification (route B), a GPU policy refusal and a GPU image's weights key released on GPU evidence verified on hardware; a GPU in devtools mode refused by NRAS (route A) and by the service's own RIMs (route B), its measurements differing from NVIDIA's RIMs. Not verified yet: `SEV_SNP_WITH_NVIDIA_GPU`, the CC and devtools mode enforced by the policy. Listed in `tee_types_gpu_not_observed` |
| `AMD_MI300X` | **Refused** | - | No verifier of its evidence exists: "AMD_MI300X is refused: this service has no verifier of its evidence; enrol and attest the VM as SEV_SNP". Listed in `tee_types_refused` |
| Intel SGX | **Not supported** | - | Removed. What stays is the Intel PKI TDX needs, which Intel names after SGX - the Intel SGX Root CA, the PCK certificate's SGX extensions, the PCK CRL under `/sgx/certification/v4/`, the `sgxtcbcomponents` of a TDX TCB level, and the QE report, an SGX report body even in a TDX quote |

The CPU rows do not share one limit. **On SEV-SNP** the platform TCB cannot be
evaluated against manufacturer collateral because AMD publishes none - the
answer is `NotPublished` and the control is `OCCAM_SNP_MIN_TCB`. **On Intel**
the collateral exists and needs no credential, and the verdict is
Intel's: `UpToDate` on a live TDX attestation. There is no
operator floor over Intel's verdict. Both are set out under
[The TCB lock](#the-tcb-lock).

## Qualified platforms

Which processors oCCAM has been run on, and how far. A processor not listed
here is not refused: its evidence goes through the same checks. Not listed
means not run yet, never a known limit. oCCAM attests the confidential VM (a
TD on Intel, a SEV-SNP guest on AMD) running on the server, not the server's
host operating system.

| Processor | Sockets | Host OS measured | What was observed | Level |
|---|---|---|---|---|
| AMD EPYC 9135 (Turin) | 1 | Ubuntu 24.04 | The whole service: the decision plane, enrolment, periodic attestation, certificate renewal, key release, disk binding, cVM images in every key mode, confidential Kubernetes nodes | **Qualified end to end** |
| Intel Xeon Gold 6542Y (5th Gen Xeon Scalable, Emerald Rapids) | 1 | Ubuntu 25.10, QEMU 10.1, OVMF edk2 2025.02 | TDs enrolled and attested every minute, Intel's verdict `UpToDate`; TDX cVM images (whole and split keys); the TD measurement computed from the image (`source = build`); a confidential Kubernetes node | **Qualified end to end** |
| Intel Xeon 6767P (Xeon 6, Granite Rapids) | 2 | Ubuntu 26.04 | A TD with eight NVIDIA HGX B300 GPUs enrolled and attested `UpToDate`, CPU and GPUs together; the weights key released on GPU evidence | **Qualified, measurement observed only**: Ubuntu 26.04's TD firmware does not boot a TD, and the edk2-stable202605 firmware used instead is not modelled by `/compute` yet |
| Intel Xeon 6527P (Xeon 6, Granite Rapids) | 1 | Ubuntu 26.04 guest | One TD quote, accepted `UpToDate` by the verifier (kept as a test vector) | **Quote verified**: not run through the service |

Not run on any machine yet:

- **AMD EPYC Milan, Genoa and Siena** (Bergamo included): their AMD roots
  are pinned, their TCB layouts read and each has a floor of its own, but no
  report of these generations has been verified on hardware. A customer's
  EPYC 8224P (Siena) report reached the floor and was refused on it,
  before any AMD KDS request: whether KDS serves its VCEK under
  Genoa as expected has not been observed.
- **AMD EPYC Venice** (EPYC 9006): not supported, refused (no CPUID model,
  KDS product or AMD root pinned yet).
- **Multi-socket AMD**: nothing in the verifier depends on the socket count
  (the SEV-SNP single-socket policy bit is not required, since KVM never sets
  it), but no multi-socket host has been run.
- **Multi-socket 5th Gen Xeon Scalable**, such as the dual-socket High Grade
  servers, and **4th Gen Xeon Scalable (Sapphire Rapids)**: nothing in the
  TDX verification depends on the socket count (a dual-socket Xeon 6 is
  qualified above); not run yet.

**The host OS.** Any host that launches TDX or SEV-SNP guests produces
evidence oCCAM verifies. The host OS matters only for the measurement
computed in advance from the image (`source = build`): the TD's ACPI tables
come from the host's QEMU and its firmware enters RTMR0 and MRTD, so `/compute`
models exact builds (today Ubuntu 25.10's QEMU and OVMF for TDX). On another
host stack, register the measurement the VM reports at its first boot
(`source = observed`).

**How a platform is qualified.** The host audited
(`host-audit.sh`), configured and, on Intel, registered with Intel;
a guest launched and its evidence verified with its TCB verdict; then,
through the service, an enrolment with a credential, periodic attestation, a
certificate renewal, a key release and an `occam-image` cVM booted; and the
computed measurement where `/compute` models the host's firmware and QEMU.
Each row above says how far its platform went.

## Intel TDX

| Check | What oCCAM does |
|---|---|
| Quote parsing | **Yes** - version 4, `tee_type == 0x81` checked, and the report body's field offsets are asserted against the specification, field by field. Quote version 5 (TDX 1.5) with body type 3 is read too - a 648-byte TD report 1.5 after a 6-byte body descriptor, the quote signature over header, descriptor and body - accepted in the tests on two genuine quotes published by others (Emerald Rapids); a version-5 quote from a TD run with oCCAM has not been seen yet. Body types 1, 2 and 4, another size and a version above 5 stay refused as unknown formats |
| `MRSERVICETD` (version 5) | Must be zero, which the TDX module writes when no service TD is bound; any other value is refused, like `DEBUG`. A bound service TD (a migration TD sets the key the TD's state is exported under) is named by no policy and appraised by nothing here |
| QE Report binding | **Yes**, and deliberately **before** the quote signature is checked: until it passes, the key that signature verifies against is only whatever the quote carried. The QE Report is an **SGX** report body (Intel's format, even in a TDX quote), so its `report_data` sits at 320 - not at the TD body's 520 |
| Signature over the quote | **Yes** - ECDSA P-256, bound as above, hashed once (`Verifier::verify` hashes its own argument, and the message is passed unhashed) |
| PCK chain | **Yes** - real path validation, anchored on the **SubjectPublicKeyInfo**, so a certificate merely bearing the root's distinguished name is refused |
| Where the PCK certificate comes from | **The quote** - certification data type 6 wraps the QE report and a type-5 PEM chain for the key that signed it, so no network call is involved. Any other certification data type is refused and named |
| Behaviour on a missing TCB verdict | **Fail closed** - `TcbStatus::Unknown` is refused, logged as `TDX attestation refused on Intel's TCB verdict` with its `tcb_status`. Only `UpToDate` and `SwHardeningNeeded` are accepted |
| QE identity | **Checked** - MRSIGNER, ISVPRODID, masked MISCSELECT and ATTRIBUTES; a mismatch refuses, the QE's level joins the verdict |
| CRL | **PCK CA list and root CA list**, signature-checked; a listed serial is `Revoked`, a list that cannot be fetched does not refuse - the same trade as AMD |
| `MRTD` | **Read from offset 136.** MRTD covers the firmware (TDVF) only, **not** the kernel, initrd or command line, so it is not the whitelist value on its own: the whitelist value is the TD measurement `SHA-384("occam/tdx-td/v1\0" ‖ MRTD ‖ RTMR0 ‖ RTMR1 ‖ RTMR2)`, 48 bytes (`occam_shared::tdx_td_measurement`; the SDK's `occam.tdx_measurement` is the independent half). Read off the running TD (`source = observed`), or computed by `POST /enclaves/mrenclaves/compute?tee_type=TDX` from the OVMF, the memory size, the kernel's Authenticode SHA-384, the initrd's SHA-384, the command line and the three ACPI blobs' digests (`occam_shared::tdx_launch`, `source = build`), assuming an empty variable store; a computed value has been verified equal to a real TD's |
| `TD_ATTRIBUTES` | **Refused.** With `TUD.DEBUG` set, the host reads and writes the TD's memory, so the quote is valid, correctly signed, and attests nothing. `MIGRATABLE` (bit 29) refused too, like SEV-SNP's `MIGRATE_MA`, since the TD measurement covers no attribute and a migration TD bound after launch is visible in `MRSERVICETD` only on a version-5 quote; and `SEPT_VE_DISABLE` (bit 28) required, which every Linux TD sets (a Linux guest refuses to boot without it unless debuggable) and every TD quote seen so far carries |
| `MROWNER` | Read from offset 232 and handed to the policy engine as the quote's `mrsigner` value, so a policy's MRSIGNER whitelist, when it has one, is compared against it. Not in the result. The host passes it at TD creation and no key signs it, so it never admits on its own: a TDX result under a policy that lists no TD measurement is refused `measurement_not_whitelisted` (*not deployed yet*) |
| `XFAM` | **Parsed and logged** (`TDX quote parsed`), **not enforced and not in the result** - which extended features a workload may use is a tenant policy decision, not a property of a valid quote |
| `MRSEAM` / `MRSIGNERSEAM` | **`MRSIGNERSEAM` and `SEAMATTRIBUTES` checked against Intel's `tdxModule`, and the module's version against `tdxModuleIdentities`**. `MRSEAM` itself is compared against nothing |
| `RTMR0-3` | RTMR0 (launch configuration: TD HOB and the ACPI tables QEMU builds), RTMR1 (kernel) and RTMR2 (command line and initrd) enter the TD measurement; RTMR3 is left out, since the running TD may extend it. All five registers are returned as `cpu_claims.tdx`, so a mismatch can be attributed to one register |
| TCB status | **Both axes**, by the FMSPC in the quote's PCK certificate (`pck_ext`), signature-checked under the pinned root, `nextUpdate` enforced (`intel_collateral`, `intel_tcb`); no endpoint needs a subscription key: the SGX TCB components (Intel's naming) and PCESVN from the PCK certificate, `tdxtcbcomponents` against `TEE_TCB_SVN` (from index 2 when `TEE_TCB_SVN[1] > 0`), and the TDX module's own level - worst wins. `UpToDate` observed on live TDs attested every minute through the control plane. Two real TD quotes serve as test vectors: one from a 2023 platform, expected `Unknown` - below every level Intel publishes - and one from a Xeon 6527P, accepted `UpToDate`. No operator floor: only `UpToDate` and `SwHardeningNeeded` pass. A TD report 1.5 (version 5) is graded twice - on `TEE_TCB_SVN`, the TCB the TD was launched under, and on `TEE_TCB_SVN2`, the one it runs under now after a TD-preserving module update - and the worse verdict wins; the module of each must have an identity. Where Intel's QVL answers `TD_RELAUNCH_ADVISED` (launched out of date, running current), this service refuses `OutOfDate` until the TD is relaunched. `cpu_claims.intel_tcb` names the launch TCB; `TEE_TCB_SVN2` is in no claim |

> **Why the tests carry their own offsets.** A test that writes a quote
> through the same constants the code then reads cannot check those
> constants: the write and the read shift together and agree. The TDX tests
> carry their own `mod spec` of offsets written out from the specification,
> and assert that the layout closes on itself from byte 0 to byte 584.

## AMD SEV-SNP

The most complete path in the service, and the first exercised on
hardware. The tested host configuration is an EPYC 9135 Turin on Ubuntu
24.04.5, kernel `7.0.0-38-generic` with
`mem_encrypt=on kvm_amd.sev=1 kvm_amd.sev_es=1` (never `iommu=pt`, which
turns SEV-SNP off), SEV firmware API 1.58 build 6, and the BIOS's SEV-ES
ASID Space Limit set to 1007, which gives 1006 SEV-SNP ASIDs.

| Check | What oCCAM does |
|---|---|
| Report parsing | **Yes** - `REPORT_DATA` at `0x50`, `CURRENT_TCB` at `0x38` read, CPUID and `CHIP_ID` at the offsets `collateral_client.rs` records |
| VCEK retrieval | **Yes** - HTTPS only, fail-closed when unavailable; the cache key includes `chip_id`, and the `CHIP_ID` padding is trimmed so KDS names the right chip. The Turin `TCB_VERSION` layout (SNP at `[3]`, an FMC component at `[0]`) is decoded per generation. The VCEK of `CURRENT_TCB` is tried, then that of `REPORTED_TCB`; a VCEK is cached only once it verified the report, or chains and its own hwID and SPL extensions name the chip and level; AMD's CRL is cached only once its signature and `nextUpdate` hold; a level that cannot be obtained answers "unavailable" (retryable), not "bad signature". The cache key reads the TCB level as KDS is asked for it, so the reserved bytes of a TCB field make no new entry, and each verifier replica fetches at most 32 VCEKs at once, one more every 5 seconds: past that a fetch answers "unavailable" (retryable), a cached VCEK is never held back |
| Signature | **Yes** - endianness handled, key extracted from the certificate, hashed once |
| VCEK to ASK to ARK chain | **Yes** - to the pinned ARK **of the chip's own generation**. The ASK is deliberately *not* pinned: it must arrive from KDS and be verified as any other intermediate, so an empty chain fails |
| `GUEST_POLICY` | **Yes** - bits 17, 18, 19 and 20 all handled |
| Processor generation | **Milan, Genoa, Turin** for the chain: Bergamo and Siena resolve to Genoa because their VCEKs are issued under the **Genoa ARK** - which is why three roots are pinned and not five. An unrecognised family/model is an error, not a default. **For the floor and the platform shown, four**: Milan (family 19h, models 00h-0Fh, EPYC 7003), Genoa (19h, 10h-1Fh, EPYC 9004), Siena (19h, A0h-AFh, EPYC 8004; Bergamo, EPYC 97x4, has the same model) and Turin (1Ah, 00h-1Fh, EPYC 9005), each held to a level of its own and named in `cpu_claims.tcb_posture.platform`. **Venice** (EPYC 9006) is not supported: its CPUID model, AMD KDS product and AMD root are not pinned here, so its report is refused: not admitted by a floor per generation, and its chain could not be checked anyway |
| `MEASUREMENT` | Parsed, passed to the policy engine, compared on all 48 bytes, exactly, so a 64-hex row matches nothing. A `source = build` row is computed by the service from the image artefacts (`POST /enclaves/mrenclaves/compute`) and matched the silicon's report, all 48 bytes |
| TCB status | **`NotPublished`.** AMD publishes no signed TCB feed to evaluate against; see [The TCB lock](#the-tcb-lock). It is that constant whatever the verifier's VCEK cache row says. Two report-internal checks and an operator floor stand in: the reported and committed TCB may not exceed the platform's **current** TCB, and `OCCAM_SNP_MIN_TCB` enforces a floor on the committed TCB and on the launch TCB - unset means unchecked. A report not requested at `VMPL` 0 is refused. The decision-plane guests take the floor from their build (`--snp-min-tcb`), not from the chart: ask the operator which floor they carry ([Limitations](limitations.md#the-attested-decision-plane-and-signed-policies)) |
| Reported vs current TCB | **Yes** |
| Chip revocation | **The VCEK's ASK is checked against the AMD KDS CRL**, the ARK's list of revoked ASKs: the list must name the ASK's issuer and verify under that certificate only; a VCEK under a revoked ASK refuses the report it signed, also when the list on hand is past its `nextUpdate` and a fresh one cannot be fetched. AMD publishes no list of revoked VCEKs. A list fetched from KDS that is already past its `nextUpdate` refuses the report. A CRL that cannot be fetched does not refuse - KDS rate-limits hard, and failing closed on it would refuse the fleet |
| Report version | **Up to 5** (`MAX_REPORT_VERSION`). Version 5 is what an EPYC 9135 Turin emits on kernel 7.0, and it is accepted |

**Collateral needed:** AMD KDS - VCEK per chip and TCB version, the ARK/ASK
chain, and the revocation list.

**A committed test vector** exists: `verifier-svc/tests/fixtures/amd/live/`,
a real Turin report with its VCEK and chain, verified by
`snp_live_vector_from_a_real_epyc_verifies` (an `#[ignore]`d test, run with
`-- --ignored snp_live_vector`) and by the Python SDK.

## The TCB lock

Every CPU row above ends the same way, so it is worth stating once, plainly.

### One word, two different things

"TCB" names two mechanisms in this service that have almost nothing to do with
each other. They are checked by different services, at different moments, and
one of them is optional.

```text
  SNP report                  ┌──────────────── verifier-svc ────────────────┐
  ┌──────────────┐            │                                              │
  │ REPORTED TCB │───────────▶│ consistency  reported ≤ current              │
  │ CURRENT  TCB │───────────▶│              committed ≤ current             │  always
  │ COMMITTED TCB│──┐         │                                              │
  └──────────────┘  │         │ FLOOR        committed ≥ OCCAM_SNP_MIN_TCB   │  only if set
                    └────────▶│              → violation = OutOfDate, refused│
                              └──────────────────────────────────────────────┘
                                                     │
                                      tcb_status ────┘  (a VERDICT, not a number)
                                          │
                                          │  SEV-SNP → always `NotPublished`
                                          │  TDX     → Intel's signed verdict
                                          │            (UpToDate, observed live)
                                          ▼
                              ┌──────────── policy-engine ────────────┐
                              │ tcb_policy.accepts(tcb_status)        │
                              │   strict      UpToDate only           │
                              │   standard    + SwHardeningNeeded     │
                              │               + NotPublished          │
                              │   permissive  everything but Revoked  │
                              └───────────────────────────────────────┘
```

**The floor is arithmetic.** An SEV-SNP report carries four security patch
levels - `bl` (PSP bootloader), `tee` (PSP OS), `snp` (SNP firmware), `ucode`
(CPU microcode). `OCCAM_SNP_MIN_TCB="bl,tee,snp,ucode"` is the minimum you
accept for each, compared **component by component** - not as one number,
which is what the test `at_least_is_component_wise_and_not_lexicographic`
exists to prevent. AMD raises one of these when it publishes a fix; a machine
still at the old value still carries the flaw, and raising your floor is how
you stop attesting it.

**A level per generation.** AMD numbers each generation's levels on a scale of
its own: a Siena part at `snp=28 ucode=28` and a Turin part at `snp=1
ucode=71` say nothing of each other, and a single floor in Turin's numbers
refused every Siena part on its microcode (a customer's EPYC 8224P). The
floor may therefore name a level per generation,
`OCCAM_SNP_MIN_TCB="Turin=0,0,1,71;Genoa=0,0,30,0;Siena=0,0,30,0;Milan=0,0,31,0"`
(the operator's region value; Genoa, Siena and Milan at the SEV firmware of
AMD-SB-3059's fix the baseline names): a report is held to the level of the
generation its CPUID names, and a generation the floor does not name, or a
report that names none, is refused (`OCCAM_ERR_008`, the sentence naming the
generations admitted). The discovery document publishes both forms,
`snp_tcb_floor.components` for one level and `snp_tcb_floor.by_generation` for
a level per generation.

**Turin's fifth level.** A Turin
report also carries `fmc` (the firmware's first mutable code). The verifier
reads it, compares it between reported, committed and current like the other
four, and `OCCAM_SNP_MIN_TCB="bl,tee,snp,ucode,fmc"` floors it; a
four-component floor keeps its meaning, and a fifth component is ignored for
a Milan or Genoa report, which has no FMC. The floor is also held to the TCB
level whose VCEK signed the report, not only to committed. The Attestation
Result carries it too, as `fmc` in each level of `cpu_claims.snp_tcb` on
Turin, absent on Milan and Genoa (see
[the EAT profile](eat-profile.md#claims-specific-to-this-profile)).

It is compared against **committed**, not reported. `reported` describes this
one report at this instant; `committed` is the level the firmware has promised
never to drop below. A floor on the first admits a platform that falls back the
moment the report is signed - a floor on the second bounds what happens next.
All four levels (`reported`, `current`, `committed`, `launch`) are emitted in
the result as `cpu_claims.snp_tcb`, so a Relying Party can apply its own floor.

Setting the floor to what the fleet runs today forbids regression and nothing
more. It does not protect against a flaw published tomorrow; that is a decision
to revisit when AMD publishes, which is why the value is an environment
variable and not a constant compiled in.

**The status is a verdict**, and it needs the manufacturer. That is the lock.

### Where the two paths stand

| | `tcb_status` | Why |
|---|---|---|
| SEV-SNP | **`NotPublished`** | AMD publishes no equivalent of Intel's signed `/tcb?fmspc=` feed: KDS issues a VCEK for whatever TCB you ask for, and issuing one is not an assertion that the level is current. That is an absence at the manufacturer, not a failure here, so it is not `Unknown` |
| TDX | **Intel's verdict** - observed (`UpToDate`) | The PCK certificate is carried by the quote and validated to the pinned Intel root with no network call. The TCB info and the QE identity are served by Intel PCS to anyone - every endpoint answers with no `Ocp-Apim-Subscription-Key`. `intel_collateral` fetches, verifies and caches them; live TDs receive `UpToDate` |

On TDX the result carries what Intel's verdict rests on as
`cpu_claims.intel_tcb` - the PCK certificate's FMSPC, PCE and SGX TCB SVNs,
the TD's `tee_tcb_svn`, the TCB info document (`issue_date`, `next_update`,
evaluation data number), the level matched with Intel's `status`, `tcb_date`
and `advisory_ids`, the TDX module's level and `qe_status` - so a Relying
Party can apply its own rule rather than trust one word (see
[the EAT profile](eat-profile.md#claims-specific-to-this-profile)).

`intel_collateral` logs `Intel collateral appraised` with `qe_status`,
`platform_status` and `tcb_status`, and names a fault as `Intel TCB info
unusable`, `no copy of this Intel document` or `Intel CRL unusable -
revocation NOT checked`.

What this does **not** mean, on either path: it is not a bypass of the
evidence. A quote whose signature, QE binding or certificate path fails is
still refused, and a cache miss still fails closed. What it means is narrower
and still serious - **the one claim about the platform's patch level is not
a manufacturer's statement on SEV-SNP.** On TDX it is Intel's, observed live.

### What it costs you

**On SEV-SNP, nothing.** `NotPublished` is accepted by `standard`, which is the
schema default, so a policy created without thinking about TCB works. `strict`
refuses it, deliberately - `strict` means the TCB must be *proven* current,
that proof cannot exist on a platform whose manufacturer publishes nothing,
and an operator asking for it should be refused rather than quietly handed a
weaker guarantee under the same name.

A satisfied floor does **not** report `UpToDate`: that would claim
manufacturer-verified currency on the strength of a number an operator typed.
`NotPublished` claims nothing about currency at all.

**On TDX, nothing either - and `strict` can pass.** Intel publishes a
verdict: `UpToDate` is observed, which `strict` accepts and which it refuses
on every SEV-SNP attestation. That verdict is read from Intel's standard TCB
info, which lags the evaluation Intel publishes early (`update=early`): when
last read, the standard feed (evaluation 20) called this deployment's TDX
hosts `UpToDate` while the early one (evaluation 22) lists advisories
against them. `UpToDate` is Intel's word on the standard feed, not "current".
An Intel verdict other than `UpToDate` or `SwHardeningNeeded` refuses. To
demand more, use the TCB posture (`cpu_claims.tcb_posture`), judged against
oCCAM's signed baseline and its Intel entries read from the newer evaluation,
and a policy's posture requirement; for TDX it is deployed and observed (a
TDX enclave read `behind` while Intel's verdict said `UpToDate`).

**Intel SGX** is not supported: it was removed, its verifier
never having run against an SGX quote.

### And `verified` is not this

An enclave reaching `status = verified` is **not** a statement about those four
numbers. `attest.rs` sets it from `verify_success`, which is the conjunction of
everything:

```text
verified  =  signature P-384 chains to AMD's pinned ARK
          ∧  server nonce present in REPORT_DATA   (SHA256(nonce ‖ enclave_id),
                                                    then zeros or SHA256(encryption_pubkey))
          ∧  nonce unspent, unexpired, issued to this enclave
          ∧  SINGLE_SOCKET policy bit, unless lifted
          ∧  reported ≤ current  ∧  committed ≤ current
          ∧  committed ≥ floor                     (only if a floor is set)
          ∧  agent presents a valid mTLS identity, enclave and certificate not revoked
          ∧  policy passes      (the tenant's signed set when it has a key -
                                 an uncovered enclave is refused; otherwise
                                 the bound policy, only if one is attached)
```

Any single term false gives `stale`. The TCB contributes two of those terms,
one of which is off by default - which is why "the TCB is fine" and "the
enclave is verified" answer different questions.

On TDX the TD measurement (MRTD and RTMR0-2) measures the OS as well as the
firmware, and can be computed from the image (`source = build`). On AMD the
floor is the control, and it has been watched refusing on the verifier pods;
the decision-plane guests carry the same value, measured into their archive.

## NVIDIA GPU confidential computing

A GPU-only type is **refused**: `NVIDIA_B300_CC`, the only one left, binds
no nonce of this service. B300 is the only GPU model a policy may list. A
GPU is attested only inside a composite type, by route A: **NVIDIA's Remote
Attestation Service (NRAS) verifies each GPU, and this service verifies
NRAS's signed answer** (verified on hardware: a TD with eight B300,
`TDX_WITH_NVIDIA_GPU`, `UpToDate`, eight GPUs verified by NRAS, `hwmodel`
`GB110`).

| Check | What oCCAM does |
|---|---|
| A GPU's report, its signature, its nonce and FWID, its device chain and OCSP status, its RIMs and measurements | **Delegated to NRAS** (route A): NRAS's answer is verified here (ES384 under NRAS's keys, its chain, issuer, validity window, `eat_nonce` the GPU nonce, claims version 4.0, one token per GPU) and its claims read into the GPU verdict; under route A this service checks none of these itself; route B, the service's own verification, is an operator's choice (see Security notes below) |
| The GPU TCB verdict | `occam_shared::gpu_tcb` over NRAS's claims, **before any policy**: only `UpToDate` passes; `Unknown`, a revocation, a `certificateHold` and evidence or references that do not verify are refused, `permissive` included (`fail_code` `gpu_tcb_unknown`, `gpu_revoked`, `gpu_certificate_on_hold`, `gpu_evidence_unverified`); an answer that does not verify is `nras_answer_unverified`; NRAS unreachable is a `503`, nothing recorded |
| The GPUs' CC and devtools modes, NVLink, NVSwitch, HBM | **Not asserted** (EAT profile v3's `not_asserted`); a GPU in devtools mode is not refused by oCCAM's policy today: the per-GPU facts reach the policy engine, but no source this service verifies carries a GPU's mode, so `gpu_dev_mode_refused` has nothing to read: the comparison of its measurements decides, and it refuses one under route A (NRAS) and under route B (verified on hardware: eight B300 in devtools mode, every attestation `gpu_evidence_unverified`, their measurements differing from NVIDIA's RIMs) |

`/.well-known/attestation-service` lists the two composites under
**`tee_types_gpu_not_observed`**, `NVIDIA_B300_CC` and
`AMD_MI300X` under `tee_types_refused`, and `tee_types_unverified_gpu` is
empty; its `caveats.gpu_verification` says how the GPUs are verified and what
NVIDIA receives.

> **Market note.** On the GPU, everyone delegates to NVIDIA: Azure, GCP and
> Intel Trust Authority all use the NVIDIA Remote Attestation Service or its
> embedded local verifier. oCCAM does the same by default (route A); its own verification of the RIM
> signature and reference values (route B) is available to an operator who
> selects it, and has been verified on hardware with eight B300.

## CPU + GPU co-attestation

**Deployed, and verified on hardware under Intel TDX.**
`SEV_SNP_WITH_NVIDIA_GPU` and `TDX_WITH_NVIDIA_GPU` are admitted with their
GPUs verified by NRAS; a composite result with GPUs is signed under EAT
profile v3 with `gpu_claims`, and one without GPU evidence is a CPU-only
result. A TD with eight NVIDIA HGX B300 passed every minute, `UpToDate`, its
eight GPUs verified by NRAS (route A): EAT profile v3, eight `gpu_claims`,
`hwmodel` `GB110`, driver 595.58.03, VBIOS `97.10.86.00.0B`; it passed again
under a policy with a signed GPU part. The agent sets the GPUs' ready state
itself through a root helper. Also verified on hardware: route B verifying
the eight GPUs (`verdict_source` `local`); a policy's VBIOS list without the
GPUs' version refusing them `gpu_requirement_not_met`; NRAS cut answered
`503 OCCAM_ERR_012`, nothing recorded, the agent backing off; and a GPU
image built with `occam-image`, its TD measurement computed by the service
(`source = build`), booted with its eight GPUs, the root and `/data` keys
released by its initramfs's CPU-only result and its weights key released on
GPU evidence. Not verified yet: a `SEV_SNP_WITH_NVIDIA_GPU` enclave, route B
in air-gap mode, and the CC and devtools mode enforced.

| Check | What oCCAM does |
|---|---|
| Enrolment | On the CPU quote, verified as the composite's CPU half; the enclave recorded under the composite type. The type is read from the request and the measurement checked: the measured profile of a GPU image declares it (`OCCAM_TEE_TYPE`), and a node enrolled under it gives a composite result only with its GPUs verified |
| Attestation with GPU evidence | `POST /v1/attest` takes `co_attestation`: from a composite enclave only, with `encryption_pubkey`, 1 to 16 evidences, `arch` BLACKWELL only, a report of at most 12 288 bytes and a chain of at most 9 216, checked before the server nonce is spent (a `400` otherwise). The CPU quote is verified first, then every GPU by NRAS; all or nothing. The result carries `gpu_claims` under EAT profile v3, `cpu_claims.tee` the CPU half |
| Attestation without GPU evidence | A **CPU-only result**: the composite `tee_type`, `cpu_claims.tee` the CPU half, `gpu_claims` `null`, profile v2. What a GPU image's initramfs gets. Only a policy's `gpu_required` and a secret's `require_gpu_evidence` (release condition 13) refuse it: **check `gpu_claims` before trusting a composite `tee_type`** (`occam.require_gpu`) |
| Binding between the CPU and the GPU | The quote commits to the evidence: `SHA256(server_nonce ‖ enclave_id) ‖ SHA256("occam/attest-gpu/v1\0" ‖ encryption_pubkey ‖ evidence_digest)` (`occam_shared::gpu_binding`), recomputed by api-gw from the evidence it receives and held to the verified quote; every GPU signs one GPU nonce derived from the server nonce and the enclave. A swapped evidence is refused, as the tests show; it cannot be provoked on a live node (the agent's mTLS identity never leaves its memory) |

## Not supported

| | |
|---|---|
| Intel SGX | Removed |
| Arm CCA | Not implemented. Supported by Confidential Containers Trustee and by Veraison |
| IBM Secure Execution | Not implemented |
| TPM / vTPM, measured boot | Not implemented. Covered by Azure, AWS NitroTPM and Keylime |
| AWS Nitro | Out of scope - a proprietary format with no vendor root available |

## When evidence is refused

The precise reason is in verifier-svc's log; the attestation record's
`fail_reason` carries the verifier's message with its error code. An
enrolment or a renewal answers by the class of the refusal:

- a refusal of the platform's TCB - the rows *Floor violation (`OutOfDate`)*
  and *TDX attestation refused on Intel's TCB verdict* below, `Unknown`
  included, and a VCEK under an ASK AMD revoked - is `400 OCCAM_ERR_008`,
  with a message that names the status and its cause (Intel's verdict on
  the platform level, the TDX module and the Quoting Enclave, Intel's
  collateral not obtained, the SEV-SNP level against the floor) and says no
  policy admits it ([every sentence](api-reference.md#when-the-platforms-tcb-is-refused));
- verifier-svc unreachable or unable to decide (collateral not fetched, a
  cache or key service down) is `503 OCCAM_ERR_012`, and its audit entry not
  stored `503 OCCAM_ERR_016`: the agent retries both;
- every other refusal of the quote by verifier-svc is `400 OCCAM_ERR_001`
  "Quote verification failed".

These three are decided before the enrolment nonce is spent, and none is
audited (the tenant is not known before the quote verifies). The first row,
`403 OCCAM_ERR_007`, is decided after: the nonce is spent and the refusal is
an `enrollment.rejected` entry. No answer names a measurement.

| Refusal | TEE | Cause | Fix |
|---|---|---|---|
| `403 OCCAM_ERR_007` at enrolment | both | The measurement is not on the tenant's whitelist - on TDX, often an MRTD registered instead of the TD measurement | Register the TD measurement (`td-measurement.hex`, or `/compute?tee_type=TDX`); on SEV-SNP the full 96-hex `MEASUREMENT` |
| `UnknownQuoteFormat` | both | A report version outside 2..5 (SEV-SNP); a TDX quote version other than 4 and 5, or a version 5 whose body is not a 648-byte TD report 1.5 (body type 3) | Use a supported host and kernel; a version-5 body of type 2 or 4 is not accepted |
| `SNP policy DEBUG enabled (bit 19)` / `MIGRATE_MA enabled (bit 18)` | SEV-SNP | A debuggable or migratable guest | Launch without them |
| `SNP policy SINGLE_SOCKET not set (bit 20) …` | SEV-SNP | verifier-svc requires bit 20 by default, and no KVM guest can set it | The operator lifts it with `OCCAM_SNP_REQUIRE_SINGLE_SOCKET=false` (configured at deployment) |
| `reported TCB exceeds the platform current TCB` / `current TCB is below the committed TCB` | SEV-SNP | An inconsistent report | Investigate the host firmware |
| `TCB status not acceptable per policy` | both | A `strict` policy meeting `NotPublished` (every SEV-SNP result), or an Intel verdict the policy refuses | Use `standard` on SEV-SNP, with `OCCAM_SNP_MIN_TCB`; patch a TDX platform |
| Floor violation (`OutOfDate`) | SEV-SNP | The committed TCB, or the launch TCB, is below `OCCAM_SNP_MIN_TCB` | Update the host's firmware and microcode; a guest launched before the update is relaunched |
| `SNP report VMPL is not 0` | SEV-SNP | The report was asked below VMPL 0 | Ask it at VMPL 0, configfs-tsm's default |
| `TD_ATTRIBUTES.DEBUG is set` | TDX | A debug TD: the host can read and write its memory | Launch with debug off |
| `TD_ATTRIBUTES.MIGRATABLE is set` / `SEPT_VE_DISABLE is clear` | TDX | A migratable TD, or one whose #VE the host can inject | Launch without MIGRATABLE, with SEPT_VE_DISABLE |
| `TDX attestation refused on Intel's TCB verdict` (log) | TDX | Intel's verdict is neither `UpToDate` nor `SwHardeningNeeded`, or `Unknown` (collateral not obtained) | Patch the platform; for `Unknown`, check verifier-svc's access to Intel PCS |
| `Report data mismatch` | both | The quote does not commit to this service's nonce and enclave (or the encryption key sent) | A replay or a broken agent: re-enrol |
| `… alone is not attested: a GPU report binds no nonce of this service` | GPU | A GPU-only type | Use a composite type, the GPU evidence inside `co_attestation` |
| `co_attestation is accepted only from an enclave of type SEV_SNP_WITH_NVIDIA_GPU or TDX_WITH_NVIDIA_GPU`, `gpu_evidence[i]: arch must be BLACKWELL, …` and the other rules of `co_attestation` (a `400`, not a recorded refusal) | any | `POST /v1/attest` with `co_attestation` under a CPU type, without `encryption_pubkey`, or outside the bounds | Send GPU evidence from a composite enclave only, Blackwell GPUs only, within the bounds |
| `The GPU evidence could not be verified now; retry later` (`503 OCCAM_ERR_012`, nothing recorded) | composite | NRAS unreachable, slow, rate-limited or refusing this service's request, its breaker open, or air-gap mode | Retry after `Retry-After`; the agent backs off by itself. If it persists, verifier-svc's log names NRAS's fault (Runbook 16 of the operator's incident response) |
| `NRAS's answer for the GPU evidence does not verify …` (`fail_code` `nras_answer_unverified`), or one of the four GPU codes (`gpu_tcb_unknown`, `gpu_revoked`, `gpu_certificate_on_hold`, `gpu_evidence_unverified`) | composite | NRAS's answer or a GPU's verdict refused before any policy | By the code: [Statuses](statuses.md#refusal-codes) |
| `AMD_MI300X is refused: this service has no verifier of its evidence; …` (`fail_code` `tee_type_refused`) | MI300X | `AMD_MI300X` | Enrol and attest the VM as `SEV_SNP` |

## Security notes

- **A composite `tee_type` alone attests no GPU.** A composite result
  with GPUs names EAT profile v3 and carries `gpu_claims`; a CPU-only
  composite result names v2 with `gpu_claims` `null`. Require the GPUs
  (`occam.require_gpu`), never the type. An `AMD_MI300X` GPU is not
  attested (the type is refused). Composite results have been verified on
  hardware (a TD with eight B300); the discovery document still lists the
  composites under `tee_types_gpu_not_observed`, a key of the build.
- **A debug guest is refused on both CPU TEEs**: its quote is valid, signed,
  and attests nothing.
- **A CRL that cannot be fetched does not refuse**, on AMD and Intel alike -
  KDS rate-limits hard, and failing closed would refuse the fleet. A listed
  serial does refuse.
- **On a GPU, an OCSP answer that cannot be obtained refuses** - deliberately
  the opposite of the CPU's CRL: no answer, online or cached, makes the
  GPU's status `Unknown`, refused before any policy, `permissive` included
  (`gpu_tcb_unknown`; `occam_shared::gpu_tcb`, called by route A, `UpToDate`
  verified on hardware). Under route B (`OCCAM_GPU_ROUTE=local`, the
  service's own verification of NVIDIA's RIMs, OCSP and measurements,
  verified online on hardware) each OCSP answer verified is cached until its
  `nextUpdate` (24 hours for NVIDIA's) and verified again on every read; in
  air-gap mode only the cache serves, and a RIM not cached refuses too, its
  own sentence under `gpu_tcb_unknown`
  ([how long NVIDIA's collateral is cached](../../as-built/nvidia-collateral-cache.md)).
- **On TDX, pin the TD measurement, not the MRTD**: the MRTD covers the
  firmware only, and an approved MRTD alone would admit any OS on it. RTMR3
  is covered by nothing.
- **On SEV-SNP, a floor has to be set where the verifier runs**:
  `NotPublished` says nothing about currency, and unset, `OCCAM_SNP_MIN_TCB`
  checks nothing - ask the operator whether the decision-plane guests are
  built with one. A Relying Party can hold `cpu_claims.snp_tcb` to
  its own floor.

## Go further

- [EAT profile](eat-profile.md) - what a result asserts, and what it does not
- [Attestation result claims](attestation-result-claims.md) - `snp_tcb`, `intel_tcb`, `tdx`
- [Statuses](statuses.md#tcb-status) - every `tcb_status` value
- [Concepts](../concepts.md)
- [Enroll a TEE node](../how-to/enroll-a-tee-node.md)
- [Define an attestation policy](../how-to/define-an-attestation-policy.md)
- [Run air-gapped](../how-to/run-air-gapped.md) - what collateral to mirror
- [Limitations](limitations.md)

## Not yet available

- **GPU attestation breadth.** A `SEV_SNP_WITH_NVIDIA_GPU` enclave, route B
  in air-gap mode, and the GPUs' CC and devtools mode enforced by the
  policy have not been verified. Tracked in
  [known gaps](../../as-built/known-gaps.md) and the
  [capability matrix](../../as-built/capability-matrix.md).
- **`AMD_MI300X` GPU attestation**: the type is refused while no verifier
  of its evidence exists.
- **The GPU-only refusal and the `tee_type` mismatch `400` watched on the
  live service**: deployed and unit-tested, not provoked live.
- **A TDX quote version 5 (TDX 1.5) from a TD run with oCCAM**: the
  verifier reads version 5 with body type 3, proven on two genuine quotes
  published by others; a version-5 quote takes a TD-preserving module
  update under a running TD, or a bound service TD, and one from a TD run
  with oCCAM has not been seen. Still not available: body types 2 (a TD
  report 1.0 in a version-5 envelope) and 4 (TD report 1.5 Ex), a TD with a
  bound service TD (refused), and `TEE_TCB_SVN2` in the result.
- **An `MRSEAM` comparison** and **`XFAM` in the result or a policy**: the
  first is compared with nothing, the second only logged.
- **An operator floor over Intel's verdict**: only `UpToDate` and
  `SwHardeningNeeded` pass, and nothing can demand more; apply your own rule
  to `cpu_claims.intel_tcb`.
- **TDX breadth**: three Intel platforms run (see
  [Qualified platforms](#qualified-platforms)), one OVMF build and one QEMU
  version (Ubuntu 25.10's) modelled by `/compute`; a variable store persisted on
  the guest's ESP (`NvVars`) moves RTMR0 and is not modelled by `/compute`.
  Tracked in the [capability matrix](../../as-built/capability-matrix.md).
- **A TDX host's quote service that keeps quoting on its own.** Intel's QGS
  (1.27, measured) stops producing quotes 7 days after it starts: its cached
  PCK certificate expires, it asks Intel PCS again with a zero PPID, Intel
  refuses, and every quote of every TD on the host fails until `qgsd` is
  restarted. A watchdog the TDX host configuration installs restarts it
  within a minute of the first failed quote; the cause, in Intel's software,
  stays.
- **Arm CCA, IBM Secure Execution, TPM/vTPM**: not planned.
