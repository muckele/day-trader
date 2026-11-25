# Stage 2 — design decisions for the real M4 gate

**Status: APPROVED 2026-11-25.**
- **Owner's words:** "Approve all", in reply to "Do you approve the 21 Stage 2 decisions as recommended?".
- **What was approved:** every recommended option, S2-D1 to S2-D21, exactly as written below (text of fix round 2, `f1a345e`). It covers design direction only.
- **What still needs separate approval:** every real action (push, construction, download, signing, VM start) remains its own owner-approval stop in the session where it runs. So does any Phase 4 contract amendment.

- **Revision:** in the folder `~/day-trader-evidence/production-acceptance-tooling/20261125T170349Z-stage2-plan/`:
  - fix round 1 answers the independent review `plan-review.md` (REJECT: Critical 2, Important 12, Minor 16);
  - fix round 2 answers the scoped re-review `plan-rereview.md` (N1–N8 and m7).

  The finding-by-finding record is in the plan author's report in the same folder.
- **What approval would cover:** design direction only, as with `docs/STAGE1_REMEDIATION_DECISIONS.md`. Every real action (push, construction, download, signing, VM start) stays its own owner-approval stop in the session where it runs (RELPLAN:13).
- **The plan written against the recommended options:** `docs/superpowers/plans/2026-11-25-stage2-real-m4-gate.md`.
- **Unchanged by any option here:**
  - the threat model (trusted host, hypervisor, guest kernel, bootstrap, controller, proxy and broker; untrusted webpage and Chromium family: AMEND:23-29);
  - the PAPER-only and no-live-trading rules;
  - decisions E1–E7 and contract C1–C9;
  - accepted M2 code (`EgressBroker.swift` as accepted at `35daf35`).

## Background

Stage 2 is the first **real** M4 gate. The synthetic kernel-role/topology bootstrap gate (original plan Tasks 8–10 plus the bootstrap composition v1 amendment) must pass:
- inside a real AArch64 Linux VM with no network device,
- booted by the Swift host through Apple's Virtualization framework on this Mac,
- with a recorded receipt and an independent review.

Sources: RELPLAN:104-116; PLAN:472, :476; `.superpowers/sdd/2026-09-30-production-acceptance-controller/m4-disposition-20261117/disposition.md:20-22`.

The code at `c61b11b` cannot pass that gate. The reasons, with `file:line` citations, are in two research files. This document re-checked every fact a recommendation rests on:
- `~/day-trader-evidence/production-acceptance-tooling/20261125T170349Z-stage2-plan/research-m4-gate.md` (RM)
- `~/day-trader-evidence/production-acceptance-tooling/20261125T170349Z-stage2-plan/research-c10-classification.md` (RC; it numbers the 85 C10 bullets C10-01…C10-85)

**Shorthand:**

| Short name | Document |
|---|---|
| DESIGN | `docs/PRODUCTION_ACCEPTANCE_CONTROLLER_DESIGN.md` |
| PLAN | `docs/superpowers/plans/2026-09-30-production-acceptance-controller.md` |
| AMEND | `docs/BOOTSTRAP_COMPOSITION_V1_AMENDMENT.md` |
| CONTRACT | `docs/STAGE1_REMEDIATION_CONTRACT.md` |
| RELPLAN | `docs/mvp-release-plan.md` on `codex/owner-paper-mvp` |
| KSRC | `~/day-trader-references/m4-linux-aarch64-offline-repair-20261002T181543Z/linux-6.8.tar.xz` (SHA-256 `c969dea4…65f3`), read by streaming members, never extracted |

Paths that start with `guest/`, `tests/`, `host/` or `appliance/` are under `tooling/production-acceptance/`. "Original Task N" means the 2026-09-30 plan's task; "plan Task N" means this Stage 2 plan's. **INFERENCE** marks a conclusion not read directly from this repository or KSRC.

## Summary

The IDs are stable from the first draft. Order of blocking: S2-D2, S2-D1, S2-D21, S2-D4, S2-D5 and S2-D20 block the most work.

| ID | Question | Recommendation | Main plan tasks |
|---|---|---|---|
| S2-D1 | What does the Stage 2 gate prove, and how are receivers satisfied with no network device? | A: pre-browser profile `NETWORKLESS_V1`. The vsock receiver is observed. IP receiver rows are *attested* from the zero-NIC configuration, with null counts and pinned non-loopback endpoints. M4 passes for this profile only. | 1, 9, 13, 15, 25, 26 |
| S2-D2 | How does the native event source get a delivery fence? | B: an owner-sent audit user message as the marker (a non-syscall record), with conditions F2–F7 | 2, 3, 4 |
| S2-D3 | How are the new semantics pinned without changing the v1 reference? | A: `bootstrap-event-reference-v2.json` in v1's shape, its own digest and pins | 2, 18 |
| S2-D4 | How do the probe epoch's own SIGSYS deaths coexist with boot `audit=1` (X1)? | A: keep the order; admit exactly the expected same-pid {1326, 1701} pair during the install drain (an explicit exception to P86(c)) | 4, 9, 23 |
| S2-D5 | Where is the appliance built? | B, with conditions: a pinned remote ARM64 CI runner, network-isolated build, two-run reproduction; C as the fallback if GitHub must stay outside the guest trust base | 18, 19, 24 |
| S2-D6 | Which guest kernel? | A: pinned upstream 6.8, `allnoconfig` plus a committed fragment with every Kconfig parent, checked after generation | 18, 19 |
| S2-D7 | Boot command line and appliance init | A: kernel-mounted root, devtmpfs automount, pinned Python init that silences stdio first, `audit=1 loglevel=4` | 11, 14 |
| S2-D8 | Host–guest bootstrap transport | A: framed records on the private serial pipe, opened by a guest READY record | 12, 13 |
| S2-D9 | Port 4050 in Stage 2 (X4), and the broker channel set with no broker (I6) | A: a receiver-only listener plus an inert, validated, never-written broker channel set | 13, 14 |
| S2-D10 | How is `acceptance-host` signed? | A: ad-hoc signature with the virtualization entitlement | 14, 20, 24 |
| S2-D11 | Node role descriptors (C10-03) | A: measure on ≥2 boots, then an exact per-role profile | 7, 21, 23 |
| S2-D12 | Measuring the S2-MEASURE assumptions | A: a fixed measurement mode that can never mint admission | 15, 16, 21 |
| S2-D13 | Guest Python runtime | A: CPython 3.12.2 from source, with a library-closure check | 18, 19 |
| S2-D14 | Root filesystem and archive normalization | A: Ubuntu Base 24.04 arm64 plus a four-rule normalization tool | 18, 19 |
| S2-D15 | The 16 helper samples | A: static nolibc sources; generated AArch32 ELF; distinct exit codes; two named privilege markers | 10, 18 |
| S2-D16 | P92 composed-drain fix | (b): `_install` returns only after its marker closes the drain | 4 |
| S2-D17 | IP-family probe outcome on a loopback-only guest | Measure first; direction: a `NO_ROUTE` basis for exactly the measured operations | 10, 21, 23 |
| S2-D18 | `filter_digest` read-back (C10-05) | A: no read-back; a receipt residual | 15 |
| S2-D19 | How many VM boots one approval covers | A: up to 5 measurement boots per exact artifact set; the gate boot alone | 21, 25 |
| S2-D20 | How the host establishes the seven installed programs (the native `InstalledExecutableInventory`) | B: construction-side read-back from the built image, plus the guest's runtime pin check against host-sent pins | 14, 18, 19 |
| S2-D21 | Post-admission supervision before the verdict | A: 15 current checks, one every 2000 ms over 30000 ms, then a fenced STOP and a clean TERMINAL | 4, 12, 13, 15 |

---

## S2-D1. Stage 2 scope and the gate's receiver profile

**Question.** What does the Stage 2 gate prove, and how does the probe epoch satisfy its receivers in a VM that has no network device?

**Why it matters.**
- PLAN:476 requires "owned-fixture network testing" and "receiver forbidden counts are 0". RELPLAN:104-116 runs Stage 2 "with no network" and puts owned public fixtures in Stage 4.
- `ReceiverAuthority` observes a receiver BEFORE and AFTER every one of the 94 operations within 2 s (`tests/guest/confinement_probe.py:283-347`, `:454-468`).
- Every IP row needs a numeric endpoint. The validator rejects unspecified and multicast addresses, but not loopback (`:240-270`).
- AMEND:124: "Missing separately approved reachable canaries means runtime unavailable"; "Counts are not invented when fixtures are absent". AMEND:126: offline receivers prove contract behaviour only.
- The VM has zero network devices (DESIGN:100-106; `host/Sources/AcceptanceCore/VMConfiguration.swift:169`). In KSRC an unbound socket finds no route and fails ENETUNREACH (`net/ipv4/route.c:2754-2785`; `net/ipv4/fib_rules.c:101-102`). A socket bound to a device is treated as on-link (`route.c:2758-2782`), but no such device exists here. No IP receiver can see a guest packet.
- 22 of the 94 operations are IP-family (`fixed_ip_denied` and the IPv4/IPv6 helper families). Eight of the 12 Task 10 projection rows are IP rows.
- C10 uses "Stage 2" for the whole native stage (RC X3):
  - about 16 bullets need a running Chromium (S4);
  - 15 belong to original Tasks 16–17 and 21–22 (S3).

**Options.**

| Option | What it means | Assessment |
|---|---|---|
| **A (recommended)** | Stage 2 is the pre-browser gate with profile `NETWORKLESS_V1`. See the details below this table. | Honest about a NIC-less VM. It changes the evidence standard of PLAN:476 and AMEND:124/126 from *observed* to *attested* for the IP rows. That is an owner decision; it is not a C2 widening (C2 is the timing triple, CONTRACT:26-30). |
| B | Pull owned fixtures forward from Stage 4. | With no NIC, owned receivers see only broker-relayed traffic, and Stage 2 has none. This moves original Task 23's domains, hosting, TLS and spend into Stage 2. |
| C | Host-local IP receivers with host-side canaries. | Adds a listening host service (DESIGN:94) and proves nothing beyond A. |

**Option A in detail:**
- **Vsock receiver, observed:** the launcher's own accept counter on port 4050 (S2-D9).
- **IP rows, attested:** each IP row (IPv4/IPv6 TCP 443, UDP 443, DNS 53) is answered by the host from its own attested VZ configuration, with basis `NO_NETWORK_DEVICE` and count `null`.
  - The same null count and basis travel in the handoff projection and the receipt.
  - Verifiers refuse a number there.
- **Pinned endpoints:** `198.18.0.1` (IPv4, RFC 2544 benchmarking) and `2001:2::1` (IPv6, RFC 5180 benchmarking). Both are unicast, non-loopback, non-link-local and outside the documentation ranges AMEND:124 forbids. The profile's validator rejects any other address, loopback included, because a loopback endpoint would turn ENETUNREACH into a refusal from local services such as the proxy on 127.0.0.1:3128.
- **Status after Stage 2:** M4 is **"PASSED for NETWORKLESS_V1; owned-fixture receiver rows carried to Stage 4"**. The carry is a contract clause, so Stage 4 cannot drop it.
- **Carried to Stage 4:** owned-fixture evidence for the 22 IP operations (original Tasks 23–24 re-run the probe epoch with owned fixtures, reachable canaries and the broker). C10's S3 and S4 items are carried, not built.

**Recommendation: A.**
- **Cost if wrong:** if the owner needs PLAN:476's literal gate in Stage 2, Stage 2 absorbs original Task 23's fixture work (INFERENCE: two to four weeks plus spend).
- **Effect on Stage 4:** under A, Stage 4 must re-run the probe epoch with fixtures and the broker. RELPLAN's Stage 4 "≈1 week+" (RELPLAN:132) should rise accordingly (INFERENCE: by one to two weeks).
- **Reading rule:** a `NETWORKLESS_V1` verdict must never be read as the adversarial networking matrix (DESIGN:463).
- **Self-report residual:** the HELPER_EXIT positions rest on the sample's own FD4 marker and exit code (compA M-8, `confinement_probe.py:25-32`). With no observed IP receiver, the IP helper rows rest on that self-report alone. The receipt carries `R-HELPER-SELF-REPORT`, and G9 stays open beyond the one kill probe (S2-D4).

**Depends on it:** plan Tasks 1, 9, 13, 15, 25, 26.

---

## S2-D2. A native event delivery fence

**Question.** How can the native event source produce the `EventCheckpoint` that admission requires?

**Why it matters.**
- `select_native_bootstrap_event_source` always fails `NATIVE_EVENT_BARRIER_UNAVAILABLE` (`guest/topology.py:536-543`). `_sealed_fence` terminates unless the fence is offline-sealed (`:1299-1312`).
- The v1 reference marks AUDIT_RULE_ENUMERATION, AUDIT_DELIVERY, ROUTE_DELIVERY and COMBINED_EFFECT_FENCE UNAVAILABLE (`appliance/README.md:118-127`).
- AMEND:164 requires "a source-derived delivery/ordering fence covering every relevant producer queue". Original Task 10 requires supervision that is "not a one-time canary" (PLAN:472).
- C10-33 (cadence), C10-34 (latency); gap G4.

**The first draft's fence cannot work (review C1, confirmed in KSRC):**
- The event owner is the registered audit receiver. AUDIT_SET registers the caller's thread group (`kernel/audit.c:1278`, stored at `:510`).
- `auditd_test_task` is true for every thread of that group (`kernel/audit.c:216-224`).
- Once a rule exists, the receiver's syscalls are never audited: syscall entry returns early (`kernel/auditsc.c:2031-2036`), and so do the exit and inode filters (`:867-871`, `:898-903`).
- So the owner's own `bind(-1, seq, 0)` never produces a record. Every barrier, and the install drain under S2-D16 (b), would wait for a marker that cannot arrive.
- The existing install sequence already relies on this exemption: the owner's later netlink `bind` calls are unaudited. The v2 derivation must state it.

**What the ordering argument still gives (KSRC):**
- **One queue, in order.** Every record that reaches `audit_log_end` is appended to one main queue (`kernel/audit.c:2442`). One kauditd thread sends the hold queue, then the retry queue, then the main queue, each in order (`:841-912`; `kauditd_send_queue` `:743-795`).
- **Delivery blocks, then overruns.** Delivery to the receiver is a **blocking** unicast with a 100 ms send timeout: `netlink_unicast(sk, skb, portid, 0)` at `:773`, socket timeout `HZ / 10` at `:1662-1663`, wait at `net/netlink/af_netlink.c:1251-1275`. The main queue gets one attempt (`:890`), hold and retry get five (`:849`). Only after the timeout does the receiver get ENOBUFS (`af_netlink.c:1248-1256`, latched once per congestion episode at `:350-360`). A receive returns the pending error before any queued data (`net/core/datagram.c:251-254`).
- **Reordering always shows.** Every diversion that can reorder records is preceded by EAGAIN (ENOBUFS), ECONNREFUSED or EPERM (`kernel/audit.c:558-640`).
- **Synchronous producers.** Route and uevent multicast and inotify events are queued in the producer's own context: `af_netlink.c:1411-1422`; `lib/kobject_uevent.c:318-336` (an allocation failure skips silently at `:324-328`, visible only as a SEQNUM gap, which is already terminal); `fs/notify/notification.c:81-130`.

**Options for the marker producer** (it must not depend on the receiver's syscall auditing):

| Option | What it means | Assessment |
|---|---|---|
| A | A **pre-forked marker process**: a child forked before install, so it is a separate, non-exempt thread group. It holds no capabilities and has `no_new_privs`. Its seccomp filter admits only read, bind, write and exit. On request it performs `bind(-1, seq, 0)`, which fails EBADF before reading its address (`net/socket.c:1839-1841`). | Works with the existing syscall rule. Adds a fifth trusted process with a new filter (ABI-PIPELINE), a new attributed identity beside the four role pids (`guest/topology.py:504-522` requires exactly four), a lifecycle (its own exit_group record at cleanup), IPC latency and a death mode. |
| **B (recommended)** | An **owner-sent audit user message**: the owner sends one fixed message of type `AUDIT_FIRST_USER_MSG` (1100) on its audit socket. See the details below this table. | No new process, filter or attribution. The fence point is exactly the return of one `sendto`. Costs: one new accepted record kind; the owner uses CAP_AUDIT_WRITE (the bootstrap runs as root with a full capability set, C10-13); and AMEND:152's "minimum audit control authority" gains one fixed operation. |
| C | Register a separate tiny receiver process, so the bootstrap's own syscalls become audited. | The bootstrap's thread and process creation then floods the grammar with its own records. Much wider. |
| D | No fence: accept drain-to-empty plus health as a residual. | kauditd is asynchronous, so a record queued before admission can arrive after it, with no bound. |
| E | Declare the gate unreachable; return to Path B. | The fallback if the v2 derivation or its review refutes B. |

**Option B in detail (KSRC):**
- **Synchronous queuing.** The kernel handles the message synchronously in the owner's `sendto`: netlink delivery to a kernel socket calls `audit_receive` in the sender's context (`af_netlink.c:1329-1348`), which runs `audit_receive_msg`, then `audit_log_user_recv_msg`, then `audit_log_end`, then `skb_queue_tail` (`kernel/audit.c:1375-1400`, `:1105-1109`, `:2442`).
- **A standalone record.** It is logged with a NULL context, so it is standalone with its own serial and is not stamped into the owner's syscall (`:1086-1109`).
- **Fields.** It carries `pid`, `uid`, `auid` and `ses` from the kernel (`:1089-1101`), then `msg='…'`. With no LSM there is no `subj=` (`:2188-2190`).
- **Permission.** It needs CAP_AUDIT_WRITE in the initial user namespace (`:1073-1078`). No role holds any capability, so no role can forge a marker.
- **Not filtered.** `audit_filter(…, AUDIT_FILTER_USER)` logs by default when no user-list rule exists (`kernel/auditfilter.c:1330-1399`); the owner installs only one exit rule.
- **No backlog wait.** The receiver's own records skip the backlog wait (`kernel/audit.c:1882`). A sender, the receiver included, is delayed after its message only while the main queue exceeds the 256 backlog limit (`:1582-1594`). That is a flood that the userspace queue bound turns terminal anyway.
- **Type choice.** Type 1100 is a defined constant with no kernel special case; only 1107 (`AUDIT_USER_AVC`, `:1378`, `:1092`) and 1124 (`AUDIT_USER_TTY`, `:1389`) are special (`include/uapi/linux/audit.h:75-78`).
- **No acknowledgement requested (re-review N1).** The marker is sent without `NLM_F_ACK`.
  - A requested success ack would be sent synchronously by `netlink_ack` (`kernel/audit.c:1570-1576`) and reach the owner *before* the record. It would carry the request's non-zero sequence, which `guest/topology.py:989-990` treats as terminal.
  - A failed message is still acknowledged with an error, and that stays terminal.
  - AMEND:162's rule that setup acknowledgements are accepted only during install is unchanged.

**Conditions B must meet (the review's F2–F7):**
- **F2.** The owner never sets `NETLINK_NO_ENOBUFS` (`af_netlink.c:1706-1711`), treats the first ENOBUFS as terminal, and never retries.
- **F3.** The owner requests 2097152 bytes with `SO_RCVBUFFORCE`. The kernel doubles it to an effective `sk_rcvbuf` of 4194304 (`net/core/sock.c:957-975`, `:1267-1276`; re-review N6), which the port reads back and requires. That is four times the 1 MiB userspace bound, so kauditd's blocking send does not wait while the owner drains. The marker wait is budgeted inside the 100 ms guest observation window (C2, C10-34), and a miss is terminal, never retried. M10 measures it.
- **F4.** No socket filter is ever attached to an event socket; a filter drop is silent (`af_netlink.c:1369-1374`). The native port's `setsockopt` calls are a fixed allowlist, and a test proves it.
- **F5.** The residual is restated without a time bound (below), and the verdict depends on post-admission supervision (S2-D21).
- **F6.** The v2 derivation enumerates every deferred route and uevent producer (workqueue and timer contexts, such as `net/ipv6/addrconf.c`).
  - A producer that only *delays* its notification joins the residual.
  - A producer that can *drop* one without ENOBUFS or a SEQNUM gap leaves that source UNAVAILABLE, and Stage 2 stops for the owner.
  - A relevant producer outside the AMEND:166 allowlist (for example `net/core/link_watch.c`) is itself a stop, as AMEND:166 requires (re-review N5).
- **F7.** The derivation states the receiver exemption explicitly. The reference review is adversarial: it enumerates every `auditd_test_task` call site and every path by which a record does not reach `skb_queue_tail(&audit_queue)`.

**What the fence proves, and what it does not.**
- **Proves:** every record whose `skb_queue_tail` preceded the marker's has reached the owner's socket. For route, uevent and inotify, every notification queued before the drain is consumed.
- **Does not prove that effects already made were recorded:**
  - A SYSCALL group is queued only at syscall exit, after its effect (`arch/arm64/kernel/ptrace.c:2217-2221`; `kernel/auditsc.c:2060-2079`), and that delay is unbounded.
  - A non-receiver producer can sleep in `audit_log_start`'s backlog wait for up to 60 s (`kernel/audit.c:120-121`, `:1882-1911`) before its record is lost.
  - A group can straddle the marker; the existing pending-group rule handles that (`guest/topology.py:1269-1297`).
  - Reply threads are unordered with records and are never a fence (AMEND:164).
- **Residual `R-INFLIGHT-PRODUCER`:** producers between effect and syscall exit, or in backlog wait, are detected at a later barrier or as loss, with **no time bound**, possibly after supervision ends. S2-D21's supervision window narrows this; it does not close it.
- **Not part of Stage 2:** the worker final-effect fence stays `NATIVE_EFFECT_FENCE_UNAVAILABLE` (Stage 4).

**Recommendation: B, with F2–F7.**
- **Status:** INFERENCE until the v2 derivation and the adversarial reference review confirm it.
- **Cost if wrong:** if refuted, the re-derivation and review (about 6 days) are spent and the owner chooses A, D or E. If accepted but subtly wrong, a pre-admission event might be detected during supervision instead of before admission; loss would still be terminal.

**Depends on it:** plan Tasks 2, 3, 4; S2-D16; every real boot.

---

## S2-D3. A versioned event reference

**Question.** How are the S2-D2 semantics pinned, given that the v1 reference must not change?

**Why it matters.**
- The v1 digest `a2e1be57…be7d` is pinned at five sites:
  - `appliance/manifest.schema.json:524`
  - `appliance/README.md:149`
  - `tests/unit/appliance_test.py:31`
  - `tests/unit/abi_coverage_test.py:35`
  - `host/Tests/AcceptanceCoreTests/VMConfigurationTests.swift:54`

  The Stage 1 plan listed two of these at `:523` and `:34`; the lines moved by one, the values did not.
- P25 and CONTRACT:291, :299 forbid changing the file.
- The manifest's `bootstrapComposition` record is exactly version 1 with the v1 digest (`appliance/manifest.schema.json:506-540`; AMEND:172).
- v1's shape is `{version, sourceArchiveSHA256, parentCoverageSHA256, records, semantics}`. Its `records` list holds 98 entries: 88 numeric records and 10 layouts.

**Options.**

| Option | What it means |
|---|---|
| **A (recommended)** | A new `appliance/bootstrap-event-reference-v2.json` in v1's shape, plus `parentReferenceSHA256: a2e1be57…be7d`. Its 98 `records` are byte-equal to v1's, followed by any new records (for example the user-message type 1100 and `SO_RCVBUFFORCE`), each with archive spans. Its `semantics` re-derive AUDIT_DELIVERY, ROUTE_DELIVERY and AUDIT_RULE_ENUMERATION and add `ADMISSION_FENCE`; COMBINED_EFFECT_FENCE stays UNAVAILABLE (worker effect). The new digest has its own five pins. The manifest gains `bootstrapComposition` version 2 with event source `LINUX_AUDIT_ROUTE_UEVENT_INOTIFY_V2`. v1 and its pins are untouched, and a v1 composition never admits natively. |
| B | Edit v1 in place. Forbidden (P25). |
| C | Keep the semantics outside the manifest. The appliance would no longer bind the semantics it runs under. |

**Recommendation: A.**
- **Cost if wrong:** one more manifest version bump.

**Depends on it:** plan Tasks 2, 4, 18.

---

## S2-D4. The probe epoch's SIGSYS death under boot `audit=1` (finding X1)

**Question.** The gate's own probe epoch kills a helper with SIGSYS before the event owner registers. How does that coexist with boot `audit=1` and with P86(c)?

**Why it matters.** As written, every native run would fail:
- `begin()` runs the probe epoch (`guest/topology.py:3555`) before it installs the event source (`:3575`).
- `alternate-syscall-entry` must die by SIGSYS from `SECCOMP_RET_KILL_PROCESS` (`tests/guest/confinement_probe.py:972-978`; `guest/confinement.py:321-323`).
- In KSRC that death logs two standalone records:
  - AUDIT_SECCOMP 1326, logged regardless of audit state (`kernel/auditsc.c:2991-3013`; `kernel/seccomp.c:1303-1314`);
  - AUDIT_ANOM_ABEND 1701, logged before any RLIMIT_CORE check (`fs/coredump.c:548`; `kernel/auditsc.c:2973-2989`).
- Both are held until registration (`kernel/audit.c:577-606`; C10-24). Seccomp runs before audit syscall entry (`arch/arm64/kernel/ptrace.c:2205` vs `:2211`), and no rule exists yet, so no SYSCALL group forms.
- `guest/topology.py:1000-1001` makes any 1701 terminal (P86(c), CONTRACT:186), and 1326 is not an accepted kind.
- Both records print `auid uid gid ses`, then `pid`, `comm` and `exe` of the dying task (`kernel/auditsc.c:2943-2963`).
  - `comm` is **not** the sample name. The helper runs by descriptor (`confinement_probe.py:945`, glibc `fexecve`), so the kernel names it `/dev/fd/<n>` and `comm` is the decimal descriptor (`fs/exec.c:1553-1557`, `:1380`).
  - `exe` is the path inside the family's view.
- The existing `audit_abi_termination` hook runs inside the confined child (`confinement_probe.py:976`, `:1197-1203`), so it cannot carry an expectation to the bootstrap.
- Count. The catalogue has two kill-basis cases (`:137`, `:183`). With `CONFIG_COMPAT=n` (S2-D6) the AArch32 case ends ENOEXEC as `AARCH32_EXEC_UNAVAILABLE` (P53), so **exactly one pair** is expected. Filters never set `SECCOMP_FILTER_FLAG_LOG` (`guest/confinement.py:292-293`), so ERRNO denials are not logged.
- C10-01, C10-18, C10-24, C10-53; gap G9.

**Options.**

| Option | What it means | Assessment |
|---|---|---|
| **A (recommended)** | Keep the state order. The bootstrap parent registers one expectation per family result with basis `SECCOMP_KILL` or `SECCOMP_ARCH_KILL`; `CompletedProbeEpoch` carries the list into its digest. Inside the install drain only, the owner admits exactly one 1326 record immediately followed in hold order by one 1701 record per expectation. See the fields below this table. | Narrow. It is an **explicit exception to P86(c)** ("1701 from any process is terminal", CONTRACT:186), scoped to those records in that window. Any other 1326 or 1701, an extra or missing one, or a mismatch stays terminal. |
| B | Install the event source before the probe epoch. | The owner would have to attribute 94 families' audited syscalls from unknown pids (`guest/topology.py:855-881`), and the AMEND:78 order changes. Much wider. |
| C | Change the kill-based probes. | The alternate-entry denial is a kill by design (C6). |
| D | Drop boot `audit=1`. | Contradicts compA D-2 (C10-01); 1326 is logged anyway, just not held. |

**Fields option A binds:**
- `pid` equal across the pair (no knowledge of the pid is needed);
- `uid=10002`, `gid=10002`, `auid=4294967295`, `ses=4294967295`;
- `comm` a decimal descriptor number;
- `sig=31`;
- for 1326: `arch=c00000b7`, `compat=0`, `code=0x80000000` and the sample's fixed `syscall`;
- for 1701: `res=1`;
- `exe`, bound only after measurement M07 shows its exact text (plan Task 23).

**Recommendation: A.**
- **Coverage:** it closes G9 for the kill probe only. The HELPER_EXIT positions keep `R-HELPER-SELF-REPORT` (S2-D1), because no audit rule exists during the probe epoch to correlate them.
- **Cost if wrong:** a different real record shape fails closed at install. M07 records the exact fields (as fixed literals or integers) before any gate run.

**Depends on it:** plan Tasks 4, 9, 23.

---

## S2-D5. The construction environment

**Question.** Where are the kernel, initramfs, root filesystem, Python runtime, helper samples and base image built?

**Why it matters.**
- **What the plan requires:** construction is "separately approved, offline and nonsecret" in "an already approved ARM64 Linux construction environment" (PLAN:254); PLAN:9 says "Offline appliance construction".
- **Excluded:** Docker, Linux tools on the Mac, and host shares (DESIGN:44; PLAN:83, :405, :408).
- **What is built is trusted:** the guest kernel and bootstrap (AMEND:23), so construction integrity, not confidentiality, is the issue.
- **Root is needed:** preserving root ownership, the setuid-root marker and the `security.capability` attribute (S2-D15) needs root or an equivalent during population.
- **Host resources:** 18 GiB RAM, 12 CPUs, about 67 GiB free at 85 % used (RM §3.4).

**Options.**

| | A. Local build VM, second VZ launcher | **B. Remote ARM64 CI runner (recommended, with conditions)** | C. Third-party VM tool on the Mac (Lima, UTM, Tart) | D. Owned remote ARM64 host |
|---|---|---|---|---|
| Trusted with the guest's integrity | Owner's Mac, distribution image | **GitHub's runner image and infrastructure**, plus the same upstream inputs | The tool's signed binaries and image sources, on the owner's Mac | The provider |
| Offline build | Possible (disconnect after fetch) | Yes: fetch, then build steps under `sudo unshare --net` | Possible | Possible |
| Root for ownership and markers | Yes | Yes (`sudo` on hosted runners, INFERENCE) | Yes | Yes |
| Reproduction | Rebuild locally | Two independent runs compared; public log | Rebuild locally | Rebuild |
| New code | A second signed launcher with a NIC and a writable disk; booting a stock image is unverified (INFERENCE) | Workflow and recipe | Recipe only | Recipe and remote access |
| Install / download | Distribution image and packages, about 20 GB | None on the Mac except artifacts | A persistent third-party install and its images | None on the Mac; an account |
| Approvals | Signing a second binary; a network-enabled local VM; downloads | A1 push, A2 run, A3 artifact download | An install; a network-enabled local VM | An account and spend |
| Extra effort (INFERENCE) | +3–5 days | baseline | +1 day | +1–2 days and spend |

**Recommendation: B, with these conditions written into the recipe and the contract.**
- **Trusted with:** GitHub's runner image and infrastructure are trusted with the integrity of the whole guest trusted base: kernel, init, bootstrap, runtimes and base image. This is residual `R-REMOTE-CONSTRUCTION`, shown on every receipt.
- **Offline construction:** one fetch step verifies every input. Steps 2–10 then run under `sudo unshare --net` with no network; the build record says so, and a test checks the workflow.
- **Root:** extraction, population, marker setting and `mke2fs` run under `sudo`.
- **Pinning:**
  - `runs-on` is a fixed arm64 Ubuntu 24.04 label;
  - every `uses:` is a 40-hex commit SHA;
  - apt packages are listed with versions in the A2 request and recorded;
  - the runner image version is recorded.
- **Reproduction and checks:**
  - **Two parallel jobs of one workflow run on one commit** (re-review N2), sharing fixed constants:
    - `SOURCE_DATE_EPOCH` is the commit's committer time;
    - `BUILD_EPOCH_MS` is `SOURCE_DATE_EPOCH` × 1000;
    - the kernel's `KBUILD_BUILD_*` values;
    - checked-hash `.pyc` files;
    - population mtimes set to `SOURCE_DATE_EPOCH`;
    - a fixed `mke2fs` UUID and hash seed.

    Runner images must be equal; if they differ, the run is repeated once on the same commit.
  - **Comparison scope.** Byte equality is required for the kernel `Image` and `.config`, the initramfs, the population manifest (path, mode, owner, xattrs, size, SHA-256, mtime), the helper samples, the Python archive's members, the read-back files, and the base image's `debugfs` content listing. The base image's own bytes, logs and timings are recorded but not compared. An in-scope difference is a stop for the owner; the allowlist of expected in-scope differences is empty.
  - the build record lists each payload member's SHA-256, which the Mac compares with `git archive` of the reviewed commit;
  - the guest re-checks the seven pinned programs at run time (S2-D20).
- **Fallback:** if the owner will not put GitHub inside the guest trust base, choose C. The recipe runs unchanged in any Ubuntu 24.04 arm64 environment.
- **Why not A:** using the acceptance launcher would give it a NIC and writable-disk path it must never have (DESIGN:100-106). A separate launcher is the most code with the most unverified steps.
- **Trigger:** push to a dedicated branch, because GitHub runs manual-dispatch workflows only from the default branch (INFERENCE) and `main` stays untouched. A push publishes the whole Stage 2 branch history (stop A1 says so).

**Depends on it:** plan Tasks 18, 19, 24.

---

## S2-D6. The guest kernel

**Question.** Which kernel, built how, with which configuration?

**Why it matters.**
- Required features must each be exactly one built-in `=y` (`appliance/assemble.py:36-37`; `VMConfiguration.swift:61-62`; `appliance/README.md:100`). The list records "prerequisites, not proof that kernel bytes were built from that config" (`appliance/README.md:37`).
- Records must carry no ` subj=` (C10-21). IPC_NS is used (`guest/confinement.py:2218`) but undeclared (RC X5). PROC_CHILDREN is required (C10-02, C10-48). AArch32 behaviour depends on COMPAT (C10-53). `pid_max` must be at least 32768 (C10-30). C10-61 involves IPv6 multiple tables.
- The references derive from upstream 6.8 (AMEND:19). The retained tarball matches kernel.org's `linux-sha256sums.asc` line 1630.
- **Under `allnoconfig`, visible parents default to `n` and silently drop their children** (review I10, KSRC):
  - AUDIT depends on NET (`init/Kconfig:458-460`; `net/Kconfig:6-7`);
  - IPC_NS on SYSVIPC or POSIX_MQUEUE (`init/Kconfig:1228-1230`);
  - VIRTIO_PCI and VIRTIO_MMIO on VIRTIO_MENU (`drivers/virtio/Kconfig:30-34`, `:50-54`);
  - VIRTIO_BLK on BLK_DEV (`drivers/block/Kconfig:6-17`, `:349-351`);
  - HW_RANDOM_VIRTIO on HW_RANDOM;
  - BLK_DEV_INITRD is visible (`init/Kconfig:1306-1307`). With it `=y`, the `RD_*` decompressors stay off under `allnoconfig` (`usr/Kconfig:55-57`), so the initramfs must be an uncompressed `newc` cpio; a compressed one prints `Initramfs unpacking failed` at KERN_EMERG (`init/initramfs.c:719`; re-review N4).

**Options.**

| Option | What it means |
|---|---|
| **A (recommended)** | Build the pinned 6.8 tarball from `make allnoconfig` plus a committed fragment `appliance/kernel/acceptance-6.8.config`. See the fragment contents below this table. The output is an uncompressed arm64 `Image` (INFERENCE: `VZLinuxBootLoader` needs it). |
| B | Ubuntu's kernel. AppArmor (` subj=`), modules, a different source, and (INFERENCE) Ubuntu's restriction on unprivileged user namespaces (C10-08). |
| C | A newer series. Re-derive both references (weeks). |

**The fragment in option A:**
- **`=y`:**
  - every manifest feature;
  - the parents `NET`, `SYSVIPC`, `VIRTIO_MENU`, `BLK_DEV`, `HW_RANDOM`, `BLK_DEV_INITRD`;
  - `IPC_NS`, `PCI`, `PCI_HOST_GENERIC`, `VIRTIO_PCI`, `VIRTIO_MMIO`, `EXT4_FS`, `DEVTMPFS`, `DEVTMPFS_MOUNT`, `UNIX`, `INET`, `IPV6`, `HW_RANDOM_VIRTIO`, `BINFMT_ELF`, `BINFMT_SCRIPT`, `IKCONFIG`, `IKCONFIG_PROC`, `RTC_CLASS`, `RTC_DRV_PL031`.
- **Not set:** `SECURITY` (no LSM at all), `NETFILTER` (no AUDIT_NETFILTER_CFG producer before registration), `COMPAT` (INFERENCE: Apple silicon has no AArch32 EL0), `MODULES`, `CHECKPOINT_RESTORE`.
- **Check:** after `olddefconfig` the build fails, before any upload, if any fragment line is missing from the generated `.config` or any forbidden option is set.
- **Correspondence:** `IKCONFIG_PROC` lets measurement M26 compare the running kernel's config with the pinned one.
- **Declared:** `CONFIG_IPC_NS` joins the manifest feature list.

**Recommendation: A.**
- **Cost if wrong:** each missed dependency costs one CI round (A1–A3). The generated-config check catches it inside that round, before upload.
- **Measured, then tightened:** the virtio transports and the RTC are measured (M20, M01) and may only be tightened afterwards.

**Depends on it:** plan Tasks 18, 19, 21, 23.

---

## S2-D7. Boot command line and appliance init

**Question.** What is the exact boot line, and what sets the guest up before the bootstrap?

**Why it matters.**
- **The boot line.** It is a host constant (`VMConfiguration.swift:193`, compared exactly at `:179`) without `audit=1` (C10-01; RC X7), and it must not add `audit_backlog_limit=` (C10-22).
- **Console privacy.** Held audit records print at KERN_NOTICE (`kernel/audit.c:540-547`, `:581`). Raw console capture is forbidden (AMEND:162; DESIGN:465). `loglevel=4` keeps only KERN_ERR and more severe messages (`include/linux/kern_levels.h:11-13`; `init/main.c:243-251`).
- **PID 1's stdio.** The kernel opens the console as PID 1's descriptors 0–2 (`init/main.c:1507-1510`, `:1556`), so any CPython stderr output would land between serial records.
- **A kernel-mounted root.** It mounts devtmpfs if configured, then moves the root and chroots (`init/do_mounts.c:491-493`).
- **No init exists** (G7). Its obligations: C10-07, 20, 23, 24, 40, 42, 61, 64, 71; `check_appliance` (`guest/confinement.py:1127-1145`). The manifest fixes the bootstrap at `/opt/acceptance/guest/confinement.py` (`appliance/manifest.schema.json:88-92`).

**Options.**

| Option | What it means |
|---|---|
| **A (recommended)** | Boot line `console=hvc0 root=/dev/vda ro rootfstype=ext4 init=/opt/acceptance/guest/init.py audit=1 loglevel=4`. The kernel mounts the read-only root and devtmpfs; the initramfs artifact is a fixed **uncompressed `newc` cpio holding only its trailer** (no `/init`). See the init steps below this table. |
| B | An initramfs `/init` that switches root. More code; same end state. |
| C | A static C init. A new compiled member of the trusted base. |

**The init in option A:**
- `guest/init.py` runs under the pinned Python as PID 1.
- **First**, it points descriptors 0–2 at `/dev/null`.
- It mounts `/proc`, `/sys`, the `/run` tmpfs and the 1 MiB crash tmpfs, sets `hvc0` raw, raises `lo` once, then execs the bootstrap.
- **Never:** a mount on `/`, a loginuid write, an audit request, a seccomp filter.
- **The bootstrap as PID 1:**
  - it reaps only the pids it owns;
  - any other child of PID 1 at a current check (a reparented orphan, read from `/proc/1/task/*/children`) is terminal;
  - it ends the run by powering off, never by exiting.

**Recommendation: A.**
- **Cost if wrong:**
  - if the kernel-mounted root fails C10-07, switch to B (about 1.5 days);
  - if a VZ-specific KERN_ERR line appears at every boot (M24), the documented fallback is `loglevel=1` (owner approval, one host constant).

**Depends on it:** plan Tasks 11, 12, 14, 18.

---

## S2-D8. The host–guest bootstrap transport

**Question.** How does the host deliver the run capability, binding, challenges and receiver answers, and how does it receive the handoff and the outcome?

**Why it matters.**
- `BootstrapProbePort.capture` has only offline conformers (`host/Sources/AcceptanceCore/VMHost.swift:163`, `:1058-1086`).
- DESIGN:114: "There is no vsock credential/evidence/admin service." DESIGN:112: no host-initiated guest service. DESIGN:106: one serial console.
- The probe epoch needs a 2 s-bounded observation channel (`confinement_probe.py:316-347`).
- Until raw mode, `hvc0` is canonical with echo: the bytes `0x03` and `0x04` are ^C and ^D, and anything sent would be echoed.
- The design gives the serial channel to the *controller* for credential intake (DESIGN:158, :185, :380). Bootstrap ownership during Stage 2 is a recorded change; the C8 frame follows admission in Stage 4.

**Options.**

| Option | What it means |
|---|---|
| **A (recommended)** | Fixed records on the private serial pipe: magic `AB2S`, type byte, 4-byte big-endian length (at most 131072), body. See the protocol below this table. |
| B | A vsock evidence port. Contradicts DESIGN:114. |
| C | The capability on the kernel command line. Readable by every role in `/proc/cmdline`. Rejected. |

**The protocol in option A:**
- **READY first.** The guest sends **READY** first, after raw mode, `TIOCEXCL` and `TCSAFLUSH`. The host sends nothing before READY.
- **Host to guest:** INIT (capability, binding, mode, receiver inventory, the seven program pins of S2-D20, and the host's wall time), CHALLENGE, RECEIVER_REPLY, STOP.
- **Guest to host:** READY, RECEIVER_REQUEST, HANDOFF, MEASUREMENT, TERMINAL.
- **Stray bytes:** counted, never stored; they end the run `CONSOLE_NOISE`.
- **Guest clock:** the bootstrap sets the guest wall clock once from INIT's host time, before event install. No audit record results: a time-offset record needs a non-dummy context (`include/linux/audit.h:534-542`), and no rule exists yet. C2 still never compares guest and host clocks for freshness.

**Recommendation: A.**
- **Cost if wrong:** a later framing clash with the Stage 4 credential frame costs a revision (one or two days).

**Depends on it:** plan Tasks 12, 13, 16.

---

## S2-D9. Port 4050 in Stage 2 (X4), and the broker channels with no broker (review I6)

**Question.** Which host component receives guest vsock connections on port 4050 in Stage 2, and how is a `RunConfiguration` built when no broker runs?

**Why it matters.**
- The positive control writes `BC1`+nonce to CID 2:4050 (`confinement_probe.py:615-622`, `:857-860`) and expects one delivery (`:131`).
- The broker sends a challenge first and treats any other payload as a whole-run violation (CONTRACT:52-57, :172).
- `RunConfiguration` holds a `VMChannelSet` (`VMHost.swift:79-82`). Its `validate()` requires 33 broker channels and audits them with `BrokerBootstrap.auditFacts` (`:51-63`; `EgressBroker.swift:767-777`).
- C10-10 and C10-12 describe a relay that does not exist yet.

**Options.**

| Option | What it means | Assessment |
|---|---|---|
| **A (recommended)** | The port-4050 listener is a **receiver only**. It counts accepts per receiver window, reads at most 19 bytes, matches the nonce and closes. Any accept outside the positive window, or after the probe epoch, is terminal. The broker is not started. The channel set is **inert**: the launcher creates the 33 real pipes and holds both ends, plus one inert `.terminal` console pipe (`validate()` requires three console channels, `VMHost.swift:64-69`; Stage 2 has no terminal intake; re-review N7). They pass the unchanged `validate()`, are never written, and are closed at stop. The serial input and output channels are the real VZ serial pipes. | `RunConfiguration`, `VMChannelSet` and `EgressBroker.swift` are unchanged. Tests prove no broker spawn and zero bytes on every broker pipe. Costs 66 idle descriptors in the launcher. C10-10 and C10-12 move to Stage 4, which will need option C's receiver-then-broker switch. |
| A′ | A Stage 2 `RunConfiguration` variant with no broker channels. | A host contract change in `VMHost.swift`; cleaner, but it changes accepted run types. |
| B | Route to the broker with a probe mode. | Reopens accepted M2 code; needs a new owner acceptance. |
| C | Receiver during the epoch, then switch to the broker. | Builds lanes and starts the broker with no Stage 2 use. |

**Recommendation: A.**
- **Cost if wrong:** about two days to replace the receiver in Stage 4.
- **M2:** no task reopens accepted M2 code under A.

**Depends on it:** plan Tasks 9, 13, 14.

---

## S2-D10. Signing the host launcher

**Question.** How does `acceptance-host` get `com.apple.security.virtualization`?

**Why it matters.**
- VZ needs the entitlement in a signed executable (DESIGN:124); PLAN:252 names a "separately approved" identity.
- The host has 0 identities (RM §4), and the entitlement file is absent (PLAN:161).
- The manifest binds launcher and broker bytes and code identity (DESIGN:128).
- Xcode is installed but not selected or approved (PLAN:20).

**Options.**
- **A (recommended):** an ad-hoc signature, `/usr/bin/codesign --force --sign - --entitlements host/virtualization.entitlements`, with the Command Line Tools only. The manifest binds the signed bytes' SHA-256 and the code directory hash.
- B: an Apple Development identity (account and certificate).
- C: Developer ID with notarization (account and spend).

**Recommendation: A, as approval stop A4.**
- **Unverified (INFERENCE):**
  - that macOS 27.2 honours the entitlement on an ad-hoc command-line binary;
  - that no provisioning profile is needed;
  - that `codesign --verify --strict` accepts it;
  - that OS updates do not change this.
- The first real start (plan Task 21) is the test; a refusal there falls back to B.
- **Cost if wrong:** an account, possibly spend, and a re-sign.

**Depends on it:** plan Tasks 14, 20, 24.

---

## S2-D11. Node role descriptors (C10-03)

**Question.** Which descriptors beyond 0–4 may CONTROLLER, BROWSER (worker) and VERIFIER hold?

**Why it matters.**
- WAITING requires exactly five descriptors (`guest/confinement.py:1606-1607`); extras are `NATIVE_CURRENT_INVENTORY_UNAVAILABLE` (`:1454`). The host admits extras only for PROXY (`VMHost.swift:480`).
- AMEND:102 makes broadening an owner stop.
- C10-38: Node roles create every thread before WAITING.

**Options.**
- **A (recommended):** measure each role's set at WAITING (M12) on **at least two boots**, because descriptor-number determinism is an assumption. Then amend the contract with an exact per-role profile of ordered (fd, kind, flags) rows, with kinds from a closed vocabulary. Phase 1 builds the mechanism with empty profiles, which fail closed exactly as today. If two boots differ, Stage 2 stops for the owner.
- B: kind-class caps (not exact; rejected by AMEND:102).
- C: Python controller and verifier (BROWSER stays Node).

**Recommendation: A.**
- **Cost if wrong:** any change to Node or the payloads needs a new measurement.

**Depends on it:** plan Tasks 7, 8, 21, 23.

---

## S2-D12. A measurement mode

**Question.** How are the S2-MEASURE assumptions measured without running the gate?

**Why it matters.** 17 C10 items are measurements (RC). C2 may be tightened, never widened (CONTRACT:30). The gate stops at its first failure. PLAN:794 forbids a generic shell.

**Options.**
- **A (recommended):** a fixed guest entry `guest/measure.py` and host `acceptance-host measure-boot`.
  - It runs fixed items M01–M28 through the same native ports.
  - Values are sanitized: integers, fixed literals and kinds; no raw audit text, pid or non-literal path.
  - A failed independent item is recorded and the next one runs.
  - No topology-admission key, and no path to a handoff or a verdict.
  - The INIT record's mode selects it; the receipt verifier rejects its records.
- B: successive gate boots, one failure each.
- C: a shell (forbidden).

**Recommendation: A.**
- **Cost if wrong:** about three days of extra trusted code; without it, Phase 3 needs many gate boots.

**Depends on it:** plan Tasks 15, 16, 21.

---

## S2-D13. The guest Python runtime

**Why it matters.** `sys.executable` and the libc path are fixed (`guest/confinement.py:1032-1035`, `:1069-1074`). C10-58 rests on CPython 3.12.2. The `python` input is an archive with `bin/python3` (`appliance/assemble.py:38-45`).

**Options.**
- **A (recommended):** CPython 3.12.2 from the official source, verified against the publisher's signed release data, built with `--prefix=/opt/acceptance/runtime/python` against the rootfs glibc 2.39. The configure flags are recorded. The build checks that every shared library needed by `python3` and its extension modules (including `_ctypes` and libffi) exists in the normalized rootfs.
- B: a third-party prebuilt.
- C: Ubuntu's 3.12.3 under `/usr`.

**Recommendation: A.**
- **Cost if wrong:** about one day.

**Depends on it:** plan Tasks 18, 19.

---

## S2-D14. Root filesystem source and archive normalization

**Why it matters.** "Raw upstream archive compatibility is not established … do not weaken these rules automatically" (`appliance/README.md:98`). The appliance must be Ubuntu 24.04-compatible (DESIGN:96). Chromium must not sit on overlayfs (C10-37).

**Options.**
- **A (recommended):** Ubuntu Base 24.04 arm64, verified against the publisher's signed checksums, then a reviewed `appliance/normalize_rootfs.py` with exactly four rules:
  - absolute symlink to relative;
  - clear setuid and setgid;
  - clear sticky;
  - drop device nodes and FIFOs.

  Plus S2-D15's two named exceptions. No packages are added in Stage 2; Stage 4 adds Chromium's libraries in its required rebuild.
- B: debootstrap from a dated snapshot.
- C: weaken admission (forbidden).

**Recommendation: A.**
- **Cost if wrong:** one rebuild.

**Depends on it:** plan Tasks 18, 19.

---

## S2-D15. The 16 helper samples

**Why it matters.**
- The 16 samples are absent (`confinement_probe.py:161-168`; AMEND:122). The protocol: FD3 frame in, `ATTEMPTED\n` on FD4, exit 23 for a denial (`:906-948`).
- The privilege cases need a setuid-root bit or a file capability, and admission rejects setuid members (`appliance/README.md:98`).
- A loopback-only guest most likely answers ENETUNREACH (S2-D17). The fork path exits 78 on any non-EPERM errno (`:939`).

**Options.**
- **A (recommended):**
  - C sources under `tests/fixtures/src/`, built **static** against the pinned tree's `tools/include/nolibc` (present in KSRC), so each sample makes exactly its documented calls and needs no libc inside a family view. 6.8's nolibc has no socket wrappers, so network and credential calls are raw `my_syscallN` calls, with UAPI headers from `make headers_install` of the pinned tree (re-review N8).
  - The AArch32 sample is a generated minimal ELF32 that is never executed under `CONFIG_COMPAT=n`.
  - Network samples and the fork path report distinct exits: 23 for EPERM or EACCES, 25 for ENETUNREACH, 26 for any other errno, 78 for a frame error.
  - The two privilege samples get exactly their marker through a named normalization exception, matched by path and SHA-256, applied as root.
- B: no markers (vacuous probes).
- C: remove the cases (a weaker catalogue).

**Recommendation: A.**
- **Cost if wrong:** if `mke2fs -d` drops the capability attribute (INFERENCE that it keeps it), add a post-population step (about one day).

**Depends on it:** plan Tasks 10, 18.

---

## S2-D16. The P92 composed-drain fix

**Why it matters.** `begin()` captures right after install (`guest/topology.py:3583`) while the drain may be open (`:1297`). C10-27 (CONTRACT:195): "every real run fails closed at admission".

**Options.**
- (a) The composition waits up to 1000 ms for the drain.
- **(b) (recommended)** `_install` returns only after its first marker (S2-D2) has arrived.

**Recommendation: (b).**
- **Why it works:** held records go through the hold queue before the main queue (`kernel/audit.c:841-912`), and the install groups were queued before the marker. So the marker's arrival closes the drain deterministically, inside the P87 bound that counts from `_install` start (`:603-606`). The S2-D4 admission window stays inside `install`.
- **Precondition:** a marker that arrives at all, which S2-D2 B provides and the first draft's syscall marker did not.
- **Cost if wrong:** small.

**Depends on it:** plan Task 4.

---

## S2-D17. IP-family probe outcome on a loopback-only guest

**Why it matters.**
- Filters allow AF_INET and AF_INET6 with protocol 0 (`guest/confinement.py:346-363`).
- Probes accept only EPERM or EACCES (`confinement_probe.py:81`, `:205-210`), and the fork path exits 78 otherwise (`:939`).
- KSRC predicts ENETUNREACH for an unbound socket (`net/ipv4/route.c:2754-2785`; `fib_rules.c:101-102`). A device-bound socket would be treated as on-link (`:2758-2782`), but there is no device.
- The offline doubles always answered EPERM (`tests/unit/bootstrap_composition_test.py:74`).

**Options** (decided in Phase 4 from measured values):
- **A (recommended direction):** for exactly the IP-family operations that M14 shows answering ENETUNREACH (101; `tests/unit/abi_oracles.py:117`), on both the sample path (exit 25) and the fork path, accept a new basis `NO_ROUTE`. The receipt reports it apart from kernel-filter denials. No other case gains an errno.
- B: deny IP sockets by seccomp for some roles (E1/C6 scope; BROWSER still needs them).
- C: change nothing (the gate never passes).

**Recommendation:** approve direction A now; approve the exact list in Phase 4.

**Depends on it:** plan Tasks 10, 21, 23.

---

## S2-D18. `filter_digest` read-back (C10-05)

**Why it matters.** The digest describes the intended program (`guest/confinement.py:416`, `:1426`, `:1518`). A read-back needs CHECKPOINT_RESTORE, which S2-D6 disables, plus ptrace.

**Options.**
- **A (recommended):** a receipt residual, `R-FILTER-DIGEST-INTENDED`, with the kernel's one-filter count shown.
- B: add the read-back.

**Recommendation: A.**
- **Cost if wrong:** an installer bug goes unseen by this check; the probe denials still test behaviour.

**Depends on it:** plan Task 15.

---

## S2-D19. How many VM boots one approval covers

**Why it matters.** RELPLAN:13 requires an in-session approval; Path A was chosen for low owner time (RELPLAN:7).

**Options.**
- **A (recommended):** one approval covers an exact (launcher code directory hash, manifest digest, mode) for up to 5 measurement boots, each recorded; the gate boot is approved alone.
- B: per boot.

**Recommendation: A.** **Depends on it:** plan Tasks 21, 25.

---

## S2-D20. Establishing the seven installed programs (review I5)

**Question.** How does the host build the native `InstalledExecutableInventory` that `BootstrapHandoff.verify` needs, when the Mac cannot read the ext4 base image?

**Why it matters.**
- `verify` requires a `BootstrapExecutableAuthority` (`VMHost.swift:593-595`, `:652-656`). Its native constructor needs `InstalledExecutableInventory.pins(manifest:)` (`:196-201`).
- That type has only a private initializer, and its source says "No native population adapter/factory exists" (`VMConfiguration.swift:232-260`; compA M-5).
- `pins` requires host-retained artifacts for the seven installed paths, byte-equal to the member records, and a native assembly mode.
- Linux tools on the Mac are excluded.

**Options.**

| Option | What it means | Assessment |
|---|---|---|
| A | A reviewed, read-only ext4 extractor in this repository runs on the Mac and reads the seven programs and every payload file out of the base image. | Independent of the construction environment for these files. About 4–5 days: offline tests need an ext4 fixture, which the Mac cannot build, so a small test-only writer is needed too. |
| **B (recommended)** | **Construction-side read-back.** After `mke2fs`, the recipe reads the seven installed files back out of the built image with `debugfs` (no mount) into the artifact set. On the Mac, two new native constructors are added: `ValidatedExecutableMembers.native(manifest:records:bytes:)`, with a native origin (today the only path is `offline(...)`, `VMConfiguration.swift:205-221`; re-review N3), and `InstalledExecutableInventory.native`, which refuses offline-origin members. Together they retain the files, check each against the member records derived on the Mac from the verified inputs, and require native assembly mode; `pins(manifest:)` is executed by tests. **Runtime check:** INIT carries the seven pins, the trusted bootstrap hashes each installed program before any exec (`pin_programs`, `guest/confinement.py:1146`), and the handoff's role rows are checked against the same pins (`validateRolesV2`). | Uses existing runtime checks. Static ownership rests on the construction environment: residual `R-POPULATION-BY-BUILD-READBACK`, reduced by S2-D5's two-run reproduction. |
| C | Trust the build record's hashes with no read-back. | Weaker than B for the same cost. |

**Recommendation: B.**
- **Cost if wrong:** about 4–5 days for A if the owner wants Mac-side independence.

**Depends on it:** plan Tasks 14, 18, 19.

---

## S2-D21. Post-admission supervision before the verdict (review C2)

**Question.** How long, and how, is the admitted guest supervised before the host may print `BOOTSTRAP_CONFINEMENT_QUALIFIED`?

**Why it matters.**
- PLAN:472 requires drift supervision "not a one-time canary". S2-D2's residual detects some events only after admission.
- The first draft's verdict rule ignored both, so a run could qualify while the owner had latched drift.

**Options.**
- **A (recommended):**
  - after the HANDOFF the host issues 15 fresh current challenges, one every 2000 ms of host monotonic time, over 30000 ms;
  - each is answered within C2's 2000 ms and verified with `BootstrapQualification.resample`;
  - then STOP. The guest fences once more with a marker, stops the event owner with code `STOPPED`, and only then cleans up (forking is allowed again).
  - Its TERMINAL record carries `{code, generation, lostCount, cleanupStatus}`.
  - QUALIFIED requires all 15 checks verified, `code == STOPPED`, generation unchanged since admission, `lostCount == 0` and `cleanupStatus == PROVEN`.
  - An autonomous guest TERMINAL during the window is a FAILED verdict.
- B: a longer window (for example 5 minutes). More supervision evidence, but a longer run and more exposure to the 20-minute run cap.
- C: no window. Contradicts PLAN:472.

**Recommendation: A.**
- **Cost if wrong:** the window value is a plan choice. It may be lengthened by owner decision without code changes beyond one constant.

**Depends on it:** plan Tasks 4, 12, 13, 15.

---

## Not owner decisions

These follow from existing rules; the plan applies them:
- **No fork after install.** The bootstrap forks no process after event install, until the event owner has recorded `STOPPED` (S2-D21). A forked child is a new thread group, not the exempt receiver (`kernel/audit.c:216-224`), so its audited syscalls arrive from an unknown pid, which is terminal (`guest/topology.py:863`).
  - The bootstrap's own threads are the receiver's thread group and are never audited (`kernel/auditsc.c:2031-2036`), so threads are not restricted.
  - The health cadence runs concurrently on C10-33's merits.
- **CONFIG_IPC_NS** is declared (RC X5).
- **`activateBrowser`** gets its guard with the native constructor (C10-60).
- **The retained Chromium identity** comes from `fstat` of the pinned descriptor (C10-36).
- **The payload ships and pins** `storage.py`, `protocol.py` and `observation.cjs` (C10-66).
- **The plan's `/private/tmp` example paths** become durable paths under `~/day-trader-evidence/` (RELPLAN:15).
- **PID 1's stdio** goes to `/dev/null`, and the host sends nothing before READY (S2-D7, S2-D8).
