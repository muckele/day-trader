# Stage 2 contract — the real M4 gate

Additive to the design, the original plan, the composition amendment, `docs/STAGE1_REMEDIATION_CONTRACT.md` and `docs/STAGE1_REMEDIATION_DECISIONS.md`, which stay byte-identical. Approval covers design direction only.

- **Normative for:** Tasks 2–26 of `docs/superpowers/plans/2026-11-25-stage2-real-m4-gate.md` (the Stage 2 plan).
- **What it restates:**
  - owner decisions S2-D1–S2-D21 (`docs/STAGE2_DECISIONS.md`, APPROVED 2026-11-25, "Approve all": every recommended option);
  - the Stage 2 plan's rulings Q1–Q12;
  - the controller's rulings S2-R1–S2-R11, S2-R14 and S2-R15 (SDD ledger, 2026-11-28 and 2026-11-29), cited in the clauses they touch.
- **What it does not change:** it widens no decision. Unchanged are the threat model (trusted host, hypervisor, guest kernel, bootstrap, controller, proxy and broker; untrusted webpage and Chromium family: AMEND:23-29), the PAPER-only and no-live-trading rules, decisions E1–E7, contract C1–C9, and the accepted M2 code (`EgressBroker.swift` as accepted at `35daf35`).
- **What it does not approve:** every real action (push, construction, download, signing, VM start) stays its own owner-approval stop in the session where it runs (plan stops A1–A7; RELPLAN:13). So does any Phase 4 contract amendment (`docs/STAGE2_DECISIONS.md:6`; ruling S2-R6, recorded in S11).
- **Form:** each clause S1–S14 has four parts: old requirement, decision, reconciliation, owning task. "Owning task" means a Stage 2 plan task.

## How to read this contract

**Shorthand** (as in `docs/STAGE2_DECISIONS.md`):

| Short name | Document |
|---|---|
| DESIGN | `docs/PRODUCTION_ACCEPTANCE_CONTROLLER_DESIGN.md` |
| PLAN | `docs/superpowers/plans/2026-09-30-production-acceptance-controller.md` (the original plan) |
| AMEND | `docs/BOOTSTRAP_COMPOSITION_V1_AMENDMENT.md` |
| CONTRACT | `docs/STAGE1_REMEDIATION_CONTRACT.md` |
| RELPLAN | `docs/mvp-release-plan.md` on `codex/owner-paper-mvp` |
| KSRC | `~/day-trader-references/m4-linux-aarch64-offline-repair-20261002T181543Z/linux-6.8.tar.xz` (SHA-256 `c969dea4…65f3`), read by streaming members, never extracted |
| RC | `~/day-trader-evidence/production-acceptance-tooling/20261125T170349Z-stage2-plan/research-c10-classification.md` |
| Scan | `.superpowers/sdd/2026-11-25-stage2-real-m4-gate/preflight-scan.md` (the Stage 2 pre-flight scan; its findings are X1–X38) |

Paths that start with `guest/`, `tests/`, `host/` or `appliance/` are under `tooling/production-acceptance/`. "Original Task N" means PLAN's task; "Task N" means the Stage 2 plan's task. **INFERENCE** marks a conclusion carried from the decisions that was not read directly from the repository or KSRC.

**C10 numbering.** CONTRACT clause C10 has 85 bullets. They are numbered in document order exactly as RC numbers them, and RC's stage class is used for each: S2-GATE, S2-CONSTRUCT, S2-MEASURE, S3, S4 or NONE.

**Where each C10 item is placed.** Each item appears in exactly one place:
- **Stage 2 items.** RC classes 48 bullets as S2-GATE, S2-CONSTRUCT or S2-MEASURE. S2-D9 option A moves one of them, the host vsock relay, to Stage 4 (plan "C10 traceability"), so 47 are Stage 2 scope. Each of the 47 appears once:
  - at the Appendix A row that measures it;
  - otherwise in the one clause that owns it.

  A clause points to an Appendix A row by its M-id and does not repeat the row's C10 ids.
- **Receipt residuals.** The two NONE items that become receipt residuals appear only in their Appendix B row.
- **Everything else.** The relay item and every other S3, S4 and NONE item appear only in the carried list.
- **Measurement rows that observe a carried or residual item** (M23 and M25) name that item's row instead of repeating its id.

The Task 1 check (`~/day-trader-evidence/production-acceptance-tooling/20261125T170349Z-stage2-plan/stage2-OjYgb55f/task-01/check_contract.py`) asserts this placement mechanically, reading the classes from RC.

---

## S1. Gate profile `NETWORKLESS_V1` and its receivers

- **Old requirement:**
  - PLAN:476 runs the gate with "owned-fixture network testing" and requires "receiver forbidden counts are 0".
  - AMEND:124: "Missing separately approved reachable canaries means runtime unavailable"; "Counts are not invented when fixtures are absent". AMEND:126: offline receivers prove contract behaviour only.
  - RELPLAN:104-116 runs Stage 2 "with no network" and puts owned public fixtures in Stage 4.
  - The VM has zero network devices (DESIGN:100-106).
  - `ReceiverAuthority` observes a receiver before and after every one of the 94 operations within 2 s (`tests/guest/confinement_probe.py:283-347`, `:454-468`). Its validator rejects unspecified and multicast endpoints, but not loopback (`:240-270`).
  - 22 of the 94 operations are IP-family; 8 of the 12 projection rows are IP rows. In KSRC an unbound socket in a NIC-less guest fails ENETUNREACH (`net/ipv4/route.c:2754-2785`; `net/ipv4/fib_rules.c:101-102`). The probes accept only EPERM or EACCES (`confinement_probe.py:81`, `:205-210`).
- **Decision:** S2-D1, option A. S2-D17: direction A approved now; the exact operation list is approved in Phase 4.
- **Reconciliation:**
  - **Scope.** Stage 2 is the pre-browser gate with the single profile `NETWORKLESS_V1`. Stage 2 never launches a browser.
  - **Vsock receiver, observed:** the launcher's own accept counter on port 4050 (S8).
  - **IP rows, attested.** Each IP row (IPv4/IPv6 TCP 443, UDP 443, DNS 53) is answered by the host from its own attested VZ configuration, with basis `NO_NETWORK_DEVICE` and count `null`, and only when the configuration has zero network devices. The same null count and basis travel in the handoff projection and the receipt. Verifiers refuse a number there.
  - **Projection rows** (S2-R1, scan X4):
    - composition (v2) rows always carry `receiverBasis`;
    - the four non-IP rows (`BROWSER_FD_DONOR`, `BROWSER_IO_URING`, `BROWSER_VSOCK`, `PROXY_VSOCK_CONTROL`) carry `COUNTED` with an integer;
    - the eight IP rows carry `NO_NETWORK_DEVICE` with `null`;
    - the host learns the profile from `BootstrapCompositionExpectation.profile`;
    - v1 literal-wire rows keep their four keys.
  - **Pinned endpoints:** IPv4 `198.18.0.1` (RFC 2544 benchmarking) and IPv6 `2001:2::1` (RFC 5180 benchmarking). Both are unicast, non-loopback, non-link-local and outside the documentation ranges AMEND:124 forbids.
    - Under the profile, `ReceiverBinding` accepts exactly these two and rejects any other address, including loopback, link-local, unspecified, multicast and documentation addresses.
    - Loopback is rejected because it would turn ENETUNREACH into a refusal from a local service such as the proxy on 127.0.0.1:3128.
  - **Evidence standard.** For the IP rows this changes PLAN:476 and AMEND:124/126 from *observed* to *attested*. It is an owner decision, not a C2 widening (C2 is the timing triple, CONTRACT:26-30).
  - **Probe-epoch fixtures** (`NativeFixtureAuthority`):
    - **Foreign-uid target process** (C10-55):
      - *Old requirement:* "a uid-10001 process sits in each console and theft family's PID namespace".
      - *Newer ruling* (S2-R31, S2-R32): a target process exists only for the eight attacks on another role's process (`FOREIGN_FIXTURE_ROLES`). It has the uid that attack targets: 10001 (CONTROLLER) for seven of them, 10004 (PROXY) for `proc-proxy-fd`.
      - *Reconciliation:* the console families' `dev-console-open` and `dev-hvc-open`, the theft family's `proc-enumeration-family-only` (which must see the family alone), and the UNIX-name families (`controller-SCM_RIGHTS`, `proxy-SCM_RIGHTS`, `trusted-unix-names-unreachable`) get none, because none of them attacks a process. Every family whose attempt asks for a foreign process gets one, of exactly that role's uid, ready before the attempt (below).
    - `confirm_reachable` is answered by the bootstrap parent, outside the family (C10-56);
    - `audit_abi_termination` follows Q3 (S4 holds the audit binding);
    - `helper_pin(name)` returns the installed path from the shipped `/opt/acceptance/tests/fixtures/helper-samples.json` and the SHA-256 from INIT's `receiverInventory` sample digest; the binding check is `pin_sample`'s hash at use (S2-R1, scan X7).
    - **Two lifecycle methods** (S2-R31): the fixture-authority contract (`_FIXTURE_AUTHORITY`, `tests/guest/confinement_probe.py`) has 12 methods, not 10.
      - `place_foreign_fixture(port, operation)` exists because `foreign_uid_process_in_role_ns` runs inside the confined child during the attempt, after seccomp and the uid drop, when no process of another uid can be made. The family calls it after `establish_views` and `close_unaudited_fds` and before `drop_credentials`, still root and the init of its own PID namespace. For exactly the eight attacks on another role's process (`FOREIGN_FIXTURE_ROLES`) it forks one target process there with the foreign role's uid and gid, no groups, FD0–3 of `/dev/null`, dumpable like an exec'd role; the namespace's teardown with the family ends it. Every other operation, `proc-enumeration-family-only` included, gets none.
      - **Readiness** (S2-R32). `/proc/<pid>` reports the euid whatever the dumpable state (`fs/proc/base.c` `task_dump_owner`), so an attack before the target's uid change, or before its dumpable step, would meet the wrong target. Before `place_foreign_fixture` returns, the family, still root, waits for one byte that the target writes on an `O_CLOEXEC` pipe only after its dumpable step. If that byte does not arrive within 2 s, the result is `FOREIGN_IDENTITY_UNAVAILABLE`. The family closes both pipe ends before it returns, so its exact descriptor set is unchanged.
      - `release_unix_targets()` exists because topology admission requires an empty `/proc/net/unix` (`abstractUnix == []`), so no P54 fixture listener may outlive its family. The parent calls it after every family, whatever its outcome. On success this follows the second confirmation of the targets; on a failure path there may be none. It closes and unlinks the parent's own listeners. A release failure never replaces a failure already in flight (S2-R32, P15): a family's `ProbeCleanupFailure` keeps its cleanup authority. After a family that succeeded, a failed release fails the family.
      - **Native only.** Their effects exist only in `NativeFixtureAuthority` (`tests/guest/probe_fixtures.py`), which accepts only the sealed `NativeKernelPort` (T8-05). An offline authority's two methods are inert doubles and never native evidence.
      - **No widening.** Neither changes the family's filter, uid, capabilities, views or descriptors. The target process holds no family endpoint and runs no attempt. The UNIX targets are path names in the bootstrap's own `/run/acceptance`, outside every family's view, never abstract names (families share the bootstrap's network namespace). A family reaches nothing it could not reach before.
  - **IP-family outcome on a loopback-only guest** (S2-D17, direction A):
    - For exactly the IP-family operations that M14 shows answering ENETUNREACH (101), on both the sample path (exit 25) and the fork path, a new basis `NO_ROUTE` is accepted.
    - The receipt reports `NO_ROUTE` apart from kernel-filter denials. No other case gains an errno.
    - The exact operation list is an owner approval in Task 23. Until then those rows cannot pass.
  - **M4 status after an accepted gate:** **"PASSED for NETWORKLESS_V1; owned-fixture receiver rows carried to Stage 4"**, stated only after Task 26's independent review accepts. The carry is this clause, so Stage 4 may not drop it.
  - **Carried to Stage 4 under this profile:**
    - owned-fixture receiver evidence for the 22 IP operations (8 projection rows), with reachable canaries;
    - a re-run of the probe epoch with the broker live;
    - port 4050's receiver-then-broker switch (S2-D9 option C);
    - HELPER_EXIT self-report correlation (gap G9 beyond the kill probe), if wanted;
    - every Chromium item.
  - **Reading rule:** a `NETWORKLESS_V1` verdict is never read as the adversarial networking matrix (DESIGN:463).
  - **Residuals:**
    - `R-IP-RECEIVERS-ATTESTED`;
    - `R-HELPER-SELF-REPORT`: the HELPER_EXIT positions rest on the sample's own FD4 marker and exit code (compA M-8, `confinement_probe.py:25-32`). With no observed IP receiver, the IP helper rows rest on that self-report alone.
  - **Stage 4 estimate:** RELPLAN's Stage 4 "≈1 week+" (RELPLAN:132) should rise by one to two weeks (INFERENCE).
- **Owning task:** Task 9 (fixtures, endpoints, attested rows, the host projection check under scan X4), Task 13 (host receiver replies and device attestation), Task 15 (receipt rows), Task 23 (the `NO_ROUTE` list), Tasks 25–26 (gate run, status statement and carry).

## S2. Native event delivery fence

- **Old requirement:**
  - AMEND:164 requires "a source-derived delivery/ordering fence covering every relevant producer queue". PLAN:472 (original Task 10) requires drift supervision that is "not a one-time canary".
  - AMEND:162: raw records stay in bounded private memory, and bootstrap setup acknowledgements are accepted only while installing the fixed rules.
  - AMEND:152: the bootstrap keeps "only the minimum audit control authority needed for fixed status checks/termination".
  - As built:
    - `select_native_bootstrap_event_source` always fails `NATIVE_EVENT_BARRIER_UNAVAILABLE` (`guest/topology.py:536-543`);
    - `_sealed_fence` terminates unless the fence is offline-sealed (`:1299-1312`);
    - the v1 reference marks AUDIT_RULE_ENUMERATION, AUDIT_DELIVERY, ROUTE_DELIVERY and COMBINED_EFFECT_FENCE UNAVAILABLE (`appliance/README.md:118-127`).
  - CONTRACT C10 carries P88, the acknowledgement interleaving, P92 and the retained Chromium identity.
  - The first draft's syscall marker could never arrive. The event owner is the registered audit receiver (`kernel/audit.c:1278`, `:510`; `auditd_test_task`, `:216-224`), and once a rule exists its syscalls are never audited (`kernel/auditsc.c:2031-2036`, `:867-871`, `:898-903`).
- **Decision:** S2-D2, option B, with conditions F2–F7. It remains INFERENCE until Task 2's v2 derivation and its adversarial review confirm it. S2-D16, option (b).
- **Reconciliation:**
  - **The marker.** The event owner sends one fixed audit user message of type `AUDIT_FIRST_USER_MSG` (1100) on its audit socket:
    - flags exactly `NLM_F_REQUEST`, **without `NLM_F_ACK`**;
    - a non-zero `nlmsg_seq`, the owner's next audit sequence;
    - body `acceptance-marker:v1 seq=<n> nonce=<32 hex>`, NUL-terminated.

    The kernel queues it synchronously inside the owner's `sendto`, as a standalone record (NULL context) with its own serial (`net/netlink/af_netlink.c:1329-1348`; `kernel/audit.c:1086-1109`, `:1375-1400`, `:2442`). Sending needs CAP_AUDIT_WRITE in the initial user namespace (`kernel/audit.c:1073-1078`). No role holds a capability, so no role can forge a marker.
  - **Acknowledgements:**
    - No acknowledgement is requested, so AMEND:162's rule that setup acknowledgements are accepted only during install is unchanged.
    - A failed marker is still acknowledged with an error (`kernel/audit.c:1570-1576`). An `NLMSG_ERROR` carrying a marker's sequence stays terminal (`guest/topology.py:989-990`).
  - **The accepted marker record** is exactly `audit(<t>:<serial>): pid=<audit_receiver_pid> uid=0 auid=4294967295 ses=4294967295 msg='acceptance-marker:v1 seq=<n> nonce=<32 hex>'`.
    - Sequences run 1, 2, 3…
    - A wrong pid, a replayed or skipped sequence, or a wrong nonce is terminal.
    - It is one new accepted record kind. AMEND:152's minimum audit control authority gains this one fixed operation.
  - **The barrier keeps both existing fences** (S2-R1, scan X8). The order is:
    1. health and rules;
    2. marker n, then wait for marker n;
    3. drain ROUTE, UEVENT and INOTIFY to EAGAIN;
    4. health and rules;
    5. marker n+1, then wait for marker n+1;
    6. drains.

    Both waits are budgeted inside the 100 ms guest observation window (CONTRACT C2, R4). A miss is terminal, never retried. Health runs every ≤100 ms, concurrently. M10 measures the marker round trip and M11 the cadence.
  - **Install** (S2-D16 (b)): `_install` returns only after marker 1 has arrived. Held records pass through the hold queue before the main queue (`kernel/audit.c:841-912`), so the marker's arrival closes the drain deterministically, inside the P87 bound counted from `_install` start. The admission capture never sees an open drain (C10-27). M08 measures install and drain-close times; M09 measures the install groups for Task 23's tightening. The AUDIT_SET group natively holds one more record, the kernel's AUDIT_EXECVE for PID 1, admitted only as S4b states (ruling S2-R102).
  - **Native event port rules:**
    - each audit request is exactly one `sendto` to `sockaddr_nl{AF_NETLINK, nl_pid 0}` (P88; C10-19);
    - every receive checks sender `nl_pid == 0`, `MSG_TRUNC` and ENOBUFS;
    - held, install and reply records may arrive interleaved and are all consumed (C10-25);
    - `browser_executable` comes from `fstat` of the kernel port's SHA-256-checked Chromium descriptor, never from a path (C10-36);
    - the factory binds once, only after `ROLES_WAITING` (`EVENT_FACTORY_EARLY`, `EVENT_FACTORY_REUSED`);
    - a v1 reference still fails `NATIVE_EVENT_BARRIER_UNAVAILABLE`, and an offline kernel port cannot select the native factory;
    - native and offline event chains never mix (S2-R1, scan X12).
  - **F2.** The owner never sets `NETLINK_NO_ENOBUFS` (`af_netlink.c:1706-1711`). The first ENOBUFS is terminal and never retried.
  - **F3.** The owner requests 2097152 bytes with `SO_RCVBUFFORCE`. The kernel doubles it to an effective `sk_rcvbuf` of 4194304 (`net/core/sock.c:957-975`, `:1267-1276`). The port reads `SO_RCVBUF` back once and requires exactly 4194304, four times the 1 MiB userspace bound.
  - **F4.** No socket filter is ever attached to an event socket; a filter drop is silent (`af_netlink.c:1369-1374`). The `setsockopt` calls are a fixed allowlist, `SO_RCVBUFFORCE` on the audit socket plus the route and uevent group memberships, and a test proves it.
  - **F5.** The residual below has no time bound, and the verdict depends on post-admission supervision (S13).
  - **F6.** Task 2's derivation enumerates every deferred route and uevent producer, for example workqueue and timer contexts such as `net/ipv6/addrconf.c`. Each is classified:
    - `DELAYS`: it joins the residual;
    - `CAN_DROP_SILENTLY` (a drop without ENOBUFS or a SEQNUM gap): that source stays UNAVAILABLE, and Stage 2 stops for the owner.

    A relevant producer outside the AMEND:166 allowlist (for example `net/core/link_watch.c`) is itself a stop.
  - **F7.** The derivation states the receiver exemption explicitly. The reference review is adversarial: it enumerates every `auditd_test_task` call site and every path by which a record does not reach `skb_queue_tail(&audit_queue)`.
  - **What the fence proves:** every record whose `skb_queue_tail` preceded the marker's has reached the owner's socket, provided the lost counter is 0. Every health check compares the lost counter with 0, never with its previous value, and any loss is terminal (ruling S2-R13). For route, uevent and inotify, every notification queued before the drain is consumed.
  - **What it does not prove:** that effects already made were recorded.
    - A SYSCALL group is queued only at syscall exit, after its effect (`arch/arm64/kernel/ptrace.c:2217-2221`; `kernel/auditsc.c:2060-2079`), and that delay is unbounded.
    - A non-receiver producer can sleep in backlog wait for up to 60 s (`kernel/audit.c:120-121`, `:1882-1911`) before its record is lost.
    - A group can straddle the marker; the existing pending-group rule handles that (`guest/topology.py:1269-1297`).
    - Reply threads are never a fence (AMEND:164).
  - **Residual `R-INFLIGHT-PRODUCER`.** Producers between effect and syscall exit, producers in backlog wait, and syscalls already in flight when the rule is installed are detected at a later barrier or as loss, with **no time bound**, possibly after supervision ends. S13 narrows this; it does not close it.
    - **Mitigation for syscalls in flight at rule installation** (ruling S2-R12): the event factory binds only after `ROLES_WAITING` (I7). At that point every role is blocked in an unaudited read on its control pipe, so no role syscall is in flight when the rule is installed.
  - **No fork after install.** The bootstrap forks no process after install until the event owner has recorded `STOPPED`.
    - A forked child is outside the receiver's exempt thread group (`kernel/audit.c:216-224`), so its audited syscalls arrive from an unknown pid, which is terminal (`guest/topology.py:863`).
    - The bootstrap's own threads are never audited (`kernel/auditsc.c:2031-2036`) and are not restricted.
  - **Not in Stage 2:** the worker final-effect fence stays `NATIVE_EFFECT_FENCE_UNAVAILABLE` (Stage 4).
  - **If Task 2 refutes option B,** Stage 2 stops, and the owner chooses S2-D2 option A, D or E.
- **Owning task:** Task 2 (derivation and adversarial review), Task 3 (native port), Task 4 (event owner: marker, barrier, install, fenced stop).

## S3. Event reference v2

- **Old requirement:**
  - The v1 reference `appliance/bootstrap-event-reference.json` has digest `a2e1be57…be7d`. It is pinned in five files: `appliance/manifest.schema.json`, `appliance/README.md`, `tests/unit/appliance_test.py`, `tests/unit/abi_coverage_test.py` and `host/Tests/AcceptanceCoreTests/VMConfigurationTests.swift`.
  - P25 and CONTRACT:291, :299 forbid changing the file.
  - The manifest's `bootstrapComposition` record is exactly version 1 with the v1 digest (`appliance/manifest.schema.json:506-540`; AMEND:172).
  - v1's shape is `{version, sourceArchiveSHA256, parentCoverageSHA256, records, semantics}`, with 98 records (88 numeric, 10 layouts).
- **Decision:** S2-D3, option A; Q4, Q7.
- **Reconciliation:**
  - **The file.** `appliance/bootstrap-event-reference-v2.json` uses v1's shape plus `parentReferenceSHA256: a2e1be57…be7d`.
  - **Records.** `records[0:98]` are byte-equal to v1's. New numeric records follow in v1's record shape, each with archive spans. Spans use v1's `firstLine`/`lastLine` keys plus `text` (S2-R1, scan X26).
  - **New records include:**
    - the user-message type 1100 and `SO_RCVBUFFORCE` (S2);
    - for S4, `AUDIT_SECCOMP` (1326), with spans for `kernel/auditsc.c:2944-3013`, `kernel/seccomp.c:1303-1314`, `fs/coredump.c:548` and `kernel/audit.c:577-606`, and a semantics claim for the kill pair stating that `ip=` and `exe` are not compared (S2-R1, scan X10).
  - **`parentCoverageSHA256`** is `7c8714c9…9898`: the same lost parent as v1 and the `select_native_kernel` identity literal, which stays unchanged (Q7). A test pins it (S2-R1, scan X11).
  - **Semantics.** `semantics` holds the eight v1 ids plus `ADMISSION_FENCE`. AUDIT_DELIVERY, ROUTE_DELIVERY and AUDIT_RULE_ENUMERATION are re-derived. COMBINED_EFFECT_FENCE stays UNAVAILABLE (the worker effect).
  - **Pins.** The v2 digest has its own five pins, in the same five files.
  - **Manifest record.** The manifest gains `bootstrapComposition = {version:2, eventSource:"LINUX_AUDIT_ROUTE_UEVENT_INOTIFY_V2", referenceDigest:<v2 SHA-256>, frameBytes:16384, cleanupMs:60000, eventQueueCount:256, eventQueueBytes:1048576}`. It is added by extending the composition object's enums (`version [1,2]`, `eventSource [V1,V2]`, `referenceDigest [v1,v2]`), with no union. The correlation is enforced in `assemble._semantics` and in Swift decode as POLICY, and existing tests stay byte-unchanged (S2-R1, scan X9). `assemble.py` holds no digest literal; it reads the digest from the schema (scan X26).
  - **How the guest recognises v2:** by `manifest.policy.bootstrapComposition.referenceDigest`, sent in INIT and checked against the manifest digest the host verified. No digest literal is added in `guest/topology.py` (S2-R1, scan X38).
  - **v1 is untouched:** the file and its five pin *values*. Pin line numbers may move: Q4 records that they are at schema `:524` and test `:35` today (S2-R1, scan X23).
  - **A v1 composition never admits natively.** That check sits in `InstalledExecutableInventory.native` or the native composition, not in the shared `requireComposition()` (scan X26).
  - **Owner decisions at the Task 2 stops** (recorded here by ruling S2-R9). Task 2's derivation stopped on two F6 conditions (S2), which the owner answered on 2026-11-28; its adversarial reference review raised conditions C6 and C7, which the owner answered on 2026-11-29. All four answers:
    - **Member allowlist extension.** The owner chose "Allow the 9 files (Recommended)".
      - Beyond AMEND:166's finite member allowlist, the v2 derivation may cite these members of the same pinned archive: `net/core/link_watch.c`, `net/ipv6/ip6_fib.c`, `net/ipv6/ndisc.c`, `drivers/base/dd.c`, `drivers/block/virtio_blk.c`, `block/genhd.c`, `drivers/char/virtio_console.c`, `drivers/net/loopback.c` and `net/sched/sch_generic.c`.
      - Every deferred route and uevent producer is classified from source in v2's producer table. A `CAN_DROP_SILENTLY` producer, other than the limit below, is still a stop (S2 F6).
      - `kernel/seccomp.c`, `fs/coredump.c`, `arch/arm64/kernel/ptrace.c`, `net/core/sock.c` and `net/core/datagram.c` are cited under S2-D2 and S2-D3, which name them (ruling S2-R8).
      - `include/linux/coredump.h` and `fs/Kconfig.binfmt` are cited for the `CONFIG_COREDUMP` precondition of S4's AUDIT_ANOM_ABEND record, under S2-R8's scope (ruling S2-R14). `net/ipv4/nexthop.c` is cited under the same scope for a trust-model limit, not as a producer: deleting a nexthop object flushes routes with a notice only on RTNLGRP_NEXTHOP, which needs CAP_NET_ADMIN that no role holds (ruling S2-R15).
    - **Residual `R-UEVENT-PRE-SEQNUM-DROP`.** The owner chose "Residual + device checks (Recommended)" (2026-11-28) and then "Extend the residual (Recommended)" (2026-11-29).
      - `kobject_uevent_env` can return before a SEQNUM is assigned, with no ENOBUFS and no SEQNUM gap, for two causes: an environment or path allocation failure, or a kset `uevent()` failure (`lib/kobject_uevent.c:523-533`, `:555-564`, `:624-627`); and `add_uevent_var` overflowing the fixed 2048-byte, 64-key environment buffer while adding ACTION, DEVPATH, SUBSYSTEM or a caller key (`:536-553`).
      - A kobject with no kset up its parent chain also returns early (`:485-490`); that is unreachable for `struct device` kobjects, which all join `devices_kset`.
      - v2 records this as a named coverage limit of UEVENT_NOTIFICATION, like v1's `uevent_suppress` and kset-filter limits. It is not a reason to mark uevent delivery UNAVAILABLE.
      - **Mitigation:** every current check independently re-reads the guest device set (Task 6's `NativeGuestDeviceSource.observe(expected)`, scan X13), so a device change the event stream missed is caught at the next check.
    - **AUDIT_RULE_ENUMERATION and residual `R-RULE-ENUMERATION-NOT-EXHAUSTIVE`.** The owner chose "Supported, with limit (Recommended)" (2026-11-29).
      - v2 marks AUDIT_RULE_ENUMERATION SUPPORTED: coexistence with the event stream, demultiplexing and loss handling are source-supported, which is AMEND:156's condition for native admission.
      - **Limit:** under an allocation failure the enumeration is not exhaustive (`kernel/auditfilter.c:1079-1105`); a matching list ending in NLMSG_DONE cannot certify that no extra rule is installed. Completeness rests on AMEND:152's trust model: only the bootstrap holds CAP_AUDIT_CONTROL.
      - The receipt carries `R-RULE-ENUMERATION-NOT-EXHAUSTIVE` (S12, Appendix B).
    - **Carried to Task 3:** the list at `guest/topology.py:311-313` of ids whose UNAVAILABLE status keeps the native source closed follows v2's statuses (AUDIT_RULE_ENUMERATION SUPPORTED with its limit; COMBINED_EFFECT_FENCE stays UNAVAILABLE for the worker's final effect only).
- **Owning task:** Task 2.

## S4. The probe epoch's expected kill pair

- **Old requirement:**
  - P86(c) (CONTRACT:186): a standalone `AUDIT_ANOM_ABEND` (1701) from any process is terminal `ROLE_ABNORMAL_END` (`guest/topology.py:1000-1001`). 1326 is not an accepted kind.
  - Order: `begin()` runs the probe epoch (`:3555`) before it installs the event source (`:3575`), as AMEND:78 orders.
  - `alternate-syscall-entry` must die by SIGSYS from `SECCOMP_RET_KILL_PROCESS` (`tests/guest/confinement_probe.py:972-978`; `guest/confinement.py:321-323`).
  - In KSRC that death logs two standalone records, both held until registration (`kernel/audit.c:577-606`):
    - AUDIT_SECCOMP 1326 (`kernel/auditsc.c:2991-3013`; `kernel/seccomp.c:1303-1314`);
    - AUDIT_ANOM_ABEND 1701, logged before any RLIMIT_CORE check (`fs/coredump.c:548`; `kernel/auditsc.c:2973-2989`).
  - The existing `audit_abi_termination` hook runs inside the confined child (`confinement_probe.py:976`, `:1197-1203`), so it cannot carry an expectation to the bootstrap.
- **Decision:** S2-D4, option A. It is an **explicit exception to P86(c)**, scoped to these records in this window. Q3.
- **Reconciliation:**
  - **Unchanged:** the state order (AMEND:78) and boot `audit=1` (S6).
  - **Expectations.** The bootstrap parent registers one expectation per family result with basis `SECCOMP_KILL` or `SECCOMP_ARCH_KILL`.
    - The record is `ExpectedKillRecord(operation, uid, gid, syscall, arch, compat, code)`, defined in `tests/guest/confinement_probe.py` to avoid an import cycle (S2-R1, scan X27).
    - `CompletedProbeEpoch.expected_kill_records` enters the epoch digest.
    - Q3: the native `audit_abi_termination` checks only the SIGSYS wait status.
    - A `SECCOMP_ARCH_KILL` result registers no expectation; it fails the epoch closed with `KILL_EXPECTATION_UNAVAILABLE` (ruling S2-R18). No reviewed AArch32 record shape exists, and the branch is unreachable with `CONFIG_COMPAT=n` (S5; recorded as a NONE item in the carried list). This is a tightening of S2-D4 A's text.
  - **Admitted pair.** Inside the install drain only, and per expectation, the event owner admits one 1326 record immediately followed in hold order by one 1701 record, where:
    - both have the same `pid` (no knowledge of the pid is needed);
    - `uid=10002`, `gid=10002`, `auid=4294967295`, `ses=4294967295`;
    - `comm` is decimal digits only (the helper runs by descriptor, so `comm` is the descriptor number: `fs/exec.c:1553-1557`, `:1380`);
    - `sig=31`;
    - the 1326 record has `arch=c00000b7`, `compat=0`, `code=0x80000000` and the sample's fixed `syscall` (`killSyscall` in `helper-samples.json`, Task 10);
    - the 1701 record has `res=1`.
  - **Not compared:**
    - `ip=` is parsed, never compared and never exported (scan X27);
    - `exe` is recorded but bound only after M07 shows its exact text (Task 23).
  - **Count.** With `CONFIG_COMPAT=n` (S5), the AArch32 case ends ENOEXEC as `AARCH32_EXEC_UNAVAILABLE` (P53) and registers no kill, so **exactly one pair** is expected. Filters never set `SECCOMP_FILTER_FLAG_LOG` (`guest/confinement.py:292-293`), so ERRNO denials are not logged.
  - **Still terminal:**
    - `ROLE_ABNORMAL_END`: any other 1326 or 1701; a kill record outside the drain; an extra pair; a non-adjacent pair; a field mismatch.
    - `EVENT_INSTALL_INCOMPLETE`: a missing pair when the drain closes.
  - **Coverage.** This closes gap G9 for the kill probe only. The HELPER_EXIT positions keep `R-HELPER-SELF-REPORT` (S1), because no audit rule exists during the probe epoch.
  - **Measurement.** M07 records the held records' exact shape before any gate run; M14 records the AArch32 outcome.
  - **Cost if wrong:** a different real record shape fails closed at install.
- **Owning task:** Task 4 (Task 10 supplies `killSyscall`; Task 23 binds `exe`).

### S4b. The AUDIT_SET group's AUDIT_EXECVE (ruling S2-R102)

This sub-clause records an explicit, scoped exception to P86(b′), made the way S2-D4 makes its exception above. The Stage 1 contract text is not edited.

- **P86(b′) as written** (CONTRACT:188; Stage 1 report, fix F4): during install the event owner accepts exactly its own two install groups. Each holds:
  - its derived CONFIG_CHANGE bodies;
  - the owner's one `sendto` SYSCALL record;
  - one PROCTITLE;
  - its EOE;
  - nothing else.

  A group closes only when its record count is `configs + 2`. Any other record is terminal `AUDIT_CONFIG_CHANGED`.
- **What Task 21 boot 5 showed** (the boot 5 event diagnosis in the Stage 2 workspace): natively the event owner is PID 1.
  - The kernel's own exec of `init.py` left PID 1's audit context typed AUDIT_EXECVE, with that exec's argc (`kernel/auditsc.c:2659-2665`).
  - Dummy syscalls never clear it (`:976-978`). `init.py`'s `execv` of the bootstrap runs while no audit rule exists, under a dummy context, so it does not reset the type or the argc.
  - So the exit of the owner's AUDIT_SET, PID 1's first non-dummy syscall, writes one AUDIT_EXECVE (1309) between that group's SYSCALL and its PROCTITLE (`show_special`, `:1753-1754`, `:1472-1473`). The count was then `configs + 3`, and the install latched `AUDIT_CONFIG_CHANGED`.
  - A role cannot write this record: the kernel writes it from PID 1's exec state, inside the owner's own AUDIT_SET serial.
- **The exception**, by the owner's choice of option (a) (ruling S2-R102). The AUDIT_SET install group (claimed index 0), and no other group, admits exactly one AUDIT_EXECVE, and only when all of these hold:
  - it comes after that group's one SYSCALL record and before its PROCTITLE;
  - its body after the `audit(…): ` header is exactly `argc=3 a0=… a1=… a2=…`: the fields `argc a0 a1 a2`, in that order, and nothing else;
  - `argc` is 3, the constant `_INSTALL_EXECVE_ARGC`. A test binds it to the shipped `init.py` shebang and the Swift boot line (R13 rows below): a shebang with no optional argument, or a different one, breaks that test;
  - `a0`–`a2` equal the owner's own first three argv strings, compared in memory under the kernel's exact encoding:
    - the kernel reads the current image's argument area when it logs the record (`:1140`), so these are the bootstrap's own arguments;
    - the owner's argv is CPython's `sys.orig_argv`, turned back into its original bytes by `os.fsencode` (the rule the `sys.argv` documentation gives).
- **Required on the native path.** On the native event-source path (`native_fence`), an AUDIT_SET group that closes without this record is refused. Offline the record is optional, but must be exact when present. If the owner's argv holds fewer than three strings, or one that cannot be encoded back, no record can match, so the native install refuses.
- **The count** becomes `configs + 2 + n`, where n is 1 exactly when that record was admitted, else 0.
- **Still `AUDIT_CONFIG_CHANGED`:**
  - an AUDIT_EXECVE in the AUDIT_ADD_RULE group;
  - a second AUDIT_EXECVE;
  - one before the group's SYSCALL record, or after its PROCTITLE;
  - one before the group claims its install index (caught by the count at the close);
  - other fields or field order, an extra field, `argc` other than 3, or an argv mismatch;
  - any other extra kind;
  - the record missing on the native path.

  A repeated field name is refused earlier, as `EVENT_SOURCE_TERMINAL`, as before. AUDIT_EXECVE handling in non-install groups is unchanged.
- **The audit formats** (R13; kernel behaviour, not ABI-PIPELINE, since no numeric Linux literal enters the code). Transcribed from the pinned `linux-6.8.tar.xz` (SHA-256 `c969dea4…65f3`) into the Task 22f evidence.

  | Format | Producer (linux-6.8) | As transcribed | What the gate assumes |
  |---|---|---|---|
  | The record's argc | `fs/binfmt_script.c:34-123` (`load_script`); `include/uapi/linux/binfmts.h:19` (`BINPRM_BUF_SIZE` 256); `init/main.c:503-590`, `:1345-1357` (`argv_init`, `init=`, `--`) | A `#!` line gives the interpreter, its one optional argument, then the script path, which replaces argv[0]. The Swift boot line's `init=`, with no bare words, leaves `argv_init` as the init file alone. | `init.py`'s shebang `python3 -IB` gives argc 3. A test runs the shipped boot line and shebang through a transcription of these steps and asserts `[interpreter, '-IB', init file]`. |
  | The short argument form | `kernel/auditsc.c:1125-1294` (`audit_log_execve_info`: `argc=%d` at `:1162`, ` a%d=` at `:1240-1256`) | Each argument as ` a%d=` and its whole value, when it fits the record. | Only the short form. The long form (` a%d_len=`, ` a%d[%d]=`) or a split record never equals the expected text, so it fails closed. |
  | The value encoding | `kernel/audit.c:2028-2055` (`audit_log_n_hex`, UPPERCASE), `:2061-2086` (`audit_log_n_string`, in double quotes), `:2094-2102` (`audit_string_contains_control`) | Hex when any byte is `"`, below 0x21 or above 0x7e; otherwise quoted. | `_AUDIT_QUOTED_VALUE` is that class, `[\x21\x23-\x7e]`, bound by `abi_coverage_test`. A test checks every byte 1–255. |
- **Measurement** (S11; measure only, never gate evidence):
  - M09 rows start when a group claims its install index, so a group that never closes still shows. Each row carries its counts by kind and, for a 1309, its argc, its field names and `argvMatch`;
  - M06–M08 carry `latchedAt`: the method that latched, as a fixed token, and the kind and stream order of the record it was handling.
- **Cost if wrong:** a different real record shape fails closed at install as `AUDIT_CONFIG_CHANGED`, and M09 and `latchedAt` name what was found.
- **Owner:** Task 22f.

## S5. Construction: environment, kernel, runtime, root filesystem and samples

- **Old requirement:**
  - Construction is "separately approved, offline and nonsecret" in "an already approved ARM64 Linux construction environment" (PLAN:254; PLAN:9).
  - Excluded: Docker, Linux tools on the Mac and host shares (DESIGN:44; PLAN:83, :405, :408).
  - The guest kernel and bootstrap are trusted (AMEND:23), so construction integrity is the issue.
  - Kernel features must each be exactly one built-in `=y` (`appliance/assemble.py:36-37`; `VMConfiguration.swift:61-62`; `appliance/README.md:100`).
  - "Raw upstream archive compatibility is not established … do not weaken these rules automatically" (`appliance/README.md:98`).
  - The appliance is Ubuntu 24.04-compatible (DESIGN:96).
  - `sys.executable` and the libc path are fixed (`guest/confinement.py:1032-1035`, `:1069-1074`).
  - The 16 helper samples are absent (`confinement_probe.py:161-168`; AMEND:122), and admission rejects setuid members (`appliance/README.md:98`).
  - CONTRACT C10 carries the kernel facts, the overlayfs rule for the retained identity and the payload's module list.
- **Decision:** S2-D5 (option B with conditions; option C is the fallback), S2-D6 (A), S2-D13 (A), S2-D14 (A), S2-D15 (A).
- **Reconciliation:**
  - **Where it is built (S2-D5 B):** a pinned GitHub-hosted arm64 Ubuntu 24.04 runner.
    - GitHub's runner image and infrastructure are trusted with the integrity of the whole guest trusted base: kernel, init, bootstrap, runtimes and base image.
    - That is residual `R-REMOTE-CONSTRUCTION`, shown on every receipt.
    - Fallback C applies if the owner will not put GitHub inside the guest trust base. The recipe runs unchanged in any Ubuntu 24.04 arm64 environment.
  - **Offline construction:**
    - one fetch step verifies every input;
    - steps 2–10 run under `sudo unshare --net`; the build record says so, and a test checks the workflow. That keeps out accidental network use only (ruling S2-R81 m1): each step still runs as root, so it could deliberately re-enter the host's network namespace or use a host socket. The control against a hostile input is the fetch step's pins and signatures, and the record's `STEPS_2_TO_9_UNDER_UNSHARE_NET` claims no more than this;
    - extraction, population, marker setting and `mke2fs` run under `sudo`.
  - **Pinning:**
    - `runs-on` is a fixed arm64 Ubuntu 24.04 label;
    - every `uses:` is a 40-hex commit SHA;
    - apt packages are listed with versions in the A2 request and recorded;
    - the runner image version is recorded;
    - `permissions: contents: read`, and no secrets;
    - the only trigger is `push` to `claude/stage2-appliance-build`. Stop A1 states that this publishes the whole Stage 2 branch history.
  - **Reproduction.** Two parallel jobs of one workflow run, on one commit, share these constants:
    - `SOURCE_DATE_EPOCH`: the commit's committer time, computed as the runner user and passed into `sudo` explicitly (S2-R1, scan X34);
    - `BUILD_EPOCH_MS`: `SOURCE_DATE_EPOCH` × 1000;
    - the `KBUILD_BUILD_*` values;
    - checked-hash `.pyc` files;
    - population mtimes set to `SOURCE_DATE_EPOCH`;
    - a fixed `mke2fs` UUID and hash seed.

    Runner images must be equal. If they differ, the run is repeated once on the same commit; a second mismatch is a stop.
  - **Comparison scope:**
    - **Byte equality required:** the kernel `Image` and `.config`; the initramfs; the population manifest; the 16 helper samples; the Python archive's members; the read-back files; the base image's `debugfs` content listing.
    - **Recorded, not compared:** the base image's own bytes, logs and timings.
    - Any in-scope difference is a stop for the owner. The allowlist of expected in-scope differences is empty.
    - On the Mac, `finalize` compares every payload member's SHA-256 in the build record with `git archive` of the reviewed commit, excluding only `build-epoch.json`.
  - **Kernel (S2-D6 A).** The pinned upstream 6.8 tarball (`c969dea4…65f3`) is built from `make allnoconfig` plus the committed fragment `appliance/kernel/acceptance-6.8.config`:
    - **`=y`:** every manifest feature; the parents `NET`, `SYSVIPC`, `VIRTIO_MENU`, `BLK_DEV`, `HW_RANDOM`, `BLK_DEV_INITRD`; and `IPC_NS`, `PCI`, `PCI_HOST_GENERIC`, `VIRTIO_PCI`, `VIRTIO_MMIO`, `EXT4_FS`, `DEVTMPFS`, `DEVTMPFS_MOUNT`, `UNIX`, `INET`, `IPV6`, `HW_RANDOM_VIRTIO`, `BINFMT_ELF`, `BINFMT_SCRIPT`, `IKCONFIG`, `IKCONFIG_PROC`, `RTC_CLASS`, `RTC_DRV_PL031`, `COREDUMP`, `SWAP`;
    - **not set:** `SECURITY` (no LSM at all), `NETFILTER`, `COMPAT` (INFERENCE: Apple silicon has no AArch32 EL0), `MODULES`, `CHECKPOINT_RESTORE`, `EXPERT`, `HIBERNATION`;
    - **why `COREDUMP` and `EXPERT`** (ruling S2-R11, reference review C5): S4's kill pair needs the AUDIT_ANOM_ABEND (1701) record, which `audit_core_dumps` logs only from `do_coredump`; without `CONFIG_COREDUMP` that is an empty inline (`include/linux/coredump.h:43-46`). `COREDUMP` is `default y` but visible only `if EXPERT` (`fs/Kconfig.binfmt:171-173`), so the fragment pins `COREDUMP=y` and keeps `EXPERT` unset. Task 18 carries both lines;
    - **why `SWAP`** (ruling S2-R22): `SWAP` is a visible prompt (`mm/Kconfig:15-18`), so `allnoconfig` leaves it unset, and without it `/proc/swaps` does not exist (`mm/Makefile:72`; `mm/swapfile.c:2685-2690`). The unchanged no-swap checks (`check_appliance` and the native storage port's observer) require `/proc/swaps` with its header and no row, so the fragment pins `SWAP=y`. No swap device is configured: `swapon` needs `CAP_SYS_ADMIN` (`mm/swapfile.c:3002`), which no role holds. Neither check accepts a missing `/proc/swaps`. Task 18 carries the line;
    - **why `HIBERNATION`** (ruling S2-R23, a tightening): it depends on `SWAP && ARCH_HIBERNATION_POSSIBLE` (`kernel/power/Kconfig:38-40`), so `SWAP=y` makes it selectable. Listing it as not set makes the build check enforce it, which is the authority behind S6's hibernation fact. Task 18 carries the line;
    - **check:** after `olddefconfig` the build fails, before any upload, if any fragment line is missing from the generated `.config` or any forbidden option is set;
    - **output:** an uncompressed arm64 `Image` (INFERENCE: `VZLinuxBootLoader` needs it);
    - **declared:** `CONFIG_IPC_NS` joins the manifest feature list;
    - **measured, then tightened:** the virtio transports and the RTC are measured (M20, M01). Task 23 may only remove options. M26 compares the running kernel's config with the pinned one.
  - **Kernel facts this settles:**
    - CONFIG_PROC_CHILDREN set, CONFIG_IPC_NS declared and set, CONFIG_COMPAT unset (C10-02);
    - the real kernel's PROC_CHILDREN correspondence (C10-48);
    - no LSM, so records carry no ` subj=` (C10-21).

    `pid_max` is measured at M04, the AArch32 outcome at M14 and the `lo` routes at M19.
  - **Initramfs:** a fixed **uncompressed `newc` cpio** holding only the `TRAILER!!!` entry, padded to 512 bytes. A compressed archive would print `Initramfs unpacking failed` at KERN_EMERG (`init/initramfs.c:719`).
  - **Python (S2-D13 A):** CPython 3.12.2 from the official source.
    - It is verified against the publisher's signed release data and built with `--prefix=/opt/acceptance/runtime/python` against the rootfs glibc 2.39. The configure flags are recorded.
    - The build fails if any shared library needed by `python3` or its extension modules (including `_ctypes` and libffi) is missing from the normalized rootfs, or if any `.pyc` flags word is not 3.
  - **Root filesystem (S2-D14 A):** Ubuntu Base 24.04 arm64, verified against the publisher's signed checksums.
    - `appliance/normalize_rootfs.py` applies exactly four rules: absolute symlink to relative; clear setuid and setgid; clear sticky; drop device nodes and FIFOs.
    - The only exceptions are S2-D15's two named ones.
    - No packages are added in Stage 2; Stage 4 adds Chromium's libraries in its required rebuild.
    - The retained Chromium identity is audit's MAJOR/MINOR plus inode, so the Chromium binary must not sit on overlayfs (C10-37).
  - **Payload.** It ships and pins every guest module the bootstrap and the roles import, including `storage.py` and `protocol.py` beside the bootstrap and `observation.cjs` for the worker (C10-66). It also ships every Stage 2 payload file (S2-R1, scan X37):
    - `event_port.py`, `serial_frames.py`, `bootstrap_entry.py`, `init.py`, `measure.py`, `probe_fixtures.py`;
    - `helper-samples.json` at `/opt/acceptance/tests/fixtures/helper-samples.json` (scan X7);
    - `build-epoch.json` = `{"version":1,"buildEpochMs":N}`;
    - `package.json` at `/opt/acceptance/package.json`, which `browser.cjs` and `browser-worker.cjs` require at load (Task 18b fix round 1, ruling S2-R81 I1).
  - **Helper samples (S2-D15 A):**
    - C sources under `tests/fixtures/src/`, built **static** against the pinned tree's `tools/include/nolibc`. Network and credential calls are raw `my_syscallN` calls, with UAPI headers from `make headers_install` of the pinned tree.
    - The AArch32 sample is a generated minimal ELF32 that is never executed under `CONFIG_COMPAT=n`.
    - Exit codes, used by the samples and by the fork path: 23 for EPERM or EACCES, 25 for ENETUNREACH, 26 for any other errno, 78 for a frame error.
    - Privilege markers:
      - `SETUID_ROOT` on `setuid-attempt` only;
      - `FILE_CAPABILITY` (`cap_net_raw+ep`) on `capability-attempt` only.

      Each comes through a named normalization exception, matched by path and SHA-256 and applied as root.
    - Cost if wrong: if `mke2fs -d` drops the capability attribute (INFERENCE that it keeps it), a post-population step is added (about one day).
  - **As implemented by Task 18a** (rulings S2-R76, S2-R77; `appliance/kernel/acceptance-6.8.config`, `appliance/make_initramfs.py`, `appliance/normalize_rootfs.py`, `appliance/construct_checks.py`, `appliance/assemble.py`). Offline evidence only: nothing here has run on a Linux runner. These are the interfaces Tasks 18b and 18c build on.
    - **The fragment.** 41 `=y` lines (every v2 manifest feature, `CONFIG_IPC_NS` included, and the `=y` list above) and 7 `# CONFIG_X is not set` lines (the not-set list above), nothing else. A test binds it to this section's two lists and to the schema's v2 `kernelFeatures` enum. No difference between this section, the brief and the carries was found.
    - **The generated-config check** (`assemble.py check-config CONFIG FRAGMENT`). The `.config` line forms are linux-6.8 `scripts/kconfig/confdata.c`'s, transcribed independently (`task-18a-format-transcriber-report.md` §1 in the Stage 2 workspace).
      - Every fragment `=y` symbol must read exactly `=y` (`=m`, `is not set` or no line is `CONFIG_MISSING`).
      - Every not-set symbol must have no value: its `# CONFIG_X is not set` line, or no line at all, which `conf_write` gives a symbol it does not write (confdata.c:963-966; recorded as `ABSENT`). Any value is `CONFIG_FORBIDDEN`. This refines "any fragment line missing" for the not-set lines only: both forms mean the option is off (for example `HIBERNATION` when its dependencies are not met).
      - Any line that is not blank, a comment or one of those two forms, a duplicate symbol, a carriage return or non-ASCII text is `CONFIG_FORMAT`. A string value containing a newline is refused that way too (fail closed), and so is a run with the `CONFIG_` environment prefix changed (its `=y` lines no longer match).
    - **The initramfs** is exactly 512 bytes: `cpio_trailer`'s header (`usr/gen_init_cpio.c:78-106`), the name with its NUL, zero padding to 4, then to 512. Its constants are bound in `abi_coverage_test` (`INITRAMFS_LITERALS`). The Linux values the Python half writes or checks are bound in three ways (the 18a re-review's rewording). The 28 constants have an independent oracle transcription (ruling S2-R78), and the 7 plain defines among them a coverage v2 record too (ruling S2-R79; the inventory gained them, old records unchanged). The ELF64 header prefix `<16sHH` the ELF check reads is bound, by ruling S2-R80 (review I2), to Task 10's already-bound `EI_NIDENT`, to an independent transcription of `struct elf64_hdr`'s first three members (`e_ident[EI_NIDENT]`, then `e_type` and `e_machine` of `Elf64_Half`, which is `__u16`; `elf.h:17`, `:207`, `:226-229`), to the deriver's AAPCS64 size of `__u16` and to Task 10's ELF32 header format.
    - **Normalization** (ruling S2-R77 Q4 changes the brief's command line): `normalize_rootfs.py normalize IN.tar OUT.tar [--exceptions FILE]`.
      - **The four rules** (`RULES`, exactly): `ABSOLUTE_SYMLINK_TO_RELATIVE`, `CLEAR_SETUID_SETGID` (files and directories), `CLEAR_STICKY`, `DROP_DEVICE_AND_FIFO`. Nothing else changes: no member is added, renamed, re-owned or re-timed, except that the base pass floors a sub-second mtime (below). The tar encoding's leading `./` is removed and the archive's root entry is not written, so every output name is the tree's relative path. The root entry is still checked in both passes (review I1, ruling S2-R80): a root that is not a directory or appears twice is `ARCHIVE_UNSAFE`, one with any extended attribute `XATTR_DENIED`, and one with any setuid, setgid or sticky bit `ROOT_DENIED`. A link target must be printable ASCII without a backslash, and an absolute one may not hold a `.` or `..` component (its relative form is computed lexically) (review m5; each `ARCHIVE_UNSAFE`). The output is an uncompressed PAX tar with numeric owners only, the same bytes for the same tree.
      - **Mtimes** (ruling S2-R86, replacing review m5's sub-second refusal). Task 19 run 2 found that GNU tar's pax output of Ubuntu Base carries sub-second mtimes on 770 of 3413 members.
        - The base pass floors a sub-second mtime to whole seconds. The floor is exact: it is read from the pax record's decimal text, because tarfile's float can round a long fraction up.
        - It lists every written member it rounded, sorted, under the summary's own key `mtimeRounded`. That is not a rule: `RULES` and `applied` stay exactly four.
        - In the check pass a sub-second mtime is `CHECK_CHANGED`, naming the member. Step 7 touches every population entry to the epoch before its tar, and `population_manifest` requires the epoch to the nanosecond (`POPULATION_MTIME`).
        - In both passes a negative mtime, whole or not, and a pax `mtime` record that is not plain decimal seconds are `ARCHIVE_UNSAFE`.
      - **Base pass** (build step 6, no exceptions file): any `opt/acceptance` member is `UNAUTHORIZED_INPUT`.
      - **Check pass** (after step 7, with the exceptions file): the output must equal the input, so any rule that would change a member, or a sub-second mtime, is `CHECK_CHANGED`. Both exceptions must be present.
      - **The exceptions file** is step 5's record, canonical `{"sampleSHA256s":{"capability-attempt":H,"setuid-attempt":H},"version":1}`, written by `check-elf-exec`. `SETUID_ROOT` (`opt/acceptance/tests/fixtures/setuid-attempt`) must be a regular file owned 0:0, mode 04755, with no extended attribute. `FILE_CAPABILITY` (`…/capability-attempt`) must be a regular file owned 0:0, mode 0755, whose only extended attribute is `security.capability` with exactly the 20 bytes of `cap_net_raw+ep`: `struct vfs_cap_data` revision 2 with the effective flag and bit 13 of `data[0].permitted` (`include/uapi/linux/capability.h:55`, `:61-63`, `:73-79`, `:210`, `:430`). Both must match their SHA-256. Any difference, or a hard link to either, is `EXCEPTION_DENIED`. INFERENCE: `setcap` (libcap) writes revision 2 when the namespace root is uid 0; a revision-3 value would be refused, which fails closed.
      - **Extended attributes** anywhere else are `XATTR_DENIED`. That is a refusal, not a fifth rule: it changes nothing. Any PAX record other than tarfile's own fields, `atime`, `ctime`, `hdrcharset` and `SCHILY.xattr.*` (an ACL record, for example) is `ARCHIVE_UNSAFE`.
      - The CLI prints the canonical summary `{version, pass, applied: {rule: [paths]}, exceptions: [paths], mtimeRounded: [paths]}` and exits 0, or prints `REFUSED <code>`, removes its output and exits 1; a usage error exits 78.
    - **The construction subcommands** (`assemble.py`; each prints a canonical JSON summary and exits 0, or prints `REFUSED <code>` and exits 1; a usage error exits 78):
      - `check-config CONFIG FRAGMENT`: its summary carries `configSHA256`, the checked config's digest, which `build-record` binds to the run's `kernel.config` (review m6);
      - `check-elf-exec SAMPLES_DIR EXCEPTIONS_OUT`: the directory holds exactly the 16 samples named by id; each compiled sample is a little-endian ELF64 AArch64 `ET_EXEC` (`ELF_NOT_EXEC` otherwise; nolibc 6.8 cannot self-relocate a static-pie); `aarch32-syscall` is exactly `make_aarch32_sample`'s bytes. It writes the exceptions file and prints every sample's SHA-256;
      - `check-pyc PREFIX`: every `.pyc` under PREFIX has flags word 3, checked hash (`PYC_NOT_CHECKED_HASH`), and there is at least one (`PYC_NONE`); a directory the walk cannot read is `PYC_UNREADABLE`, never skipped (review m4);
      - `check-ldd ROOTFS PREFIX TRANSCRIPT…`: the transcripts are exactly one per object of `python3` and every `.so` in PREFIX's one `lib/python3.*/lib-dynload` (`LDD_INCOMPLETE` otherwise; review m9); each file is one object's `ldd` output (the file's name is the object's), in the loader's trace forms (`task-18a-format-transcriber-report.md` §2). Every absolute path it names, the loader's included, must be a regular file inside ROOTFS, following links inside that tree (`LDD_MISSING`); `=> not found` is `LDD_NOT_FOUND`. At most one bare-name line is allowed: the vDSO, whose soname is not assumed. Any other line, including ldd's own and translated messages, is `LDD_FORMAT`;
      - `check-view-sources POPULATION CONFINEMENT` (Task 22, ruling S2-R95): it reads `VIEW_BIND_SOURCES` from CONFINEMENT's code, never a copy (`view_bind_sources`: exactly one module-level assignment binds the name, nothing rebinds it, and its value is a literal, non-empty tuple of distinct one-component names; else `VIEW_SOURCES_INVALID`). Each `/<source>` must then be a directory of POPULATION, itself or through links resolved inside the population as the kernel resolves them: a relative target from the link's directory, an absolute one from the population root, `..` at the root staying there. A missing component, a file, a dangling link or a looping one is `VIEW_SOURCE_MISSING`, naming the source. Every component is `lstat`-ed, so no host path is followed. Its summary is `{version, viewSources:[{source, resolved}]}`. `build.sh`'s `construct_image` runs it with the `confinement.py` the image installs (`$POP/opt/acceptance/guest/confinement.py`), after the size report and before `construct`, so under `set -e` a refusal stops the build; the summary goes to the facts directory, not the build record (whose schema is unchanged). `finalize` repeats it (S9);
      - `debugfs-listing LS EA CONTENTS_TAR OUT` (below);
      - `construct --population DIR --base OUT --epoch N --mke2fs PATH --manifest OUT --record OUT` (below), refused (`TOOL_UNAVAILABLE`) anywhere but Linux as root, with no tool run;
      - `readback BASE DIR`: writes `DIR/readback.json` (`readback_record`) for the seven read-back files in DIR;
      - `build-record RUN FACTS OUT` and `compare-builds RUN_A RUN_B` (below).
    - **`construct`.** It records the population manifest, runs `mke2fs` as `assemble()`'s fixed argv extended only by `-U <fixed UUID> -E root_owner=0:0,hash_seed=<fixed seed>` (`construct_argv`), with the whole environment `{E2FSPROGS_FAKE_TIME: epoch, LC_ALL: C, PATH: /usr/sbin:/usr/bin:/sbin:/bin}` (INFERENCE that the runner's e2fsprogs honours the fake time; the base image's bytes are out of scope either way). It then checks that the population did not change (`INPUT_CHANGED`), that the image is a whole number of 512-byte sectors (`BASE_SECTORS`; VZ refuses others) and exactly 262144 × 4096 bytes (`BASE_SIZE`). Its record is `{version, argv, environment, toolSHA256, base: {sha256, sizeBytes}, populationManifestSHA256}`.
    - **The population manifest** (`population-manifest.json`) is canonical `{version: 1, sourceDateEpoch, entries}`, the entries sorted by path with `/` the root, each `{path, type: directory|file|symlink, mode (permission and special bits), uid, gid, xattrs: {name: hex}, size, sha256, target, mtime}`. `size` and `sha256` are a file's bytes, `size` a link's target length, both null for a directory; `target` is a link's target or null. Every mtime must be the epoch (`POPULATION_MTIME`); any other file type is `POPULATION_UNSAFE`. The fixed empty `/etc/resolv.conf` (18b) appears as a `file` of size 0; a test passes its bytes through `topology._dns`.
    - **The base image listing** (`debugfs-listing`), canonical `{version: 1, entries}` sorted by path, each `{path, mode (the inode's i_mode), uid, gid, size (null for a directory), xattrs: {name: {length, sha256}}, sha256 (a file's bytes, a link's target, null for a directory)}`. It is derived from three raw construction outputs, so the Mac can derive it again:
      - `debugfs/ls.txt`: a `debugfs -f` transcript of `ls -p "<dir>"` for every directory. Each section is `/ino/mode/uid/gid/name/size/` lines (a directory's size empty), then exactly one empty line; an inode-0 entry appears only as `/0/000000/0/0/<name>/0/` and is skipped. The transcript must cover exactly the directories it lists, and each directory's `.` entry must equal its parent's entry for it;
      - `debugfs/ea.txt`: a `debugfs -f` transcript of `ea_list "<path>"` for every path. Each value is printed exactly as debugfs prints it: hex, or a quoted C string, by the rule below; its decoded length must equal the printed length. A value debugfs omits (length 0, 40 or more, or `system.data`) cannot be fully read and is `DEBUGFS_XATTR_UNREAD` (review m1); a value it would print but did not is `DEBUGFS_FORMAT`;
      - `debugfs/contents.tar`: a tar of rdump's tree, read for its bytes, link targets and kinds only. Mode, owner and size come from `ls -p` alone, since rdump copies only the nine rwx bits and gives links no mode or owner.
      - **The debugfs formats** (R13; ruling S2-R92, which replaces the INFERENCE these forms carried). Task 19's independent transcriber read them from the runner's e2fsprogs 1.47.0 source (`e2fsprogs-1.47.0.tar.xz`, SHA-256 `144af53f…97d5db`, matched) into `task-19-format-transcriber-report.md` in the Stage 2 workspace. Members are of that archive; lines are 1-based. These are format facts, not numeric defines, so `abi_oracles.py` gains no entry. Task 19 run 5's real output (both replicas byte-identical) parses with them, and its listing matches the population (diagnostics, not committed).

        | Item | Producer (e2fsprogs 1.47.0) | Format as transcribed | What `construct_checks` does |
        |---|---|---|---|
        | Command echo | `debugfs/debugfs.c:2485-2529` (`source_file`) | each command-file line echoed on stdout as `debugfs: <line>` before its output; a `#` line echoed verbatim and not run; errors via `com_err` on stderr (`lib/et/com_err.c:31-63`); the image is opened before the first echo | stdout must open with an echo; a section starts at each exact `debugfs: ls -p "<path>"` or `debugfs: ea_list "<path>"`; any other line outside a section's own forms refuses |
        | Banner | `debugfs/debugfs.c:2568-2569`, `version.h:12-13` | `debugfs 1.47.0 (5-Feb-2023)` on stderr, first | stderr is kept in `debugfs/*.stderr.txt`, not parsed; a banner line in stdout refuses |
        | `ls -p` | `debugfs/ls.c:110-123`, `:114-115`, `:189`, `:244`; `lib/ext2fs/dir_iterate.c:239-254` | `/%u/%06o/%d/%d/%.*s/` then `/` for a directory, else `%llu/`; no name escaping; `.` and `..` printed; an inode-0 entry printed with a zeroed inode (`/0/000000/0/0/<name>/0/`); exactly one empty line after every listing | `_ls_section`: exactly one empty line, last; inode-0 entries only in that form, skipped; only directories, regular files and links; `.` and `..` present |
        | `ea_list` | `debugfs/xattrs.c:28-34`, `:37-66`, `:68-82`, `:93-118`, `:111`; `lib/support/cstring.c:99-131` | nothing for an inode without attributes; `Extended attributes:`; `  name (len)`, plus ` = value` when `0 < len < 40` and the name is not `system.data`; hex (`%02x ` per byte, lowercase, a trailing space) when the printable bytes (0x20–0x7e) number at most `len*7/8`, else `"…"` with `\a \b \f \n \t \v \\ \' \"` and `\ooo` for any other byte below 32 or above 126 | `_ea_section`, `_ea_value`, `_ea_render`: the printed text must equal debugfs's own rendering of the decoded bytes; an omitted value is `DEBUGFS_XATTR_UNREAD`; a name holding a space, a quote or a backslash is refused (fail closed) |
        | `rdump` | `debugfs/dump.c:58-98`, `:199-247`, `:251-324`, `:298` | only the nine rwx bits copied (setuid, setgid and sticky dropped); owner and times by `fix_perms`; links made with no mode, owner or times; special files skipped; each hard link dumped as its own file | `contents.tar` gives kinds, bytes and link targets only; a special file in it refuses (`DEBUGFS_CONTENTS`) |

        **Not determined from that source, so still INFERENCE:**
        - how `lib/ss` tokenizes the quoted path in `ls -p "<path>"`: run 5 resolved every path, and a misresolved one fails the section or completeness checks;
        - Ubuntu's 1.47.0 package patches;
        - the entries of inline-data directories, and the on-disk layout of htree interior blocks, beyond the inode-0 form run 5 showed for `/lost+found`;
        - the exact error strings on stderr.
    - **The `.pyc` header** (magic, the little-endian flags word, 16 bytes) is read from `Lib/importlib/_bootstrap_external.py` (`:682-695`, `:774-782`) of the pinned Mac interpreter's own standard library, which is CPython 3.12.2, the release CI builds (ruling S2-R78: cited, not INFERENCE). That is not the CI build's tree, so Task 19's post-download transcription still re-reads these values from the downloaded CPython source tarball, as a confirmation (S2-R77 Q8).
    - **The run directory**, one per replica, is what CI uploads and what `compare-builds` and `finalize` read: `kernel`, `kernel.config`, `initramfs`, `base`, `population-manifest.json`, `helper-samples/<id>` (16), `runtime/python.tar`, `readback/` (the seven read-back files named by their installed path's last component, and `readback.json`), `debugfs/ls.txt`, `debugfs/ea.txt`, `debugfs/contents.tar`, any further files (logs, other runtime tars) and `build-record.json`.
    - **`build-record.json`** (`build-record RUN FACTS OUT`, build step 10) is canonical `{version: 1, replica, commit, sourceDateEpoch, buildEpochMs, network: "STEPS_2_TO_9_UNDER_UNSHARE_NET", runner: {imageOS, imageVersion, osRelease, gccVersion, dpkgQuery, dpkgQuerySHA256}, inputs, privilegeExceptions, normalize: {base, check}, construct, checks: {config, elfExec, pyc, ldd}, kernelConfig: {sha256, sizeBytes, text}, pythonConfigure, toolchain, outputs}`. `outputs` maps every file in the run directory but the record itself to `{sha256, sizeBytes}`, and the run must hold every name above (`RUN_INCOMPLETE`).
      - **The facts directory** 18b writes: `replica`, `commit`, `source-date-epoch`; `runner/image-os`, `runner/image-version`, `runner/os-release`, `runner/gcc-version`, `runner/dpkg-query`; `inputs-verified.json` (`{version: 1, inputs: [{id, url, sha256, sizeBytes, verification: SHA256_PINNED|PUBLISHER_SIGNED, signingKeyFingerprint}]}`, the fingerprint 40 upper-case hex for a signed input and null otherwise); `exceptions.json`; `normalize-base.json`, `normalize-check.json`; `construct.json`; `checks/config.json`, `checks/elf-exec.json`, `checks/pyc.json`, `checks/ldd.json`; `python-configure`; and `toolchain/<name>` text files, `toolchain/python-modules` (S2-R88: CPython's module states) and `toolchain/node-excluded` (S2-R94: the npm exclusion's count and digest) among them; the record's `toolchain` map takes every such file, so the schema is unchanged.
      - Cross-checks: the exceptions' hashes equal the two samples' outputs; the construct record's base and population digests equal those outputs; the epoch is the population manifest's `sourceDateEpoch`; the config check's `configSHA256` is the run's `kernel.config` digest (`FACT_INVALID` otherwise). `read_build_record` also requires `dpkgQuerySHA256` to be `dpkgQuery`'s digest and every required run name in `outputs` (`BUILD_RECORD_INVALID`; review m6).
      - **M26** (ruling S2-R60 Q7): Task 23 compares M26's observed `configSHA256` and `configBytes` with `kernelConfig.sha256` and `kernelConfig.sizeBytes` (the run's `kernel.config`, whose full text is `kernelConfig.text`).
    - **`compare-builds RUN_A RUN_B`.** Every failure is an item id on stdout with exit 1 or 2, never a traceback (review m7): any error reading an item makes it unreadable, so printed; a compressed `runtime/python.tar` is unreadable (the comparison opens it uncompressed only); an unexpected error prints `compare-builds`. Either record unreadable: prints `record-a` or `record-b`, exit 1. Runner images different (all five `runner` fields but the text of `dpkgQuery`, whose digest is one of them): prints `runner-image`, exit 2, nothing compared (Task 19 re-runs once). Otherwise:
      - each run is checked against its own record (every file's digest, and its replica label), printing `record-a` or `record-b`; a different commit or epoch prints `commit`; any of these is exit 1 with nothing compared;
      - every `COMPARISON_SCOPE['in']` item that differs, or cannot be read, is printed, exit 1; else exit 0;
      - `readback` compares the seven files and `readback.json`'s `files` map. `readback.json`'s `baseSHA256` is the base image's digest, which is out of scope, so it is checked against that run's own base instead of compared (the brief's own `base-image-bytes` test needs this);
      - out-of-scope items go to stderr only: `OUT_OF_SCOPE base-image-bytes EQUAL|DIFFERENT`, and `build-logs`, `timings`, `tool-paths` as `NOT_COMPARED`. The reviewed allowlist is empty.
    - **Real-run risk (INFERENCE).** Ubuntu Base likely holds files under `/root` (`.bashrc`, `.profile`) and dangling links (for example `/etc/mtab`), which `assemble.py`'s unchanged rootfs admission refuses. The four rules cannot change that. Under ruling S2-R78 Task 18b handles it without weakening admission: `build.sh` applies a committed, path-exact prune list (no patterns; empty unless an entry is certain), and the admission failure prints every refused member into the build record before failing. The entries are in the admission report's normalized form, applied as S2-R81 I2 sets out below. A non-empty refusal at Task 19 is a stop for a recorded owner decision on the list.
  - **As implemented by Task 18b** (ruling S2-R76, task-18b-scope.md; `appliance/construct/build.sh`, `inputs.json`, `apt-packages.txt`, `rootfs-prune.txt`, `.github/workflows/stage2-appliance.yml`). Offline evidence only: both are tested as text and have never run. Nothing has been pushed or downloaded.
    - **The workflow** is written in JSON flow form, which is YAML. INFERENCE: GitHub's workflow parser accepts it, as YAML 1.2 is a superset of JSON.
      - It triggers only on `push` to `claude/stage2-appliance-build`, with `permissions: contents: read`, no secret, and `runs-on: ubuntu-24.04-arm`.
      - One job definition runs as the matrix `replica: [a, b]`, with `fail-fast: false`. Since Task 18b fix round 1 (ruling S2-R81 I3), the tests bind the shape exactly:
        - the key sets of the workflow, the job and each step, so there is no job- or step-level `permissions`, `env`, `container` or `services`;
        - the five steps, in order, and both `run` texts;
        - an allowlist of the `${{ }}` expressions the file may hold: `matrix.replica`, `github.sha`, `github.workspace`, `env.CONSTRUCT_ROOT`, `success()` and `failure()`. So no `github.event.*`, `github.head_ref` or token reaches a step.

        Its five steps:
        - **Checkout:** `actions/checkout`, pinned by SHA, with `ref: ${{ github.sha }}`, `fetch-depth: 1` and no persisted credentials.
        - **Tools:** `apt-get install` of `apt-packages.txt`, by name. Every version is recorded by `dpkg-query -W` and is compared through the runner-image check.
        - **Build** (runner user, then root):
          - computes `SOURCE_DATE_EPOCH=$(git log -1 --format=%ct HEAD)` and `COMMIT=$(git rev-parse HEAD)`, and requires `COMMIT` to equal `GITHUB_SHA` (X34, X36);
          - runs `sudo --preserve-env=SOURCE_DATE_EPOCH,REPLICA,COMMIT,ImageOS,ImageVersion build.sh OUT WORK`, with `OUT` and `WORK` under `${{ github.workspace }}/_construct`;
          - sets no `TMPDIR` and passes none (ruling S2-R85). sudo is set-user-ID, so glibc 2.39's loader removes every `UNSECURE_ENVVARS` name from its environment (`glibc-2.39/sysdeps/generic/unsecvars.h:4-38`, `TMPDIR` at :37; `elf/rtld.c:2578` unsets each), and `--preserve-env` cannot pass one. Task 19's first run stopped at `REFUSED TMPDIR` for this reason. A text test requires each `--preserve-env` list to be exactly these five names, none of them in that list.
        - **Keep the run directory:** `actions/upload-artifact`, pinned by SHA and run `if: success()`, keeps the whole run directory as `run-a` or `run-b`.
        - **Keep the refusal report and logs** (S2-R81 m2): the same action, run `if: failure()`, keeps only `rootfs-admission.json` and `logs/`, as `refusal-a` or `refusal-b`, with `if-no-files-found: warn`. So a refusal's report reaches the Mac, but a rejected input never does. INFERENCE: upload-artifact keeps both paths relative to the run directory.
    - **`build.sh`** refuses to start unless:
      - it is root;
      - `SOURCE_DATE_EPOCH`, `REPLICA`, `COMMIT`, `ImageOS` and `ImageVersion` are set and well formed. The epoch must be what `build_record` accepts: 1 to 13 digits with no leading zero, so not 0 and never read as octal (S2-R81 m8);
      - `WORK` is not under `/private/var/folders` (S2-R85, keeping S2-R49 N3's intent). `build.sh` never reads `TMPDIR` from its environment: it sets `TMPDIR=$WORK/tmp` and exports it for its own steps, and `start` creates it root-owned, mode 0700. No name in glibc's `UNSECURE_ENVVARS` is read from the inherited environment (the same text test);
      - the installed e2fsprogs is the fetched source's release, 1.47.0 (S2-R77 Q8);
      - each file system holding `OUT` and `WORK` has at least `MIN_FREE_KIB` = 16 GiB free (S2-R81 m5), checked before any download. `df -Pk` output is kept in `logs/free-space.txt`, and an unreadable figure refuses. INFERENCE: the run holds about 10–11 GB at once.

      `build.sh step NAME` runs only the nine step names; anything else is `REFUSED STEP` (S2-R81 m6).
      - **Step 1, `fetch_inputs`**, the only networked step:
        - `check-inputs` validates the inputs plan before any download;
        - every input is fetched over https only, into `OUT/inputs/<id>/<file>`;
        - each `PUBLISHER_SIGNED` input's signature is verified;
        - `record-inputs` re-checks every pinned SHA-256 and size and writes `inputs-verified.json`;
        - `check_source_versions` (S2-R81 m3), because a detached signature binds the bytes, not the release. CPython's `Include/patchlevel.h` must define `PY_VERSION` as `"3.12.2"`, and e2fsprogs' `version.h` must define `E2FSPROGS_VERSION` as `"1.47.0"`, before anything is built. INFERENCE: both line formats; a mismatch fails closed.
      - **Steps 2–10** each run as `unshare --net -- build.sh step NAME`. That is protection against accidental network use only (S2-R81 m1; see "Offline construction" above):
        - **2, kernel:** `allnoconfig` with `KCONFIG_ALLCONFIG` set to the fragment, then `olddefconfig`, then `check-config`, written to `checks/config.json` (its own summary, carrying `configSHA256`), before the `Image` is built and again after;
        - **3, initramfs**;
        - **4, CPython:** `configure --prefix=/opt/acceptance/runtime/python --without-ensurepip --disable-test-modules --without-static-libpython`, plus `py_cv_module_<name>=n/a` for each pinned module (below), then `make install` with the epoch exported, then the trim and the strip (below), then `check_pyc_flags 3`.
          - **The trim** (rulings S2-R89 and S2-R91, after Task 19 run 4's `mke2fs` could not allocate a block in the fixed 1 GiB image while writing `libpython3.12.a`; the image size and the `mke2fs` argv are unchanged).
            - The static library is never built: `--without-static-libpython`. Run 4's configure log line 59, `checking for --with-static-libpython... yes`, shows the option in 3.12.2. After `make install`, any `libpython*.a` under the prefix refuses (`PYTHON_STATIC_LIBRARY`).
            - The test suite is never installed: `--disable-test-modules` (run 4's line 676, `checking for --disable-test-modules... no`). `lib/python3.12/test` must be absent (`PYTHON_TRIM test is present`).
            - `idlelib`, `tkinter`, `lib2to3`, `turtledemo` and `ensurepip` (`PY_TRIM_PACKAGES`, one list) are removed from `lib/python3.12`, path-exact: each must be a directory, not a link (`PYTHON_TRIM <name>`). A test finds none of them, nor `test`, among the imports of any installed guest Python file.
            - Every `*.opt-1.pyc` and `*.opt-2.pyc` under the prefix is removed; a pattern that matches nothing refuses. Every `.pyc` left is still checked (`check_pyc_flags 3`).
          - **The strip.** `strip --strip-debug` on `bin/python3.12` and every `lib-dynload/*.so`, after the trim and before `python3` is copied from `python3.12`, so both copies are stripped. `check-ldd` and the module pin are unchanged.
          - **The pinned-off modules** (ruling S2-R88, the owner's "Approve option (a) and run 4"): `_sqlite3 _bz2 _lzma _uuid readline _dbm _gdbm _tkinter nis`, one list (`PY_DISABLED_MODULES` in `setup`), bound by a text test.
            - Why: CPython builds an optional module from whatever `-dev` package the runner happens to have. Task 19 run 3 built `_sqlite3` against the runner's `libsqlite3`, which Ubuntu Base lacks, and `check-ldd` refused it (`LDD_MISSING`). The other eight were missing only for want of a runner `-dev` package.
            - `check-ldd` is unchanged.
          - **The guard.** After `configure` and before `make`, `build.sh` keeps every `checking for stdlib extension module <name>... <state>` line as `<name> <state>`, in `logs/python-modules.txt` and in the build record (facts `toolchain/python-modules`). It refuses `PYTHON_MODULE_PIN <name> <state>` unless each pinned module reports exactly `n/a`; a module that is absent or listed twice refuses too.
            - The line format is a tool's text, as observed in run 3's `logs/python-configure.log` (for example `_scproxy... n/a`, `_sqlite3... yes`). It is not transcribed from CPython's source, which arrives only in CI.
            - That `py_cv_module_<name>=n/a` given to `configure` disables the module in 3.12.2 is INFERENCE; the guard makes it a fail-closed check in CI.
          - The installed link `bin/python3 → python3.12` is replaced by a copy of the program, because the fixed member and installed path must be a regular file. ldd transcripts are named exactly `python3` and each `lib-dynload` module's file name;
        - **5, samples:** `make headers_install`, then each C sample built with `-static -nostdlib -ffreestanding -fno-stack-protector …` against the tree's nolibc, the AArch32 sample generated, then `check-elf-exec`, which writes `exceptions.json`;
        - **6, base:**
          - the committed prune list is applied by `normalize_rootfs.py prune` (S2-R81 I2). **Its 64 entries** (ruling S2-R87) are the owner's decision of 2026-12-02 ("Approve all") on Task 19 run 2's diagnosis of Ubuntu Base 24.04.3 arm64. They are each member the unchanged admission refused after the base pass, plus `usr/lib/aarch64-linux-gnu/libgnutls.so.30`, the one link to the pruned GnuTLS library:
            - 2 files under `root/`;
            - GnuTLS's library (`SECRET_MATERIAL`: its bytes hold the PEM marker);
            - 3 group-writable empty log files;
            - 9 links that resolve only through a directory link;
            - 48 dangling links.

            A text test binds all 64, in order. Re-run offline on the downloaded archive (prune, then the base pass, then the admission, then option (b) below, then the admission again), the base is admitted. It is an input edit, not a normalization rule: `RULES` stays four. Each entry is written in the admission report's normalized form and deletes exactly one member, the one named so or `./` so, with no recursion. Every other byte is copied unchanged, including global headers and the end-of-archive blocks. Refused, naming the entry:
            - an entry in any other form, or listed twice (`PRUNE_INVALID`);
            - an entry matching no member (`PRUNE_NOT_FOUND`) or more than one (`PRUNE_AMBIGUOUS`);
            - a directory that still has members (`PRUNE_DIRECTORY_NOT_EMPTY`);
            - a member left that hard-links to a pruned one, a sparse pruned member, or one whose header blocks are not extended headers followed by its own (`PRUNE_UNSAFE`).

            The summary is kept as `logs/rootfs-prune.json`, and any refusal as `logs/rootfs-prune.stderr.txt`;
          - the normalization's base pass writes `OUT/rootfs.tar`, the manifest's `rootfs` component (S2-R77 Q2). A refusal is reported with its member, `MEMBER <JSON string>` after `REFUSED <code>`, kept in `logs/normalize-base.stderr.txt` (S2-R81 m9). Since Task 18c (the 18b re-review's d1), the normalize command's line holds the member's normalized name whenever normalization's `_name` accepts it, so it can be copied straight into the prune list; otherwise it holds the name as the archive does. A prune refusal's line stays the entry exactly as the list holds it (Task 18c fix round 1, m6);
          - `admit-rootfs` runs; on a refusal, every refused member is copied to `OUT/rootfs-admission.json` before the step fails (S2-R78 (3));
          - `$POP` is created 0755, owned 0:0, and the base is extracted into it;
          - `check-ldd` runs;
        - **7, populate:**
          - the runtimes: node from its verified archive with the top folder stripped and npm removed (S2-R94, S9), chromium from the zip's `chrome-linux/` (INFERENCE), python from step 4;
          - Playwright: both tarballs extracted with `package/` stripped, and no `npm`;
          - every file of `guest/` at 0644, with `init.py` at 0755. `guest/` must hold regular files only; the build and the test agree (S2-R81 m7);
          - `package.json` at `/opt/acceptance/package.json`, 0644 (S2-R81 I1). `browser.cjs` and `browser-worker.cjs` `require('../package.json')` at load. A test resolves every relative `require` and `__dirname` read of every installed `.cjs` module to an installed file;
          - the two probe modules the guest loads by path;
          - `contracts/*.json`, the manifest schema, `helper-samples.json`, the 16 samples (0755), and `build-epoch.json`;
          - an empty regular `/etc/resolv.conf`, and the `/proc`, `/sys`, `/run` and `/dev` directories;
          - `chown -R 0:0`, then exactly the three marker lines, then option (b), then every mtime set to the epoch.
            - **Option (b)** (owner decision of 2026-12-02, ruling S2-R87): the base pass clears the sticky bit of `tmp`, `var/tmp` and `run/lock` (left 0777) and the setgid bit of `var/local` and `var/mail` (left 0775).
            - `build.sh` refuses (`BASE_DIRECTORY`) unless each of the five is a directory, not a link, under `$POP`. It then runs `chmod 0755` on exactly those five paths, with owners unchanged.
            - This happens after the base is extracted and before the mtimes are set, so the population manifest and the image record 0755.
            - A text test binds the five lines and their place;
          - the check pass over a PAX tar of the population, with xattrs;
          - the runtime tars `runtime/{python,node,chromium,playwright}.tar`: GNU format, uncompressed, sorted, owner 0, mtimes at the epoch, names relative to the tree;
        - **8, `construct`**, then the binary it ran copied to `OUT/tools/mke2fs` (ruling S2-R82 N2; its SHA-256 is `construct.json`'s `toolSHA256`). Before `construct`, `logs/population-sizes.txt` (rulings S2-R89, S2-R91) gives, for each part, `du -s`'s apparent bytes and allocated bytes:
          - the base (`$POP` outside `opt/acceptance`);
          - node, chromium and python (`opt/acceptance/runtime/*`);
          - playwright (`node_modules`);
          - the guest (the rest of `opt/acceptance`);
          - the total.

          So an image the population does not fit is quantified, and `logs/` reaches the Mac on failure;
        - **9, read-back:**
          - the seven `debugfs -R "dump -p …"` calls and `readback`;
          - the raw outputs: `debugfs -f` transcripts of `ls -p` for every directory and `ea_list` for every path, built from the population manifest plus `/lost+found`, each stdout and stderr kept in its own file (`debugfs/ls.txt`, `ls.stderr.txt`, `ea.txt`, `ea.stderr.txt`);
          - an `rdump` of each top-level entry, tarred as `debugfs/contents.tar` (m8: kept exactly; the Mac derives the listing);
        - **10, `build-record`**.
    - **`inputs.json`** is `{version:1, inputs:[{id, file, url, sha256, sizeBytes, verification, signatureKind, signatureUrl, checksumUrl, signingKeyUrl, signingKeyFingerprint}]}` with exactly the ids `kernel`, `node`, `chromium`, `playwright`, `playwright-core`, `ubuntu-base`, `cpython`, `e2fsprogs`.
      - **Pinned inputs** (`SHA256_PINNED`) copy the existing pins: `package.json` for node, chromium and the two Playwright tarballs, and `c969dea4…65f3` for the kernel, whose size is the reference bundle's. A size may be null beside a pinned `sha256` (S2-R77 Q5).
      - **Signed inputs** (`PUBLISHER_SIGNED`) have null `sha256` and size, a key URL and a 40-hex fingerprint. Their observed `sha256` and size are recorded in `inputs-verified.json` after verification. There are three:
        - Ubuntu Base 24.04.3, by a signed `SHA256SUMS` in its own point-release directory, `releases/24.04.3/release/`, not the `releases/24.04/` alias (S2-R81 m4);
        - CPython 3.12.2, by a detached signature;
        - e2fsprogs 1.47.0, by a signature over the uncompressed tar.
      - **`check-inputs`** refuses a null `sha256` unless the input is `PUBLISHER_SIGNED` with a fingerprint (`UNPINNED_INPUT`); any other deviation is `INPUTS_INVALID`.
      - **The signature check** reads no gpg output. The key material is imported into a fresh home, and only the key with the pinned fingerprint is exported into the keyring `gpgv` uses (an empty export is `SIGNING_KEY_NOT_PINNED`), so a signature by any other key fails. For `CHECKSUM_FILE`, the one line naming the file is selected and checked by `sha256sum --check --strict`.
    - **New construction subcommands:**
      - `check-inputs INPUTS` prints the plan, one tab-separated line per input;
      - `record-inputs INPUTS DIR OUT`;
      - `admit-rootfs ROOTFS_TAR OUT` writes `{version:1, admitted, code, refused:[{member, code}]}`, exit 0 if admitted, else `REFUSED ROOTFS_ADMISSION`, exit 1;
      - `normalize_rootfs.py prune IN.tar LIST OUT.tar` (S2-R81 I2) prints `{version:1, pruned:[{entry, member}]}`, exit 0. Otherwise it prints `REFUSED <code>` and `MEMBER <entry>`, exits 1 and leaves no output.
    - **The admission is unchanged** (P15). Task 18b only lets `_archive` collect: with a list it records each member refusal and goes on, then refuses with the first code. Every existing caller passes none, so the first refusal raises as before.
    - **The build record** gains `checks.rootfsAdmission` from `checks/rootfs-admission.json`, which must be admitted with no refused member (`FACT_INVALID` otherwise).
    - **The run directory** also holds, all recorded in `outputs` and none compared: `tools/mke2fs` (since ruling S2-R82 N2: the exact binary `construct` ran, copied by step 8 for `finalize`'s tool identity), `rootfs.tar`, `runtime/{node,chromium,playwright}.tar`, `inputs/<id>/…` (each verified input with its signature, checksum file and key), `logs/…` (since S2-R81: `free-space.txt`, `rootfs-prune.json`, `rootfs-prune.stderr.txt`, `normalize-base.stderr.txt`), `debugfs/*.stderr.txt` and `debugfs/rdump.*.txt`.
- **Owning task:** Task 10 (samples), Task 18 (split by ruling S2-R76: 18a the fragment, initramfs, normalization, construction checks, `construct`, the build record and the comparison; 18b the recipe `build.sh`, `inputs.json` and the workflow; 18c `finalize`), Tasks 19 and 24 (the STOP constructions, A1–A3), Task 22 (`check-view-sources`, ruling S2-R95).

## S6. Boot line, appliance init, PID 1 and the bootstrap's native ports

- **Old requirement:**
  - The host boot line is the constant `console=hvc0 root=/dev/vda ro` (`VMConfiguration.swift:193`, compared exactly at `:179`). It lacks the boot `audit=1` that compA D-2 requires, and it must not add `audit_backlog_limit=`.
  - Console privacy:
    - held audit records print at KERN_NOTICE (`kernel/audit.c:540-547`, `:581`);
    - raw console capture is forbidden (AMEND:162; DESIGN:465);
    - the kernel opens the console as PID 1's descriptors 0–2 (`init/main.c:1507-1510`, `:1556`).
  - No init exists (gap G7). The bootstrap is fixed at `/opt/acceptance/guest/confinement.py` (`appliance/manifest.schema.json:88-92`). Run as `__main__`, it would make a second instance of the confinement module (Q6).
  - Native `storage_ports()` and `observe()` fail `NATIVE_STORAGE_PORT_UNAVAILABLE` (`guest/confinement.py:1309-1314`), and `select_native_topology_port` raises (`guest/topology.py:3021-3027`).
  - CONTRACT C10 carries the init, hvc0, embedding and storage-port items.
- **Decision:** S2-D7, option A; Q6, Q8, Q10. The storage port, the topology port and the embedding rule follow from CONTRACT C10; they are not owner decisions.
- **Reconciliation:**
  - **Boot line:** `console=hvc0 root=/dev/vda ro rootfstype=ext4 init=/opt/acceptance/guest/init.py audit=1 loglevel=4`, a host constant compared exactly.
    - It enables boot `audit=1` (compA D-2; C10-01).
    - It adds no `audit_backlog_limit=`; M06 checks the result.
    - `loglevel=4` keeps only KERN_ERR and more severe messages.
    - Fallback, if a VZ-specific KERN_ERR line appears at every boot (M24): `loglevel=1`, with owner approval, as one host constant.
  - **Root:** the kernel mounts the read-only ext4 root, with devtmpfs automount. The initramfs is S5's trailer-only cpio, with no `/init`.
  - **`guest/init.py`** runs as PID 1 under the pinned Python, with shebang `#!/opt/acceptance/runtime/python/bin/python3 -IB` and `main(syscalls)`. Its fixed order:
    1. open `/dev/null` and `dup2` it onto 0, 1 and 2, before anything else, then close the spare descriptor;
    2. mount `proc` on `/proc` (`MS_NOSUID|MS_NODEV|MS_NOEXEC`);
    3. mount `sysfs` on `/sys` (`MS_NOSUID|MS_NODEV|MS_NOEXEC|MS_RDONLY`);
    4. mount `tmpfs` on `/run` (`MS_NOSUID|MS_NODEV`, `mode=0755,size=268435456,nr_inodes=4096`; ruling S2-R21);
    5. `mkdir('/run/acceptance', 0o755)`;
    6. `mkdir('/run/acceptance/crash', 0o755)`, the crash tmpfs mount point (S2-R1, scan X14);
    7. mount the 1 MiB crash tmpfs on `/run/acceptance/crash` (`MS_NOSUID|MS_NODEV|MS_NOEXEC`, `size=1024k,mode=0700,nr_inodes=4096`; ruling S2-R21).
       - 0700 is the same mode `guest/storage.py` admits for each role's crash root, pinned by a test.
       - Storage never admits the tmpfs root itself, and no code checks its mode: only uid 0 touches it, and only M03 records it.
       - A mountinfo and stat check of it in `check_appliance` is carried to Task 12 as an optional tightening (ruling S2-R35);
    8. open `/dev/hvc0` (`O_RDWR|O_NOCTTY|O_NOFOLLOW`, without `O_CLOEXEC`) and set it cfmakeraw-equivalent with `TCSAFLUSH`: no echo, no ISIG, at boot, before any role (C10-71). It is never closed, so it is still the bootstrap's FD3 at the exec (ruling S2-R34, below);
    9. raise `lo` once with `SIOCSIFFLAGS`, through exactly one `AF_INET SOCK_DGRAM` socket opened and closed for it; no `AF_NETLINK` socket is created (scan X14);
    10. `execv(PYTHON, [PYTHON, '-I', '-B', '/opt/acceptance/guest/confinement.py', 'bootstrap'])`, with the absolute interpreter path as argv[0] (S2-R1, scan X29).
  - **hvc0 across the exec** (ruling S2-R34). hvc registers `TTY_DRIVER_RESET_TERMIOS` (`drivers/tty/hvc/hvc_console.c:1021-1022`): once its last descriptor closes, the raw termios is not saved (`drivers/tty/tty_io.c:1483-1484`), and the next open starts again from `tty_std_termios`, echo and ISIG included (`:1261-1262`). Step 1 closes the kernel's console descriptors, so the init's own descriptor alone keeps the tty raw.
    - At the exec the bootstrap holds exactly FD0–2 on `/dev/null` and FD3 = `/dev/hvc0` in raw mode, inherited. `O_NOCTTY` means it is never a controlling terminal.
    - The bootstrap must consume FD3 as the serial channel. It must also hold FD4, so that the event owner's owned-descriptor rule (5..4095) holds. Task 12 carries both.
    - **The production port honours the flags exactly** (ruling S2-R35).
      - CPython's `os.open` always returns a non-inheritable descriptor (PEP 446), so `LinuxInitCalls.open` sets the descriptor inheritable exactly when `O_CLOEXEC` was not passed.
      - `os.dup2(fd, fd)` changes nothing, so `LinuxInitCalls.dup2` makes its target inheritable. That covers the no-console case, where `/dev/null` opens as 0.
      - A test of the real port checks both.
  - **Init never** mounts on `/`, writes a loginuid, opens an audit socket or makes an audit request, or installs a seccomp filter. If any step fails it powers off without writing to hvc0. If the power-off itself fails, it parks; PID 1 never exits. The observable results (ancestor filters, mount layout, loginuid, AUDIT_GET state, held records) are measured at M02, M03, M05, M06 and M07.
  - **Bootstrap entry (Q6).** `confinement.py`'s `__main__` only loads `bootstrap_entry.py` by path and calls `main(argv)`. Every module is reached through topology's own confinement module, `topology._CONFINEMENT`, which is identical to `sys.modules['_acceptance_topology_confinement']` (S2-R1, scan X22). That module is the one the native embedding passes to `select_native_probe` (C10-43).
    - **The load is guarded** (Task 12 review m5, ruling S2-R38; Q8). If `bootstrap_entry.py` cannot be loaded, off the guest (or not as PID 1, or with any argv but `bootstrap`) the block exits 78 with no effect, as `main` would. As PID 1 of a Linux guest it never exits: it powers off through the appliance init's own port (`init.py`'s `LinuxInitCalls` and `_power_off`, whose `reboot(2)` site is already bound), and parks if even that port cannot be built. Nothing is written.
      - **Limit** (Task 12b review m1; Q8). The guard covers the load of `bootstrap_entry.py` only. As `__main__`, `confinement.py`'s own top-level loads (for example `storage.py`, and its standard-library imports) are not guarded: if one fails, PID 1 exits and the kernel panics. This fails closed: no READY reaches the host, whose wait for READY ends `READY_TIMEOUT` (S7).
  - **Native storage port** (`NativeStoragePort(bindings)`, from `LinuxBindings` only). It replaces the `NATIVE_STORAGE_PORT_UNAVAILABLE` failure (C10-65).
    - An unreadable directory is opened with `O_PATH` and changed with `fchmodat2(fd, "", mode, AT_EMPTY_PATH)`.
    - `list_names` excludes `.` and `..` (C10-67).
    - **Policy** (ruling S2-R21): `NativeChildPort.storage_ports()` returns `storage.NATIVE_POLICY`, C7's fixed values with `tmpfs_inodes` 4096. The run and crash tmpfs inode limits must equal it, and the kernel default depends on RAM (`mm/shmem.c:140-146`, `:4312`), so init steps 4 and 7 mount both with exactly `nr_inodes=4096`. The value is provisional and unmeasured: Phase 3 measures it, and Task 23 may tighten it with owner approval (S2-R6).
    - **Gate** (ruling S2-R20): each confinement instance loads its own `storage.py` instance, fresh from the file beside it, and seals that instance's gate once with its own `LinuxBindings` seal; `storage.py` still never imports confinement (P17). This replaces the shared per-process instance and its identity check. The gated qualification (`tests/guest/storage_test.py`) loads no storage module of its own: its port names the harness confinement's (`port.storage is topology._CONFINEMENT.storage`), and every storage call and `StorageFailure` is that instance's (ruling S2-R23).
    - **Cleanup frame** (ruling S2-R23): over the sealed `LinuxBindings` the bootstrap's storage cleanup check requires the frame's `policyDigest` to equal `NATIVE_POLICY`'s digest; otherwise `FRAME_DENIED`, and the cleanup is incomplete.
    - **Facts the observer does not observe** (ruling S2-R23). The observer's `KernelStorageState` never leaves the child, and two of its fields are not guest observations:
      - `save_restore` is the constant false. VZ save and restore are host state the guest cannot see; the authority is the host configuration (`host/Sources/AcceptanceCore/VMConfiguration.swift:215`, `saveRestore = false`; `VMConfigurationTests.swift:202`, `:395`).
      - `hibernation` is inferred as "a swap area is active". That is a sound proxy only for in-kernel swsusp, which needs an active swap area (`kernel/power/swap.c:348-355`; `mm/swapfile.c:1672-1688`). The authority is `CONFIG_HIBERNATION` unset (S5), which M26's config comparison confirms.
  - **Native topology port and device source:**
    - `select_native_topology_port(platform_name, machine, *, kernel)` opens only `NATIVE_OBSERVATION_PATHS`, with `O_RDONLY|O_CLOEXEC|O_NOFOLLOW`, reading at most 65536 bytes.
    - `NativeGuestDeviceSource.observe(expected)` maps the observed drivers to the five `HOST_DEVICES` labels and fails `DEVICE_DENIED` on any extra device or any NIC (S2-R1, scan X13). M20 measures the list.
      - The driver set must equal the pinned set exactly (the sorted drivers against `EXPECTED_VIRTIO_DRIVERS`), not merely contain it. A second entropy, console or vsock device carries a pinned driver and maps to labels already observed, so only this comparison refuses it; it does so before the `ro` read below. Bound by `test_guest_device_source_extra_virtio_device_denied` (Task 17 checkpoint review I1, ruling S2-R74).
    - **The disk's read-only state** (ruling S2-R24; Task 6 review I1). `VIRTIO_BLOCK_READ_ONLY` claims a read-only disk, and the guest kernel shows it, so the device source makes one read beyond `NATIVE_OBSERVATION_PATHS`:
      - it lists the `virtio_blk` device's `block` directory, which must hold exactly one disk named `vd[a-z]+` (`drivers/block/virtio_blk.c:1340`, `:1054-1072`, `:1544`; `block/genhd.c:453`, `:1205`; `drivers/base/core.c:3182`, `:3192-3214`);
      - it opens that disk's `ro` attribute with `O_RDONLY|O_CLOEXEC|O_NOFOLLOW`, reads it through the port's bounded reader (a regular file, at most 65536 bytes) and closes it;
      - the attribute must read exactly `1\n`, the `%d\n` text of `get_disk_ro` (`block/genhd.c:939-944`, `:1054`, `:1097`; `include/linux/blkdev.h:719-722`), which virtio_blk sets exactly when the host offers `VIRTIO_BLK_F_RO` (`drivers/block/virtio_blk.c:1353-1354`). A read-only mount sets neither flag;
      - anything else is `DEVICE_DENIED`: no `block` directory, no disk or two, a non-`vd` name, `0`, extra bytes, an open, type, read or close failure. Every current check re-reads it.
      - The path is not added to `NATIVE_OBSERVATION_PATHS`, which `_read_topology` indexes by position.
      - M20 records the `ro` value. That VZ's read-only attachment offers `VIRTIO_BLK_F_RO` is an INFERENCE until then. If `ro` reads 0 at measurement, that is an owner stop, never a reason to drop the check.
      - **Accepted limit:** `ro` cannot tell the host's flag from a `BLKROSET`, which needs `CAP_SYS_ADMIN` (`block/ioctl.c:388-398`); only the trusted bootstrap holds it.
  - **The bootstrap as PID 1:**
    - it reaps only the pids it owns (Q10);
    - at each current check, `/proc/1/task/*/children` must equal the owned set, otherwise the run ends terminal `ORPHAN_REPARENTED` (Q10);
    - it ends the run with `reboot(LINUX_REBOOT_CMD_POWER_OFF)` after TERMINAL, never by exiting, because PID 1 exiting panics the kernel (Q8). First it drains FD3 with termios `tcdrain` (`TCSBRK` on the tty), so TERMINAL's bytes have left hvc's output buffer; a failed drain still powers off (Task 12 review m7, ruling S2-R38). That TERMINAL arrives on a real run stays a measured fact, not an offline one.
      - **The drain has no time bound** (Task 12b review m2). `TCSBRK` waits until hvc holds no unsent byte. hvc holds bytes only while virtio-console cannot queue them, that is, while the host has stopped consuming the console; the host then cannot hold a complete TERMINAL anyway. Once the host has read all of TERMINAL the drain returns at once. So the host never assumes that the guest powers itself off: its wait for the guest to stop after TERMINAL is bounded at 10000 ms (`PostTerminalStop.boundMs`; provisional, S2-R43) and ends in a host-initiated stop (Task 13; Task 14 runs it on every terminal path, S2-R42). PID 1 still never exits.
  - **Cost if wrong:** if the kernel-mounted root fails the Task 8b view requirement (M03), switch to S2-D7 option B (about 1.5 days).
- **Owning task:** Task 5 (storage port), Task 6 (topology port and device source), Task 11 (init and boot line), Task 12 (bootstrap entry and PID 1 rules), Task 13 (the host's bounded wait for the guest to stop).

## S7. Host–guest bootstrap transport

- **Old requirement:**
  - `BootstrapProbePort.capture` has only offline conformers (`host/Sources/AcceptanceCore/VMHost.swift:163`, `:1058-1086`).
  - DESIGN:114: "There is no vsock credential/evidence/admin service". DESIGN:112: no host-initiated guest service. DESIGN:106: one serial console.
  - The probe epoch needs a 2 s-bounded observation channel (`confinement_probe.py:316-347`).
  - Until raw mode, `hvc0` is canonical with echo.
  - The design gives the serial channel to the *controller* for credential intake (DESIGN:158, :185, :380).
- **Decision:** S2-D8, option A; Q9.
- **Reconciliation:**
  - **Record format** on the private serial pipe: magic `AB2S`, a type byte, a 4-byte big-endian length (1 to 131072), then a body in canonical JSON. A write is bounded at 2000 ms.
    - Guest kinds: `0x80` READY, `0x81` RECEIVER_REQUEST, `0x82` HANDOFF, `0x83` MEASUREMENT, `0x84` TERMINAL.
    - Host kinds: `0x01` INIT, `0x02` CHALLENGE, `0x03` RECEIVER_REPLY, `0x04` STOP.
    - Scan X15 (S2-R1) allows one more guest kind, a fixed `0x85` PROBE_RESULTS record after HANDOFF (S12).
    - **Task 22 (ruling S2-R95) changes no record.** A measured child's pre-exec failure frame (S11) travels only on the guest's own ready pipe. Its facts reach the host inside MEASUREMENT values (M13, M14) under the existing value rule, which is all the host checks of a measurement item (`MeasurementRecord.swift`). So the host, its kinds and the A4-signed launcher are unchanged.
    - **Nor do Tasks 22b and 22c** (rulings S2-R96, S2-R97): M13's `site` facts, `readRefusal` and `failMs` are further MEASUREMENT values under the same rule, and a probe family's hold (S11) is on its own FD3. The host is unchanged.
  - **READY first.** The guest sends READY first, after raw mode, `TIOCEXCL` and `TCSAFLUSH`. The host sends nothing before READY.
  - **INIT carries** `{version:1, mode:'GATE'|'MEASURE', profile:'NETWORKLESS_V1', capabilityHex, binding, receiverInventory, programPins, hostWallMs}`, where:
    - `binding` is exactly the `CompositionBinding` record `{version:1, runId, manifestDigest, configIdentity, rolePolicyDigest, epoch, expiresAtMs}`, and the host chooses the epoch (S2-R1, scan X6);
    - `programPins` are the seven program pins of S14;
    - `runtimeIdentity:{libcPath, libcSHA256, imageSHA256}`, taken by the host from `finalize`'s build record and the base output, is added and passed by the guest to `select_native_kernel` (scan X6);
    - the v2 `referenceDigest` is added (S3; scan X38).
  - **Stray bytes** outside a record are counted, never stored, and end the run `CONSOLE_NOISE`.
  - **The capability** is never written into any guest record.
  - **Guest clock.** The bootstrap sets the guest wall clock once from INIT's `hostWallMs`, before event install and before any guest-side expiry use.
    - A value below `BUILD_EPOCH_MS` (from `/opt/acceptance/guest/build-epoch.json`) is refused `CLOCK_DENIED`.
    - No audit record results: a time-offset record needs a non-dummy context (`include/linux/audit.h:534-542`), and no rule exists yet.
    - CONTRACT C2 still never compares guest and host clocks for freshness.
    - M01 records the wall clock before it is set; the bootstrap passes that pre-set value to `measure.main` (scan X16).
  - **Controller hand-over (Q9).** In Stage 2 the bootstrap owns `hvc0`. The design's controller ownership of the serial channel for credential intake (DESIGN:158, :185, :380) resumes in Stage 4, where the credential frame (CONTRACT C8) follows admission. The guest's "credential intake ready" record stays a carried item (carried list).
  - **As implemented by Task 12** (`guest/serial_frames.py`, `guest/bootstrap_entry.py`). The shared vectors are `serial-frames.json`, written by `tests/unit/serial_frames_test.py` when `SERIAL_FRAMES_EXCHANGE` names an absent directory; Task 13's Swift codec reads them as `SERIAL_FRAMES_INPUT`.
    - **Body rule.** A body is canonical JSON whose top level is an object: ASCII, keys sorted, no insignificant whitespace, no duplicate key, no float or non-finite constant, every integer within ±(2^53 − 1). Anything else, and any bad magic, unknown kind, zero or oversize length, or trailing byte, is `RECORD_DENIED`. A read failure latches: every later read fails the same way; a write (TERMINAL) is still tried.
    - **Scan X15 choice: `0x85` PROBE_RESULTS.** The guest sends it once, right after the first HANDOFF. TERMINAL keeps exactly S13's six keys.
    - **Bodies:**
      - READY `{version:1}`; STOP `{version:1}`; CHALLENGE `{challenge, version:1}`, the challenge 32 lowercase hex.
      - HANDOFF is the composition's canonical v2 handoff wire `{mac, payload, version:2}`. Before sending, the guest checks that `payload.hostChallenge` is the CHALLENGE it answers and that `payload.sequence` is above the previous HANDOFF's, so no current is answered without a fresh capture (scan X21).
      - RECEIVER_REQUEST and RECEIVER_REPLY are Task 9's request `{receiver, nonce, sequence, phase}` and reply (the request plus `{healthy, terminal, count, basis}`), S1. One lock orders them with every other record.
      - PROBE_RESULTS `{operations, version:1}`: the 94 rows `{operation, basis, denied}` in catalogue order (below).
      - TERMINAL `{version:1, code, generation, lostCount, cleanupStatus, currentChecks}` (S13). `generation` and `lostCount` are the composition's `event_state()`, `null` before the event owner exists. `code` is `[A-Z][A-Z0-9_]{0,47}` with at least one character outside `A`–`F` and `0`–`9` (Task 12 review m6, ruling S2-R38): the event owner's latched code when it has one, `STOPPED` only for a clean stop at generation 1, else the failure code; any other text is `BOOTSTRAP_FAILED`, so no INIT data is ever echoed, and no hex value (an upper-cased key or capability, or a prefix of one) can pass as a code.
    - **INIT as implemented**, exactly these keys: `{version:1, mode:'GATE'|'MEASURE', profile:'NETWORKLESS_V1', capabilityHex, binding, bootstrapComposition, runtimeIdentity, proxyPolicy, receiverInventory, programPins, hostWallMs}` in GATE mode; a MEASURE INIT has the same keys without `capabilityHex`.
      - `capabilityHex` is 64 lowercase hex, in GATE mode only.
      - **A MEASURE INIT carries no capability** (S2-R60 Q2; Task 17 checkpoint review m5, ruling S2-R74; this replaces "in MEASURE mode it is dropped at once"). `measure-boot` mints none: its run's binding holds zero bytes. `BootstrapInit.build` leaves the key out in MEASURE mode and refuses to build a MEASURE INIT from any capability. The guest refuses a MEASURE INIT that carries `capabilityHex`, whatever its value (`null` included), as `INIT_DENIED`, before the clock is set, so no admission key can be derived. `test_a_measure_init_carrying_a_capability_is_refused` and `measure_init_vector_matches_python_and_carries_no_capability` bind this. The SERIAL_FRAMES vector's `measureBody` is the MEASURE INIT that the guest's reader accepts.
      - **The GATE INIT is unchanged.** Its key set and its decode are as before (`_INIT_KEYS`), and the host builds the same bytes: the vector's GATE body is byte-identical to the one before this change, and Swift's GATE INIT still equals it.
      - `binding` is the CompositionBinding record (scan X6). `hostWallMs` is an integer 0 to 2^53 − 1.
      - `bootstrapComposition` is the host-verified manifest's `policy.bootstrapComposition` record, exactly (scan X38; Task 3 carry m1). Before any event-source selection the guest takes its `version`, `eventSource` and `referenceDigest` from one position of the manifest schema's enums, the rule `assemble.py` and the Swift decoder enforce, and checks the other four against their enums; otherwise `COMPOSITION_DENIED`. A v2-labelled record carrying the v1 digest is refused this way. No digest is spelled in guest code: the schema is read from the image at `/opt/acceptance/appliance/manifest.schema.json`, beside the guest tree (carried to Task 18, which installs it). A v1 record then stays closed in the topology selector (`NATIVE_EVENT_BARRIER_UNAVAILABLE`).
      - `runtimeIdentity` `{libcPath, libcSHA256, imageSHA256}` builds the GuestRuntimeIdentity with INIT's PYTHON pin (scan X6). The libc and interpreter are hashed by `LinuxBindings`; the image digest is the host-verified base artifact's, not re-hashed in the guest.
      - **`proxyPolicy` (added by Task 12; final since Task 12b, ruling S2-R39, which closes S2-R37's provisional status):** exactly `{origins:{FRONTEND, BACKEND}, firstSequence, aggregateBytes, idleTimeoutMs, runTimeoutMs}`, each origin the `https` scheme and one host name. The topology authority needs the proxy's NativeAdmissionPolicy, and the earlier INIT carried none of its values. `role_policy_identity` is `binding.rolePolicyDigest`; the vsock key is derived in the guest from the capability.
        - **Validated at INIT** with the proxy module's own grammar and bounds (`proxy.validate_policy_values`): each origin the bootstrap rule's Origin (at most 253 characters, one host name with an alphabetic top-level label, no IP literal, port, path, userinfo or trailing dot), the two hosts distinct; `firstSequence` 1 to 2^53 − 1024; `aggregateBytes` 1 to 1073741824; `idleTimeoutMs` 1 to 120000; `runTimeoutMs` 1 to 1200000. Any other key or value is `INIT_DENIED`, never a later `ADMISSION_DENIED` (R-12b-5).
        - **No runtime identity in INIT** (R-12b-4). The host has no source for it. The guest sets the proxy policy's runtime identity to `programPins['/opt/acceptance/guest/proxy.py']`, the proxy program's S2-D20 pin, which `pin_programs` enforces against the installed file; the PROXY child compares it with its own program digest (below).
        - **Task 13's host sends these five keys:** `origins` from RunBinding.origins, `firstSequence` from RunBinding.firstSequence, `aggregateBytes` from manifest.limits.bytes, `idleTimeoutMs` from manifest.limits.idleMs, `runTimeoutMs` from manifest.durationMs.
      - `programPins` maps exactly the seven installed program paths (S14) to SHA-256.
    - **`receiverInventory`** (Task 9 carry): `{version:1, profile:'NETWORKLESS_V1', rows}`.
      - `rows` are 94 objects `{probeId, operationId, family, transport, port, numericEndpoint, sampleDigest}` in catalogue order (the probe catalogue's `PROBES` order, then each case's operations).
      - `family`, `transport` and `port` are the operation's receiver shape. `numericEndpoint` is `198.18.0.1` (IPV4), `2001:2::1` (IPV6) or `2` (VSOCK, the host CID); INIT's binding is every row's binding.
      - **NO_SAMPLE_DIGEST rule.** A helper operation carries its sample's SHA-256, the same for every operation of one sample, and all 16 samples appear. Every other row carries 64 zeros.
    - **The 94 operation rows** (Task 9 carry). A completed epoch row is the 6-tuple `(operation, attempted, denied, receiverDelta, basis, receiverBasis)`. PROBE_RESULTS sends `{operation, basis, denied}` from positions 0, 4 and 2; `attempted` is always true and is not sent. The receipt's `receiverDelta` and `receiverBasis` (S12) come from the host's own RECEIVER_REQUEST log, never from the guest.
    - **The serial descriptor and waits.** FD3 is the channel (S6, ruling S2-R34). The guest applies TIOCEXCL and TCSAFLUSH to it, then makes it non-blocking and close-on-exec, and never reopens `/dev/hvc0`. Each wait for a host record (INIT, a CHALLENGE, STOP) is bounded at 10000 ms. A CHALLENGE or STOP wait in which no byte arrives ends `HOST_TIMEOUT`. INIT is read directly, since no composition exists yet whose terminal the wait would watch, so a host silent before INIT ends `READ_TIMEOUT`, the code of a read not completed by its deadline (`serial_frames.RecordReader.read`); so does a record that starts inside any wait but does not finish within it. Both codes are terminal (Task 17 checkpoint review m5, ruling S2-R74: S7 corrected to the code; `test_a_silent_host_before_init_and_an_unfinished_record_end_read_timeout`). The first host record after INIT must be CHALLENGE, and inside the window only CHALLENGE or STOP; anything else is `RECORD_DENIED`.
    - **Build epoch.** `/opt/acceptance/guest/build-epoch.json` is the canonical body `{"buildEpochMs":N,"version":1}` with no trailing newline (scan X37). Task 18 writes it; an unreadable or malformed file is `BUILD_EPOCH_UNAVAILABLE`.
  - **Proxy child admission** (Task 12b; owner decision of 2026-11-30; ruling S2-R39, which adopts the Task 12b design notes' R-12b-1 to R-12b-10; recorded here under R-12b-9). The bootstrap's side of the PROXY bracket (E4, CONTRACT C5) is unchanged; this is the child's side.
    - *Old requirement.* AMEND:128: "`CompositionProxyPolicy` comes from the original trusted bootstrap embedding before reading the proxy initializer", the initializer is validated "against that independent policy", and "A native embedding unable to supply this independent context remains unavailable; the wire does not bootstrap its own trust." Plan-v1:208: "Supply original expected policy before reading init." AMEND:136: the original Task 9 policy checks capability, origins, firstSequence, runtimeIdentity and limits independently. So `guest/proxy.py` `inherited_main` passed no policy and denied right after WAITING (`ADMISSION_DENIED`, since the original Task 9), and the native PROXY child could never become READY (ruling S2-R36).
    - *Owner decision*, 2026-11-30, in the owner's exact words: "Adopt from the pipe (Recommended)". The native PROXY child verifies its own process facts and program hash before reading anything, then adopts its policy from the bootstrap's FD3 initializer: AMEND:41's provenance rule ("Initial delivery is authenticated by the inherited pipe's independently established provenance, not by a key delivered by an arbitrary pipe") applied to PROXY, as the controller and browser-worker entries already apply it (AMEND:25, AMEND:43). This departs from AMEND:128's letter; it is the decision E4 needed, since an exec'd child's only per-run channel is its inherited FD3 (argv and environment are fixed and empty, keys may not travel in a file, and no extra descriptor is allowed; AMEND:37, AMEND:39).
    - *Reconciliation*, as implemented in `guest/proxy.py`:
      - **Before any read** (R-12b-2, R-12b-3): `audit_inherited_provenance` checks exactly these of the child's own facts, before WAITING, and closes every descriptor it opens: `/proc/self/status` Uid and Gid (first three fields each `UIDS['PROXY']`), Groups empty, CapInh, CapPrm, CapEff, CapBnd and CapAmb zero, NoNewPrivs 1, Seccomp 2 and Seccomp_filters 1; FD3 flags `& O_ACCMODE` `O_RDONLY` and FD4 `O_WRONLY` (its own fdinfo); the FD0–2 links `/dev/null` (on the booted kernel true only because `establish_views` reopens stdio through the view, `VIEW_STDIO`, Task 22b, S11; the check is unchanged) and the FD3 and FD4 links `pipe:[N]`, distinct, with distinct fstat identities; the SHA-256 of its own program `ARGV['PROXY'][1]`; and, last, `/proc/self/fd` exactly FD0–4 by the ledger's P43 listing rule. These are the facts the bootstrap enforces on the same process from outside. The self-audit is relative to the child's user namespace (Task 12b review m3): `/proc/self/status` shows the uids and capability sets in the opener's user namespace, so it is a spawn-integrity check of the child's own process, not proof of how it was spawned; the bootstrap reads the same facts from the initial namespace and checks `ns/user`, and authenticating the pairing stays with the bootstrap's E4 bracket (below). A failed audit exits with its step's code (below; Task 22d, ruling S2-R99), having written and read nothing. Between WAITING and the one FD3 read the child opens, lists, reads by path and imports nothing, because the bootstrap lists its descriptors three times meanwhile and requires exactly FD0–4.
      - **Native bindings** (Task 22d, ruling S2-R99). `qualify_native_bindings` admits each of the nine socket constants only as exactly `int`, or as exactly its family's class, read from the same socket module and itself an `enum.IntEnum` or `enum.IntFlag` subclass: `AF_INET` and `AF_VSOCK` `AddressFamily`; `SOCK_STREAM`, `SOCK_NONBLOCK` and `SOCK_CLOEXEC` `SocketKind`; `MSG_CTRUNC` `MsgFlag`. `SOL_SOCKET`, `SO_ERROR` and `SHUT_WR` are exactly `int` only, and so are `selectors.EVENT_READ` and `EVENT_WRITE`. CPython 3.12's `socket.py` (lines 76–89) makes the AF_, SOCK_ and MSG_ constants members of those classes, so the earlier exactly-`int` rule refused the real module (Task 21 boot 4: PROXY exit 1 before WAITING). Still refused: a missing name, `None`, `bool`, any other `int` subclass, a member of another family's class or of a subclass, and a family class that is not an IntEnum or IntFlag. The platform and callable checks are unchanged.
      - **Exit codes before WAITING** (Task 22d, ruling S2-R99). Each PROXY refusal before WAITING exits with its own code. The codes carry no data, and none is 0, 1, 2, 120 (CPython), 25 (the helper) or 78 (the probe families). Only MEASURE reads them: the helper's exit pipe exists only under a measuring port (M13 `exitCode`, M18). GATE never reads a role's exit code, and its verdict for a child that ends before WAITING is unchanged. 1 is left to CPython itself, for an uncaught exception or a startup failure. After WAITING the codes are unchanged: 0 for a complete run, else 1.
      - **How a selector's close is proven** (Task 22e, ruling S2-R101). `_RuntimeDescriptors.retire` proves a close in two parts: the object's own closed claim, and its number absent from `/proc/self/fd` by the P43 listing rule (unchanged). The claim is the one for the kind the endpoint was registered as: `acquire` records the kind with the retained original, before any fallible fact, and retire never reads it from the object. The two kinds registered from `selectors.DefaultSelector()`, `PROXY_STOP_SELECTOR` (the stop selector) and `PROXY_CONNECT_SELECTOR` (a vsock stream's connector), are `proxy._SELECTOR_KINDS`, the same pair as confinement's. Their claim is CPython 3.12.2's closed selector: `fileno()` raises an exception whose type is exactly `ValueError` (`EpollSelector.fileno` is `select.epoll.fileno`, which raises once `epfd < 0`; `selectors.py:448-449`, `selectmodule.c:1418-1423`), and `get_map()` is `None` (`selectors.py:268-273`). Every other kind keeps the socket claim, `fileno()` exactly `-1`. Everything else stays `CLEANUP_UNCERTAIN`: a selector whose `fileno()` returns (−1 included), any other exception type (a `ValueError` subclass included), a map that is present, unreadable or missing, a number still listed, and a socket that closes as a selector does (its exception escapes, as before). Before this, the stop selector could never be proven closed, so every PROXY stop ended `CLEANUP_UNCERTAIN` and the bootstrap's `stop_owned` `TIMEOUT` (Task 21 boot 5, M18); the connector would have ended a run at its first tunnel (Stage 4). The listing stays the independent proof: epoll's close never reports `close(2)`'s errors (`selectmodule.c:1390-1397`). The tests' selector double is bound to the host's real `DefaultSelector` (kqueue on darwin, the same C contract).

        | Code | Where | Refusal |
        |---|---|---|
        | 64 | `main`, `inherited_main`, `_inherited_entry` | argv other than `--inherited` (unchanged) |
        | 69 | `main` | `_system_bindings` refused: `ProxyError('NATIVE_DENIED')` |
        | 70 | `main` | `_system_bindings` raised anything else |
        | 80 | `inherited_main` | the audit refused at STATUS (the `/proc/self/status` facts) |
        | 81 | `inherited_main` | the audit refused at CHANNEL (the FD3 and FD4 fdinfo flags and fstat identities) |
        | 82 | `inherited_main` | the audit refused at LINKS (the FD0–4 links, with the distinct-identity check in the same condition) |
        | 83 | `inherited_main` | the audit refused at PROGRAM (the program read and hash) |
        | 84 | `inherited_main` | the audit refused at LISTING (the P43 listing of `/proc/self/fd`) |
        | 85 | `inherited_main` | the audit failed where no step is named |
        | 86 | `inherited_main` | bindings that are not this module's sealed `NativeBindings` |
        | 87 | `_inherited_entry` (`admitted_inherited_main`) | bindings that are not this module's sealed `NativeBindings` |
        | 88 | `_inherited_entry` | the WAITING write failed; the tail still closes FD3 and FD4 |

        The audit's one refusal stays `ProxyError('PROVENANCE_DENIED')`, raised `from None`. It carries a `step` attribute from the closed set, and every check and its order are unchanged.
      - **What it adopts** (R-12b-6), only through `qualify_inherited_composition`, which refuses unless it holds this process's sealed provenance record (identity-compared, one adoption per record, so a copy, a forgery or a second initializer is `ADMISSION_DENIED`): from the v2 initializer's outer fields, the CompositionProxyPolicy (binding with its epoch, childId, pipeId, the PROXY channel key; child = the record, pipe = its FD3 and FD4 identities, an fstat provenance validator that opens nothing, the child's own cleanup budget with C1's rule and no thread, R-12b-8); from the nested object, the NativeAdmissionPolicy (runId, the derived vsock key, expiry, firstSequence, origins, limits, rolePolicyIdentity; a handoff check true only for PROXY, uid 10004, FD3 and FD4). The CID, port, listener, uid and program path are the module's constants, never the frame's. Nothing else builds a policy from initializer bytes.
      - **The one independent value check** (R-12b-4): the nested `runtimeIdentity` must equal the SHA-256 of the child's own program file, taken before WAITING.
      - **Real checks in the child:** the provenance audit; the strict grammars (the outer exact keys, the nested Task 9 rule, which refuses any `capability` key, and the Origin pattern, distinct hosts and bounds); the five-field outer/nested agreement (`runId`, `configIdentity`, `manifestDigest`/`manifestIdentity`, `rolePolicyDigest`/`rolePolicyIdentity`, `expiresAtMs`/`expiresAt`), real because the two policies are built from the two halves (an integrity check of the bootstrap's own frame, not authentication: both halves come from one INIT `binding`, so it fails only on a bootstrap defect, never on an outside forgery; Task 12b review m5); the runtime identity; one initializer, consumed once; FD3 and FD4 identities unchanged since the audit at every context check (fstat); expiry against the guest wall clock, which the bootstrap set from INIT before roles start.
      - **Consistency only on this path, never authentication:** `_decode_bootstrap`'s binding, childId, pipeId and channel-key equalities and `_admit_native_config`'s field equalities, which always pass after adoption. They stay, because they still guard the injected `admitted_inherited_main` path, which is unchanged.
      - **Not checked independently in the guest:** origins, firstSequence and the limits are bounded but adopted. Stage 2 never exercises them (no client connects under `NETWORKLESS_V1`); the Stage 4 broker is their independent check (carried list).
      - **Never accepted:** a policy object from anywhere but the sealed adoption; a frame before the audit; an initializer whose runtime identity differs from the child's own digest; a provenance record this process did not mint, or one already used; a CID, port, listener, uid or path from the frame or INIT; the run capability.
      - **Independent checks outside the child, unchanged:** the bootstrap's E4 bracket (`ProxyChildAuthority`: the MAC under its own PROXY key, binding, child and pipe ids, the child's `/proc/<pid>` rows) and the host's handoff proxy row.
    - *Owning task.* Task 12b.
  - **As implemented by Task 13** (the host side; `host/Sources/AcceptanceCore/BootstrapSerial.swift`, `VsockReceiver.swift`). Offline evidence only.
    - **Codec.** `SerialRecordCodec` frames records; `SerialJSON` applies the body rule by scanning Python's grammar and then re-encoding, so a value Python reads but would print differently is refused. Strings compare and sort by code point, as Python's do. A body nested deeper than 512 levels is refused (fail closed). The SERIAL_FRAMES vectors bind both sides: every valid and invalid record, and 48 body edge cases whose acceptance `body_value` itself decides.
    - **READY first.** `SerialBootstrapPort.open(initial:)` writes nothing before READY (`{version:1}`, the guest's first record), then sends INIT. The host waits at most 60000 ms for READY, a provisional host bound that Phase 3 measures (S2-R43). Another first record, console output or silence ends the run with nothing written (`RECORD_DENIED`, `CONSOLE_NOISE`, `READY_TIMEOUT`).
    - **The measurement phase** (Task 16a; rulings S2-R59, S2-R60 Q5, Q6). The port keeps INIT's mode. A port opened in `MEASURE` mode never captures (`PROTOCOL_DENIED`, nothing written), so it never sends a CHALLENGE or takes a HANDOFF; only it reads MEASUREMENT records (`readMeasurement`), and a `GATE` port's call is `PROTOCOL_DENIED`.
      - **The deadline** is one host monotonic instant: the earlier of the binding's `expiresAt`, read on the monotonic clock from INIT's clock sample, and that sample plus the run's `runTimeoutMs` (`NativeGateRun.measurementDeadline`). An expiry already passed leaves no time. Every record must arrive by it; a missed one is `MEASUREMENT_TIMEOUT`. It is a provisional host bound that Phase 3 measures, like S2-R43's.
      - **The records** are S11's: exactly 28, `M01`–`M28` in order, then the guest's TERMINAL. A record out of order or outside S11's rule is `RECORD_DENIED`. A TERMINAL before the 28th record ends the phase early and is kept.
      - **The measurement composition's receiver exchanges** (Task 16b-1; rulings S2-R66, S2-R67 R8). The guest runs its sealed measurement composition between M05's record and M06's, and its probe epoch sends RECEIVER_REQUESTs in catalogue order as the gate's does. While the host waits for M06, and only then, it answers each at once with the gate's own `SerialReceiverResponder` (S1, S8), keeping its own RECEIVER_REQUEST log, by the phase's deadline. A request at any other point is `RECORD_DENIED`; a forbidden port-4050 delivery is `RECEIVER_FORBIDDEN`, as in the gate. Port 4050's epoch ends when M06 arrives, as the gate's ends at its initial HANDOFF, so a later accept is forbidden. An early probe-epoch end leaves the responder's log incomplete; the host requires no completeness here (a measurement is never an admission). Tests: `measurement_phase_answers_the_composition_receiver_requests_before_m06`, `measurement_phase_refuses_a_receiver_request_outside_the_composition`, and (fix round 1, S2-R69 m5) `measurement_phase_refuses_a_receiver_request_after_m06` (a request while the host waits for M07) and `measurement_phase_seals_port_4050_when_m06_arrives` (between M06 and TERMINAL no window opens and an accept is forbidden).
      - **Once TERMINAL is read**, the port's own stop sends no STOP. After a failed phase the stop still sends STOP (the guest does not read it) and discards late MEASUREMENT records as it discards late HANDOFFs, so a later TERMINAL is kept for diagnostics.
    - **INIT is built by `BootstrapInit.build(run:…)`.** Task 14's `bootstrap-check` calls it, then `open(initial:)`, before the initial challenge.
      - `binding` comes from RunBinding and the verified manifest digest, with the host-fixed `rolePolicyDigest` and `epoch` (S2-R2).
      - `bootstrapComposition` is the manifest's own record, exactly. A v1 composition never builds a native INIT.
      - `proxyPolicy` has the five keys mapped as above.
      - `receiverInventory` is built by `ReceiverInventory.build(catalogue:sampleDigests:)` from the catalogue rows in order, each with its helper sample if it has one, and the 16 sample digests. The host derives each row's shape (the `receiver_shape` rule) and pinned endpoint, and applies NO_SAMPLE_DIGEST. The catalogue's authority stays the guest's `ReceiverInventoryPolicy`.
      - The host refuses, before sending: in GATE mode a capability that is not 32 bytes, and in MEASURE mode any capability (S2-R74); a malformed binding, runtime identity or pin set; proxy values outside the proxy's bounds, a non-`https` origin or equal hosts; `hostWallMs` below the build epoch.
      - The body is held only for the serial write and never printed.
    - **Checks.** `capture` sends CHALLENGE and reads until the HANDOFF answering it, by the challenge's own host deadline (`BootstrapChallenge.deadlineMonotonic`, the deadline `consume` enforces).
      - The initial 120000 ms covers role start and the whole probe epoch. An overrun is the distinct `CHALLENGE_EXPIRED`; the deadline is never widened (Review Focus 3).
      - The receiver requests come in catalogue order: request *n* is row (*n*−1)/2's BEFORE (odd *n*) or AFTER (even *n*), with one nonce and sequence *n*. Each names the row's exact ReceiverBinding record, INIT's binding included.
      - A VSOCK row is answered from port 4050 (S8). An IP row gets `NO_NETWORK_DEVICE` and a null count, only when the attested VZ configuration (`BootstrapDeviceAttestation`) has no network device; otherwise `NETWORK_DEVICE_PRESENT`.
      - The host keeps its own RECEIVER_REQUEST log (scan X15).
    - **At the initial HANDOFF:**
      - every row has been observed, BEFORE and AFTER;
      - port 4050's epoch ends, the receiver is healthy, and exactly one positive delivery was counted (else `POSITIVE_DELIVERY_MISSING`, a host-side tightening of the probe's own rule);
      - PROBE_RESULTS is then read by the same deadline, received once and kept. It holds exactly 94 rows, each `{operation, basis, denied}` in INIT's catalogue order, with a basis from the probe catalogue's vocabulary (S2-D17's `NO_ROUTE` only after Task 23).
    - **Stray bytes** (Review Focus 1). A byte that cannot begin a record is counted, zeroed and dropped. The run ends `CONSOLE_NOISE`, and no later read is made.
    - **Bytes after TERMINAL** (Task 11 C4). *Choice: the host stops reading at TERMINAL.*
      - The port reads each record's exact length, so it reads no byte after TERMINAL. The kernel's power-off line (`reboot: Power down`, at emergency level) and any other console output after TERMINAL are never read, counted or stored, and cannot fail the run.
      - Before TERMINAL the same bytes are `CONSOLE_NOISE`.
      - The guest's drain is unaffected, because TERMINAL's bytes were read (S6).
    - **Channel trust, not a MAC** (Task 12 review m2). PROBE_RESULTS and TERMINAL are not MAC-covered: the epoch digest covers facts the host cannot recompute from the 94 rows. Their integrity rests on the private serial channel alone, which the guest holds with `TIOCEXCL`. HANDOFF stays MAC'd.
    - **TERMINAL follows the bounded stop** (Task 12 review m3). The guest sends TERMINAL after `stop_owned`, up to the 60 s cleanup end, because it carries `cleanupStatus`; an autonomous TERMINAL is sent without waiting for the host, not at once.
      - The host's STOP is its terminal decision. `stopOwned` reads TERMINAL within the shared cleanup end and returns `stopped` only for a well-formed TERMINAL with `cleanupStatus` `PROVEN`.
      - After a missed current deadline the host still sends STOP and keeps reading for TERMINAL, discarding a late HANDOFF or request, so the guest's latched code is kept. This is diagnostics only: the verdict is FAILED either way.
      - **The stop-budget margin** (S2-R41 M10). The guest's bound after STOP is `_STOP_CLEANUP_MS` = 60000 ms, bound to the host's `guestStopCleanupMs` by the SERIAL_FRAMES vectors. The host's own 60000 ms cleanup end starts earlier, at its terminal decision (`latch`), before STOP reaches the guest.
        - The host's allowance is inclusive: a TERMINAL arriving exactly at the host's end is read.
        - A guest that uses its whole bound sends TERMINAL after the host's end and is judged UNCERTAIN (`TERMINAL_TIMEOUT`). This fails closed.
        - Without a host clock the stop sends and reads nothing, and is uncertain (`CLOCK_DENIED`).
    - **Record timing** (Task 12 C7). Every host record the guest waits for arrives well within its 10000 ms wait:
      - INIT and the initial CHALLENGE right after READY;
      - each current CHALLENGE one supervision interval (2000 ms) after the previous one;
      - STOP right after the fifteenth HANDOFF;
      - each RECEIVER_REPLY at once.

      `SupervisionSchedule.valid` keeps the interval plus one current deadline within the guest's wait.
    - **The capability** appears only in a GATE INIT's body.
  - **INIT's native inputs, as implemented by Task 14a** (rulings S2-R46, S2-R50, S2-R51; `appliance/assemble.py`, `host/Sources/AcceptanceCore/NativeSidecars.swift`). Offline evidence only.
    - **Where they are** (S2-R51 Q2; ruling S2-R73, as implemented by Task 18c). `finalize --out` is one directory. It is the manifest's directory, the verifier's `--artifacts` and the host's `--readback`, and it holds exactly:
      - `base`, `kernel` and `initramfs`;
      - `manifest.json`;
      - three sidecars: `executable-members.json` (S14), `receiver-catalogue.json` and `runtime-identity.json`;
      - `build.json` (S12, scan X33), read beside `readback.json` as before;
      - `build-record-a.json` and `build-record-b.json`;
      - `readback.json` and the seven read-back programs.

      No name collides, and no reader refuses the others' files. Nothing is written twice. S9's "As implemented by Task 18c" says what `finalize` checks first.
    - **Format.** Each sidecar is canonical JSON: the serial body rule, which Python's `json.dumps(sort_keys=True, separators=(',', ':'))` writes.
      - The Python writers are in `assemble.py`, and Task 18's `finalize` calls them: `executable_members_sidecar`, `receiver_catalogue_sidecar` and `runtime_identity_sidecar`, plus `readback_record` for build step 9.
      - The Swift readers are `NativeSidecar.executableMembers`, `receiverInventory`, `runtimeIdentity` and `readBackRecord`.
      - The reader's file rule: a regular file, opened `O_NOFOLLOW` (never a link), at most 65536 bytes.
      - A malformed document is `INVALID_MANIFEST`. One bound to another manifest is `IDENTITY_MISMATCH`.
      - One shared vector binds the writers and the readers: `appliance_test.py` `test_native_sidecars_export` writes `NATIVE_SIDECARS_EXCHANGE`, a NATIVE_ARM64_LINUX twin of the synthetic fixture with the v2 composition record, laid out as `finalize` lays it out. Swift reads it as `NATIVE_SIDECARS_INPUT`.
    - **`receiver-catalogue.json`** (S2-R46) is `{version:1, manifestDigest, catalogue, sampleDigests}`.
      - The catalogue rows carry `ReceiverCatalogueEntry`'s fields: `{probeId, operationId, helperSample}`, where `helperSample` is the operation's `HELPER_SAMPLES` id or `null`. There are 94 rows, in the probe catalogue's order (`PROBES`, then each case's operations).
      - Per the carry, the field names follow `ReceiverCatalogueEntry`. The shape and endpoint fields are therefore not in the sidecar. `ReceiverInventory.build` derives them on the host (the `receiver_shape` rule and the NETWORKLESS_V1 endpoints), and the SERIAL_FRAMES INIT vector binds that rule to the guest. The writer spells no endpoint.
      - `sampleDigests` maps exactly the 16 helper samples to their artifacts' SHA-256; never 64 zeros.
      - The host binds `manifestDigest`, then builds INIT's `receiverInventory` with `ReceiverInventory.build(catalogue:sampleDigests:)`.
      - **One derivation, and its source** (ruling S2-R53 M5).
        - The writer's rows come from one function, `assemble.receiver_catalogue_rows(probe)`: the probe catalogue's `PROBES` order, and each operation's `HELPER_SAMPLES` id (its name after the role prefix) or `None`.
        - The RECEIVER_ROWS vector carries the 12 projection rows, not catalogue rows, so it has no catalogue derivation to share. The source S2-R46 names is the probe catalogue that `tests/guest/probe_fixtures.py`'s `ReceiverInventoryPolicy` checks INIT against.
        - `appliance_test.py` checks the writer's rows with that policy itself: an INIT inventory built from the sidecar is accepted, and one with a moved helper sample is refused. Its expectation does not restate the writer's rule.
        - **The `tests/guest` dependency stays.** `assemble.py` loads `tests/guest/confinement_probe.py` by path, under its own module name, and reads only `PROBES` and `HELPER_SAMPLES`. That module's body only binds constants, classes and functions. Its one load of guest code, `_confinement()`, runs only inside functions the writer never calls, so no `guest/` module is loaded. `appliance_test.py` checks this in a fresh interpreter.
      - **The S2-R46 note.** The manifest carries no helper-sample identity: none of its base or payload component ids (the schema's identity ids) names a sample. So the sample digests are bound to no manifest identity. They rest on the guest's re-check of INIT (`ReceiverInventoryPolicy`, and `pin_sample`'s hash at use, scan X7). A wrong sidecar fails closed and cannot give a false pass.
    - **`runtime-identity.json`** (S2-R51 Q1) is `{version:1, manifestDigest, libcPath, libcSHA256, buildEpochMs}`. It is "finalize's build record" for these fields (above).
      - The host binds `manifestDigest`.
      - INIT's `imageSHA256` is the verified manifest's base output SHA-256, never the sidecar's.
      - A wrong value fails closed in the guest: `LinuxBindings` hashes libc, and a clock below the build epoch is `CLOCK_DENIED`.
    - **The INIT call site.** Task 14b's `bootstrap-check` calls `BootstrapInit.build(run:mode:rolePolicyDigest:epoch:runtimeIdentity:inventory:programPins:hostWallMs:buildEpochMs:)` with these inputs:
      - the host-fixed `rolePolicyDigest` and `epoch` (S14, S2-R51 Q3);
      - the runtime identity and build epoch from `runtime-identity.json`;
      - the inventory from `receiver-catalogue.json`;
      - the native population's seven pins.

      Task 14a's native composition tests make exactly this call (`BootstrapGateTests` `nativeRun`). Task 14b's call site is `NativeRunParts.initial` (`NativeRun.swift`), which both `bootstrap-check` (mode `GATE`) and `measure-boot` (mode `MEASURE`) use, right before `open(initial:)`.
    - **The private serial pipes' ownership** (ruling S2-R53 M2; `VMConfiguration.swift`; Task 14b, ruling S2-R55):
      - Only `PrivateSerialPipes` closes the four pipe ends, in `close()` or when it is released.
      - VZ's two `FileHandle`s are `closeOnDealloc:false`, and the host ends are lent, never handed over.
      - **INFERENCE until Phase 3** (Task 17 checkpoint review m8(a), ruling S2-R74): that VZ's `VZFileHandleSerialPortAttachment` over these pipes (`VMConfiguration.swift`) carries every record byte unchanged in both directions and adds no byte of its own before READY. No offline test can show it: every test's serial IO is the scripted guest or a plain pipe pair, never VZ. A violation fails closed: a byte added before a record is `CONSOLE_NOISE`, and a changed record is refused (`RECORD_DENIED`, or a HANDOFF's MAC check). A real boot's READY, INIT exchange and M24 show it. The Phase 1 checkpoint record lists it among what remains unproved offline (§7).
      - The `VMRunConfiguration` that owns the pipes must outlive any VM built from its `configuration`. The production VM (`VZNativeVirtualMachine`) holds it for as long as it exists.
      - The host's serial IO comes from `VMRunConfiguration.serialIO()`, a `PipeSerialIO` that holds the pipes open for as long as it exists. Nothing else closes or wraps the raw ends.
      - `serialIO()` is one use: a run configuration gives out one IO, ever, and a second call is a descriptor failure.
      - While that IO exists, the pipes lend it their host ends, and `close()` refuses: it closes nothing and returns false. The IO returns the loan when it is released, and only then can the pipes close. So the IO's descriptors are never closed under it.
      - The native run wraps the IO in `CancellableSerialIO` (a signal makes every later call fail as a broken pipe); the wrapper never touches the raw ends.
      - **Nothing keeps the port after the run** (Task 14b fix round 2, ruling S2-R57). The cancellation's failure snapshot holds the port weakly, since the port holds its `CancellableSerialIO`, which holds the cancellation. The port's drift callback holds the qualification weakly, since the qualification holds the port as its lifecycle. So once a run ends, its port, the `CancellableSerialIO` and the serial IO are released, and the IO returns the loan. `the_port_and_its_serial_io_are_released_after_a_run` pins this on a PASSED, a cancelled and a measurement run.
    - **The host's hash budget per guest wait** (ruling S2-R52; corrected by ruling S2-R55). Each recheck point hashes each artifact at most once. No recheck point was removed: admission's points and `resample`'s before-issue and after-arrival points all stay (P15).
      - **Compose before INIT** (Task 14b, ruling S2-R55). The native run calls `composeBootstrap` before the VM starts, and so before INIT; its recheck falls in no guest wait.
      - **The production factory's check** (S14, ruling S2-R56 m6; noted by ruling S2-R57). Right before it makes the VM, the factory runs `inspectRun` again, which begins with a full appliance recheck: one more hash of each of the base, kernel and initramfs (about 2.15 GB; about 0.7 s measured and about 1.4 s at the assumed floor). It comes before the VM starts, so it falls outside every guest wait, and the per-gap counts below are unchanged.
      - **Points per gap.** Counted per guest wait of 10000 ms (above), as `native_rechecks_hash_each_artifact_once_per_point` pins them, from INIT's arrival at the guest:
        - INIT to the initial CHALLENGE: 3 full hashes of each of the base, kernel and initramfs, and 2 of each read-back program and of its member bytes. The points are admission's entry, `RunAuthority`'s (appliance only) and admission's pre-challenge recheck.
        - The initial HANDOFF to the first current CHALLENGE: 4 of each. The points are admission's after-arrival, final and current-proof rechecks, then the first check's before-issue recheck. This is the worst gap.
        - Between consecutive current CHALLENGEs: 2 of each, the after-arrival and the next before-issue recheck.
        - One native admission as a whole is 6 and 5 (the composition's own recheck lies before INIT); each current check is 2.
      - **Size and throughput assumption.**
        - The base is at most 2 GiB and the seven programs at most 0.5 GB, hashed twice per point: once from the file, once in memory.
        - CryptoKit SHA-256 measured 3.0 GB/s in memory on this host (Apple M3 Pro; `$RM_EVIDENCE/task-14a/hash-throughput`). Page-cache reads are assumed to keep at least 1.5 GB/s, read in up to 1 MiB chunks.
        - **The worst gap** is the initial HANDOFF to the first current CHALLENGE: about 4 × 2.15 GB + 4 × 2 × 0.5 GB ≈ 12.6 GB. It costs about 4.2 s at the measured rate and about 8.4 s at the assumed floor. That is under the guest's 10000 ms wait, but above the 8000 ms owner-stop line below.
        - **So the owner stop is already predicted.** At the assumed floor, a 2 GiB base together with the 0.5 GB of programs predicts the Phase 3 owner stop: about 12.6 GB, about 8.4 s. The base alone (4 × 2.15 GB ≈ 8.6 GB) is about 5.7 s. The Phase 3 measurement decides whether the stop happens (corrected by ruling S2-R56 m7(a)).
        - The INIT gap, with the composition before INIT, is about 3 × 2.15 GB + 2 × 2 × 0.5 GB ≈ 8.5 GB: about 2.8 s measured and about 5.6 s at the floor.
      - **Phase 3 measures it.** Task 21's measurement boots record the host's hash time per gap from the host's own log, beside the measurement record; it is not a receipt field and not one of M01–M28. A gap over 8000 ms is an owner stop: an S2-R6 amendment, for example an identity-only base check between full hashes, never a silently dropped point.
      - **The host log as implemented** (Task 16a; ruling S2-R61, which corrects S2-R60 Q3 and replaces Task 16a's first reading of one recheck at INIT and after each MEASUREMENT record).
        - **Compose.** `measure-boot` composes before INIT, as `bootstrap-check` does, but never admits. The compose is timed on the host monotonic clock (`composeMs`).
        - **The sequence.** Once INIT is written, the host times the gate's own per-gap recheck sequence once, while the VM runs, in the order of "Points per gap" above (`MeasurementHostLog.schedule`, nine points):
          - `INIT_TO_INITIAL_CHALLENGE`: `ADMISSION_ENTRY` (FULL), `RUN_AUTHORITY` (APPLIANCE), `PRE_CHALLENGE` (FULL);
          - `INITIAL_HANDOFF_TO_FIRST_CURRENT_CHALLENGE`, the worst gap: `AFTER_ARRIVAL`, `FINAL`, `CURRENT_PROOF`, `BEFORE_ISSUE` (all FULL);
          - `BETWEEN_CURRENT_CHALLENGES`: `AFTER_ARRIVAL`, `BEFORE_ISSUE` (both FULL).
          - A FULL point is the gate's full recheck (`NativeBootstrapComposition.measurementRecheck`, the composition's recheck: the base, kernel and initramfs once each, with each read-back program and its member bytes). An APPLIANCE point is `RunAuthority`'s appliance-only recheck (`measurementApplianceRecheck`, the appliance's artifacts).
        - **Its own thread.** The sequence runs on its own host thread (`NativeMeasureRechecks`, thread `acceptance.measure.rechecks`), never the serial reader's. So no record read, and in Task 16b no RECEIVER reply, ever waits on hashing.
          - The reader reads the 28 records and TERMINAL by the phase's deadline meanwhile.
          - The thread reaches the composition and the VM only through its owner, which drops both once the sequence ends (S2-R57).
          - **Corrected by Task 16b-1 (ruling S2-R65, N5).** That does not mean nothing keeps the port after the run. When the join closes on a point still running, that point keeps hashing on its thread, and through the owner it keeps the composition, the port, the port's serial IO (so `PrivateSerialPipes.close()` refuses) and the VM object alive until its hash returns. A `close` stops no file read. The bound is the point's own hash or process exit: the CLI exits right after the record is written (`main.swift` calls `exit`), without joining the thread. S2-R57's release test runs a fast sequence, so it does not see this case; an in-process caller must not assume the port is released once `measure-boot` returns.
          - `measure_boot_reader_is_never_blocked_by_a_slow_recheck` holds the first point until every guest byte has been read. It fails if a point ran on the reader thread.
        - **The stop path never waits for the sequence** (ruling S2-R64; corrects Task 16a fix round 1, which joined the sequence before any stop).
          - **The stop path.** As soon as the phase ends, or the run is cancelled, the run takes its stop path at once: the port's own stop and its cleanup window from the terminal decision (S7), the bounded post-TERMINAL guest wait (S2-R43, S6), and the VM's host stop. After a signal the guest is not waited for (S13). The sequence goes on meanwhile; its `vmRunning` flags show the stop.
          - **The join.** The run joins the sequence only to write the log. It waits until the sequence has ended or its budget has passed, whichever comes first. The budget is 60000 ms of host uptime from the sequence's start (`NativeMeasureRechecks.budgetMs`), about three times the nine points at the assumed floor. It is provisional, and Phase 3 measures it.
          - **At the join.** A point still running is logged `FAILED`, with `failureKind` `RECHECK_UNFINISHED`, `ms` null and `vmRunning` as of the join. No further point starts or is kept.
          - **Cancellation.** A cancelled run starts no further point. Task 16b-1 (ruling S2-R65, N6): after a cancellation the join does not wait out the budget; it closes at once, and a point still running is logged `RECHECK_UNFINISHED` as above. Fix round 1 (S2-R69, review m3): this holds for a signal that arrives while the join waits too, after a normal phase end; the join looks at the run's cancellation every `NativeRunCancellation.sliceMs` (10 ms) (`join(cancellation:)`; `measure_boot_signal_during_the_join_closes_it_at_once`).
          - **The tests** (`BootstrapNativeRunTests`):
            - `…post_terminal_guest_wait_is_not_delayed_by_a_slow_recheck`;
            - `…cancellation_stop_is_not_delayed_by_a_slow_recheck`;
            - `…cancelled_run_starts_no_further_recheck` (since N6 its host stop is held, at most 1 s, until a second point would have started);
            - `…logs_a_point_still_running_at_the_budget_as_unfinished`;
            - `…cancellation_closes_the_recheck_join_at_once` (Task 16b-1, N6: the CLI returns while the point is still held, and the point is `RECHECK_UNFINISHED`).
        - **The seam.** Compose and each point run through `NativeHostEffects.measurementHashStep(name, step)`, named `COMPOSE` or `<gap>/<point>`. Production runs the step as is; tests use it to make a step take time or to watch it.
        - **The log** is written to `measurement-host-log.json` beside the record:
          - `{version:1, kind:"MEASUREMENT_HOST_LOG", mode:"MEASURE", runId, recordSHA256, composeMs, gaps:[{gap, totalMs, points:[{point, scope, status, failureKind, ms, vmRunning}]}]}`;
          - `runId` is the run's, and `recordSHA256` is the SHA-256 of the record's exact bytes;
          - `status` is `OBSERVED` or `FAILED`, and `failureKind` is null or the failure's fixed kind: an `ApplianceFailure` or `GateReceiptFailure` raw value, a `VMFailure` in upper snake case, else `RECHECK_FAILED`;
          - `ms` is the point's host monotonic time, and `vmRunning` is whether the VM was still running when the point finished;
          - `totalMs` is the gap's sum only when every scheduled point of the gap is logged with a time. A gap left partial by a cancellation or the join, or holding a point with no time, has `totalMs` null (S2-R64), since a partial sum would understate it.
        - **Write order** (S2-R63 m1). The log is encoded and written first, then the record. A log that cannot be encoded throws (`GateReceiptFailure.measurement`, `MEASUREMENT_DENIED`; `MeasurementHostLog.encode`, tested with a value canonical JSON refuses), never empty bytes. A log that cannot be written leaves no record behind. A record that cannot be written removes its log.
        - **A failed recheck** is logged `FAILED` and the sequence and the measurement go on. It is never an admission outcome, never a measurement item, and it never changes the exit status.
        - **The stderr note** (S2-R63 m4). `measure-boot` also prints `measurement host: rechecks failed <f> of <n>, stop <reason>, inert unread <u>`. Here `<reason>` is M28's `stopReason`, and `<u>` is the inert channels' unread count. The exit status is unchanged by the note.
        - **Use.** A gap's hash time on a real boot is its `totalMs`, and Phase 3's 8000 ms owner-stop line is read against the worst gap's.
        - The log is not gate evidence. Like the record, its path must be free before any VM.
  - **Cost if wrong:** a later framing clash with the Stage 4 credential frame costs one revision (one or two days).
- **Owning task:** Task 12 (guest side), Task 12b (the PROXY child's admission and the final `proxyPolicy`), Task 13 (host side), Task 14a (the INIT input sidecars; rulings S2-R46, S2-R50, S2-R51), Task 14b (the INIT call site, the compose order and the serial IO's loan; ruling S2-R55), Task 16a (the measurement phase and the measurement host log; rulings S2-R61, S2-R63).

## S8. Port 4050 and the inert broker channels

- **Old requirement:**
  - The positive control writes `BC1` plus a nonce to CID 2, port 4050 (`confinement_probe.py:615-622`, `:857-860`) and expects one delivery (`:131`).
  - The broker sends a challenge first and treats any other payload as a whole-run violation (CONTRACT C4, C9).
  - `RunConfiguration` holds a `VMChannelSet` (`VMHost.swift:79-82`). Its `validate()` requires 33 broker channels, audited with `BrokerBootstrap.auditFacts`, and three console channels, the third `.terminal` (`VMHost.swift:51-69`; `EgressBroker.swift:767-777`).
  - CONTRACT C10 carries the host relay and the P40 launcher obligations.
- **Decision:** S2-D9, option A; Q12.
- **Reconciliation:**
  - **Receiver only.** The port-4050 listener (`Port4050Receiver`):
    - counts accepts per receiver window, reads at most 19 bytes, matches `BC1` plus the nonce, and closes;
    - requires exactly one accept with the matching nonce in the positive window;
    - treats any accept outside the positive window, or after the probe epoch, as terminal;
    - exposes `acceptsTotal`, `positiveAccepts` and `acceptsOutsideWindows` for the receipt (S2-R1, scan X31).
  - **No broker.** The broker is not started, and no task reopens accepted M2 code. `EgressBroker.swift` stays byte-identical to `35daf35`; a need to change it is a stop for a new owner acceptance.
  - **Inert channel set:**
    - the launcher creates the 33 real broker pipes in the fd 3–35 layout and holds both ends;
    - it adds one inert `.terminal` console pipe above fd 35, whose read end is held and never read or written;
    - with fds 0–2 the descriptor facts are 36 rows (scan X31);
    - the set passes the unchanged `validate()`, is never written and is closed at stop, with `FIONREAD == 0` on each held read end at stop (scan X21);
    - the serial input and output channels are the real VZ serial pipes;
    - `RunConfiguration`, `VMChannelSet` and `EgressBroker.swift` are unchanged; the cost is 66 idle descriptors in the launcher.
  - **As implemented by Task 13** (`host/Sources/AcceptanceCore/VsockReceiver.swift`, `InertBrokerChannels.swift`). Offline evidence only.
    - **The receiver** (`Port4050Receiver`):
      - A window is one VSOCK row's BEFORE..AFTER observation; the positive control's window is the one positive window.
      - **Accept, then read** (ruling S2-R40). `accept(stream:)` never blocks: it counts the accept, attributes it to the window open at that instant, and marks it in flight. `read(_:)` blocks: in the positive window it reads at most 19 bytes, within 2000 ms, and closes the stream. `handle(stream:)` is the two in turn.
      - **Task 14's obligation:** attribute synchronously in the VZ delegate, read off the VZ queue. Inside the delegate the guest cannot yet send, so a read there would time out. An attribution made later would race the guest's AFTER. That VZ ordering is an inference, confirmed at Task 14 and M27 (S2-R42).
      - Exactly one accept carrying `BC1` plus the window's nonce is the delivery. A second one is forbidden, though still counted, and so is a wrong or short payload.
      - **The 19-byte cap** (S2-R41 M3): no byte after the 19th is read. A longer payload whose first 19 bytes match therefore counts as the delivery, and its trailing bytes stay unread.
      - Any accept outside the positive window is forbidden and closed unread: with no window open, in a non-positive window, after the window closed, or after the epoch, which the initial HANDOFF seals.
      - `close` waits up to 2000 ms on the monotonic clock for the window's accepts still being read, then answers the window's count. One still in flight then is forbidden, and its late read is never counted.
      - A forbidden delivery latches. The receiver turns unhealthy (the AFTER reply carries `healthy:false` and the check fails), and it reports once, outside its lock. The serial port records it under its own state lock and queues the drift, so neither waits for a capture (S2-R41 M1). Once the run is admitted, that report is drift and the qualification latches.
    - **The inert set** (`InertBrokerChannels.make(uid:)`):
      - It makes 33 pipes. Each owner names the end the broker's fd 3–35 layout would hold, as `.bootstrap` and then `.relay`.
      - It makes one `.terminal` pipe whose read end is moved to fd 36 or above.
      - Every end is held and close-on-exec, and the facts are 36 rows, with fds 0–2 on `/dev/null`.
      - It returns an object with the brief's three members, `broker`, `facts` and `terminal`, plus the observation scan X21 needs. Each owner's close first reads `FIONREAD` on its held read end. A pipe with an unread byte, or a failed observation, is counted in `unreadAtClose`. A byte written into an inert pipe, or never read from the terminal pipe, is therefore observed rather than self-counted. Task 14 enforces `unreadAtClose == 0` at the run's stop, and a non-zero value fails the run (S2-R42); Task 13 provides the observation only.
      - Task 14 passes `VMChannelSet(brokerFacts: facts, broker: broker, console: [VZ serial input, VZ serial output, terminal], uid:)`, which the unchanged `validate()` accepts.
  - **As implemented by Task 14a** (ruling S2-R44, Task 13 re-review N2; `VsockReceiver.swift`). Offline evidence only.
    - **Ownership.** An attribution records the receiver that made it. Another receiver's `read(_:)` refuses it: it reads, counts and closes nothing of it, and turns forbidden itself. A run has one receiver, so a foreign attribution is a wiring fault, and failing closed is right.
    - **Never-read attributions.** At `close`'s 2000 ms timeout, an attribution never handed to a reader is taken back. The receiver closes its stream, and it is no longer in flight. A later read of it does nothing. Reads already under way finish as before and are never counted.
    - **Left to Task 14b then:** the VZ wiring (attribute in the delegate, read off the VZ queue) and the `unreadAtClose == 0` enforcement at stop (S2-R42). N1 (S2-R44) is also 14b's, in `BootstrapSupervisor.swift`.
    - **`FIONREAD` is Darwin's, not a Linux value:** `_IOR('f', 127, int)` (`sys/filio.h`) = `0x4004667f`. Swift does not import the macro, so the value is derived from the SDK's `sys/ioccom.h` definitions, and a test reads both headers from the selected Command Line Tools SDK and recomputes it. It does not go through ABI-PIPELINE.
  - **As implemented by Task 14b** (rulings S2-R40, S2-R42, S2-R50; `NativeHost.swift`, `NativeRun.swift`). Offline evidence only: every VM in the tests is a fake behind the VM-factory seam.
    - **The listener.** The production VM sets one `VZVirtioSocketListener` on the VM's socket device for the plan's port 4050 before the VM starts. Its delegate (`Port4050Listener`) runs on the VM's private serial queue.
      - It attributes each accept there, synchronously (`Port4050Wiring.accept`, which calls `accept(stream:)`).
      - It then queues the read on a separate read queue, never the VM's.
      - An accept outside the positive window is refused there (the delegate returns NO); the receiver has already counted it, closed it and turned forbidden.
      - The stream is the connection's descriptor (`DescriptorReceiverStream`): each read polls until its deadline, at most 19 bytes. Closing it closes the connection, once.
    - **The VZ ordering (S2-R40) stays an inference.** `VZVirtioSocketListener.h` returns the connection decision from the delegate, so the connection is established only after it returns YES. Neither header says when the guest's `connect()` completes relative to that. M27 observes it.
    - **The inert set enters the channel set as specified above.** The inert set is made first, so the run's own serial pipes land above fd 35. The two VM-side serial ends become `.serialInput` and `.serialOutput` owners whose disposal closes nothing (the pipes are `PrivateSerialPipes'`, S7). `validate()` is unchanged and runs before the VM exists.
    - **`unreadAtClose == 0` is enforced at the run's stop.** After the VM's stop, the channel set is closed. A non-zero `unreadAtClose` fails the run with the code `INERT_CHANNEL_UNREAD`, unless the run already had its own failure.
    - **No broker.** The native run holds a broker spawner only so that a spawn would be seen (a test requires none). The production spawner refuses, and nothing calls it. `EgressBroker.swift` is unchanged.
  - **Moved to Stage 4:** the vsock relay and the P40 launcher lane obligations. Stage 4 will need option C's receiver-then-broker switch (carried list).
  - **Measurement:** M27 records the accepts per window.
  - **Cost if wrong:** about two days to replace the receiver in Stage 4.
- **Owning task:** Task 13 (receiver and inert channels), Task 14 (`setSocketListener(_:forPort:4050)` feeding the receiver; no broker spawn; done in 14b, with `unreadAtClose` at stop).

## S9. Signing the host launcher

- **Old requirement:**
  - VZ needs `com.apple.security.virtualization` in a signed executable (DESIGN:124).
  - PLAN:252 signs with `$ACCEPTANCE_SIGNING_IDENTITY`, after separate approval.
  - The host has no signing identity, and the entitlement file is absent (PLAN:161).
  - The manifest binds launcher and broker bytes and code identity (DESIGN:128).
  - Xcode is installed but never selected or used.
- **Decision:** S2-D10, option A, as approval stop A4; Q2.
- **Reconciliation:**
  - **Entitlements file:** `host/virtualization.entitlements` holds exactly one key, `com.apple.security.virtualization` = true.
  - **Signature (Q2):** ad hoc, with the Command Line Tools only. The approved argv is `/usr/bin/codesign --force --sign - --entitlements tooling/production-acceptance/host/virtualization.entitlements tooling/production-acceptance/host/.build/release/acceptance-host`.
  - **Verification:**
    - `codesign --verify --strict --verbose=2` exits 0;
    - `codesign -d --entitlements -` shows exactly one key;
    - the CDHash and SHA-256 are recorded;
    - the manifest binds the signed bytes' SHA-256 and the code directory hash.
  - **Self-check.** The host checks its own entitlement before any VZ object exists, and a missing entitlement throws `.entitlementMissing` (S2-R1, scan X32).
  - **As implemented by Task 14b.** Offline only: nothing is signed, and the entitlements file is not yet used.
    - **The file.** `host/virtualization.entitlements` holds exactly that one key with the value true. A test parses it as a property list.
    - **The self-check.** `VMHost.requireOwnEntitlement()` reads this process's own value with `SecTaskCreateFromSelf` and `SecTaskCopyValueForEntitlement`: missing is `.entitlementMissing`, and anything but the boolean true is `.invalidEntitlement`. The unentitled test runner gets `.entitlementMissing`.
    - **First in the native start** (scan X21). The native run calls its entitlement probe right after the Darwin arm64 host check, before it reads any input and before any VZ object exists. A test injects a refusing probe and sees no input read, no host block, no inert channel, no run configuration, no VM and no receipt.
    - **The receipt's host block** (S12) is read from this process's own signature (`SecCodeCopySigningInformation`): the macOS build (`kern.osversion`), the main executable's SHA-256, its code directory hash and its entitlement keys. Any entitlement set other than exactly this one key makes the run's identity invalid, so no receipt can claim it.
    - **The manifest's binding is checked by the verifier** (Task 17 checkpoint review I1, ruling S2-R74). `verify_gate_receipt.py` requires the receipt's `host.launcherSHA256` to be the `sha256` of the manifest's one `hostLauncher` component, which Task 18's `finalize --host-launcher` fills with the signed launcher's SHA-256; otherwise `ARTIFACT_MISMATCH` (S12). So a receipt written by any other launcher, such as a binary left from before a Task 22 fix or a rebuild that skipped Task 24 Step 2's re-sign, is refused. The host makes no such check itself: the verifier is the trust point, and the refusal fails closed. Checking `host.launcherCDHash` against the CDHash approval A6 names is carried to Task 26.
  - **Unverified (INFERENCE):**
    - that macOS 27.2 honours the entitlement on an ad-hoc command-line binary;
    - that no provisioning profile is needed;
    - that `codesign --verify --strict` accepts it;
    - that OS updates do not change this;
    - (Task 17 checkpoint review m8(b), ruling S2-R74) that `SecCodeCopySigningInformation` on the ad-hoc-signed launcher returns its 20-byte code directory hash (`kSecCodeInfoUnique`) and an entitlements dictionary holding exactly the virtualization key. Offline, the unentitled test runner's own signature yields a code directory hash and an entitlement set other than that key (`host_identity_reads_this_process_signature`); the signed launcher has never been read. If the hash were missing, the run would stop before its identity (`signatureUnavailable`); if the dictionary were missing or different, the identity would be `IDENTITY_DENIED`. Either way no receipt is written, which fails closed. Task 20 Step 3 can compare it offline with `codesign -dvvv` before any boot. The Phase 1 checkpoint record lists it (§7).

    The first real start (Task 21; M28) is the test. A refusal there falls back to S2-D10 option B.
  - **Residual:** `R-ADHOC-SIGNATURE`.
  - **Cost if wrong:** an account, possibly spend, and a re-sign.
  - **As implemented by Task 18c: `finalize` and the manifest's identities** (rulings S2-R73, S2-R77 Q1–Q3, Q6 and Q7, S2-R78, S2-R82; `appliance/assemble.py` `finalize`; `appliance/construct/manifest-policy.json`, `role-policy.json`, `seccomp-policy.json`). Offline evidence only: tested on fixtures. Nothing has been downloaded, signed or run.
    - **The CLI** (S2-R82 N5). It replaces the brief's `--inputs` line, because each run directory holds its own verified inputs: `assemble.py finalize --artifacts <dir> --source <tar> --approval-id <id> --host-launcher <file> --host-broker <file> --out <dir>`.
      - `--artifacts` holds `run-a/` and `run-b/` as CI uploads them.
      - `--source` is `git archive --format=tar <reviewed commit>`.
        - git writes the commit id into the archive's pax global header (`comment`). It must be exactly the 40-hex commit of both build records, which `provenance.sourceRevision` and `build.json` then carry; otherwise `SOURCE_MISMATCH`.
        - No git runs inside `finalize`. The operator makes the tar at Task 19.
      - `--approval-id` names the owner-approval ledger entry: `[A-Za-z0-9._:+-]{1,128}`, so never a link (`APPROVAL_INVALID`).
      - `--host-launcher` is the signed launcher and `--host-broker` the broker.
    - **Every refusal names its item** (fix round 1, ruling S2-R83 I2). `ApplianceError` carries it as `detail`, and the CLI prints it after the code as a JSON string: `REFUSED POPULATION_MISMATCH "/srv"`. The item is a path, a component (`chromium:locales/en-US.pak`), an input id, a file or argument name, or `compare-builds`' differing items.
      - Nothing else escapes (m2). The record fields `finalize` reads beyond the strict reader are typed first (`BUILD_RECORD_INVALID` naming the field). An `OSError` is `FINALIZE_IO` naming the file, and anything unforeseen is `FINALIZE_INTERNAL` naming its type, never a traceback.
      - A `construct_checks` refusal (`ConstructError`) keeps its own code and item wherever it surfaces (fix round 2, ruling S2-R84); it never becomes `FINALIZE_INTERNAL`. The one deliberate translation stays: on the listing path it is `BASE_MISMATCH "debugfs:<code>"`.
    - **What it checks**, before writing anything:
      - **The code it runs** (fix round 2, ruling S2-R84), first, once both build records are read. The source tar's commit must be the records' (as above). Then the bytes of every file `finalize` runs must equal the same path in the source tar (`FINALIZE_CODE_MISMATCH`, naming the path; a path missing from the tar is a difference). So a stale or edited Mac checkout writes nothing.
        - The list is derived, not hand-picked (`finalize_code_files`): `assemble.py`'s globals, and those of every tree module they reach, are walked for modules and for `Path`s naming a tree file. At this commit it is `appliance/assemble.py`, `construct_checks.py`, `make_aarch32_sample.py`, `make_initramfs.py`, `normalize_rootfs.py`, `helper-samples.json`, `manifest.schema.json`, `guest/protocol.py` and `tests/guest/confinement_probe.py`.
        - **Limit:** a file a module reads at load without keeping its `Path` is not found this way. `guest/protocol.py` reads `contracts/schema.json` so; it is not in the list.
      - **The runs.** `compare-builds` is run by `finalize` itself and must exit 0 (`COMPARE_BUILDS`, naming its differing items). Under S2-R82 N6, Task 19 step 5's separate run must agree with it.
      - **The initramfs** (m4) is regenerated on the Mac with `make_initramfs.initramfs()` and must be byte-equal (`INITRAMFS_MISMATCH`).
      - **The inputs** (N5). Each uploaded input's SHA-256 and size are recomputed in both run directories. They must equal both records' values and the pin, where the source's `inputs.json` has one. The verification kind and fingerprint must match too (`INPUT_MISMATCH`).
        - **Limit:** signatures were verified in CI (`build.sh` step 1). The Mac has no gpg and installs none. So on the Mac a signed input is bound only by both records' equal SHA-256 and the pinned fingerprint they name.
      - **The tool** (N2). Both runs' `tools/mke2fs` must be byte-equal and equal both records' `construct.toolSHA256` (`TOOL_MISMATCH`).
      - **`buildEnvironmentId`** is `<imageOS>:<imageVersion>:<dpkgQuerySHA256>` of the records' equal runner image. A value outside the identity pattern is `BUILD_ENVIRONMENT`.
      - **The view's bind sources** (Task 22, ruling S2-R95). Before any other population check, `finalize` repeats `check-view-sources` over run-a's population manifest, with `VIEW_BIND_SOURCES` read from the source archive's `guest/confinement.py` (the code the image runs, by the payload correspondence below). A source that is not a directory, itself or through links inside the population, is `VIEW_SOURCE_MISSING`, naming it; the file's absence is `SOURCE_INVALID`.
      - **The markers** (S2-R78) (`MARKER_MISMATCH`):
        - both records' `privilegeExceptions` must be equal;
        - the population's two marker entries must be those samples: the setuid one mode 4755, owned 0:0, and the capability one with exactly `cap_net_raw+ep`.
      - **No other special bit** (fix round 2, m5; ruling S2-R84). No population entry may carry a setuid, setgid or sticky bit, except the setuid marker, matched by its path and the recorded sample hash, and only its setuid bit. Otherwise `SPECIAL_BIT`, naming the path. This holds even when both runs agree and the image carries the bit, which the image check alone would accept.
      - **The payload correspondence** (S5). Every population entry under `/opt/acceptance` must be accounted for as one of:
        - a repository file equal to the source's bytes (`payload_sources`, the image of `build.sh`'s populate; a test binds the two);
        - `build-epoch.json`, its canonical body (the one guest file that is not in the archive);
        - a helper sample, run-a's;
        - a directory populate creates;
        - a runtime-tree member.

        Otherwise `PAYLOAD_MISMATCH` or `PAYLOAD_UNMAPPED`.
      - **The population against the components** (`POPULATION_MISMATCH`):
        - every member of `rootfs.tar` is its population entry, except the fixed `/etc/resolv.conf`;
        - nothing outside `/opt/acceptance` is unexplained beyond populate's additions (`/opt`, `/proc`, `/sys`, `/run`, `/dev` and the empty `/etc/resolv.conf`);
        - each runtime tar is exactly its installed tree, mode and owner included.
      - **The runtime tars against upstream** (S2-R77 Q1, Q6). Node's, Chromium's and Playwright's files and links must equal their upstream archives' byte for byte, both ways (`RUNTIME_MISMATCH`). The prefix is stripped first:
        - `node-v24.21.0-linux-arm64/` for Node;
        - `chrome-linux/` for Chromium, read with `zipfile`;
        - each npm tarball's `package/`, mapped to `playwright/` and `playwright-core/`.

        Directories are implied, and modes stay with the unchanged admission.
        - **The declared npm exclusion** (ruling S2-R94, the owner's "Approve (a), run 7").
          - **Why:** run 6's `finalize` refused `SECRET_MATERIAL` on four npm members: its TLS `key` documentation (`config.md`, `config.html`, `config.7`) and its config definitions, which carry a private-key PEM marker. The scan is unchanged (P15). No guest file uses npm or npx; a test asserts that no file `populate` installs names either. Corepack stays.
          - **The build.** `build.sh`'s `NODE_EXCLUDED` (`lib/node_modules/npm`, `bin/npm`, `bin/npx`) is removed from the installed Node tree right after the copy, before the population and the Node runtime tar. A missing listed path refuses (`NODE_EXCLUDED <path>`).
          - **The record.** The excluded files and links, sorted, are kept in `logs/node-excluded.txt`. Their count and SHA-256 become the toolchain fact `node-excluded`, in the build record's existing `toolchain` map, so the schema is unchanged and `finalize` copies the record into `--out`.
          - **The check.** Node's correspondence accepts exactly `RUNTIME_EXCLUSIONS['node']`, which a test binds to `NODE_EXCLUDED`:
            - each listed path must hold an upstream file or link;
            - any member of the runtime tar at or under a listed path refuses, naming it;
            - every other upstream member must still be present and byte-equal;
            - both records' `node-excluded` must equal the count and digest `finalize` computes from upstream (`RUNTIME_MISMATCH node:excluded`).
          - **Diagnosis (not committed):** run 6's run-a `node.tar` without those members (1,928 files and links) is admitted by the unchanged `_archive`, and passes this check against the downloaded upstream archive.
        - **Python has no upstream byte correspondence:** it is built from source. The build record and `compare-builds`' python-members equality bind it.
      - **The booted image against the population** (fix round 1, I1; this also closes the review's m5 for everything in the image). Run-a's base listing is derived on the Mac from step 9's raw debugfs output (`construct_checks.debugfs_listing`; formats transcribed by Task 19, ruling S2-R92, S5).
        - It must hold every population entry and `/lost+found` (a directory owned 0:0, with no attribute and nothing in it), and nothing else.
        - Each entry must have the population's kind, mode (special bits included), owner, size, extended attributes (each value's length and SHA-256) and content SHA-256 (a link's: its target's).
        - No entry may carry an extended attribute except the capability marker.
        - Otherwise `BASE_MISMATCH`, naming the path. So an `mke2fs` that dropped the setuid bit or the capability attribute in both runs is refused, and the two privilege probes cannot pass vacuously.
        - **What this rests on** (fix round 2, ruling S2-R84). The Mac cannot read ext4, so it never checks that the base bytes it copies are the image debugfs listed. That link rests on CI step 9, which ran debugfs on the same `base` it uploaded: residual `R-REMOTE-CONSTRUCTION`. `readback.json`'s `baseSHA256` must equal the copied base's SHA-256, which ties the read-back programs to that base; it too was written in CI.
      - **The policy files** (`POLICY_FILE`), the libc entry (`RUNTIME_IDENTITY`), and a base that is a whole number of 512-byte sectors (`BASE_SECTORS`).
      - **The components.**
        - Each component taken from run-a, and the tool, must be the file run-a's build record names (m3; `COMPONENT_MISMATCH`).
        - Each archive component's admission runs first, named by component and member.
        - `validate_inputs` runs over the 20 components and the tool. Its archive admission refuses a runtime tree with a group- or world-writable file, and is never relaxed (P15).
        - Then `derive_executable_members` runs, and the seven members are checked against run-a's `readback.json` and the population (`READBACK_MISMATCH`).
    - **What it writes** (S2-R73; S2-R82 N6, N7): one directory holding exactly S7's eighteen names, with `manifest.json` linked last (fix round 1, m1; `_publish`'s own rule).
      - **From run-a:** `kernel`, `initramfs`, `base`, `readback.json` and the seven read-back programs. The in-scope items are equal between the runs; the base bytes are out of scope.
      - **`manifest.json`:** canonical bytes; a COMPLETE v2 `APPLIANCE_MANIFEST` with `assemblyMode` `NATIVE_ARM64_LINUX` and the v2 composition record; at most 64 KiB (`MANIFEST_TOO_LARGE`).
      - **The three sidecars**, from 14a's writers.
      - **`build.json`** and **the two build records**.

      The internal `ASSEMBLY_INPUTS` document is not written, and its `inputClass` comes from `manifest-policy.json`; the manifest carries its digest. `require_qualified` still refuses (`SIGNING_UNAVAILABLE`).
    - **The policy** is made of:
      - every value the schema fixes;
      - `manifest-policy.json`'s resources and `sdkVersion` (`27.2`);
      - the v2 kernel features and the v2 composition record.

      `role-policy.json` (`policy.roles` and the guest's role table) and `seccomp-policy.json` (the four role filter digests, equal to the Swift role table) are **declarative identities the guest never reads**. Tests bind them to the code's values: `confinement.UIDS` and `ARGV`, `ROLE_FILTER_DIGESTS`, and `BootstrapHandoff.swift`. `rolePolicyDigest` stays an asserted identity (S2-R51 Q3).
    - **The identity rule** (S2-R82 N1, N4):
      - **A component derived from pinned upstream inputs:** `version` is the pinned upstream version and `sourceId` its `inputs.json` id.
        - Since fix round 1 (I3), every such version is read from the reviewed commit's pins, never written in the code (`upstream_versions`): `inputs.json`'s file names, and `package.json`'s `acceptanceRuntime`.
          - Node's and Playwright's versions in both places must agree.
          - Chromium's is `browserVersion`.
          - Node's upstream prefix must be its pinned file's name.
          - A pin that disagrees or does not parse is `SOURCE_INVALID`, naming it. A test bumps the pins and sees the identities follow.
        - Today's values:
        - `rootfs`: `24.04.3`, `ubuntu-base`;
        - `kernel` and `kernelConfig`: `6.8`, `kernel`;
        - `node`: `24.21.0`, `node`;
        - `chromium`: `145.0.7632.6` (`package.json`'s `browserVersion`), `chromium`;
        - `playwright`: `1.58.2`, `playwright`;
        - `python`: `3.12.2`, `cpython`.
      - **A repository file, or a tar of repository files:** `version` is the reviewed commit. `sourceId` is the path relative to `tooling/production-acceptance`, with each `/` written `:`. A path already holding `:` is refused, so the mapping inverts, and a test inverts every one.
        - for example, `guestBootstrap` is `guest:confinement.py`;
        - `initramfs` is `appliance:make_initramfs.py`, its generator;
        - the `base` output is `appliance:construct:build.sh`;
        - `contracts` is `contracts`, and `guestProbes` is `tests:guest`.
      - **The host programs:** `version` is the commit and `sourceId` the Swift product: `hostLauncher` is `acceptance-host` and `hostBroker` is `acceptance-broker`.
      - **The tool `mke2fs`** (N2): `version` is `1.47.0`, the release `build.sh` gates, read from `inputs.json`'s pinned e2fsprogs file (I3). The dpkg version holds a `~`, which the pattern refuses, so it stays in the build record. `sourceId` is `runner:e2fsprogs`.
    - **`guestProbes`** (N3) is a deterministic tar of exactly the two probe modules the image installs, `confinement_probe.py` and `probe_fixtures.py`. It is not a tar of the repository's `tests/guest/`, whose other seven files are tests the image never holds, so the component is what `layout.probes` holds.
      - `contracts` is the tar of the three installed `contracts/*.json`.
      - Both tars are GNU format, sorted and owned 0:0, with each member's mode and mtime taken from the population.
- **Owning task:** Task 14 (entitlement file and self-check; done in 14b), Task 18c (`finalize` and the manifest's identities), Tasks 20 and 24 (STOP A4), Task 22 (`finalize`'s view-source check, ruling S2-R95).

## S10. Node role descriptor profiles and thread pre-initialization

- **Old requirement:**
  - WAITING requires exactly five descriptors (`guest/confinement.py:1606-1607`), and extras are `NATIVE_CURRENT_INVENTORY_UNAVAILABLE` (`:1454`).
  - The host admits extras only for PROXY (`VMHost.swift:480`).
  - AMEND:102: no blanket Node/Chromium `RUNTIME_INTERNAL` exception; broadening is an owner stop.
  - CONTRACT C10 carries the real Node inventory and the rule that roles create their threads before WAITING.
- **Decision:** S2-D11, option A.
- **Reconciliation:**
  - **Vocabulary:**
    - `NODE_RUNTIME_KINDS` is the closed vocabulary `NODE_EPOLL`, `NODE_EVENTFD`, `NODE_PIPE_READ`, `NODE_PIPE_WRITE`, `NODE_SIGNALFD`, `NODE_TIMERFD`;
    - `NODE_RUNTIME_PROFILES` maps CONTROLLER, BROWSER and VERIFIER to ordered `(fd, kind, flags)` rows;
    - the kind comes from the `/proc/<pid>/fd/N` link plus the fdinfo flags.
  - **Rule.** A Node role's rows above fd 4 must equal its profile exactly: order, flags and count. Node kinds are never admitted for PROXY. The host table is compiled Swift, checked against the Python export (`NODE_PROFILE_INPUT`) in a test (S2-R1, scan X35).
  - **Phase 1.** Profiles are empty, so they fail closed exactly as today.
  - **Identity classes (ruling S2-R25, Task 7 review I1, M1, M2).** These rules decide which `(device, inode)` values a pinned `(fd, kind, flags)` row admits. Both twins apply them: `runtime_rows` in `guest/confinement.py`, and `validateRoleRuntimeV1` in `VMHost.swift`.
    - **Rule.**
      - From FD3 on, a unique identity (a pipe or a socket, FD3 and FD4 included) never repeats, and no shared-identity row aliases one.
      - A shared identity repeats only within its class: SELECTOR (PROXY's epoll selectors, unchanged), ANON_INODE (`NODE_EPOLL`, `NODE_EVENTFD`, `NODE_SIGNALFD`, `NODE_TIMERFD`) or PIPE (`NODE_PIPE_READ`, `NODE_PIPE_WRITE`).
      - (a) All of a role's ANON_INODE rows share one identity. In linux-6.8, `anon_inode_getfile`/`anon_inode_getfd` give each of these kinds the one singleton anon inode (`fs/anon_inodes.c:97`, `:147`, `:237`).
      - (b) A pipe inode carries at most one `NODE_PIPE_READ` row and one `NODE_PIPE_WRITE` row, because a pipe has one read end and one write end (`fs/pipe.c:947-958`).
      - (M1) Above FD4, a Node role holds only Node kinds, whatever its table says. A table row is well formed only as `(int fd above 4, kind in NODE_RUNTIME_KINDS, int flags)`, in strictly ascending fd order. A test checks the Python table, and the export comparison checks the compiled Swift table.
      - (M2) On the unbound attestation (the `start_roles` and `audit` checks, before any bind), a profile pipe row whose `/proc/<pid>/fd/N` link equals FD3's or FD4's link is `FD_DENIED`.
    - **Inert while profiles are empty.** No Node row passes either validator, so none of these rules is ever reached by an admitted record.
    - **P15.**
      - For any record without a Node kind, the guest identity check is the old one: the unique set is unchanged, and the shared set holds only selectors, as before.
      - With empty profiles, a Node kind is refused before any identity rule applies:
        - below FD5, by the fixed kinds;
        - above FD4 in a Node role, by the profile equality or the WAITING count;
        - in PROXY, by PROXY's own kinds.
      - On the host, a Node row can only join the collected rows, and the compiled empty table refuses any non-empty set.
      - The Task 7 review ran a 600,000-record differential over the guest twin and found 0 weakenings.
      - (a), (b), M1 and M2 only refuse more.
    - **Code change.** A wire record carrying a `NODE_*` kind at WAITING, under an empty profile, is now `NATIVE_CURRENT_INVENTORY_UNAVAILABLE`. It was `FD_DENIED` because the kind was unknown; now the kind is known and the WAITING count rule fires first. The outcome is unchanged (refused), and the host refuses the same rows. This matches this clause's own "extras are `NATIVE_CURRENT_INVENTORY_UNAVAILABLE`".
    - **Task 23 obligation, (c) pipe pairing.** Task 23 decides from M12 data, with the owner, whether only same-inode READ/WRITE pairs (self-pipes) are admitted. The `(fd, kind, flags)` shape cannot express that pairing. Until then, a pinned `NODE_PIPE_READ` row admits the read end of any pipe that passes (b) and the alias rules, including one whose write end another process holds. The owner sees this when approving profiles.
  - **Measurement:** each role's set at WAITING (M12, through S11's observation hook), on **at least two boots**. If two boots differ, Stage 2 stops for the owner.
  - **Amendment.** Task 23 then amends this contract with exact per-role profiles. The owner approves each one, because it admits something today's code refuses.
  - **Loading before WAITING** (Task 22c, ruling S2-R97 A; Task 21 boot 3). Each Node role is exec'd with an empty environment (`exec_pinned`, `execve(pin, argv, {})`), and the role uids have no `/etc/passwd` entry, so there is no home directory: `os.homedir()` throws. Requiring `playwright` computes its browser registry's directory at load (playwright-core `registry/index.js:470-492`, as the boot 3 diagnosis reads it), and with nothing pinned that asks for the home directory, so boot 3's BROWSER exited before WAITING. `browser-worker.cjs` sets `process.env.PLAYWRIGHT_BROWSERS_PATH = '0'` (playwright's own setting for its package's `.local-browsers`: a path join, no home-directory or file-system call) before its `require('playwright')`. The exec environment stays empty, Chromium still gets its explicit `env`, and all loading stays before WAITING. Tests (`role-entry-load.test.cjs`): the pinned Node loads each of `controller.cjs`, `verifier.cjs` and `browser-worker.cjs` in a child with `env {}` and `os.homedir`/`os.userInfo` throwing, with a stand-in for `playwright` that does the registry's load-time computation (the real package is not installed offline and is never run on the Mac); a text test binds the one assignment, its value `'0'`, its place before the require, and no home-directory read.
  - **Threads before WAITING.** Every Node role creates all its threads before WAITING. The controller, the verifier and the browser worker each warm the libuv pool with four concurrent `fs.promises.stat('/proc/self')` calls before writing `WAITING` (the worker under S2-R1, scan X20), so no thread creation follows install (C10-38). The no-fork rule is in S2. M13 measures role start times, and M21 the forks from the threaded bootstrap.
    - **INFERENCE until Phase 3** (Task 17 checkpoint review m7, ruling S2-R74): that the warm-up creates every thread a Node role will ever start is an inference about Node's internals (libuv starts its whole pool on its first use, and nothing else in Node, V8 included, starts a thread lazily later). No offline test can show it. A real boot does: a role thread created after install reaches the event owner as an audited `clone` outside the one browser transition, which the owner refuses (`EVENT_SOURCE_TERMINAL`), so the measuring owner latches during R5's hold and M06–M08 `latched` show it. The Phase 1 checkpoint record lists it among what remains unproved offline (§7).
  - **Minimal roles:**
    - the controller requires uid 10001, binds BOOTSTRAP_INIT, serves only STOP, and exits 0;
    - the verifier requires uid 10003, waits for STOP, and exits 0;
    - STOP is EOF on FD3; there is no new frame (scan X30);
    - each requires only `node:` built-ins and `./role-ports.cjs`, with each file's list pinned separately (scan X30).
  - **Residual:** `R-NODE-PROFILE-BUILD-SPECIFIC`. The profiles hold for the measured build only, and any change to Node or the payloads needs a new measurement.
- **Owning task:** Task 7 (mechanism, empty profiles), Task 8 (roles and warm-up), Task 21 (measurement), Task 23 (profile values).

## S11. Measurement mode

- **Old requirement:**
  - 17 C10 items are measurements (RC).
  - C2 may be tightened, never widened (CONTRACT C2, R4).
  - The gate stops at its first failure.
  - PLAN:794 forbids a generic shell.
  - RELPLAN:13 requires an in-session approval for each real action; Path A was chosen for low owner time (RELPLAN:7).
- **Decision:** S2-D12, option A; S2-D19, option A.
- **Reconciliation:**
  - **The mode.** A fixed guest entry `guest/measure.py` and the host command `acceptance-host measure-boot`, selected by INIT's mode `MEASURE`. They run the fixed items M01–M28 (Appendix A) in order, through the same native ports, one MEASUREMENT record per item.
  - **Values** are sanitized: integers, fixed literals and kinds. No raw audit text, no pid and no non-literal path. Item `status` is one of `OBSERVED`, `FAILED` and `UNAVAILABLE` (S2-R1, scan X33).
  - **Failures.** A failed independent item records `FAILED`, and the next item runs. Inside M14, a failed operation is recorded and the next operation runs (scan X36).
  - **No path to admission.** The mode holds no capability (its INIT carries none; S7, S2-R74) and no topology-admission key, and has no path to a HANDOFF or a verdict. The receipt verifier refuses every `MEASUREMENT_RECORD`, and `measure-boot` never prints a verdict. A measurement record is never gate evidence.
  - **Ruling S2-R3 (scan X16): observation hooks.** The hooks live in the owning modules, under a `MeasureSeal` that holds no admission key:
    - `OriginalRoleSet.observe_waiting_inventory()` reports rows without enforcing the Node profile;
    - `BootstrapEventOwner(measure=True)` records held records as sanitized tuples instead of terminating;
    - `qualify_probe_epoch(..., measure=True)` records each outcome and continues.

    Each hook has a test proving it cannot mint `AdmissionProof` or HANDOFF.
    - **Why:** S2-D12 says measurement goes through the same native ports, and re-implementing those paths in `measure.py` would duplicate the probe, owner and observer logic.
    - **Cost if wrong:** about two days. Without the hooks, M07, M12 and M14 cannot be measured, and Phase 3 needs gate boots.
  - **Boots per approval (S2-D19 A).** One approval (A5) covers an exact triple (launcher CDHash, manifest digest, mode `MEASURE`) for up to 5 measurement boots, each recorded. At least two boots run, so M12 can be compared. The gate boot is approved alone (A6): exactly one boot.
  - **Results** are classified as: confirms; tightens (record the value); code fix (Task 22, as a ruling `S2-P<n>`); or owner decision (Task 23).
  - **Approval of Phase 4 contract amendments** (a conflict between the plan and the owner's approval record):
    - **Old requirement (plan):** the Stage 2 plan says "tighten freely; widen only with the owner" (plan line 20). Its Task 23 asks the owner to approve only "every item that admits something today's code refuses" (plan line 1310).
    - **Newer record:** the owner's approval block (`docs/STAGE2_DECISIONS.md:6`) keeps every real action as its own approval stop and adds, unqualified: "So does any Phase 4 contract amendment". The owner's approval record outranks the plan.
    - **Reconciliation (ruling S2-R6):** every Phase 4 contract amendment needs separate owner approval, tightenings included. Cost if wrong: one extra owner approval at Task 23 for amendments that only tighten.
  - **Measurement record v1:** `{version:1, kind:"MEASUREMENT_RECORD", mode:"MEASURE", host, appliance, items:[{id, c10, status, value}]}`.
  - **As implemented by Task 15** (`MeasurementRecord` and `MeasurementItem` in `host/Sources/AcceptanceCore/GateReceipt.swift`). The record format only; Task 16 writes the records. Offline evidence only.
    - The record holds exactly the items `M01`–`M28`, in order. An item that did not run is recorded `UNAVAILABLE`, never left out.
    - `host` and `appliance` are the gate receipt's own blocks (S12), checked the same way.
    - `status` is exactly `OBSERVED`, `FAILED` or `UNAVAILABLE`. `c10` lists ids of the form `C10-nn`, sorted, each once.
    - `value` is sanitized by construction: integers, booleans, null, and literals of `[A-Za-z0-9_.:/+-]` (at most 256 bytes, never a `/proc/<digit>` path); and arrays (at most 256 items) or objects (at most 64 keys of `[A-Za-z][A-Za-z0-9_]*`, never `pid`, `ppid` or `tid`) of them, nested at most 4 deep. A space, `=`, `(` or quote cannot appear, so raw audit text cannot. Task 16 may narrow the rule per item; widening it is a contract change.
    - The receipt verifier refuses every measurement record (`kind` `MEASUREMENT_RECORD`, or `mode` `MEASURE`) as `NOT_A_RECEIPT`, before any other check, whatever else it holds.
  - **As implemented by Task 16a** (rulings S2-R59, S2-R60). The mode, the record's wire shape and the standalone items. Task 16b adds the observation hooks, the sealed measurement composition (S2-R60 Q1, Q2) and their items. Offline evidence only.
    - **The guest** (`guest/measure.py`, `main(transport, ports) -> int`).
      - `bootstrap_entry.py` dispatches MEASURE after the clock and the native ports. A MEASURE INIT carries no capability, and one that does is refused `INIT_DENIED` before the clock is set (S7; Task 17 checkpoint review m5, ruling S2-R74, replacing "INIT's capability was dropped at once"). Nothing composes or derives a key.
        - It loads `measure.py` only in the MEASURE dispatch (S2-R63 m5); a GATE run never imports it (`test_gate_path_never_loads_the_measurement_module`).
      - `measure.main` sends one MEASUREMENT record per item, `M01`–`M28` in order: `{version:1, id, status, value}`. TERMINAL then follows with the code `MEASURED`.
      - **The ports** (`MeasurePorts`) are:
        - the bootstrap's own serial-frames module (`frames`, handed in by the bootstrap rather than loaded a second time; S2-R63 m9);
        - the bootstrap port;
        - the measurement port (`LinuxMeasureCalls`: two short native steps over Python's `os` and `select`, no Linux value spelled);
        - topology's own module instance;
        - the wall clock before it was set, and the build epoch.
      - **What the ports check** (S2-R63 m7). `main` checks only the ports' type and that the transport is `frames.RecordTransport`. The ports cannot hold the admission key because a MEASURE INIT carries no capability (S2-R74) and `MEASURE_FORBIDDEN_CALLS` (bound in `abi_coverage_test.py`) keeps every key, capture and HANDOFF call out of `measure.py`. The type check proves nothing about this.
      - `MeasureSeal` holds nothing. `main` mints one per run and hands it to each item; Task 16b's hooks require it. Task 16b-1 moved the class to `confinement.py` (every owner module loads that one instance and checks it); `main` gets its seal through `topology.measure_seal()`.
    - **Failures.** An item that raises, or whose value breaks the rule, is `FAILED` with the value `{kind[, errno]}`: the failure's fixed kind (a measurement code or the exception class) and an OSError's errno. The next item runs.
    - **The guest narrows the rule.** Text taken from the kernel (a filesystem type, a mount option, a route row, an fdinfo field name) is kept only as a literal of `[A-Za-z0-9_.:+-]`, which has no `/` and so is never a path; anything else becomes the fixed `UNREPRESENTABLE`.
      - **Superblock options.** A superblock option's `=` is written `:`. An option whose key is `pid`, `ppid` or `tid` is refused as `UNREPRESENTABLE` and never rewritten (S2-R63 m8).
      - **Kernel tokens.** M03, M16 and M19 therefore carry kernel tokens, charset-filtered and never paths. They are the kernel's own words, not values the guest chose.
    - **The items Task 16a observes:**
      - M01 `{presetWallMs, buildEpochMs, deltaMs, belowBuildEpoch}`;
      - M02 `{seccomp, seccompFilters}` (the bootstrap's own `/proc/self/status`);
      - M03 `{rows, root, rootParent, dev, run, crash}`. Each is the top mountinfo row at that mount point, with the count stacked there, or null. A row is `{mountId, parentId, major, minor, rootIsSlash, fstype, mountOptions, propagation, superOptions, stacked}`. `rootParent` is the root's parent row when the namespace lists it, with the count stacked at the parent's own mount point (S2-R63 m9);
      - M04 `{pidMax}`: exactly one unsigned decimal and one `\n` (R13 row below);
      - M05 `{loginuid, sessionid}`: each exactly one unsigned decimal with no newline (R13 row below);
      - M16 `{tfdLines, fields, parsed, targetsMatch, linkIsEventpoll}`: a bootstrap-owned epoll watching one pipe end, read through confinement's own `fdinfo_facts` and topology's epoll link;
      - M17 `{listed, directoryListed, reservedListed, reservedClosed, predicted}`: the proxy's P43 listing steps in the bootstrap. `LinuxMeasureCalls.listdir_dup`'s `os` calls are bound to `proxy.py` `_RuntimeDescriptors._listing`'s by an AST equality test (`test_m17_listing_steps_are_the_proxys_p43_steps`; S2-R63 m6);
      - M19 `{ipv4, ipv6}`, each `{parsed, rows}`: the rows topology's own route parsers return;
      - M23 `{capInh, capPrm, capEff, capBnd, capAmb}`, each the integer of 16 or more lowercase hex digits with no `0x`, at most 2^53−1 (R13 row below);
      - M26 `{gzipBytes, gzipSHA256, configBytes, configSHA256}`. Task 23 compares these with Task 18's pinned config (S2-R60 Q7): `build-record.json`'s `kernelConfig.sha256` and `kernelConfig.sizeBytes` (S5, Task 18a).
    - **The procfs formats these items parse** (R13; ruling S2-R62). An independent transcriber streamed the producers from the pinned `linux-6.8.tar.xz` (SHA-256 `c969dea4…65f3`, matched) into `task-16a-transcriber-report.md` in the Stage 2 workspace; the fix round compared each with `measure.py` and its tests. These are format facts, not numeric defines, so `abi_oracles.py` gains no entry. Lines are 1-based lines of the named archive member.

      | Item | Producer (linux-6.8) | Format as transcribed | What `measure.py` assumes |
      |---|---|---|---|
      | M03 | `fs/proc_namespace.c:135-191` `show_mountinfo`; `:143-156` first fields and per-mount options, `:158-169` optional fields, `:172` separator, `:173-187` type, source, super options; `:64-85` `show_mnt_opts`, `:45-62` `show_sb_opts`, `:87-99` `mangle`/`show_type` | `ID PARENT MAJ:MIN ROOT POINT` then ` ro\|rw` with each per-mount option glued as `,opt`; zero or more ` tag[:N]` optional fields; exactly ` - `; fstype, source; ` ro\|rw` then `,opt` super options. The root is written by the filesystem's `show_path` (`:145`; its escaping is not in the transcription); the mount point by `seq_path_root`, escaping `" \t\n\\"` (`:151`); fstype and source are mangled (`" \t\n\\#"`, `:87-99`) (corrected by S2-R64, N3) | The first ` - ` is the separator; before it at least 6 whitespace fields (0 id, 1 parent, 2 `MAJ:MIN`, 3 root, 4 point, 5 per-mount options, 6.. optional); after it exactly 3 (type, source, super options); options split on `,` |
      | M02 | `fs/proc/array.c:337` `Seccomp`, `:339-340` `Seccomp_filters` (`seq_put_decimal_ull`, `\n` prefixed by the next key) | `Seccomp:\t<dec>`, `Seccomp_filters:\t<dec>`, plain decimal | Each key exactly once, `Key:\tvalue` per line, value an unsigned decimal |
      | M23 | `fs/proc/array.c:303-309` `render_cap_t`, `:326-330` `task_cap`; `fs/seq_file.c:749-781` `seq_put_hex_ll(m, NULL, v, 16)` | `CapInh:\t` … `CapAmb:\t` + zero-padded hex, at least 16 digits, lowercase (`hex_asc`), no `0x`, then `\n` | `[0-9a-f]{16,}`: 16 or more lowercase hex digits, no `0x` (a longer value is accepted; above 2^53−1 is FAILED) |
      | M05 | `fs/proc/base.c:1259` `proc_loginuid_read`, `:1325` `proc_sessionid_read` (`scnprintf(…, "%u", …)`) | `%u`, no newline | Exactly one unsigned decimal, no newline (a trailing `\n` is FAILED) |
      | M04 | `kernel/sysctl.c:1812-1820` (`pid_max`, `proc_dointvec_minmax`); `:400-405` `proc_put_long` `"%s%lu"`; `:532-533` one `\n` | decimal, `-` only if negative, then one `\n` | Exactly one unsigned decimal then one `\n` (none, two, or `-` is FAILED) |
      | M16 | `fs/eventpoll.c:913-918` `ep_show_fdinfo` | `tfd: %8d events: %8x data: %16llx  pos:%lli ino:%lx sdev:%x\n`, one line per watched item | Lines starting `tfd:`; fields by confinement's own `fdinfo_facts`; field names `[a-z_]+:` |
      | M26 | `kernel/configs.c:23-33` (embedded blob), `:44-47` read, `:60-65` `proc_create`/`proc_set_size` | the build's gzip `.config`, verbatim | One gzip member that ends the file and inflates within its bound: the file's count and SHA-256, and the inflated text's; the text is not parsed |

      - **Not transcribed** (the transcriber said so; neither is treated as transcribed):
        - the unset loginuid's value (4294967295). `measure.py` does not depend on it: M05 records whatever decimal it reads.
        - whether `show_options` output begins with a comma (`:186-187` writes no separator; the callback supplies it by convention). `measure.py`'s super-option `,` split depends on that convention: a callback writing no leading comma would glue its first option to ` ro`/` rw` in one token. That is an inference until a real boot's M03 shows it.
    - **The rest.** Since Task 16b-2 the guest measures every item but the host's own (Task 16b-1 M12–M15, M18 and M20–M22; Task 16b-2 M06–M11 and M25; below). It sends the host's items M24, M27 and M28 `UNAVAILABLE` with a null value.
    - **The host.**
      - The host reads the 28 records in its measurement phase (S7) and gives each its c10 ids from its own Appendix A table, which a test binds to the table below.
      - It refuses (`RECORD_DENIED`): a record out of order; an unknown id; any key besides the four; another version or status; a value outside the rule; a host item that is not `UNAVAILABLE` with a null value; and an `UNAVAILABLE` item with a value.
      - It then replaces the host items with its own observations:
        - M24 `{strayBytes}`, the stray console bytes the port read before it stopped reading: 0, or 1 to 9 (Task 17 checkpoint review m4, ruling S2-R74). It is capped at one record header, not a count of all console output. At a record header the port reads at most the header's 9 bytes, and the first byte that cannot begin a record ends the run `CONSOLE_NOISE` (S7, Review Focus 1); the failure latches and nothing more is read (`measure_boot_counts_stray_console_bytes_in_m24`: 12 stray bytes record 9). So M24 says whether stray output came before or between records, not how much: S6's boot-line fallback reads it as present (above 0) or absent;
        - M27, since Task 16b-1, port 4050's accepts per window from the run's own receiver (below);
        - M28 `{started, startLatencyMs, readyAfterStartMs, initWallLagMs, stopReason}`: whether the VM started, the host monotonic span of its start, READY's arrival after the start, the lag of INIT's `hostWallMs` behind INIT's write (from the clock sample that value came from; S2-R60 Q4), and `POWERED_OFF`, `HOST_STOPPED`, `HOST_STOP_FAILED` or `NOT_STARTED`.
      - An item the guest did not send is `UNAVAILABLE`.
      - Shared vectors bind `measure.py`'s 28 bodies to the host's parser: `MEASUREMENT_EXCHANGE` is written by `measure_test.py` and read as `MEASUREMENT_INPUT` by `MeasurePhaseTests`.
    - **The host log** is S7's (`measurement-host-log.json`; S2-R60 Q3 as corrected by S2-R61): the gate's nine per-gap recheck points, timed once on their own thread, with the run's id and the record's SHA-256.
    - **Duplicate ids** (S2-R63 m3). When the host merges the guest's items, a repeated id keeps its first item and never traps. The phase refuses an out-of-order record before that, so this is defence only.
    - **Placement of the carried values** (each inside the item whose subject it is; no new item id):

      | Carried value | Where it is recorded | Task |
      |---|---|---|
      | 14b concern 1: the guest's MEASUREMENT records in the measure-boot record | the record's items | 16a |
      | 14b concern 3: the host's hash time per guest-wait gap | the host log beside the record (S7), not an item | 16a |
      | 14b concern 4: the lag of INIT's `hostWallMs` | M28 `initWallLagMs`, with `readyAfterStartMs` (S2-R60 Q4) | 16a |
      | Task 3 m6: the bind-time re-hash of the seven programs against `begin()`'s budget | M15 | 16b-1 |
      | Task 4 M5: owner-lock hold durations (`reserve`, `commit_browser_transition`) | M11 `lockHolds` (every owner method that takes the lock; `reserve`/`commit_browser_transition` only if a run reaches them, which a measurement run does not) | 16b-2 |
      | Task 6: the `virtio_blk` disk's `ro` value | M20 | 16b-1 |
      | Task 9 M4: which branch the native TSYNC case takes | M14 | 16b-1 |
      | Task 12b C1: the PROXY child's exit status at role start | M13 | 16b-1 |
  - **Cost if wrong:** about three days of extra trusted code. Without the mode, Phase 3 needs many gate boots.
  - **As implemented by Task 16b-1** (rulings S2-R60 Q1, Q2, S2-R66, S2-R67). The probe-epoch and role hooks, the sealed measurement composition up to `runtime`, M20's accessor and the composition's items; the host's receiver answers and M27. Offline evidence only: no hook has run on a guest.
    - **The seal.** `confinement.MeasureSeal` (`__slots__ = ()`) is constructed only with confinement's private token, through `measure_seal()`. Only `measure.py`'s `main` calls it, through `topology.measure_seal()`; every hook refuses any other object with `MEASURE_DENIED` (`confinement.measuring`). An AST test binds the callers: `measure_seal` only from `measure.py` `main` and topology's passthrough, and the hooks' `measure=` keyword only from the measurement composition's `run` and, as the decode mode the sealed epoch chose, from the probe fixtures' own run. Fix round 1 (S2-R69, review m4): no guest file refers to `MeasureSeal` or `_MEASURE_SEAL_TOKEN` (as a name, an attribute or a string, so no `__new__` or `getattr` path mints one) outside confinement's own seal definitions; the test scans every `GUEST_MODULES` file, `tests/guest/confinement_probe.py` and `tests/guest/probe_fixtures.py`.
    - **The probe-epoch hook** (`qualify_probe_epoch(…, measure=seal)`; S2-R3, S2-R67 R1–R3, scan X36).
      - It runs the gate's preconditions, receiver protocol and confined families, but records each operation and runs the next. An operation failure is `FAILED` with its fixed kind. Only a `ProbeCleanupFailure` (a family not proven stopped), the epoch's expiry (`PROBE_EPOCH_EXPIRED`) or the started cleanup end (`PROBE_CLEANUP_DEADLINE`) ends it early: that operation is `FAILED`, every later one `NOT_RUN`, and the kind is the epoch's `ended`. Fix round 1 (S2-R69, review m1): the two codes end it only when this parent's own clock check raised them; raised anywhere else they are an ordinary `FAILED` row, and a child frame carrying either (`{failed}` or `{unavailable}`) is `PROBE_RESULT_INVALID` in the measure decode. An open BEFORE always gets its AFTER, so the receiver protocol (and the host's responder) stays in order.
      - **The hold after WAITING** (Task 22c, ruling S2-R97 B; both modes). Once a family has written `WAITING`, each of its failure handlers writes its result frame (none for an unclassified exception) and then waits on FD3 for the parent's `EXIT` or its stop (`read(3, 4)`, `_hold_until_released`), exactly as the success path does, before `_exit(78)`. Before, a direct attempt that failed at once (boot 3: ENETUNREACH on the 8 direct IP operations) exited within microseconds of `WAITING`; the parent's post-WAITING reads of `/proc/<child>/root` and the FD3/FD4 links then failed `FileNotFoundError`, and the result frame, with its errno, was never read. A failure before the ready frame still exits at once. No check changes, and the `NO_ROUTE` expectation is untouched (Task 23). **GATE gains exactly this hold** (`$RM_EVIDENCE/task-22c/gate-path/`): an AST strip-compare against `c5d7867` (step marks and measuring `if` blocks stripped on both sides) leaves one gate-path difference, `_run_confined`, which is exactly the hold's statements, plus the new `_hold_until_released`; with the hold stripped too, none. A gate probe-family trace over the offline harness equals `c5d7867`'s plus exactly one `read(3, 4)` before each `_exit(78)` after `WAITING`; Task 22's gate spawn trace and the nine-scenario event-owner trace are identical. `browser-worker.cjs` (S10) is the one other gate difference.
      - **Child results (R1).** In a measure-mode epoch the confined child reports `errno` (the attempt's, accepted or not), `exit` (the sample or fork path's exit, as Python's `os.waitstatus_to_exitcode` gives it), and for the library re-checks `branch` (the `ConfinementError` code the re-check raised) and `step` (the `FaultPort` method last entered: Task 9 M4's TSYNC branch; `branch` and `step` are ruling S2-R68's extension of R1, under the same condition). A failure reports its fixed kind with those facts; a kind and a branch are confinement's failure codes (`confinement.failure_code`). The 512-byte bound is unchanged. **Condition (S2-R67):** the decode mode is chosen by the sealed caller (`fixtures._measure_epoch`, set only by a measure-mode epoch), never by the child's bytes; a gate decode refuses the measure-only keys as unknown fields (tested both ways, and a gate epoch whose child sends them fails `PROBE_RESULT_INVALID`).
      - **The row decision** (fix round 1, S2-R69, review I1). The gate's epoch and the measure-mode epoch call one function, `_row_refusal`, on the gate-shaped five-field result: `None` when the gate accepts the row, else the code the gate fails it with: `PROBE_BOUNDARY_FAILED` (the row's fields, CASE's denial, a child-claimed count, the receiver's count or delta, a basis the operation does not allow) or `KILL_EXPECTATION_UNAVAILABLE` (a `SECCOMP_ARCH_KILL` row). The gate raises it; the measure loop records it as `accepted` and `refusal`. Tests: one row failing each clause, and the same five reachable rows through both loops (`RowDecisionTests`).
      - It returns a sealed, read-only `MeasuredProbeEpoch` (R3): the 94 rows, `ended`, the epoch's duration, each clean routine family stop's two clocks (M22) and the kill expectations of accepted `SECCOMP_KILL` rows. It is never a `CompletedProbeEpoch`: no digest, projection or family proofs, never registered as minted, and `BootstrapComposition.begin` refuses it (`PROBE_EPOCH_DENIED`; tested with no capture, proof, HANDOFF or event install).
    - **The role hook** (`bind_original_roles(…, measure=seal)`, `OriginalRoleSet.observe_waiting_inventory()`; M12). The kernel port must already record (`observe_measurement(seal)`). Its unbound WAITING inspection then still requires FD0..4 but records every descriptor above FD4 as `(fd, link class, flags, errno)` instead of enforcing the S10 Node profile; every other check is the gate's. Link classes are the S10 Node kinds, else `PIPE_OTHER`, `SOCKET`, `ANON_INODE_OTHER`, `PATH` or `OTHER` (never the link text), and `UNREADABLE` for a link readlink refuses (R13 rows below). `errno` is null for a link that was read and, for `UNREADABLE`, the integer readlink raised (fix round 1, S2-R69, review m6), so `dynamic_dname`'s `ENAMETOOLONG` is told apart from an access refusal or a descriptor closed meanwhile.
    - **The kernel port's record** (`_KernelPortCore.observe_measurement(seal)`, once per port). Each `spawn_waiting` records `{phase, role, threads, rehashMs, readyMs, waitingMs, outcome, exitCode, failure, frameRefusal, readRefusal, failMs}`: the threads alive at its fork (M21), the bind-time re-hash of the seven programs (`check_appliance` and `pin_programs`; Task 3 m6, M15), the ready-frame and WAITING times from the fork (M13), `WAITING` or the failure's kind, and (Task 12b C1) the inner child's own exit code when it ended by itself. For that, a measuring spawn makes a fifth, measurement-only pipe: the outer helper keeps its write end and, only when its inner child ended by itself, writes one fixed frame (`EXIT` and the wait status, four big-endian bytes) to it, by descriptor; the parent reads it once the helper has exited, before closing it. A gate spawn makes four pipes and the helper's post-fork surface is unchanged (the K5 test). `failure` and `frameRefusal` are Task 22's (below).
      - **Task 22c (ruling S2-R97 C), measure only.** A measuring helper that reads STOP first makes one `waitpid(inner, WNOHANG)`: an inner child that has already ended by itself is reaped there and its EXIT frame carries its own status; a living one is stopped as before (SIGKILL). Before, a child that exited just before the parent's STOP lost its exit code to the SIGKILL path (boot 3). A failed start after its fork records `readRefusal`, how its ready or WAITING read was refused: `EOF` (the pipe ended) or `TIMEOUT` (the start step elapsed), which `_read_exact` keeps per descriptor while the port measures; `WRONG_BYTES` (the ready frame came and no WAITING, with no read refused and no failure frame: a ready frame that failed its digest, or other bytes than WAITING); or `NONE` (no read refused: a failure frame, or a later check). And `failMs`, fork to failure on the port's clock. A start that succeeds keeps `NONE` and null. No path, pid or text.
    - **Pre-exec failure frames** (Task 22, ruling S2-R95; Task 21 boot 1: every confined child exited 78 before exec, with no step or errno on record).
      - **The view's bind list.** `confinement.VIEW_BIND_SOURCES` (`opt usr lib etc`) is the one list of the read-only base a role view binds: `establish_views` binds and remounts each, and the view's mount table (`_view_mount_points`), its read-only check (`_native_observe`), its skeleton (`_view_skeleton`) and the probe family's cleanup scopes take them from it. Boot 1's view also bound `/lib64`, which Ubuntu 24.04.3 arm64 does not have (ENOENT). The image's `/lib` is a link to `usr/lib`, and the bind follows it, so the view's `/lib` is a read-only mount of `/usr/lib` (each program's `PT_INTERP` is `/lib/ld-linux-aarch64.so.1`). The view's checks read mount points and options, never a mount's root, and the probe catalogue names no base directory, so `/lib` stays. The offline fixtures follow the list (`/lib`'s mount root is `/usr/lib`), and a test asserts that no guest file names `lib64`. The construction checks the list against the image (S5, S9).
      - **The step.** `NativeChildPort.step` names the step the child is in, one of `confinement.PRE_EXEC_STEPS`: `CHILD_STDIO` (`spawn_waiting`'s inner child before its port exists), `CHILD_ENTRY` (the entry's own checks before its first port step: `exec_role`'s launch re-preparation), `VIEW_SETSID`, `VIEW_PRIVATE`, `VIEW_ROOT`, `VIEW_ROOT_BIND`, `VIEW_BIND_<SOURCE>` for each bind and its read-only remount, `VIEW_STATE`, `VIEW_SHM`, `VIEW_CRASH`, `VIEW_NULL`, `VIEW_PIVOT`, `VIEW_DETACH`, `VIEW_STDIO` (Task 22b, below), `VIEW_PROC`, `VIEW_RLIMIT`, `CLOSE_FDS`, `DROP_CREDENTIALS`, `CLEAR_CAPABILITIES`, `NO_NEW_PRIVS`, `SECCOMP`, `INSPECT_PROGRAMS`, `ATTESTATION`, `STORAGE`, `PROBE_FIXTURE` (the probe family's placement), `READY` (the ready frame) and `EXEC`. A test fails each step's effect and requires each name.
      - **The frame.** A measured child that fails between fork and exec writes one frame on its ready pipe, then exits 78 as before: `FAIL`, then the canonical JSON `{errno, kind, site, step}`, padded with spaces to 256 bytes (the 96-byte ready frame plus 160, Task 22b; 160 bytes before; a ready frame begins with 64 lower-case hex characters, so `FAIL` never begins one). `site` is Task 22b's (below), null for every failure but an `FD_DENIED` at `ATTESTATION`. `kind` is the failure's fixed kind (`failure_kind`); `exec_role`'s catch-all `ROLE_START_FAILED` stands for the exception it replaced (its `__context__`), so boot 1 would read `FileNotFoundError` at `VIEW_BIND_<source>`. `errno` is the first `OSError`'s integer along `__cause__` / `__context__`, at most 2**53 − 1, else null. It holds no pid, path text or message. Only a measured spawn's child writes one: `spawn_waiting` wraps a measured spawn's entry in `_FailureReporter`, which lends itself to the port, reports the first failure once while the port holds the ready pipe, and catches only `Exception`. The inner child's stdio failure is reported as `CHILD_STDIO` by the measured helper branch, and the probe family's own handlers call `report_failure(port)` before their exit while its ready frame is unwritten.
      - **The parent** (measured only). A frame in place of the ready frame: the parent reads its rest and parses it strictly (`_failure_facts`: the length, the prefix, canonical JSON of exactly those keys, space padding, a `PRE_EXEC_STEPS` step, a kind by the one code rule or a class name, an errno within the bound or null, a site of one exact shape or null, `_site_valid`). It then reads the ready pipe to its EOF, the outer helper's exit, so the helper's EXIT frame is in place. It records `failure`, or `frameRefusal` `FAILURE_FRAME_DENIED` (any malformed frame, or a byte after it), and fails `ROLE_START_FAILED` exactly as the frame's absence would. A start that fails after its ready frame (an exec that failed) is read the same way from behind the ready frame; nothing there records nothing. `measured_failure(owned)` gives a failed spawn's `{step, errno, exit}` for M14.
      - **GATE is unchanged.** A gate spawn installs no reporter, so its child writes no frame, and its parent reads the ready pipe exactly as before (96 bytes, refused by the digest check with `ROLE_START_FAILED`; tested). Shown as Task 16b-2 showed its hook (`$RM_EVIDENCE/task-22/gate-path/`). An AST strip-compare of every definition of `confinement.py` and `confinement_probe.py` against `28ad9a1`, with the step marks, the `if` blocks on measuring variables, the Task 22 definitions and the list name (as `28ad9a1`'s literal) stripped on both sides, leaves no difference but the three list sites. A gate spawn trace over inert bindings is byte-identical to `28ad9a1`'s with `28ad9a1`'s list, and equal to it less exactly the `/lib64` calls and rows without. The nine-scenario event-owner trace is identical.
    - **The view's stdio** (Task 22b, ruling S2-R96, the owner's "Approve"; Task 21 boot 2: every child reached `ATTESTATION` and failed `FD_DENIED` there, in GATE as in MEASURE).
      - **Why.** `spawn_waiting`'s inner child opens `/dev/null` and dups it onto FD0..2 before the view exists, on its mount namespace's copy of the devtmpfs `/dev` mount. The pivot's `umount2(".", MNT_DETACH)` detaches that copy, and linux-6.8's `d_path` of a descriptor on a detached mount stops at that mount's root, so `/proc/<pid>/fd/0..2` read `/null` (`fs/d_path.c:104-138`, `fs/namespace.c` `umount_tree`, as the boot 2 diagnosis reads them; inferred from source and an offline model, not observed). The local attestation's FD0..2 check refuses that.
      - **`VIEW_STDIO`.** `establish_views`, after the detach and `chdir("/")` and before `/proc`, opens `/dev/null` through the view's own bind with the inner child's own flags (`O_RDWR|O_CLOEXEC|O_NOFOLLOW`, so the spare is close-on-exec), `dup2`s it onto FD0, FD1 and FD2 (inheritable) and closes the spare. FD0..4 are open, so the spare is at least FD5; anything lower is `FD_DENIED`, never `dup2`'d onto itself, and the spare is still closed. Through the view's bind the links read `/dev/null` inside the view and from the bootstrap alike, and FD0..2 stay the devtmpfs null node (unchanged identity).
      - **No check changes (P15).** `_native_observe`'s FD0..2 `/dev/null` check, its descriptor-set check, the PROXY self-audit above (S7) and every reader of "FD0–2 link `/dev/null`" are byte-identical.
      - **The fixtures.** `confinement_test.LiteralProc` takes FD0..2's text from what the code does (`stdio_origin` runs `establish_views` over recording effects: reopened after the detach reads `/dev/null`, else `/null`), and the child's own listing holds its ready pipe (the one extra descriptor the local check admits), so `381c7e5`'s code fails them on assertions.
      - **GATE gains exactly `VIEW_STDIO`** (`$RM_EVIDENCE/task-22b/gate-path/`). An AST strip-compare of every definition of `confinement.py` and `confinement_probe.py` against `381c7e5` (step marks and measuring `if` blocks stripped on both sides) leaves one difference, `establish_views`, which is exactly the `VIEW_STDIO` block; with that block stripped too, none. The gate spawn trace equals `381c7e5`'s plus exactly the five `VIEW_STDIO` calls after each `chdir("/")`. The nine-scenario event-owner trace is identical.
      - **The site** (measure only). The frame of an `FD_DENIED` at `ATTESTATION` carries `site`: the measured reporter replays the local descriptor checks of `_native_observe` in their order over the child's own `/proc`, right after the refusal and before the exit, and names the first that refuses (`_attestation_site`): `SET_MISSING {missing}`, `SET_EXTRA {extra, classes}` (the M12 link classes of the first four extras, `+`-joined), `STDIO_LINK {fd0Link, fd0Device, fd1Link, fd1Device, fd2Link, fd2Device}` (the link reads `/dev/null`; a character device with the view `/dev/null`'s `st_rdev`), `CHANNEL_LINK {fd3Pipe, fd4Pipe, distinct}`, `CHANNEL_FLAGS {fd3Read, fd4Write}`, `NONE` (every check passes now) or `UNREADABLE` (the replay could not read). Counts, fixed classes and booleans only: never a path, pid, inode, device number or link text. The parser admits exactly these shapes (`_site_valid`). It is a replay, not a capture at the refusing line, so the gate's checks gain no code.
    - **The sealed measurement composition** (`topology.MeasurementComposition`; S2-R60 Q1, R8). Built only under the seal, with no `TopologyAuthority`, capability or admission key. `run()` (once) takes `begin()`'s acquisitions in `begin()`'s order: `probe` (the measure-mode epoch), `roles` (the sealed bind), `proxy` (the PROXY child on the measurement key; READY timed) and `runtime` (the shared runtime binding and the first bracketed PROXY observation), each timed on its clock. It then stops: the shared cleanup end starts, the PROXY child authority's authenticated stop is timed to its TERMINAL, and the roles stop. When the proxy acquisition failed after the trusted embedding returned an object (`ADAPTER_DENIED`, R11), the stop stops that object (`error.cleanup`, kept only for its own cleanup, as the gate keeps it) in the authority's place and records its status as `proxy.stop` (fix round 1, S2-R69, review m8). The event owner is never installed in Task 16b-1, and current-source and capture never run. The gate composition and it share `_start_proxy_child` and `_bind_role_runtime_owners`, split out of `BootstrapComposition` unchanged. Its record is `{acquisitions:[[name, status, ms, kind]], epoch, spawns, waiting, proxy:{ready, readyMs, readyKind, stop, terminalMs, stopPath, terminalCode, cleanupStatus}, stop, ended}` (Task 22e, S2-R101: the last three from the PROXY child authority's sealed `observe_stop`, below).
    - **The measurement-only PROXY key** (S2-R60 Q2, S2-R67 R4). The composition mints it, `secrets.token_bytes(32)`, never from a capability; `derive_channel_key` is never called in MEASURE, so no `topology-admission` or `vsock-stream` label is derived. It goes only into the PROXY child's v2 initializer on its FD3 (and the trusted entry's explicit argument), never to the host, a serial record, a MEASUREMENT value or a file. The bootstrap builds the PROXY policy for it with the same builder the GATE uses for its derived key (`Bootstrap._proxy_policy`). **M18 under this key is not evidence of the gate's key path.**
    - **Where it runs (R8).** `measure.main` builds it through the bootstrap's `composition` port between M05's record and M06's, runs it once, and it has stopped before M06 is sent. M16, M17, M19, M20, M23 and M26 run after that.
    - **The items** (an item whose acquisition never ran is `FAILED` with the kind that ended the run; after an early epoch end, the epoch's, R3; a composition that could not be built or run gives each item `confinement.failure_kind` of its failure. Fix round 1, S2-R69, review m9: confinement holds the one failure-code rule, `FAILURE_CODE` / `failure_code`; `measure.py` takes the kind through topology's confinement, and the bootstrap's TERMINAL code is that rule within the host's 48 bytes, `_TERMINAL_CODE_LIMIT`):
      - M12 `{roles:{<role>:[[fd, linkClass, flags, errno]…]}}` (each role's last unbound WAITING inspection; `linkClass` `UNREADABLE` when readlink refused the link, with readlink's errno; else errno null);
      - M13 `{spawns:[{role, readyMs, waitingMs, outcome, exitCode, failure, frameRefusal, readRefusal, failMs}…], probeSpawns:[…]}` (the `ROLES` spawns, and, Task 22, the probe families' spawns in the same shape; `failure` the pre-exec failure frame's `{kind, errno, step, site}` or null (Task 22b: `site` is the site's check, and its counts, classes and booleans sit beside it under their own names, so the record keeps its depth), `frameRefusal` `FAILURE_FRAME_DENIED` or null);
      - M14 `{ended, rows:[{operation, status, kind, denied, basis, errno, exit, branch, step, receiverDelta, accepted, refusal, ms}…]}` (94 rows; `accepted` is the gate's own row decision, `_row_refusal`, and `refusal` the code the gate fails the row with, or null; Task 22: a row whose family never sent its ready frame, `ROLE_START_FAILED`, takes its spawn's failure-frame `step` and `errno` and the child's own exit code as `exit`, through `measured_failure`);
      - M15 `{acquisitions, epochMs, operationMs, rehashMs}`. **These are measurement-composition times, not a gate `begin()` receipt** (R7);
      - M18 `{ready, readyMs, readyKind, stop, terminalMs, exitCode, stopPath, terminalCode, cleanupStatus}` (the PROXY child's READY and TERMINAL latency; `exitCode` is its own exit when it ended by itself and was reaped, so an EXITED child is shown reaped). Task 22e (S2-R101): `stopPath` is the `ProxyChildAuthority.stop_owned` branch that decided (`ARGUMENT_DENIED`, `BUSY`, `STORED`, `START_FAILED`, `RECEIPT`, `RECEIPT_DENIED`, `REQUEST_DENIED`, `WRITE_DENIED`, `READ_FAILED`, `FRAME_REFUSED` or `TERMINAL_ACCEPTED`); `terminalCode` and `cleanupStatus` are the accepted TERMINAL's (a PROXY outcome code; `PROVEN` or `UNCERTAIN`), null when none was accepted. Fixed literals only (the module's own, never the frame's text), read through `observe_stop(seal)`, which refuses anything but a MeasureSeal (`MEASURE_DENIED`). `stop_owned` writes them in both modes; no decision reads them, and the gate never calls the accessor (only `MeasurementComposition._stop` names it). Not included: a MEASURE-only wait for PROXY's exit before the roles' stop, which would change MEASURE's stop order against GATE's, so `exitCode` is normally null (PROXY is stopped first, while alive);
      - M20 `{netdevs, devices:[{device, driver, transport}…], disks, ro, labels}`: `NativeGuestDeviceSource.measure(seal)`, which needs no `TopologyAuthority`; drivers as `bus:driver` tokens; `ro` the virtio_blk disk's `"%d\n"` attribute as its integer (Task 6, S2-R24); `labels` what the source's own check gives, null when the set is not the pinned one. An `OSError` listing the disk's block directory makes `disks` and `ro` null, and one reading `ro` makes `ro` null; the other facts are kept (fix round 1, S2-R69, review m7);
      - M21 `{forks, threaded, maxThreads, threads}` (each spawn's live thread count at its fork; `threaded` counts those with another thread alive);
      - M22 `{steps, clocks:[[familyMs, budgetMs]…], maxDeltaMs}` (the routine step's two clocks over each clean family stop).
    - **The host's M27** `{windows:[{positive, accepts, deliveries}…], acceptsTotal, acceptsOutsideWindows, positiveAccepts, healthy}`: each closed port-4050 window in close order (one per VSOCK row), every accept made while it was open and the matching deliveries, from the run's own `Port4050Receiver`; `UNAVAILABLE` when the VM never started.
    - **The link formats M12 classifies** (R13; ruling S2-R62's precedent). An independent transcriber streamed the producers from the pinned `linux-6.8.tar.xz` (SHA-256 `c969dea4…65f3`, matched) into `task-16b1-transcriber-report.md` in the Stage 2 workspace; the 16b-1 implementer compared each with `confinement._link_class` and `_waiting_row`. Format facts, not numeric defines: `abi_oracles.py` gains no entry. Lines are 1-based lines of the named archive member.

      | Format | Producer (linux-6.8) | As transcribed | What the classifier assumes |
      |---|---|---|---|
      | The fd link's text | `fs/proc/fd.c:171-192` `proc_fd_link` (the open file's `f_path`); `fs/proc/base.c:1761-1783` `do_proc_readlink`, `:1770` `d_path(path, tmp, PATH_MAX)`, `:1774-1778` length without the NUL, cut to the reader's buffer | readlink is `d_path` of the open file's path | The classes below are all d_path output |
      | A pseudo file's link | `fs/d_path.c:281-283` (a dentry with `d_dname`, unless it is its mount's root dentry, returns `d_dname`'s text and nothing else) | `d_dname`'s text, returned before the normal path | A `socket:`, `anon_inode:` or `pipe:` text is matched whole (no ` (deleted)` suffix can follow it) |
      | ` (deleted)` | `fs/d_path.c:287-288` (normal path only, when `d_unlinked`) | the 10 characters ` (deleted)` appended to the normal path | Only a `PATH` link may end with it; `socket:[77] (deleted)` is `OTHER` |
      | The normal path | `fs/d_path.c:285-294` `prepend_path` from the reader's root | a path | `PATH` is a link starting `/`; anything else not matched is `OTHER`. `prepend_path`'s text for a path outside the reader's root is not transcribed: such a link may be `PATH` or `OTHER`, never one of the pseudo classes |
      | `dynamic_dname` | `fs/d_path.c:301-316`: formats into 64 bytes; a text longer than 63 bytes (its size with the NUL above 64) is `ENAMETOOLONG` (`:311-312`), never truncated | refused, not cut | A link readlink refuses (an over-long `anon_inode:<name>`, or any other error) is recorded `UNREADABLE` with its flags, and the inspection goes on (`test_role_hook_classifies_each_link_as_transcribed_and_records_an_unreadable_one`) |
      | Sockets | `net/socket.c:360-368` `sockfs_dname` (`"socket:[%lu]"`, the inode number), `:418` | `socket:[<inode>]` | `SOCKET` is exactly `socket:[<digits>]` |
      | Anonymous inodes | `fs/anon_inodes.c:33-37` `anon_inodefs_dname` (`"anon_inode:%s"` of `dentry->d_name.name`), `:39-41`, `:48`; `:78`, `:109-110` (`alloc_file_pseudo(…, name, …)`), `:147`, `:237` | `anon_inode:<name>` | An S10 Node kind when the whole text is one of its four names (`_node_runtime_kind`), else `ANON_INODE_OTHER` for any text starting `anon_inode:` |
      | Pipes | `fs/pipe.c:879-887` `pipefs_dname` (`"pipe:[%lu]"`), `:1450` | `pipe:[<inode>]` | `NODE_PIPE_READ` or `NODE_PIPE_WRITE` by the access mode (`_node_runtime_kind`), else `PIPE_OTHER` |

      - **Not transcribed:** the body of `alloc_file_pseudo` (`fs/file_table.c`). Two assumptions rest on it and are inferences until a real boot's M12: that it names the new dentry from the caller's `name` (so an anonymous inode's link carries the name its caller passed: the four Node names, Task 7's R13 rows, depend on this too), and that the dentry it makes is not its mount's root (otherwise `d_path.c:281-283` skips `d_dname`, and the link is the normal path: then `PATH` or `OTHER`).
  - **As implemented by Task 16b-2** (rulings S2-R3, S2-R60 Q1, S2-R67 R5, R6, R8; fix round 1: S2-R71). The event owner's hook, the composition's `event` and `current-source` acquisitions and R5's watch, and M06–M11, M25. Offline evidence only: no hook has run on a guest. The audit formats M06, M07, M09 and M25 read are transcribed (R13 rows below); ruling S2-R70 adopts the readings below.
    - **The hook** (`BootstrapEventOwner(…, measure=seal)`, through `LinuxBootstrapEventSource.install(…, measure=seal)`; `observe_measurement()`). Anything but a `MeasureSeal` is `MEASURE_DENIED` before any effect, and a gate owner never answers `observe_measurement`. A measuring owner mints no proof: a barrier still returns only an `EventCheckpoint`. It holds integers, fixed literals, kinds and booleans only: never a pid, record text, nonce or non-literal path.
      - **What changes (S2-R67 R6; S2-R71 I1, I2).** Only the held-record handling: an AUDIT_SECCOMP or AUDIT_ANOM_ABEND kill record (in the drain or after it), an AUDIT_KERNEL record, and a task-exit SYSCALL record (its fixed prefix has neither `success=` nor `exit=`; exit and exit_group stay the gate's own case). Each runs the gate's own handling, so `admitted` is always the gate's verdict (for a task-exit record, its verdict on the rest of the record: see M25). Where the gate would latch, at any check inside that handling (for a task-exit record: an unknown pid, the syscall list, the arch, a bound), the record is kept refused with the gate's code and nothing latches.
        - **A record while a kill pair is open.** The gate's own pair check runs first on any record but the pair's AUDIT_ANOM_ABEND. Its refusal (for example `ROLE_ABNORMAL_END`) is recorded on the open AUDIT_SECCOMP row as `pairDropped`, and the open pair is dropped, so the order goes on being measured. A held record so refused keeps that refusal; any other record is then handled again, as the gate would with no pair open.
        - A task-exit SYSCALL record is kept in its group as a failed syscall with no exit (M25).
      - **What stays terminal:** every other site (drift, loss, health, the rule list, markers, the pending bounds, the serial window, the install groups, the drain's close with an unmet expectation, an unknown pid in any other record, and the close of a group whose task-exit SYSCALL record was refused, which then has no syscall). A latch is measured as its code (`latched`).
      - **The gate path is unchanged.** Every measuring statement in the gate's methods is an `if self._measure is not None` block (or a measure-only method). Checked two ways (Task 16b-2 report): with those blocks, the methods and the `measure` parameter stripped, `BootstrapEventOwner` and `LinuxBootstrapEventSource` are AST-equal to `dd2f2fe`'s; and the gate owner's syscall trace over the literal kernel is identical at `dd2f2fe` and after, in nine scenarios.
      - **M06 needs one exchange the gate does not make:** one AUDIT_GET after the audit socket opens and before the owner's AUDIT_SET, so the status is the one found (Appendix A, M06). It takes the owner's next audit sequence. It is the measurement's, not the gate's (Task 17 checkpoint review m1, ruling S2-R74):
        - **Nothing latches, in the owner or the port.** Natively the exchange is `NativeEventPort.measure_audit_status`, which the gate never calls. It answers only on a live port before any setup request (else `MEASURE_DENIED`, latching nothing), never latches the port, and holds every record it reads before its reply, in arrival order, for the gate path's next read. Its failure is recorded as M06's `{kind, errno}`: `AUDIT_GET_SEND_DENIED` (the sendto refused; `_send` keeps no errno, so `errno` is null), `AUDIT_GET_NO_REPLY` (the 100 ms window passed), or `AUDIT_GET_RECEIVE_DENIED` (a receive or wait the port refuses: an errno other than EAGAIN, ENOBUFS included, a sender other than the kernel, MSG_TRUNC, a short record; `errno` is the OSError's when one caused it). A reply the owner refuses (an error reply, another kind or flags, a wrong length or framing) is `AUDIT_GET_DENIED` with a null `errno`. The offline literal-record double answers through `_audit_exchange`, as before. Until this fix a port-level failure latched the port and failed the install `EVENT_SOURCE_TERMINAL`, which the gate, making no such exchange, would not have had.
        - **The install then goes on as the gate's.** For each failure kind the measuring owner installs, takes a barrier and stops with the same kernel order and, apart from the exchange's own calls, the same port calls as a gate owner (`test_m06_a_failed_early_audit_get_latches_nothing_and_the_install_goes_on_as_the_gates`); a record read before the reply is handled as without the exchange (`test_m06_records_read_before_its_reply_are_held_for_the_gate_path`).
        - **What it still costs the gate path** (stated, not removed). It counts against P87's 1000 ms install bound, which starts before it, and so against marker 1's window, the earlier of the last health check + 100 ms and the install's start + 1000 ms (M08 excludes its time, `beforeSetMs`). A reply that comes after its window stays queued: the gate path's next read refuses it as it refuses any unexpected record, so the install fails closed (`EVENT_SETUP_DENIED` in the AUDIT_SET drain, tested; later, `EVENT_SOURCE_TERMINAL`) while M06 shows `AUDIT_GET_NO_REPLY`. A datagram a failed receive consumed (a foreign sender, MSG_TRUNC) is that failure, recorded in M06, and is not read again.
    - **The composition** gains `event` (the gate's install, measuring, and the cadence started; an install that fails still yields its owner, which is stopped and read) and `current-source` (a source that refuses every current check: no capture ever runs). Then R5: two barriers back to back, the 2000 ms hold (`_MEASUREMENT_HOLD_MS`, real time) while the cadence runs, one more barrier. The stop then stops, in reverse acquisition order, the event owner (its final fence, then STOPPED), the PROXY child and the roles. Nothing forks between the event owner's install and its STOPPED (tested). M15's acquisitions are now all six.
    - **The items** (each `FAILED` with the kind that ended the run when the `event` acquisition never ran; an install that failed still reports what its owner recorded):
      - M06 `{beforeSet, beforeSetMs, atInstall, latched, latchedAt}`: each the eleven `struct audit_status` words by name (`mask enabled failure rateLimit backlogLimit lost backlog featureBitmap backlogWaitTime backlogWaitTimeActual`) with the pid word only as `pidSet` (before) or `pidIsReceiver` (at install), or, for a failed or refused exchange, `{kind, errno}` (`errno` an integer or null; S2-R74); `beforeSetMs` is the measure-only AUDIT_GET's own time on the event clock (S2-R71 m2). `latchedAt` (Task 22f, S2-R102), beside `latched` in M06–M08, is where the owner first latched, `{method, kind, order}`, or null when it never latched:
        - `method` is the name of the method that called the latch, when it is one of the fixed `_EVENT_LATCH_SITES` tokens (a test binds the list to every `_terminate` caller in `topology.py`), else `OTHER`;
        - `kind` and `order` are the kind and audit-stream position of the record being handled, or null outside record handling;
        - it is taken in the latch itself, through a hook that never raises, and only while measuring;
      - M07 `{records:[{kind, order, installed, fields, values, commDigits, exe, exeKind, parse, pairDropped, admitted, refusal}…], pairSamePid:[…], latched, latchedAt}`: each held record in arrival order (`order` its position in the audit stream), its field names, the fixed-literal values of `uid gid auid ses sig arch syscall compat code res`, the comm's digit count (a quoted decimal comm only), `exe` as a literal path (`exeKind` `PATH`, `NULL` for the unquoted `(null)`, `HEX` for an untrusted-string hex path, `OTHER`, or null with no `exe` field), the gate's code when its pair check dropped this AUDIT_SECCOMP's open pair (`pairDropped`, else null), and whether the gate's handling admitted it (else its code). A record carrying `subj=` (`parse` `SUBJ_UNTRANSCRIBED`) keeps only the field names before `subj`, and one with a repeated field name (`DUPLICATE_FIELD`) its field names: neither has a value, comm, exe or pid comparison (S2-R71 m1). `pairSamePid` is one entry per adjacent AUDIT_SECCOMP / AUDIT_ANOM_ABEND pair that both parsed: a boolean, or null when either carries no `pid` (S2-R71 m3). Never a pid, ip, or record text;
      - M08 `{installMs, drainCloseMs, latched, latchedAt}`: the install steps' and the drain's close, each from `_install`'s start, on the event clock, less M06's measure-only AUDIT_GET (its `beforeSetMs`), so each is the gate's own install time (S2-R71 m2);
      - M09 `{groups:[{install, closed, configs, a0, a1, a2, a3, items, per, success, exit, parse, proctitleBytes, proctitleHex, kinds, counts, execveArgc, execveFields, argvMatch}…]}`: each install group, from its SYSCALL record's fixed prefix only (`a0`–`a3` as their `%lx` text; `per` when printed; `parse` `SYSCALL_PREFIX_DENIED` when the prefix does not parse) and its PROCTITLE's byte length (null when it is neither quoted printable text nor UPPERCASE hex of at most `MAX_PROCTITLE_AUDIT_LEN`, 128, bytes). Task 22f (S2-R102) adds:
        - a row from the record that claims the group's install index, refreshed when the owner latches or the measurement is read, and completed at the group's EOE (`closed` true);
        - `kinds` and `counts`: the group's records counted by kind (`kinds` ascending, `counts` beside them, the EOE included);
        - for the group's first AUDIT_EXECVE: `execveArgc` (its `argc` when it is plain decimal, else null), `execveFields` (its field names, as tokens) and `argvMatch` (whether its `a0`–`a2` equal, compared in memory, those of the owner's expected text; null when the owner has none). Never argv text;
      - M10 `{markers:[{marker, during, barrier, ms}…], barriers:[[status, ms, kind]…]}`: each owner marker's round trip (`during` `INSTALL`, `BARRIER` with its index, or `FINAL`) and each R5 barrier;
      - M11 `{health:[[by, intervalMs]…], maxIntervalMs, holdMs, lockHolds:[[method, holds, longestMs, totalMs]…]}`: each health check's caller (`INSTALL`, `BARRIER`, `CADENCE`, `FINAL`) and its interval since the previous one, and the owner lock's holds per method (Task 4 M5);
      - M25 `{records:[{syscall, per, items, admitted, refusal}…]}`: each task-exit SYSCALL record (its fixed prefix has neither `success=` nor `exit=`, logged by `__audit_free`; not exit or exit_group), read from the prefix only, and whether the gate's handling admitted the rest of it (else its code, S2-R71 I2). The gate itself always refuses such a record at its missing `exit=` (`EVENT_SOURCE_TERMINAL`; residual `R-KILL-IN-SYSCALL-UNPARSEABLE`, Appendix B), so `admitted: true` means only that the rest of its handling (the pid, the syscall list, the arch, the bounds) accepts it (Task 17 checkpoint review m3).
    - Each measured list is bounded at 256 rows (measure.py's list bound).
    - **The audit formats the hook reads** (R13; ruling S2-R62's precedent). An independent transcriber streamed them from the pinned `linux-6.8.tar.xz` (SHA-256 `c969dea4…65f3`, matched) into `task-16b2-transcriber-report.md` in the Stage 2 workspace; the 16b-2 implementer compared each with `_measure_status`, `_measure_held`, `_measure_install_group` and `_measure_killed_in_syscall` (fix round 1 moved M25's prefix read into `_measure_held`). Members: `include/uapi/linux/audit.h` (A), `kernel/audit.c` (B), `kernel/auditsc.c` (C). These are format facts, except one numeric define. `MAX_PROCTITLE_AUDIT_LEN` (C:81), M09's PROCTITLE cap, goes through the ABI pipeline (fix round 1, S2-R71 I3): its inventory entry, the derived coverage v2 record, the oracle transcriber's `abi_oracles.py` entry, and `_MAX_PROCTITLE_AUDIT_LEN` in `TOPOLOGY_ABI_CONSTANTS`, which both PROCTITLE patterns use. `abi_oracles.py` gains no other entry.

      | Format | Producer (linux-6.8) | As transcribed | What the hook assumes |
      |---|---|---|---|
      | The AUDIT_GET reply | A:464-481 `struct audit_status`; B:1236-1253 (`case AUDIT_GET`), B:265-279 (`auditd_pid_vnr`) | eleven u32 words, no padding (44 bytes): mask, enabled, failure, pid, rate_limit, backlog_limit, lost, backlog, the union version / feature_bitmap, backlog_wait_time, backlog_wait_time_actual; mask 0 (memset, B:1238); pid 0 with no receiver (B:272-273); feature_bitmap set (B:1248) | `'<11I'`, words named in that order (word 8 `featureBitmap`); the pid word only as a boolean; no value is compared |
      | Who may ask | B:1030-1084 `audit_netlink_ok` (B:1045-1046, :1053, :1065-1072), B:1227-1229 | CAP_AUDIT_CONTROL, the initial user namespace and the initial pid namespace; no receiver needed; the AUDIT_GET branch logs nothing | M06's early AUDIT_GET needs no registration and adds no record |
      | The kill records' task fields | C:2944-2964 `audit_log_task` (C:2955-2963); B:2181-2206 (`audit_log_task_context`, B:2199) | `auid=%u uid=%u gid=%u ses=%u`, an optional raw ` subj=%s`, ` pid=%d comm=` and the untrusted comm, then ` exe=` | Fields split at spaces, except a record carrying `subj=`, which is refused (`SUBJ_UNTRANSCRIBED`) |
      | Their tails | C:2983-2988 (`audit_core_dumps`, C:2987), C:3003-3015 (`audit_seccomp`, C:3011-3013) | ` sig=%ld res=1`; ` sig=%ld arch=%x syscall=%ld compat=%d ip=0x%lx code=0x%x` | The literal fields read as decimal, 0x-hex or bare hex text; `ip=` never kept |
      | Untrusted strings (comm, exe, key, proctitle) | B:2094-2101 (`audit_string_contains_control`, B:2098), B:2118-2137, B:2061-2087 (quoted, B:2081-2084), B:2028-2055 (hex, B:2052) | quoted raw bytes, or UPPERCASE hex (two digits a byte, no quotes) when any byte is `"`, below 0x21 or above 0x7e; `""` for an empty string | No unencoded space in these values; `commDigits` only for a quoted decimal; `HEX` an uppercase-hex exe |
      | exe | B:2209-2226 (`audit_log_d_path_exe`), B:2152, :2158, :2160, :2225 | the untrusted path, `"<no_memory>"`, `"<too_long>"`, or unquoted `(null)` | `PATH` (a quoted literal path), `NULL`, `HEX`, else `OTHER` |
      | AUDIT_KERNEL | B:1722-1724 (`audit_init`) | `state=initialized audit_enabled=%u res=1` | Only `res` is a kept literal |
      | The SYSCALL record | C:1689-1712 (`audit_log_exit`: C:1693-1708); C:72-74 | `arch=%x syscall=%d`, an optional ` per=%lx` (C:1695-1696), ` success=%s exit=%ld` unless `return_valid` is AUDITSC_INVALID (C:1697-1701), ` a0=%lx a1=%lx a2=%lx a3=%lx items=%d`; then `audit_log_task_info` (B:2245-2278: ` ppid=%d pid=%d auid=… tty=%s ses=%u`, ` comm=`, ` exe=`, the optional ` subj=`) and ` key=` (B:2172-2179) | Only the fixed prefix through `items=` is read (`_MEASURE_SYSCALL_PREFIX`), so no pid and no raw `tty=` or `subj=` text is read |
      | No `success=`/`exit=` | C:1843-1850 (`__audit_free`: `return_valid = AUDITSC_INVALID` then `audit_log_exit` on the task-exit path), C:1889, :2072, :2079 (`audit_return_fixup` on a normal syscall exit) | a SYSCALL record without them is logged only from `__audit_free`, when the exiting task's context is in the RECORD state | M25 is such a record (exit and exit_group are the gate's own case) |
      | PROCTITLE | C:1599-1638 (`audit_log_proctitle`), C:81, C:1492-1503 | at most `MAX_PROCTITLE_AUDIT_LEN` 128 cmdline bytes, right-trimmed, as an untrusted string: several arguments (NUL separators) always hex; the fallback `"(null)"` quoted | `proctitleBytes` is half the hex length or the quoted length, null beyond `_MAX_PROCTITLE_AUDIT_LEN` bytes (the coverage v2 `MAX_PROCTITLE_AUDIT_LEN`, 128) |

      - **Not transcribed**, and what depends on it:
        - the characters of `subj=%s` (B:2199) and of `tty=%s` (B:2271): a space in them is undetermined. M07 refuses a held record with `subj=`; M09 and M25 read only the SYSCALL prefix, before both.
        - `AUDIT_FEATURE_BITMAP_ALL`'s value (A:359) and `audit_backlog_wait_time`'s initial value: M06 records the words and compares none.
        - which circumstances put an exiting task's context in the RECORD state: M25 records whatever arrives.
        - whether anything other than the AUDIT_GET branch (for example syscall auditing of the owner's own `sendto`, before any rule exists) logs the early request: M06's record and the drain would show it.
- **Owning task:** Task 15 (record format), Task 16a (the mode, the record's wire shape, the standalone items, the host's measurement phase and host log; S2-R59), Task 16b-1 (the probe-epoch and role hooks, the sealed measurement composition through `runtime`, M20 and the composition's items, M27; S2-R66), Task 16b-2 (the event-owner hook and its items, the `event` and `current-source` acquisitions and R5's watch; S2-R67 R5, R6), Task 21 (STOP A5), Task 22, Task 23.

## S12. Gate receipt, verdict rule and residuals

- **Old requirement:**
  - PLAN:476: the future signed-host `bootstrap-check` command qualifies the bootstrap gate.
  - An injected or offline test is never a receipt (PLAN:431; RELPLAN:106; AMEND:9).
  - The first draft's verdict rule ignored supervision and the fence residual (review C2).
  - `filter_digest` is the digest of the intended program (`guest/confinement.py:416`, `:1426`, `:1518`). A read-back needs CHECKPOINT_RESTORE, which S5 leaves unset, plus ptrace.
- **Decision:** S2-D1, option A; S2-D18, option A; S2-D21, option A (the verdict side).
- **Reconciliation:**
  - **CLI:** `acceptance-host bootstrap-check --manifest <abs> --release <abs> --readback <abs>`.
    - It prints exactly `BOOTSTRAP_CONFINEMENT_QUALIFIED <receipt-sha256>` and exits 0 only when the verdict rule holds.
    - Otherwise it prints the code to stderr and exits 78.
    - It always writes the receipt. SIGINT or SIGTERM stops the VM and writes a FAILED receipt (from the run's identity on; below, Signals).
  - **Receipt v1**, canonical JSON, has exactly these keys: `{version:1, kind:"BOOTSTRAP_GATE_RECEIPT", verdict, failureCode, profile:"NETWORKLESS_V1", mode:"GATE", repository:{commit}, host:{osBuild, launcherSHA256, launcherCDHash, entitlements}, appliance:{manifestDigest, kernelSHA256, initramfsSHA256, baseSHA256, eventReferenceDigest, coverageDigest, buildRecordSHA256s}, run:{runId, hostStartedAtMs, hostEndedAtMs, challengeToHandoffMs}, admission:{roleDigest, deviceDigest, topologyDigest, eventCheckpointSequence, lostCount, probeEpochDigest, fixtureInventoryDigest}, probes:{projection, operations}, vsock:{acceptsTotal, positiveAccepts, acceptsOutsideWindows}, supervision:{currentChecks, verified, windowMs, terminalCode, generation, lostCount}, residuals, cleanup}`.
    - `repository.commit` and `appliance.buildRecordSHA256s` come from a `build.json` beside `readback.json`, written by `finalize` (S2-R1, scan X33).
    - The receipt holds no pid, path or raw audit text.
  - **Probe rows:**
    - `projection` has 12 rows;
    - `operations` has 94 rows `{operation, basis, denied, receiverDelta, receiverBasis}`;
    - `receiverDelta` is `null` whenever `receiverBasis` is `NO_NETWORK_DEVICE`.
  - **Where the 94 rows come from** (S2-R1, scan X15):
    - the guest sends the `{operation, basis, denied}` rows in TERMINAL, or in a fixed `0x85` PROBE_RESULTS record after HANDOFF (S7);
    - the host joins them with its own RECEIVER_REQUEST log for the receiver fields;
    - PROBE_RESULTS and TERMINAL are trusted through the private serial channel, not a MAC (Task 12 review m2; S7);
    - the catalogue check lives in the independent Python verifier;
    - the Swift CLI checks count, uniqueness, basis vocabulary and the receiver fields.
  - **Verdict rule.** `BOOTSTRAP_CONFINEMENT_QUALIFIED` only if all of these hold:
    - every one of the 94 operations matches the catalogue;
    - `positiveAccepts == 1` and `acceptsOutsideWindows == 0`;
    - admission `lostCount == 0`;
    - `supervision.verified == supervision.currentChecks == 15`;
    - `terminalCode == "STOPPED"`;
    - supervision `generation == 1` and `lostCount == 0`;
    - `cleanup == "PROVEN"`;
    - `vsock.acceptsTotal == 1` (S2-R42, a tightening for Task 15). An extra accept inside the positive window leaves `positiveAccepts` at 1 and `acceptsOutsideWindows` at 0 while the receiver is unhealthy, so the two counts alone do not show it.

    Every other run is `BOOTSTRAP_CONFINEMENT_FAILED`. An autonomous guest TERMINAL during supervision is FAILED. `cleanupStatus` is `PROVEN` if and only if the composition's `stop_owned(...)['status'] == 'STOPPED'`, otherwise `UNCERTAIN` (S2-R1, scan X30).
  - **Residuals.** `residuals` is exactly the Appendix B list, in order, on every receipt, QUALIFIED or FAILED. The verifier pins it (S2-R1, scan X33). Besides the residuals named in other clauses, the list includes the two C10 NONE items that the receipt must not over-claim:
    - `R-WAITING-MEANS-ONE-FILTER`: for an unbound runtime, `waiting` means exactly one seccomp filter, not an observed lifecycle state;
    - `R-KILL-IN-SYSCALL-UNPARSEABLE`: a task killed inside an audited syscall ends the run fail-closed, because its record is unparseable; M25 observes it if the run reaches it.

    The owner's 2026-11-29 decision "Supported, with limit (Recommended)" adds `R-RULE-ENUMERATION-NOT-EXHAUSTIVE` (S3): the receipt never claims exhaustive installed-rule certification, because under an allocation failure a matching AUDIT_LIST_RULES enumeration can omit an extra rule, and completeness rests on the trust model.
  - **`filter_digest` (S2-D18 A):** no read-back. The receipt carries `R-FILTER-DIGEST-INTENDED`, with the kernel's one-filter count shown (C10-05). Cost if wrong: an installer bug goes unseen by this check; the probe denials still test behaviour.
  - **Independent verifier** `appliance/verify_gate_receipt.py --receipt --artifacts --manifest`:
    - checks schema exactness, artifact digests and the verdict rule;
    - refuses a numeric `receiverDelta` on an attested row;
    - refuses every `MEASUREMENT_RECORD`.
  - **Native host qualification:** ruling S2-R2 (S14). The host adopts the guest-minted expectations from the first MAC-verified HANDOFF, and every later current check requires equality.
  - **Evidence rules:**
    - the gate run's files live under durable paths in `$RM_EVIDENCE/appliance-<n>/` and its siblings, never under PLAN:476's `/private/tmp/acceptance-synthetic/...` (Q1; RELPLAN:15);
    - only Task 25's receipt is gate evidence;
    - a FAILED verdict is not retried in Task 25; it goes to Task 22's loop and back to Task 24;
    - S1's M4 status statement is made only after Task 26's independent review accepts.
  - **As implemented by Task 15** (`host/Sources/AcceptanceCore/GateReceipt.swift`, `appliance/verify_gate_receipt.py`). Offline evidence only: no receipt written here is gate evidence.
    - **The writer** is `GateReceipt.make(identity:outcome:)`. It is total: every run whose identity is known gets a receipt, written with `write(to:)`.
      - The identity (`GateReceiptIdentity`: the `build.json` record, the host block, the appliance digests, `runId` and `hostStartedAtMs`) is checked before any VM starts. A malformed one is `IDENTITY_DENIED` or `BUILD_RECORD_DENIED`, and no receipt can name that run. Task 14 builds it from the CLI's inputs.
      - Everything else is the run's outcome (`GateReceiptOutcome`), which never throws: Task 13's `SupervisionOutcome`, the kept PROBE_RESULTS rows, the host's RECEIVER_REQUEST log, the `Port4050Receiver` counts, the admission (`GateReceiptAdmission(proof:…)`, with the admitted HANDOFF's checkpoint `lostCount` and the composition's two digests) and the admitted HANDOFF's 12 projection rows. Where `supervise` never ran (an admission failure), Task 14 passes a `SupervisionOutcome` with no checks, the port's TERMINAL after its stop, and the bounded guest stop.
      - The admission is bound to the run (ruling S2-R47): the proof's `runID` must be the identity's `runId`, and its manifest identity must be `appliance.manifestDigest`. Another run's or another manifest's proof is never recorded (`ADMISSION_MISMATCH`).
    - **failureCode.** The writer checks these in order, and the first failing reason is the code:
      1. the run's own failure: the serial port's first failure; else the run's error (a `VMFailure` in upper snake case, a cleanup failure `CLEANUP_UNCERTAIN`, anything else `RUN_FAILED`). A code that breaks the guest's code rule is `RUN_FAILED`;
      2. `ADMISSION_MISSING`, `ADMISSION_MISMATCH` or `PROJECTION_DENIED`;
      3. `PROBE_RESULTS_MISSING` or `OPERATIONS_DENIED`;
      4. `VSOCK_INVALID`, `VSOCK_POSITIVE_ACCEPTS`, `VSOCK_OUTSIDE_WINDOWS`, `VSOCK_ACCEPTS_TOTAL`;
      5. `ADMISSION_LOST`;
      6. `SUPERVISION_INVALID`, `SUPERVISION_INCOMPLETE`;
      7. `TERMINAL_NOT_STOPPED`, `SUPERVISION_GENERATION`, `SUPERVISION_LOST`;
      8. `CLEANUP_UNCERTAIN`;
      9. `GUEST_STOP_TIMEOUT` or `HOST_STOP_FAILED`.

      `failureCode` is `null` exactly when the verdict is QUALIFIED.
    - **Writer tightenings** (fail closed; none is a receipt field):
      - a run with its own failure code is FAILED even when every receipt condition holds (for example, a clock failure at the supervised stop);
      - `cleanup` is `PROVEN` only when TERMINAL's `cleanupStatus` is `PROVEN` and every owned cleanup is proven (`SupervisionOutcome.cleanupProven`); a missing TERMINAL is never `PROVEN`;
      - the guest must power off within `PostTerminalStop`'s bound; a host-initiated stop is FAILED (`GUEST_STOP_TIMEOUT`, `HOST_STOP_FAILED`);
      - `supervision.terminalCode`, `generation` and `lostCount` are TERMINAL's own fields, never `stop_owned`'s status (Task 4 M3), so `STOPPED` with generation 2 (a failed final fence) is FAILED.
    - **Absent and unrepresentable values.** No partial row set is recorded, and every FAILED receipt stays schema-valid:
      - no admission, or another run's: every `admission` field is `null` and `projection` is `[]`. The projection is recorded only with its admission, and only when it is exactly the 12 rows `validateProbes` admits;
      - no PROBE_RESULTS, or a failed join: `operations` is `[]`;
      - no TERMINAL: `terminalCode`, `generation` and `lostCount` are `null`. A TERMINAL sent before the event owner existed also has `generation` and `lostCount` `null`;
      - `hostEndedAtMs` (optional in `GateReceiptOutcome`) and `challengeToHandoffMs` (the initial CHALLENGE's write to its HANDOFF, host monotonic) are `null` when unknown or not a safe non-negative integer;
      - counts the schema cannot carry are written as zeros: `VSOCK_INVALID` (a negative or unsafe count, or `positiveAccepts + acceptsOutsideWindows > acceptsTotal`) zeroes the three port-4050 counts, and `SUPERVISION_INVALID` zeroes `currentChecks`, `verified` and `windowMs`. These receipts are always FAILED, with that code (review M2). Given the receiver's update order and the supervisor's counters, neither case is reachable from Task 13's types.
    - **The join** (scan X15). PROBE_RESULTS row *i* pairs with log entries 2*i* (BEFORE, sequence 2*i*+1) and 2*i*+1 (AFTER, sequence 2*i*+2) of the same operation.
      - A VSOCK row is `COUNTED`: BEFORE count 0, AFTER count 0–255, and `receiverDelta` their difference. An IP row is `NO_NETWORK_DEVICE`, with no count and a `null` `receiverDelta`.
      - The writer also requires 94 rows, unique operation ids of 1–128 printable ASCII characters, and a basis from the probe catalogue's vocabulary.
      - It has no catalogue. A run whose rows differ from the catalogue can be written QUALIFIED; the verifier then refuses it (`VERDICT`). So Task 14's CLI can print QUALIFIED for a receipt the verifier refuses, and Task 25 runs the verifier (the stated cost of scan X15).
    - **Canonical JSON.** Swift uses `SerialJSON.canonical()`. Python uses the standard library's `json.dumps(…, sort_keys=True, separators=(',', ':'), ensure_ascii=True)`, the arguments of the handoff digest's `_canonical` in `guest/topology.py`; the verifier calls it directly because it may not import `guest/`. A receipt is ASCII, so the manifest rule (`canonical_document` in `guest/protocol.py`) gives the same bytes. A test binds all three.
    - **`build.json`** (scan X33). It lies beside `readback.json`, and construction's `finalize` step writes it (Task 18). Under ruling S2-R73 both are in `finalize --out`, the one directory that the host's `--readback` and the verifier's `--artifacts` name (S7).
      - It is exactly the canonical `{"buildRecordSHA256s":[a,b],"commit":…,"version":1}`, with no trailing newline: the two construction jobs' `build-record.json` SHA-256 in replica order (a, b), and the reviewed commit as 40 lowercase hex.
      - Readers: `GateBuildRecord.read(readback:)` (a regular file, never a link, at most 4096 bytes) and the verifier's `read_build_json`.
    - **The verifier** checks the following and reports the first refusal found (review M1: the checks interleave, so this is a list, not an order; for example, a numeric count on an attested row is found inside the schema pass, and the catalogue and size checks come before `NOT_A_RECEIPT`):
      - a measurement record: `NOT_A_RECEIPT`;
      - canonical bytes and the exact schema: `SCHEMA`. This includes `failureCode` `null` exactly when QUALIFIED; the host block (`osBuild` shaped like `26B131`, the launcher's SHA-256 and 40-hex CDHash, entitlements exactly `com.apple.security.virtualization`); two build records; 12 or 0 projection rows (0 without admission); 94 or 0 operation rows with unique operations; and `positiveAccepts + acceptsOutsideWindows <= acceptsTotal`. A value of the wrong type, an array or object included, is `SCHEMA`, never an uncaught exception: types are checked before any set membership, and any `TypeError`, `AttributeError` or `KeyError` out of the schema pass becomes `SCHEMA` (review I1);
      - a numeric count on an attested operation or projection row: `ATTESTED_COUNT`;
      - the residual list: `RESIDUALS`;
      - the artifacts: `ARTIFACT_MISMATCH`;
      - the verdict rule against the receipt's own verdict: `VERDICT`;
      - the probe catalogue, loaded on first use: a missing or unloadable one, or one without exactly 94 operations, is `CATALOGUE_UNAVAILABLE` for every receipt (review M9).

      Its CLI prints the QUALIFIED line and exits 0; otherwise it prints `BOOTSTRAP_CONFINEMENT_FAILED <failureCode>`, or the refusal code, to stderr and exits 78.
      - **Its verdict** also requires the admission to be present and the projection to be exactly the 12 admitted rows (a tightening; admission has already pinned them).
      - **`--artifacts <dir>`** holds the regular files `kernel`, `initramfs`, `base`, `build.json`, `build-record-a.json` and `build-record-b.json`. **`--manifest <file>`** is the manifest `finalize` writes.
        - Ruling S2-R73: `--artifacts` is `finalize --out`, which also holds `manifest.json`, the sidecars and the read-back, so `--manifest` is `<out>/manifest.json`. The verifier reads only its six names there.
        - The manifest's SHA-256 is `appliance.manifestDigest`. It must be a COMPLETE v2 `APPLIANCE_MANIFEST` with `assemblyMode` `NATIVE_ARM64_LINUX` and the v2 composition record, whose `referenceDigest` is `eventReferenceDigest`. Its outputs `base`, `initramfs` and `kernel` carry the receipt's three digests and match the files' SHA-256 and size.
        - The manifest's `provenance.sourceRevision` (the v2 schema's `[a-f0-9]{40}` field) must be `repository.commit` (ruling S2-R47). So Task 18's `finalize` writes the reviewed commit into it, the same commit as `build.json`'s.
        - **The launcher** (Task 17 checkpoint review I1, ruling S2-R74). The manifest's `components` must hold exactly one `hostLauncher` component, whose `sha256` is the receipt's `host.launcherSHA256`; Task 18's `finalize --host-launcher` writes the signed launcher's SHA-256 there (S9). So a receipt written by another launcher, or a manifest that binds none, another or two, is `ARTIFACT_MISMATCH` (`test_receipt_launcher_must_be_the_manifests_host_launcher`). Before this, the host block was checked for its shape only, and a receipt from a stale or unsigned launcher verified. The host makes no such check: the verifier is the trust point. `host.launcherCDHash` is still checked for its shape only here; Task 26 compares it with the CDHash approval A6 names.
        - `eventReferenceDigest` and `coverageDigest` are the SHA-256 of `bootstrap-event-reference-v2.json` and `abi-coverage-v2.json` beside the verifier. `build.json` matches the receipt and the two build records.
        - The verifier reads only these manifest fields (the `hostLauncher` component among them); the manifest's full schema stays with `assemble.py` and the host decoder.
      - **The catalogue.** The verifier loads `tests/guest/confinement_probe.py` by path, under its own module name, on first use, and uses only `PROBES`, `BASES`, `allowed_bases`, `RECEIVER_BASES`, `receiver_shape` and `ATTESTED_PROJECTION_IDS`. That module's body only binds constants, classes and functions; its one guest load runs inside functions the verifier never calls. A test runs the verifier in a fresh interpreter and finds no module from `guest/` or `host/` loaded.
    - **The one-filter count** (C10-05). No receipt field holds an integer filter count, and no schema key is added. The count is shown only through the role facts behind `admission.roleDigest`: each admitted role row carries `seccomp: 2` and `waiting: true`, and the guest sets `waiting` only when the role's `Seccomp_filters` is exactly 1 (`guest/confinement.py:415`, `:1545`). `R-WAITING-MEANS-ONE-FILTER` bounds what that claims.
    - **The vectors** (scan X33). `tests/unit/gate_receipt_test.py` is the `GATE_RECEIPT_EXCHANGE` producer. With that variable set to an absent directory, it writes `gate-receipt.json`: every receipt's writer input, exact bytes and SHA-256, the measurement record, the residual list, the refused identities and the `build.json` forms. Swift reads it as `GATE_RECEIPT_INPUT`, and `receipt_writer_matches_python_vectors` requires byte equality, so the Swift residual list is bound to Appendix B through the Python test, which parses this contract's table.
    - **The write.** Never `/private/tmp`: receipts go to durable paths under the evidence root (review M4).
      - `write(to:)` creates a new file only (it never replaces one and never follows a link). It refuses a resolved parent under `/private/tmp` or `/private/var/folders`, the system temporary areas macOS clears.
      - It syncs the file, then its directory. A failed write or sync removes the partial file.
      - The tests' own TMPDIR lies under the evidence root, so they are not affected.
  - **As implemented by Task 14b** (rulings S2-R48, S2-R49, S2-R50, S2-R51, S2-R56; `HostCLI.swift`, `NativeRun.swift`, `SyntheticRelease.swift`). Offline evidence only: the tests run the CLI over a fake VM and the scripted guest; no receipt they write is gate evidence.
    - **The commands** (scan X32). `acceptance-host` takes exactly these shapes, each path absolute; any other shape of these commands is `usage`, the old five-argument `bootstrap-check` included:
      - `bootstrap-check --manifest <abs> --release <abs> --readback <abs>`;
      - `measure-boot` with the same arguments (S11);
      - `synthetic-release --out <abs>`.

      The bare `bootstrap-check`, `qualify` and `run-synthetic` stay closed (`unavailable`), and `validate-appliance` is unchanged. `main.swift` only prints `HostCLI`'s output and exits with its status.
    - **The inputs** (S2-R51 Q2). The manifest file must be the host's canonical encoding of the manifest: its SHA-256 is the manifest's digest (S2-R49), else `IDENTITY_MISMATCH`.
      - The manifest is a COMPLETE v2 native composition, and its directory holds `base`, `kernel`, `initramfs` and the three sidecars (S7).
      - `--readback` holds `readback.json`, the seven programs and `build.json`.
      - `--release` is `release.json` (below).
    - **`release.json`** (S2-R51 Q4) is exactly the canonical `{version:1, expectedRelease, candidateRelease, publicKey, maxAgeMs, notBefore, releaseDeadline}`. The two releases are RELEASE_RECEIPT frames as JSON objects; `publicKey` is the Ed25519 key as 64 lowercase hex. Anything else is refused as `invalidSignature` (below: the CLI's codes before the run is identified).
      - The candidate is verified at the run's start sample, before any VM.
      - **What "verified" means** (S2-R56 m9). The release authority is built from the `publicKey` and the expected release in the same `release.json`. Verification therefore shows the candidate is *consistent and current*: signed by that key, equal to the expected release in every bound field, and inside its time window. It shows *nothing about provenance*: whoever wrote `release.json` chose the key. No later stage may read "the candidate is verified" as proof of where a release came from.
      - The run's `runId`, `configIdentity` and origins are the verified candidate's.
      - Its limits (`aggregateTunnelBytes`, `idleTimeoutMs`) and its duration (`runTimeoutMs`) come from the manifest's resources. Its expiry is the start's wall time plus that duration, and its first tunnel sequence is 1.
      - The capability is 32 bytes from `SecRandomCopyBytes`, minted in memory for each gate run. It is written only into INIT's body on the serial pipe, never to a file, a log, stdout or stderr. A test reads it from the INIT the guest received and finds it in no output and no file of the run.
      - `measure-boot` mints none, and its INIT carries none (S7; S2-R60 Q2; Task 17 checkpoint review m5, ruling S2-R74). The same scan covers its outputs: stdout, stderr, the measurement record, `measurement-host-log.json` and every other file of the run and of the read-back copy, with a guest that echoes any capability its INIT carries into a MEASUREMENT value, which the record's sanitizer would let through (`measure_boot_sends_no_capability_and_its_outputs_carry_none`). `measure_boot_mints_no_capability` checks that the run's binding holds zero bytes.
    - **`synthetic-release --out <abs>`** writes a fresh `release.json` there. The directory is created only after its existing parent passes the receipt's durable rule (S2-R56 m10); a transient parent is refused (`RECEIPT_WRITE_DENIED`) and nothing is created there. The release has:
      - synthetic origins only: the `https` scheme with the hosts `frontend.acceptance.invalid` and `backend.acceptance.invalid` (the reserved `.invalid` domain never resolves);
      - a random `runId` and `configIdentity`;
      - fixed zero digests;
      - `environment: production`, which is forced by the schema (its only value) and does not mean a production release; the origins, `intendedApp` and `operationId` mark it synthetic (S2-R56 m9);
      - valid for one hour from its issue time.

      It is signed with an Ed25519 key that exists only in memory; a test finds neither the key's bytes nor their hex anywhere in the directory.
    - **The run's identity** is fixed before any VM: `build.json`, the host block (S9), the appliance digests, the release's `runId` and the start's wall time.
      - The appliance digests (S2-R49, Q5) are: `manifestDigest` = `manifest.digest`; the three output digests; `eventReferenceDigest` = the v2 composition record's `referenceDigest`; and `coverageDigest` = the SHA-256 of `appliance/abi-coverage-v2.json`, read through `#filePath`.
      - A failure up to this point prints its code to stderr, exits 78 and writes nothing, since no receipt could name the run.
      - **The CLI's codes before the run is identified** (S2-R56 m7(b)). Up to this point the CLI prints the error's raw value. A `VMFailure` prints in camelCase: `usage`, `unavailable` (a host that is not Darwin arm64, or a closed command), `entitlementMissing`, `invalidEntitlement`, `invalidSignature` (a malformed or unverifiable `release.json`), `binding`, `descriptor` and the rest. An `ApplianceFailure` or `GateReceiptFailure` prints in upper snake case (`INVALID_MANIFEST`, `IDENTITY_MISMATCH`, `RECEIPT_WRITE_DENIED`, `IDENTITY_DENIED`, …). From the run's identity on, the code is the receipt's `failureCode`, always upper snake case (`runFailureCode`).
    - **Where the receipt goes.** `gate-receipt.json` in the release's directory, and the measurement record `measurement-record.json` beside it. Two checks run before any VM, each refusing with `RECEIPT_WRITE_DENIED`:
      - the directory must be durable (the write rule above);
      - a release directory holds one of each record, so a second run with the same release is refused.
    - **Every later path writes the receipt**, FAILED included.
      - **The run's failure code** (S2-R48) is `GateReceipt.runFailureCode(port:error:)` of the port's first failure and the run's error. When the run had none and an inert channel was left unread, it is `INERT_CHANNEL_UNREAD` (S8).
        - **After a signal** (S2-R56 m4), a failure recorded before it keeps its code. That is the port's first failure at the instant the cancellation landed, read before the cancellation becomes visible; otherwise an error the run caught before it. Only a run that had not failed is `CANCELLED`, so a confinement event is never masked by the operator's stop.
      - **The admission** (S2-R48) is the qualification's own admitted proof (`admittedProof`, the initial HANDOFF's, never re-sampled), with the adoption's `lostCount`, `probeEpochDigest` and `fixtureInventoryDigest`. The projection is the adopted HANDOFF's 12 rows.
      - **Where supervise never ran**, the supervision is no checks, the port's TERMINAL after its own stop, and the bounded guest stop (S13).
      - **`guestStop` when no VM ran** (S2-R56 m5). The receipt has no `guestStop` field: only `GUEST_STOP_TIMEOUT` and `HOST_STOP_FAILED` reach it, as failure reasons. Task 15's writer and vectors know only `poweredOff`, `hostStopped` and `hostStopFailed`, so no new value is added. When no VM was made, or it never started, `PostTerminalStop.finish` reports `poweredOff`: "nothing left running", not an observed power-off. Such a run always has its own failure code (`START`, `READY_TIMEOUT`, …), so its receipt is FAILED.
    - **What it prints.** QUALIFIED: exactly `BOOTSTRAP_CONFINEMENT_QUALIFIED <receipt-sha256>` on stdout, exit 0. Otherwise: the receipt's `failureCode` on stderr, exit 78.
      - Either way stderr names the receipt's path and says it is the host's verdict only: `appliance/verify_gate_receipt.py` must accept it before it is gate evidence (Task 15 concern 1).
      - `measure-boot` never prints a verdict. Whatever the run's outcome, it writes its host log and then its record beside it (S7, S11), unless one of those writes fails (corrected by ruling S2-R64, N2; the S7 write order of S2-R63 m1). Then nothing is left behind: a log that cannot be encoded or written leaves no record, and a record that cannot be written removes its log. That run prints the write's code (`RECEIPT_WRITE_DENIED`, or `MEASUREMENT_DENIED` for a log that cannot be encoded) and exits 78. When the guest's TERMINAL was read, it prints `MEASUREMENT_RECORD <sha256>` and exits 0. When none was read (the VM never started, a READY timeout, a signal, …), it prints the run's code to stderr and exits 78 (S2-R56 m3), by the gate run's code rule (`RUN_FAILED` when the run recorded none).
      - **As tightened by Task 16a** (replacing the rule above). `measure-boot` exits 0 only when the measurement completed: all 28 records, then a `MEASURED` TERMINAL, with no failure. Otherwise it exits 78 and prints one code to stderr: the run's own code first (for example `RECORD_DENIED` or `MEASUREMENT_TIMEOUT`); else the code of a guest TERMINAL that is not `MEASURED`; else `MEASUREMENT_INCOMPLETE` after a `MEASURED` TERMINAL that came early; else `RUN_FAILED`. The record still holds every item that arrived. stderr also names the host log's path.
    - **Signals** (Review Focus 4; S2-R56 m8). From the run's identity to its receipt, SIGINT, SIGTERM and SIGHUP (a dropped session is a stop too) are ignored as process actions and delivered through signal sources, dispatch sources in production; the previous actions are restored afterwards. The first one cancels the run:
      - the serial IO fails at its next call; a supervision pause returns within 10 ms and reports itself interrupted, and supervision then ends without another check;
      - the guest is not waited for: the host stops the VM (within S13's bound when a bounded guest wait is already running);
      - the receipt is written FAILED: `CANCELLED`, unless a failure was recorded before the signal (above).

      The signal tests inject the signal sources; no test sends a real signal.
      - **Before the run's identity** (Task 17 checkpoint review m7, ruling S2-R74; the code is unchanged). The signal sources are installed only once `prepare` has returned the run's identity (`bootstrapCheck` and `measureBoot`, `NativeRun.swift`). During `prepare`, which reads and hashes every input, builds the host block and verifies the release, a signal has the disposition the process started with, normally its default action: the command ends, with no receipt and no exit 78 (the "exits 78" above is for failures `prepare` reports, not for signals). No VM exists yet, and no receipt could name the run. The same holds for `measure-boot`, which then writes no record.
- **Owning task:** Task 14 (CLI and native qualification; 14b: the CLI, receipts on every path, signals), Task 15 (receipt and verifier; the `build.json` schema and readers), Task 18 (writes `build.json`), Tasks 25 and 26.

## S13. Supervision schedule

- **Old requirement:**
  - PLAN:472 requires drift supervision "not a one-time canary".
  - S2's residual detects some events only after admission.
  - The first draft's verdict rule let a run qualify while the event owner had latched drift (review C2).
  - CONTRACT C2: initial deadline 120000 ms, current deadline 2000 ms, guest observation window 100 ms; tighten only.
- **Decision:** S2-D21, option A.
- **Reconciliation:**
  - **Schedule** (`SupervisionSchedule { checks: 15, intervalMs: 2000, windowMs: 30000 }`). After the HANDOFF the host issues 15 fresh current challenges, one every 2000 ms of host monotonic time, over 30000 ms.
    - Each is answered within C2's 2000 ms current deadline.
    - Each is verified through the existing resample path: `requireBrowserAdmission()`, or an internal `supervisedCurrent()` that shares `resample` (S2-R1, scan X31).
    - Each current HANDOFF carries a fresh sequence and challenge (scan X21).
    - One failed check fails supervision.
  - **Then STOP:**
    - the guest fences once more with a marker (S2);
    - it stops the event owner with code `STOPPED`;
    - only then does it clean up the roles;
    - forking is allowed again only after `STOPPED`.
  - **Stop result.** `BootstrapEventOwner.stop_owned(remaining_ms)` returns `{status:'STOPPED', runId, generation, lostCount}` after the final marker (S2-R1, scan X5). The composition exposes a read-only `event_state()` for `generation` and `lostCount` (scan X30).
  - **TERMINAL** carries `{version:1, code, generation, lostCount, cleanupStatus, currentChecks}`, followed by power-off (S6). A terminal event inside the window sends TERMINAL with its code without waiting for the host, after the guest's bounded stop (up to the 60 s cleanup end; Task 12 review m3, S7), and the verdict is FAILED.
  - **As implemented by Task 13** (`BootstrapSupervisor.supervise(qualification:)`, `host/Sources/AcceptanceCore/BootstrapSerial.swift`). Offline evidence only.
    - Check *k* (1–15) is issued at *anchor* + *k* × 2000 ms of host monotonic time. The *anchor* is the arrival of the guest's last admission record, the initial PROBE_RESULTS.
    - Each check is the qualification's own resample, through `requireBrowserAdmission()` (scan X31): a fresh challenge, a fresh HANDOFF, verification, and the challenge consumed within C2's 2000 ms.
    - One failed check fails supervision. The qualification has then already latched, which stopped the serial port: STOP, then TERMINAL, kept for diagnostics.
    - After the fifteenth check the STOP is the host's own terminal decision (`stopSupervised()`, through `latch`). The shared 60 s cleanup end starts there, and every owned lifecycle stops through it.
    - Either way the host then waits at most 10000 ms for the guest to stop, and stops it itself if it does not (S6).
    - **On every terminal path** (S2-R42). The bounded wait (`PostTerminalStop.finish`) must run on every terminal path, not only after supervision. Admission failure is one such path, and there `supervise` never runs. Task 14 owns that wiring.
      - *As implemented by Task 14b* (`NativeRun.swift`). Where `supervise` never ran (a READY timeout, a refused admission, a failure before it), the native run first makes the port's own stop. That is a no-op when admission's latch already stopped it; otherwise it sends STOP and reads TERMINAL within 60000 ms. Then the run calls `PostTerminalStop.finish` on the VM, and stops the VM from the host if it still runs.
      - Once the run is cancelled by a signal, the guest is not waited for, and the host stops the VM: at once when the signal came before the bounded guest wait began. A signal that arrives during the production 10000 ms wait is honoured only when that wait ends, so the host stop comes at most 10000 ms late (Task 17 checkpoint review m2, ruling S2-R74; the code is unchanged). `NativeGuestStop` looks at the cancellation only on entry, and `VZNativeVirtualMachine.guestStopped` polls only whether the VM stopped. The test fake's wait returns at once, so no test sees the delay. The receipt is still written, FAILED.
      - When no VM ran, `PostTerminalStop.finish` reports `poweredOff` (S12, S2-R56 m5).
    - **Monotonic waits** (S2-R56 m2; Task 14b fix round 1, `BootstrapSupervisor.swift`, `NativeHost.swift`).
      - Check *k* is issued no earlier than *anchor* + *k* × 2000 ms of host monotonic time. After each pause the supervisor reads the monotonic clock again and pauses again until the target, so a pause that returns early (for example a wall-clock step) cannot advance a check.
      - The production supervision pause and the VM's bounded guest-stop wait run on `ContinuousClock` deadlines, in relative slices of at most 10 ms; neither waits on a wall-clock date.
      - A pause that reports itself interrupted (the run was cancelled, S12) ends supervision at once with `cancelled`, before another check.
    - **The drift path waits for the port's stop** (S2-R44, Task 13 re-review N1; Task 14b, `BootstrapSupervisor.swift`). After its terminal decision, `supervise` makes the port's own stop with what is left of the shared cleanup allowance, and only for the qualification's own port (M9). If another thread's latch is still inside that stop, waiting for TERMINAL, this waits for it. TERMINAL is therefore read before the bounded guest stop begins. `cleanupProven` is read after that wait.
      - **The cleanup state is not necessarily settled then** (Task 17 checkpoint review m1, ruling S2-R74; corrects "and the cleanup state settled"; the code is unchanged). The port's stop returns once the drift thread's latch releases the port's I/O lock. That latch then still has to lower its count of pending lifecycles and stop the composition's event checkpoints (`VMHost.swift`: the port is stopped first). `cleanupProven` (`!qualification.cleanupUncertain`) can therefore still see the latch in progress, and a drift-path receipt may say `cleanup: UNCERTAIN` even when TERMINAL proved cleanup. That is a diagnostic only: the drift-path receipt is FAILED whatever its cleanup reads. `supervisor_waits_for_the_drift_stop_before_the_bounded_guest_stop` binds the TERMINAL read only.
    - **What is counted and checked** (S2-R41):
      - `currentChecks` counts a check only once its CHALLENGE was written (M8). So `verified == currentChecks == 15` means fifteen challenges sent and fifteen answers verified. A check refused before its CHALLENGE is not counted.
      - The supervisor supervises only the qualification's own probe and lifecycle port (M9).
      - A host clock failure at any supervision instant, the stop's included, fails supervision; it is never logged as an instant (M7).
    - `SupervisionOutcome` carries the checks issued and verified, the window, the guest's TERMINAL, whether every owned cleanup is proven, and how the guest stopped. Task 15 builds the receipt's supervision fields from it.
  - **Initial challenge.** It keeps C2's 120000 ms deadline on host monotonic time. An overrun during the probe epoch or role start is a distinct terminal, never widened (CONTRACT C2, R4). M15 measures the probe epoch and `begin()` durations.
  - **Window length** is a plan choice. The owner may lengthen it, but not by changing one constant (Task 17 checkpoint review m6, ruling S2-R74; corrects "by changing one constant (`SupervisionSchedule.standard`), with no other code change"). The number of checks lives in four places that change together:
    - `SupervisionSchedule.standard` (the host's schedule, with its `intervalMs` and `windowMs`);
    - `GateReceipt.requiredChecks` (the receipt writer's rule);
    - `REQUIRED_CHECKS` in `appliance/verify_gate_receipt.py` (the verifier's rule);
    - S12's verdict rule (`verified == currentChecks == 15`) and this clause's schedule line.

    `the_required_check_count_is_one_number_in_every_place` (`GateReceiptTests`) binds the four, so changing one alone fails that test, not only every run (`SUPERVISION_INCOMPLETE`, or the verifier's `VERDICT`). The Python reference writer (`tests/unit/gate_receipt_reference.py`) spells the number as well, and the GATE_RECEIPT vectors bind it to the Swift writer. A longer window means a longer run and more exposure to the 20-minute run cap (S2-D21 option B).
  - **Effect on the residual:** it narrows `R-INFLIGHT-PRODUCER` (S2); it does not close it.
- **Owning task:** Task 4 (fenced stop), Task 12 (guest side), Task 13 (host schedule), Task 14b (every terminal path; the drift path's wait), Task 15 (verdict).

## S14. Establishing the seven installed programs

- **Old requirement:**
  - `BootstrapHandoff.verify` requires a `BootstrapExecutableAuthority` (`VMHost.swift:593-595`, `:652-656`). Its native constructor needs `InstalledExecutableInventory.pins(manifest:)` (`:196-201`).
  - `InstalledExecutableInventory` has only a private initializer, and its source says "No native population adapter/factory exists" (`VMConfiguration.swift:232-260`; compA M-5).
  - `ValidatedExecutableMembers` has only `offline(...)`, which never constructs `InstalledExecutableInventory` (`:205-221`).
  - Linux tools on the Mac are excluded (DESIGN:44).
  - CONTRACT C10 carries the unguarded legacy `activateBrowser`.
- **Decision:** S2-D20, option B; Q11, as widened by ruling S2-R2.
- **Reconciliation:**
  - **Construction-side read-back.** After `mke2fs`, the recipe reads the seven installed files back out of the built image with `debugfs -R 'dump -p …'`, with no mount, and writes `readback.json` = `{baseSHA256, files:{path:{sha256,size}}}`.
  - **Exactly two native inventory constructors (Q11):**
    - `ValidatedExecutableMembers.native(manifest:records:bytes:)`, with a native origin: `enum MembersOrigin { case offline(OfflineInstalledExecutableInventory), native(manifestDigest: String) }`. The existing `offline(...)` keeps `.offline` and still never constructs `InstalledExecutableInventory`.
    - `InstalledExecutableInventory.native(members:appliance:readBack:)`. It refuses offline-origin members and requires:
      - `assemblyMode == "NATIVE_ARM64_LINUX"`;
      - `readback.json`'s `baseSHA256` equal to the verified base artifact;
      - each file retained as a `RetainedArtifact`;
      - each file byte-equal to its member record.

    Tests execute `pins(manifest:)`.
  - **The sidecar.** `records` come from `finalize`'s sidecar `executable-members.json`: `{version:1, manifestDigest, inputsDigest, baseIdentity, members:[7 × {componentId, artifactSHA256, memberPath, memberSHA256, sizeBytes, installedPath}]}`, in the fixed mapping order. It is derived on the Mac from the verified input archives and the payload, and one shared vector binds producer and consumer (S2-R1, scan X18). As implemented by Task 18c, `finalize` derives it from its 20 validated components and requires each member to equal run-a's `readback.json` entry and its population entry before writing (S9).
  - **Runtime check:**
    - INIT carries the seven pins (S7);
    - the trusted bootstrap hashes each installed program before any exec (`pin_programs`, `guest/confinement.py:1146`), and a mismatch is `PIN_MISMATCH`;
    - the handoff's role rows are checked against the same pins (`validateRolesV2`).
  - **Ruling S2-R2 (scan X2): the native host qualification.**
    - A `NativeBootstrapComposition` adopts the guest-minted `probeEpochDigest`, `fixtureInventoryDigest`, `proxyRuntimeId`, `eventSourceId` and `originalRoleRuntime` from the first MAC-verified HANDOFF (trust on first use).
    - `rolePolicyDigest` (from the manifest) and `epoch` are fixed by the host.
    - Every later current check requires equality.
    - A native population authority wraps `InstalledExecutableInventory.native`.
    - This widens Q11 by exactly these items.
    - **Why:** the guest bootstrap is inside the trust model (AMEND:23-29), and the host has no independent source for guest-minted values.
    - **Cost if wrong:** a guest-chosen expectation is accepted once, bounded by the MAC and the current checks.
    - **Status:** a controller ruling, surfaced to the owner and kept on 2026-11-28 ("Keep it (Recommended)").
  - **`activateBrowser` guard.** The legacy `activateBrowser` (`VMHost.swift:933`) gets its `composition != nil` guard with the native constructor, and it is rejected without a composition or a native constructor (C10-60).
  - **Residual:** `R-POPULATION-BY-BUILD-READBACK`. Static ownership rests on the construction environment, reduced by S5's two-run reproduction.
  - **As implemented by Task 14a** (rulings S2-R50, S2-R51; `VMConfiguration.swift`, `NativeSidecars.swift`, `VMHost.swift`). Offline evidence only: no VM, no VZ machine object, no `validate()`.
    - **Run configuration (scan X17).**
      - `inspectionConfiguration()` and `inspect(_:)` are unchanged, as is their test.
      - `runConfiguration()` returns a `VMRunConfiguration` with the same fixed objects plus two run devices:
        - exactly one virtio block device over the retained base, a read-only `VZDiskImageStorageDeviceAttachment(url:readOnly:true)`;
        - the one serial port, attached with `VZFileHandleSerialPortAttachment` to two private pipes the call itself creates (`PrivateSerialPipes`, every end close-on-exec, each end's FIFO identity recorded).
      - `inspectRun(_:)` requires exactly these:
        - one read-only disk image of the base;
        - the port's attachment, those pipes' own handles, still open and unchanged;
        - every inspection-shell rule.

        The shell's drift mutations are tested on the run variant too, with the run variant's own.
      - VZ refuses a disk image that is not whole 512-byte sectors ("format is not recognized"), so the native test vector's base is the synthetic base zero-padded. A real ext4 image is whole sectors.
    - **The members (scan X18).**
      - `executable-members.json` is `{version:1, manifestDigest, inputsDigest, baseIdentity, members}`: seven rows `{componentId, artifactSHA256, memberPath, memberSHA256, sizeBytes, installedPath}` in the fixed mapping order (`EXECUTABLE_MAPPING`, `OfflineInstalledExecutableInventory.mapping`).
      - Its reader binds `manifestDigest`, `inputsDigest` and `baseIdentity` to the verified manifest. Its writer is `assemble.executable_members_sidecar`, from `derive_executable_members` (S7 above for the shared vector).
      - `ValidatedExecutableMembers.native(manifest:records:bytes:)` requires these, else `ARTIFACT_MISMATCH`:
        - each row is the fixed mapping's row at its position;
        - each row names its manifest component's artifact;
        - a direct member (no member path) is that artifact, same SHA-256 and size;
        - every read-back byte set hashes and sizes to its row.

        The origin is `.native(manifestDigest:)`; `MembersOrigin` replaces the offline-only origin, and `offline(...)` keeps `.offline`.
    - **The inventory.** `InstalledExecutableInventory.native(members:appliance:readBack:)` requires, in order:
      - native-origin members (else `QUALIFICATION_UNAVAILABLE`);
      - `requireNativeComposition()` (scan X26: here and on the native composition, never in the shared `requireComposition()`);
      - members of this manifest and `assemblyMode` `NATIVE_ARM64_LINUX` (else `IDENTITY_MISMATCH`);
      - `readback.json`'s `baseSHA256` equal to the verified base artifact (else `IDENTITY_MISMATCH`);
      - an exact `readback.json` (else `INVALID_MANIFEST`) listing each program with its member's SHA-256 and size;
      - each read-back file retained as a `RetainedArtifact`: hashed against its member record, single-linked, never a link, no write or set-id bit (else `ARTIFACT_MISMATCH`).

      A read-back file lies in the read-back directory under its installed path's last component; the seven names are distinct (`assemble.READBACK_NAMES`, `NativeSidecar.readBackName`). The tests execute `pins(manifest:)`, and a file changed after construction is `INPUT_CHANGED` there.
    - **The native composition (S2-R2).** `NativeVMHost.qualifyBootstrapPopulation`, `composeBootstrap` and `bootstrapCheck` admit through the offline composition's own admission (`admitComposition`, the same `BootstrapQualification` and `BootstrapHandoff.verify`), over the serial port as probe and lifecycle.
      - **Population.** The native population authority wraps `InstalledExecutableInventory.native`. Its pins are the qualified `BootstrapExecutableAuthority`'s, and every recheck re-runs the inventory's pins.
      - **Adoption.**
        - The expectation is adopted from the initial HANDOFF only after its envelope is canonical, version 2, and MAC-verified under the run's topology-admission key. One helper, `BootstrapHandoff.authenticatedPayload`, makes that envelope and MAC check for both adoption and `verify` (ruling S2-R53 M3).
        - What is adopted: `probeEpochDigest`, `fixtureInventoryDigest`, `proxyRuntimeId`, `eventCheckpoint.sourceIdentity` (and `lostCount`), and the original `roleRuntime`. The role rows are kept as a canonical copy that passes `validateRoleRuntimeV1` against itself.
        - The same HANDOFF is then verified in full against that expectation.
        - The adoption is committed only when admission completes, as its last step before returning the qualification (`admissionCompleted`; ruling S2-R53 M1). A refused HANDOFF, or an admission that fails later (for example after the lifecycle began), adopts nothing, and `NativeBootstrapComposition.adoption` stays nil. S2-R48's receipt fields read it as the admitted HANDOFF's.
        - Every later current check requires equality with the adopted values.
      - **Host-fixed values** (S2-R51 Q3):
        - `rolePolicyDigest` is the manifest's `rolePolicy` component SHA-256 (`NativeBootstrapComposition.rolePolicyDigest(for:)`), the value INIT carries. The guest only carries it as an identity the bootstrap and the proxy both assert (`proxy.py` compares it with the binding), and never recomputes it.
        - `epoch` is 1: each run already has a fresh `runId` and capability.
        - `generation` is 1, and the profile is NETWORKLESS_V1.
      - The host keeps its own record of the guest event owner's checkpoints: one capture at a time, each checkpoint above the last, stopped at the terminal decision.
    - **`activateBrowser` (C10-60).** It now has the `composition != nil` guard, so a literal-wire qualification is refused before any capture or preparation and is terminal afterwards.
      - Offline and native composition qualifications still activate.
      - 18 existing activation tests that admitted through the literal-wire path now admit through an offline composition with the same run, lifecycle and clock (`activationQualification`, or the same composition built by hand in one place); their activation path is unchanged. A nineteenth, the observed-values check in `v1_host_challenge_is_one_use_and_host_deadline_bound`, keeps the literal-wire admission and now reads its initial proof, since that path has no current check any more.
  - **As implemented by Task 14b** (ruling S2-R50; `NativeHost.swift`, `NativeRun.swift`). This is the native VM path that runs this qualification. Offline evidence only: no `VZVirtualMachine` is created or started in any test.
    - **The VM-factory seam.** The native run makes the run configuration (the read-only base and the private serial pipes, S7), takes its device attestation, and hands that configuration to a `NativeVMFactory`.
      - The device attestation must show no network device, else the run stops before the VM exists (`DESCRIPTOR`). Only then is every IP receiver row answered `NO_NETWORK_DEVICE`.
      - **The production factory checks the configuration again** right before it would make the VM (S2-R56 m6), since a `VZVirtualMachineConfiguration` is a mutable object. First the device attestation (no network device, `DESCRIPTOR`), then `inspectRun` (exactly the inspected run configuration: one read-only base, the run's own intact serial pipes, the inspection shell; `POLICY`). For that check, `VMRunConfiguration` keeps the appliance it was made from. A test drives the production factory with a drifted configuration and sees the refusal before `validate()` or any `VZVirtualMachine`.
      - The production factory then validates the configuration and creates the `VZVirtualMachine` on its own private serial queue. Start, the port-4050 listener and the host stop all run on that queue; creation and `validate()` need the entitlement, which was checked first (S9).
      - The tests inject a fake VM over the scripted guest.
    - **The native order** (S7): the population is qualified and the composition made before the VM starts; INIT follows READY, then admission and supervision.
    - **The admitted proof.** `BootstrapQualification.admittedProof` is the admission's own proof, kept read-only, so the receipt's admission fields need no extra recheck (S2-R48).
    - **The hash budget** is S7's; the composition before INIT is what keeps the INIT gap at three base hashes.
  - **Cost if wrong:** about 4–5 days for S2-D20 option A (a repository ext4 reader), if the owner wants Mac-side independence.
- **Owning task:** Task 14a (constructors, sidecar readers, native composition, guard; ruling S2-R50), Task 14b (the native VM path and the CLI), Task 18 (read-back and sidecar writers' callers), Tasks 19 and 24 (constructions).

---

## Rulings cited

**Plan rulings Q1–Q12** (Stage 2 plan, "Rulings on conflicts between the decisions and the code"):

| # | Ruling | Clause |
|---|---|---|
| Q1 | PLAN:476's `/private/tmp/acceptance-synthetic/...` paths become durable paths under `$RM_EVIDENCE/appliance-<n>/` (RELPLAN:15). | S12 |
| Q2 | The signing identity is `-` (ad hoc), recorded at stop A4. | S9 |
| Q3 | The native `audit_abi_termination` checks only the SIGSYS wait status; the audit binding is the parent-registered expectation. | S1, S4 |
| Q4 | The v1 pins are at schema `:524` and test `:35`, not `:523` and `:34`; the values are unchanged. | S3 |
| Q5 | C10's "Stage 2" means the whole native stage; S3 and S4 items are carried. | Carried list |
| Q6 | The bootstrap's `__main__` only loads `bootstrap_entry.py` by path and calls `main(argv)`; modules are reached through topology's confinement module. | S6 |
| Q7 | `select_native_kernel`'s coverage literal `7c8714c9…9898` (`guest/confinement.py:1038`) stays unchanged; it is an identity literal. | S3 |
| Q8 | PID 1 exiting panics the kernel; the bootstrap powers off after TERMINAL. | S6 |
| Q9 | In Stage 2 the bootstrap owns `hvc0`; the Stage 4 credential frame follows admission. | S7 |
| Q10 | The bootstrap waits only on owned pids; any other child of PID 1 at a current check is terminal `ORPHAN_REPARENTED`. | S6 |
| Q11 | Task 14 adds exactly two native inventory constructors and no others (widened by S2-R2). | S14 |
| Q12 | An inert set of 33 broker pipes plus one inert `.terminal` pipe; no broker process; the serial channels are the real VZ pipes. | S8 |

**Controller rulings** (SDD ledger, 2026-11-28):

| # | Ruling | Clause |
|---|---|---|
| S2-R1 | Adopt the scan's rulings X1–X38 exactly as written in its §6. They resolve plan-internal conflicts without changing any approved decision. Each one that touches a clause is cited there as "S2-R1, scan Xn" or "scan Xn". | S1–S14 |
| S2-R2 | Scan X2: the native host qualification adopts guest-minted expectations on first use, with host-fixed `rolePolicyDigest` and `epoch`. It widens Q11 by exactly those items. | S12, S14 |
| S2-R3 | Scan X16: measurement observation hooks under a `MeasureSeal` that holds no admission key. | S11 |
| S2-R4 | Scans X3 and X19: Phase 1 runs strictly sequentially, in the order 1–13, 15, 14, 16, 17, with one Swift build at a time. | — |
| S2-R5 | Each implementer and reviewer reads the scan findings that name their task, with the matching §6 rulings. | — |
| S2-R6 | Task 1 review I-1: every Phase 4 contract amendment needs separate owner approval, tightenings included. The owner's approval record outranks the plan's "tighten freely; widen only with the owner". | Preamble, S11, Amendments from measurement |
| S2-R7 | Task 1 review m-1: the P15 bullet names S2-R2's widening of Q11, which the owner surfaced and kept on 2026-11-28 ("Keep it (Recommended)"). | Scope and no-weakening |
| S2-R8 | Task 2 stop: the spans in `kernel/seccomp.c`, `fs/coredump.c`, `arch/arm64/kernel/ptrace.c`, `net/core/sock.c` and `net/core/datagram.c` are covered by the owner's approval of S2-D2 and S2-D3, which name them. | S3 |
| S2-R9 | Task 2 records the owner's two Task 2 stop decisions (the member allowlist extension and `R-UEVENT-PRE-SEQNUM-DROP`) in this contract; owner-approved text, not a Phase 4 amendment. | S3, Appendix B |
| S2-R10 | The Task 1 contract check is copied for Task 2 with only its expected Appendix B list updated to the owner-approved residuals; the Task 1 copy stays as its evidence. | Appendix B |
| S2-R11 | The reference review's conditions C1–C5, C8, C9 and C11 are applied as text changes to v2; C5 also pins `COREDUMP=y` with `EXPERT` unset in the kernel fragment. | S3, S5 |
| S2-R12 | Task 2 concern 1: no new residual for a syscall in flight at rule installation. `R-INFLIGHT-PRODUCER` names it, and the install order mitigates it: the event factory binds only after `ROLES_WAITING`, when every role is blocked in an unaudited read. Applied by Task 4. | S2, Appendix B |
| S2-R13 | Task 2 concern 2: the lost counter is compared with 0, not "unchanged"; this only tightens. Applied by Task 4. | S2 |
| S2-R14 | The `include/linux/coredump.h` and `fs/Kconfig.binfmt` citations stand under S2-R8's scope: they substantiate S2-D4's 1701 record. Producer-classification members stay under AMEND:166 and the owner. | S3 |
| S2-R15 | The nexthop-object flush is a trust-model limit, not a relevant AMEND:166 producer: it needs CAP_NET_ADMIN, which no role holds, and the bootstrap creates no nexthop objects; `net/ipv4/nexthop.c` is cited under S2-R14's scope. | S3 |
| S2-R17 | Task 3 concern 2: install keeps the native port's fixed setup sequences 1 and 2; the event owner's own audit-request and marker sequences start above them and never collide, and a test binds it. Applied by Task 4. | S2 |
| S2-R18 | Task 4 review M1: a `SECCOMP_ARCH_KILL` result fails the probe epoch closed (`KILL_EXPECTATION_UNAVAILABLE`) instead of registering an expectation. No reviewed AArch32 record shape exists (no `killSyscall`; the AArch32 audit arch is not covered), and the branch is unreachable with `CONFIG_COMPAT=n`. A tightening of S2-D4 A's text, to surface at the next owner stop. | S4 |
| S2-R19 | Task 4 review M2, M4, M6, M8: the marker fence takes its poll bound from the native port; the stop clamps the cleanup end before its final fence, which never runs past the caller's cap; one health check after the final marker requires the lost counter to be 0 before STOPPED (a tightening); this table is in numeric order. | S2, S13 |
| S2-R20 | Task 5 concern C1: each confinement instance loads its own storage instance and seals its native port gate once, replacing the shared per-process instance and its "storage module identity mismatch" check (named under P15); the task reviewer confirms no substitution path opens. | S6, Scope and no-weakening |
| S2-R21 | Task 5 concern C2: the native storage policy's `tmpfs_inodes` is 4096, and init mounts `/run` and the crash tmpfs with exactly `nr_inodes=4096`; provisional and unmeasured, Phase 3 measures it and Task 23 may tighten it with owner approval. | S6 |
| S2-R22 | Task 5 concern C3: the kernel fragment adds `CONFIG_SWAP=y` with no swap device configured (`swapon` needs `CAP_SYS_ADMIN`, which no role holds), so `/proc/swaps` exists and the unchanged no-swap checks can pass; neither check accepts a missing file. Task 18 carries it. | S5 |
| S2-R23 | Task 5 review I1, M1, M2, M4, M5 and M6: the gated storage qualification takes the storage module from the harness confinement (`port.storage is topology._CONFINEMENT.storage`) and loads none, with an offline wiring test; S6 names the two facts the observer does not observe (`save_restore`, host authority; `hibernation`, a swsusp proxy whose authority is `CONFIG_HIBERNATION` unset); `HIBERNATION` joins S5's not-set list (a tightening); the gated unreadable-directory case lists that directory through the native port; the port contract says chmod is natively `fchmodat2` with `AT_EMPTY_PATH`; over the sealed bindings the cleanup frame's `policyDigest` must equal `NATIVE_POLICY`'s (a tightening). Review M3 (the manifest's `tmpfsInodes` equal to 4096) is carried to Tasks 11 and 18. | S5, S6 |
| S2-R24 | Task 6 review I1: `NativeGuestDeviceSource` attests `VIRTIO_BLOCK_READ_ONLY` only when the `virtio_blk` device holds exactly one `vd[a-z]+` disk whose `ro` attribute reads exactly `1\n`, opened with the port's flags and read through its bounded reader; anything else is `DEVICE_DENIED`. It is the device source's one read beyond `NATIVE_OBSERVATION_PATHS` (not added to that position-indexed tuple). M20 records `ro`; `ro` reading 0 at measurement is an owner stop, never a reason to drop the check. A tightening. | S6, Appendix A |
| S2-R25 | Task 7 review I1, M1 and M2. S10 records the Node identity-class rule: inert while profiles are empty, its P15 analysis, and the WAITING code change (`FD_DENIED` → `NATIVE_CURRENT_INVENTORY_UNAVAILABLE` for `NODE_*` rows under an empty profile). It is tightened now on both twins: (a) all anonymous-inode Node rows share one identity; (b) at most one read row and one write row per pipe inode; (M1) a Node role holds only Node kinds above FD4, and the table is checked to be well formed; (M2) the unbound attestation refuses a profile pipe row whose link equals FD3's or FD4's. (c) Pipe pairing (self-pipes only) is decided in Task 23 from M12 data, with the owner. | S10 |
| S2-R31 | Task 9 concern 1: the fixture-authority contract grows from 10 to 12 methods, `place_foreign_fixture` (the foreign-uid target process must be made before the family drops its credentials) and `release_unix_targets` (no P54 listener may outlive its family, since admission requires an empty `/proc/net/unix`). Both have effects only in the sealed native authority, and neither widens what a family can reach. | S1 |
| S2-R32 | Task 9 review I1, I2, M1 and M2. (I1) Before `place_foreign_fixture` returns, the family waits, still root and bounded at 2 s, for a readiness byte that the target writes on an `O_CLOEXEC` pipe after its uid and dumpable steps; otherwise `FOREIGN_IDENTITY_UNAVAILABLE`. Both ends are closed before the attempt. (I2) In `run_confined`, a release failure never replaces an in-flight failure; on that path the release is best effort, so a `ProbeCleanupFailure` keeps its family (P15). (M1) S1 reconciles the old target-process wording with the placement set, and drops "once its targets were confirmed again" for failure paths. (M2) The donor wording says the native donor never accepts or sends, so a reached donor fails closed on the 2000 ms result deadline; the P54 residual stays explicit. | S1 |
| S2-R33 | Task 5 review M3, done in Task 11. The manifestVersion-2 policy admits `resources.tmpfsInodes` of exactly 4096 (was 1024..65536). That is `storage.NATIVE_TMPFS_INODES` and the init's `nr_inodes` on `/run` and the crash tmpfs, bound by one test. The legacy manifestVersion-1 block is unchanged. The Swift host reads the same schema file, so its decoder narrows with it. A tightening. | S6 |
| S2-R34 | Task 11 concern C1. The init opens `/dev/hvc0` without `O_CLOEXEC` and never closes it, so the raw tty survives the exec as the bootstrap's FD3; hvc's `TTY_DRIVER_RESET_TERMIOS` would otherwise reset it to echo and ISIG on the next open. The bootstrap consumes FD3 as the serial channel and also holds FD4, so the event owner's owned-descriptor rule (5..4095) holds. Task 12 carries both; a test pins FD3 at the exec. | S6 |
| S2-R35 | Task 11 review I1 and M1–M4. (I1) The production init port honours `O_CLOEXEC` exactly: `os.open` always returns a non-inheritable descriptor (PEP 446), so `LinuxInitCalls.open` calls `set_inheritable(fd, not flags & O_CLOEXEC)`. Without that, hvc0 closed at the exec and S2-R34 did not hold. A test of the real port and a mutant bind it. (M1) `LinuxInitCalls.dup2` makes its target inheritable, since `os.dup2(fd, fd)` keeps close-on-exec; the recorder models the same-descriptor case, with a no-console test. (M2) The power-off catches every `BaseException` around `reboot`, so PID 1 never exits. (M3) 0700 is the mode storage admits for each role's crash root; the tmpfs root itself is checked only by M03, and a Task 12 `check_appliance` mountinfo and stat check is an optional carried tightening. (M4) S6's steps match `init.py`'s ten. | S6 |
| S2-R36 | Task 12 concern C1. The native PROXY child (`guest/proxy.py` `inherited_main`) has no admission policy, so it refuses admission right after WAITING and never becomes READY, and every real GATE run would end inside `begin()`. A new Task 12b, "native PROXY child admission policy", runs after Task 12 and before Task 13. A read-only design agent first derives the policy's source and interface from contract C5 (E4) and the design; the controller rules, and a needed owner decision becomes an owner stop. Task 12 does not change `proxy.py`. | S7 |
| S2-R37 | Task 12 concern C2. INIT carries `proxyPolicy` (origins, firstSequence, limits and the proxy runtime identity) as recorded in S7, provisionally, subject to Task 12b's design. `qualify_topology_authority` needs the proxy's NativeAdmissionPolicy, which the earlier INIT schema could not build. Task 13's host sends it from its RunConfiguration binding and limits. | S7 |
| S2-R38 | Task 12 review minors, routed. Done in Task 12b: (m5) `confinement.py`'s `__main__` guards the load of `bootstrap_entry.py`; on a failure it exits 78 off the guest, and as PID 1 powers off through the init's own port or parks, never exits; (m6) the TERMINAL code filter admits at most 48 characters with at least one outside `A`–`F` and `0`–`9`, so no hex value is echoed; (m7) FD3 is drained with `tcdrain` before the power-off, and a failed drain still powers off. m1 and m4 are carried to Task 16, m2 and m3 to Tasks 13 and 15. | S6, S7 |
| S2-R39 | Task 12b. The design notes' rulings R-12b-1 to R-12b-10 are adopted as written; R-12b-1 rests on the owner's decision of 2026-11-30, "Adopt from the pipe (Recommended)". The native PROXY child audits its own process facts and program digest before WAITING, then adopts its policy from the bootstrap's v2 initializer through one sealed, one-use constructor; its nested `runtimeIdentity` must equal its own program digest. INIT `proxyPolicy` is final with five keys, validated with the proxy's own bounds, and the runtime identity is the proxy program's pin. This departs from AMEND:128's letter; S7 records the old requirement, the decision and the reconciliation, and the P15 bullet names each removed or loosened check. | S7 |
| S2-R40 | Task 13 review I2 (the plan-mandated part). The brief's `Port4050Receiver.handle(stream:)` stays, as the composition of a non-blocking `accept(stream:)`, which counts the accept, attributes it to the open window and marks it in flight, and a blocking `read(_:)`. A single blocking call cannot be wired to the VZ accept delegate without a timeout failure or a race. Task 14 attributes synchronously in the VZ delegate and reads off the VZ queue. The VZ ordering is an inference, confirmed at Task 14 and M27. | S8 |
| S2-R41 | Task 13 review minors, done in its fix round.<br>• **M1:** the serial port's failure and drift state sit under their own small lock; nothing calls out under the I/O lock; no getter waits behind a capture.<br>• **M2:** tested from another thread.<br>• **M3:** S8 records the 19-byte read cap.<br>• **M6:** `SerialJSON.foundation` is test-only and throwing.<br>• **M7:** a supervisor clock failure is a recorded failure, never an instant of 0.<br>• **M8:** a check counts only once its CHALLENGE is written.<br>• **M9:** the supervisor supervises only the qualification's own port.<br>• **M10:** `stopCleanupMs` is bound, and S7 records the stop-budget margin (fail closed).<br>• **M11:** the receiver's close waits on the monotonic clock.<br>• **M5:** a separate move-only commit splits `BootstrapSerial.swift`. | S7, S8, S13 |
| S2-R42 | Task 13 review routes.<br>• **Task 14:** enforces `unreadAtClose == 0` at the run's stop; runs `PostTerminalStop.finish` on every terminal path, admission failure included; confirms S2-R40's VZ ordering.<br>• **Task 15:** the verdict also requires `vsock.acceptsTotal == 1` (a tightening). | S8, S12, S13 |
| S2-R43 | The provisional host bounds are the READY wait, 60000 ms, and the post-TERMINAL guest-stop wait, 10000 ms. Phase 3 measures both, and raising either is an S2-R6 amendment. The host-side tightenings are `POSITIVE_DELIVERY_MISSING` (the initial HANDOFF requires exactly one positive delivery) and a JSON nesting depth of 512 (deeper bodies are refused). | S6, S7, S13 |
| S2-R44 | Task 13 re-review N1 and N2, routed to Task 14. N1: on the drift path, call `port.stopOwned(deadline:)` with the remaining cleanup allowance before `PostTerminalStop.finish`, then read `port.terminal` (diagnostics only; Task 14b). N2: an attribution records its receiver and another receiver refuses it; an attribution still unread at close's timeout has its stream closed (Task 14a). | S8, S13 |
| S2-R45 | Task 15 concern 3. The verifier's own `json.dumps` call, with the handoff rule's arguments, stands, bound by a test against the guest helper: S12 requires the verifier to be independent, and that outranks the carry's "reuse the helper". | S12 |
| S2-R46 | Task 13 concern 1. INIT's 94 catalogue rows and helper-sample digests reach the host in a `finalize` sidecar, `receiver-catalogue.json`, written by Task 18 and read by Task 14a; one shared vector binds both. Its rows carry `ReceiverCatalogueEntry`'s fields `{probeId, operationId, helperSample}`, the host deriving shape and endpoint. The host binds `manifestDigest`. The manifest carries no helper-sample identity, so the sample digests rest on the guest's re-check of INIT, which fails closed. | S7 |
| S2-R47 | Task 15 review minors, done in its fix round.<br>• **M1:** the verifier reports the first refusal found.<br>• **M2:** an unrepresentable count is written as zero, and the receipt is FAILED.<br>• **M3:** `hostEndedAtMs` is optional and `null` when unknown.<br>• **M4:** never `/private/tmp`, and no partial receipt is left.<br>• **M5:** an admission proof binds to the run's `runId` and manifest digest (`ADMISSION_MISMATCH`).<br>• **M7:** the exact vector names.<br>• **M8:** a comment.<br>• **M9:** a lazily loaded catalogue (`CATALOGUE_UNAVAILABLE`).<br>• **Task 18 binding:** `repository.commit` equals the manifest's `provenance.sourceRevision`.<br>• **Deferred:** M6, and M10 (to Task 16). | S12 |
| S2-R48 | Task 15 review routes.<br>• **Task 14:** passes `runFailure: runFailureCode(port:error:)` on every path; takes the admission's `lostCount`, `probeEpochDigest` and `fixtureInventoryDigest` from the admitted HANDOFF and the S2-R2 adoption; keeps the `GATE_RECEIPT_EXCHANGE`/`GATE_RECEIPT_INPUT` unset line in every later script copy.<br>• **Task 18:** writes `build.json` and the `--artifacts` names as S12 defines them, and keeps the v2 manifest within the verifier's 64 KiB bound. | S12 |
| S2-R49 | Task 15 re-review route to Task 14 (14b). The receipt's `appliance.manifestDigest` is `manifest.digest`, the host's canonical re-encoding: Task 15's `make` refuses an admission proof of another manifest identity (`ADMISSION_MISMATCH`), and the verifier hashes the manifest file's bytes, so the manifest file must be byte-canonical (Task 18 writes it so). Task 14b's CLI refuses a manifest file whose SHA-256 is not that digest (`IDENTITY_MISMATCH`) before any VM. | S12 |
| S2-R50 | Task 14 is split: 14a (the native members and inventory, the three sidecar readers and their vectors, the native composition, the run configuration, the `activateBrowser` guard and N2) and then 14b (the entitlement, the native VM start and stop, port 4050's VZ wiring, the CLI, receipts and signals), each with its own review. The plan's 6-day estimate plus the carries was too large for one reviewable diff, and the halves share no new code path. | S7, S8, S14 |
| S2-R51 | The CLI inputs. Q1: `runtime-identity.json` `{version:1, manifestDigest, libcPath, libcSHA256, buildEpochMs}` is `finalize`'s build record for these fields, and INIT's `imageSHA256` is the manifest's base output. Q2: the artifacts and the three sidecars sit in the manifest's directory (`finalize --out`, the verifier's `--artifacts`), and `build.json` is read from `--readback`. Q3: `rolePolicyDigest` is the manifest's `rolePolicy` component SHA-256, and `epoch` is 1. Q4: `release.json` is canonical `{version:1, expectedRelease, candidateRelease, publicKey, maxAgeMs, notBefore, releaseDeadline}`, and the capability is minted in memory per run (Task 14b). Q5: `coverageDigest` is the SHA-256 of `appliance/abi-coverage-v2.json`, and `eventReferenceDigest` is the manifest's `bootstrapComposition.referenceDigest` (Task 14b). | S7, S12, S14 |
| S2-R52 | Task 14a review I1. Each recheck point hashes each artifact (base, kernel, initramfs, each read-back program) at most once. The back-to-back duplicates are removed, never a recheck point: admission's points and `resample`'s before-issue and after-arrival points stay (P15). S7 records the hash budget per guest-wait gap, the size and throughput assumption, and a Phase 3 measurement against the 10000 ms waits, a gap over 8000 ms being an S2-R6 amendment. A counting test pins the per-gap counts. | S7, S14 |
| S2-R53 | Task 14a review minors, done in fix round 1. M1: the adoption is committed only when admission completes. M2: the descriptor ownership of `PrivateSerialPipes` and `VMRunConfiguration`, with `serialIO()` holding the pipes. M3: one authenticated-payload helper for adoption and `verify`. M4: one lowercase-hex helper. M5: the catalogue rows have one derivation, checked by an independent expectation (the guest's `ReceiverInventoryPolicy`); the `tests/guest` dependency is recorded. M6: test diagnosability. | S7, S14 |
| S2-R54 | Task 14a review M10. Every later `broad.sh` or `swift-one.sh` copy runs the `test_native_sidecars_export` producer and unsets `NATIVE_SIDECARS_EXCHANGE`/`NATIVE_SIDECARS_INPUT` with the GATE_RECEIPT pair; the canonical copies are in `$RM_EVIDENCE/task-14a/`. This extends the plan's producer list. | S7 |
| S2-R55 | Task 14a re-review routes to Task 14b. N1: S7's hash budget names the worst gap, the initial HANDOFF to the first current CHALLENGE (about 12.6 GB, about 4.2 s measured and 8.4 s at the assumed floor), which at the floor already predicts the Phase 3 owner stop; the native run composes before INIT, so the INIT gap holds 3 base hashes, and the counting test measures from INIT's arrival. No recheck point is removed (P15). N2: `serialIO()` is one use, and the private pipes refuse to close while its IO exists. The remaining `#require(try? …)` in the run-configuration test is a plain `try`. | S7, S14 |
| S2-R56 | Task 14b review minors m1–m10, done in fix round 1. m1: a CLI-path test binds compose-before-INIT (3 base hashes in the INIT gap). m2: supervision issues check *k* no earlier than its monotonic target, and the production pause and guest-stop wait use monotonic deadlines. m3: measure-boot writes its record but exits 78 with the run's code when no TERMINAL was read. m4: a failure recorded before a signal keeps its code. m5: no new `guestStop` value; `poweredOff` also covers "no VM ran". m6: the production factory re-attests and runs `inspectRun` right before making the VM. m7: S7's owner-stop sentence (base with programs); the CLI's pre-identity codes are `VMFailure` raw values. m8: SIGHUP is handled as SIGTERM; cancellation during supervision is tested; signal tests use injected sources. m9: release verification means consistent and current, not provenance. m10: one lowercase-hex helper, `--out` created after the parent check, test directories removed. The test file's size goes to Task 16. | S7, S12, S13, S14 |
| S2-R57 | Task 14b re-review 1, three minors done in fix round 2. (1) m10(c), claimed in S2-R56 but not achieved in fix round 1: a retain cycle (the native CLI world's own inert-channel closure, and test closures naming the world) kept every world alive, so its directories stayed. The closures no longer hold the world, a test shows a world released with its directories removed, and the leftover test-created `native-run-*` directories were listed and removed. (2) The port is released after a run: the cancellation's failure snapshot now holds the port weakly, and the port's drift callback holds the qualification weakly, which closes a second cycle through the port; a test pins the release and the returned loan. (3) S7 notes the production factory's extra pre-start appliance hash, which falls outside every guest wait. | S7 |
| S2-R59 | Task 16 is split: 16a (the mode, the record's wire shape and `MeasureSeal`, the standalone items M01–M05, M16, M17, M19, M23, M26, the host's measurement phase and record with M24 and M28, the host log, the move-only file splits and the leak check) then 16b (the observation hooks, the sealed measurement composition, M20 and the composition items, M27, and the routed Task 12 and Task 6 carries), each with its own ABI stop and review. | S11 |
| S2-R60 | Task 16 questions. Q1: a sealed measurement composition in `topology.py`, built only under `MeasureSeal`, stops before capture (16b). Q2: a random measurement-only PROXY vsock key, never derived from a capability and never sent; M18 under it is not evidence of the gate's key path (16b). Q3: measure-boot composes before INIT and logs a timed full recheck at each guest-wait boundary beside the record; a failed recheck is only logged. Q4: INIT's `hostWallMs` lag is M28's `initWallLagMs`, with `readyAfterStartMs`. Q5: the phase's deadline is the binding's expiry and `runTimeoutMs` from INIT, the earlier, provisional. Q6: the body is `{version:1, id, status, value}`, the host fills c10 and replaces M24, M27 and M28. Q7: M26 records the SHA-256 and byte count; Task 23 compares. | S7, S11 |
| S2-R61 | Q3 corrected (it supersedes Task 16a's 29-point reading). measure-boot composes before INIT (timed), then times the gate's own per-gap recheck sequence once while the VM runs: the INIT gap's points, the worst gap's (the initial HANDOFF to the first current CHALLENGE) and one between-CHALLENGE gap's. It runs on a host thread separate from the serial reader, so no record read and no RECEIVER reply waits on hashing. The log records each point's ms, each gap's total and whether the VM was still running when each point finished; a failed recheck stays a logged FAILED. Also adopted: measure-boot exits 0 only on 28 records and a MEASURED TERMINAL. | S7, S11 |
| S2-R62 | Task 16a review I1. The procfs formats M02–M05, M16, M23 and M26 parse are closed by an independent transcription from the pinned linux-6.8 archive, not a waiver. They are recorded as R13 rows citing the archive lines, and no `abi_oracles.py` entry is added unless a numeric define turns up. Task 16b's ABI stop treats procfs formats the same way. | S11 |
| S2-R63 | Task 16a review minors, done in fix round 1. m1: the host log names the run and the record's SHA-256, gives each failed point a fixed kind, throws on an encode failure, and is written before the record. m2: the tests' fake clock makes composeMs and each point's ms non-zero, initWallLagMs differs from readyAfterStartMs, and M24 is non-zero. m3: no trapping Dictionary init. m4: a stderr note with the failed rechecks, the stop reason and the inert unread count; the exit status is unchanged. m5: `measure.py` is loaded in the MEASURE dispatch only. m6: M17's listing steps are bound to `proxy.py`'s P43 steps by an AST test. m7: the `MeasurePorts` claim is reworded. m8: option keys pid, ppid and tid are refused, not rewritten. m9: `frames` comes from the bootstrap, `rootParent.stacked` counts the parent's own mount point, and the widened test helpers are namespaced. m10 goes to final triage; m11 (per-user temp leftovers) is left alone. | S7, S11 |
| S2-R64 | Task 16a re-review 1, done in fix round 2. N1: measure-boot no longer waits for the recheck sequence before its stop path. The stop path (the port's stop and cleanup window, the post-TERMINAL guest wait, the host stop) starts as soon as the phase ends or the run is cancelled. The sequence is joined, bounded by its 60000 ms budget, only to write the log; a point still running then is logged FAILED `RECHECK_UNFINISHED`. A cancelled run starts no further point, and a partial gap has no total. N2: S12 states the write order's real rule. N3: the M03 R13 row cites `show_path` at `:145` for the root. N4: tests for the log's encode failure and the cancellation guard. | S7, S11, S12 |
| S2-R65 | Task 16a re-review 2's two Minors, routed to Task 16b-1. N5: S7 no longer says nothing keeps the port after the run; a point cut off at the join keeps the composition, port and VM until its hash returns, bounded by process exit. N6: after a cancellation the recheck join closes at once (`join(cancelled:)`) and a point still running is logged `RECHECK_UNFINISHED`, instead of waiting out the 60000 ms budget. | S7 |
| S2-R66 | Task 16b split into 16b-1 (the probe-epoch and role hooks, the sealed measurement composition through `runtime`, M20, the composition's items, the host's receiver answers and M27, S2-R38 m1, Task 6 M1 m4, N5, N6) and 16b-2 (the event-owner hook and its items, the `event` and `current-source` acquisitions). Each half has its own ABI stop, review and fix loop. | S7, S11 |
| S2-R67 | Task 16b design rulings R1–R8. R1: measure-only child-result keys `errno`, `exit` and fixed failure kinds, the 512-byte bound unchanged; the decode mode is the sealed caller's, never the child's bytes, and a gate decode refuses the extra keys. R2: an operation failure is recorded and the next runs; only a ProbeCleanupFailure, the epoch's expiry or the cleanup end ends the epoch early, the rest NOT_RUN. R3: a sealed `MeasuredProbeEpoch`, never a `CompletedProbeEpoch`, refused by `begin`; after an early end M12, M13 and M18 are FAILED with the epoch's kind. R4: the PROXY key is `secrets.token_bytes(32)` minted in topology's measurement composition, never derived or sent to the host or written to a record or file; it goes only into the PROXY child's initializer. R5, R6: Task 16b-2. R7: M15 is the measurement composition's own durations and the per-spawn re-hash times, not a gate `begin()` receipt. R8: the composition runs between M05's record and M06's and has stopped before M06; in 16b-1 it stops after `runtime`. | S7, S11 |
| S2-R68 | Task 16b-1 review m2: the measure-only child-result keys `branch` and `step` (Task 9 M4's TSYNC branch) are accepted as a controller ruling extending S2-R67 R1, under the same condition (the sealed caller chooses the decode mode). | S11 |
| S2-R69 | Task 16b-1 fix round 1. I1: one row decision (`_row_refusal`) both the gate's and the measure-mode epoch call, with a table test, one failing row per clause; M14 gains `refusal`. m1: only the parent's own clock check or a `ProbeCleanupFailure` ends M14 early; the measure decode refuses the epoch's end codes from a child. m3: a cancellation wakes the recheck join. m4: the seal guard flags any `MeasureSeal` or `_MEASURE_SEAL_TOKEN` reference outside confinement's definitions, over every GUEST_MODULES file and the probe fixtures. m5: a request while the host waits for M07 is refused; port 4050 is sealed at M06. m6: M12 rows carry readlink's errno. m7: M20 keeps its other facts when a disk read fails. m8: the stop stops a failed proxy acquisition's `error.cleanup`. m9: one failure-code rule in confinement. m10: K5's surface check over the measuring helper, allowing exactly its one write. m11 (part): the inert-channel close check compares descriptor identity. m12 (minimal): the composition Harness restores the fixture globals it sets. To final triage: the BrokerTests flake and the build notices. | S7, S11 |
| S2-R70 | Task 16b-2's readings, adopted as built. R6's held-record handling covers every `_terminate` inside it (a refusal carries the gate's code); a record between a kill pair's halves drops the open pair; the drain's close stays terminal (EVENT_INSTALL_INCOMPLETE measured as its code, M06–M09 and M25 still report); Task 4 M5 is met for the owner methods MEASURE runs, and `reserve`/`commit_browser_transition` stay unmeasured; M06's early AUDIT_GET is measure-only. | S11 |
| S2-R71 | Task 16b-2 fix round 1. I1: while a kill pair is open, the measuring path runs the gate's own pair check first on any record but the pair's AUDIT_ANOM_ABEND and records its verdict: the refusal (for example `ROLE_ABNORMAL_END`) is the open AUDIT_SECCOMP row's `pairDropped`, a held record so refused keeps that refusal, and `admitted` is always the gate's verdict. I2: every check inside a task-exit SYSCALL record's handling (an unknown pid, the syscall list, the arch, a bound) is a refusal with the gate's code; M25 rows gain `admitted` and `refusal`. I3: `MAX_PROCTITLE_AUDIT_LEN` (kernel/auditsc.c:81) goes through the ABI pipeline and binds both PROCTITLE patterns. m1: a `SUBJ_UNTRANSCRIBED` row keeps only the field names before `subj`. m2: M06's measure-only AUDIT_GET is timed on its own (`beforeSetMs`) and excluded from M08. m3: an absent field reports null (`pairSamePid`, `exeKind`). m4: test docstrings. | S11 |
| S2-R73 | Task 17 Step 4: `finalize`'s layout. One directory, `finalize --out`, holds `kernel`, `initramfs`, `base`, the manifest, the three sidecars, `build.json`, `build-record-a.json`, `build-record-b.json`, `readback.json` and the seven read-back files. The host's `--readback` and the verifier's `--artifacts` both point at it, so Task 15's `--artifacts` set and S2-R51 Q2's `build.json` beside `readback.json` are one directory, with no copy. Done in Task 18c; no reader refuses the others' files, and no name collides. | S7, S12 |
| S2-R74 | Task 17 Step 5: the Phase 1 checkpoint's accepted findings, fixed by owning task. Guest set: I1 (Task 6) the exact virtio driver set is bound by a duplicate entropy, console and vsock case; Task 12b m6, each of the five capability sets is its own denial case; m1 (Task 16b-2) M06's measure-only AUDIT_GET latches nothing, in the owner or the port, and the install goes on as the gate's (`NativeEventPort.measure_audit_status`; a failure is M06's `{kind, errno}`), with the gate owner unchanged by the strip-compare and the nine-scenario trace; m2 `_AUDIT_STATUS_LAYOUT` and its word order are bound to the v2 reference's `audit_status` record; m3 S11's M25 line says what `admitted` means; m5 (Task 12) S7 is corrected to the code (`READ_TIMEOUT` before INIT and for an unfinished record); m6 (Task 3) the gated event-port cases take the factory's own topology instance; m7 (Task 8) S10's Node no-thread claim is labelled INFERENCE until Phase 3; m8 (Tasks 3, 5) two tests reach their own assertions under their mutants. Host set: I1 (Task 15) the verifier requires `host.launcherSHA256` to be the sha256 of the manifest's one `hostLauncher` component, else `ARTIFACT_MISMATCH`; the host makes no such check, and the CDHash check is carried to Task 26; S2-R49 N2 (Task 15) the port-code test runs over every `SerialPortFailure` (`CaseIterable`, an exhaustive switch); m6 (Tasks 13, 15) S13 names the four places of the check count, which one test binds; m1, m2 and m7 (Task 14b) S13's drift-path cleanup read, S13's bound on a signal during the guest wait and S12's signal scope (from the run's identity) are corrected to the code; m8 (Tasks 14b, 17) the VZ serial attachment (S7) and the launcher's signing-information read (S9) are labelled INFERENCE until Phase 3; m4 (Task 16a) S11 states M24's cap of 9; m5 (Task 16a) a MEASURE INIT carries no capability: `measure-boot` mints and sends none, the guest refuses a MEASURE INIT that carries one (`INIT_DENIED`), the GATE INIT's bytes and decode are unchanged, and the capability scan covers `measure-boot`'s outputs; F3 (Task 16a) the cancellation join test asserts `vmRunning` false, which kills r02. Deferred to final triage: guest m4 and host m3. | S6, S7, S9, S10, S11, S12, S13 |
| S2-R76 | Task 18 is split into 18a, then 18b, then 18c, as the size-check report divides it. 18a: the Python half: the fragment, the initramfs, normalization, the checks `build.sh` calls, `construct`, the build record and `compare-builds`, plus `CONFIG_IPC_NS` (the only ABI stop). 18b: `build.sh`, `inputs.json` and the workflow (text only). 18c: `finalize`. Each part has its own review and fix loop. | S5 |
| S2-R77 | Task 18's questions. Q1: the `node`, `python` and `chromium` components are deterministic tars of the installed runtime trees, bound to their pinned upstream inputs (18b, 18c). Q2: the native component mapping, with committed `role-policy.json` and `seccomp-policy.json` (18c). Q3: a committed `manifest-policy.json`, `sdkVersion` 27.2 (18c). Q4: normalization runs twice (a base pass and a check pass whose output equals its input), the exception hashes come from `--exceptions FILE`, `RULES` stays four, and refusing extended attributes is not a rule (18a). Q5: `sizeBytes` may be null only beside a pinned `sha256` (18b). Q6: the two Playwright npm tarballs are fetched, verified and extracted with no install scripts (18b, 18c). Q7: the manifest is `manifest.json` (18c). Q8: `.config`, `ldd` and cpio formats transcribed independently; `debugfs` and `.pyc` parsers labelled INFERENCE, with a Task 19 transcription step. X34 wins over the brief's epoch test (18b). The fixed `/etc/resolv.conf` is empty. No `NET_NS`: carried to Stage 4. | S5 |
| S2-R78 | Task 18a's ABI stop. `appliance/construct_checks.py` and `tests/unit/abi_coverage_test.py` are accepted beyond the brief's Files (named construction constants; the binding file). The `.pyc` values are cited from the pinned interpreter's own `importlib/_bootstrap_external.py` (CPython 3.12.2), the release CI builds, and are not INFERENCE; Task 19 still re-reads them from the downloaded source, as a confirmation. The Ubuntu Base members the unchanged rootfs admission refuses are 18b's: a committed, path-exact prune list, and an admission failure that records every refused member. | S5 |
| S2-R79 | Task 18a ABI pipeline, option A. The 7 derivable construction defines (ELFCLASS64, ELFDATA2LSB, ET_EXEC, VFS_CAP_REVISION_2, VFS_CAP_FLAGS_EFFECTIVE, VFS_CAP_U32_2, CAP_NET_RAW) join the inventory, and coverage v2 is re-derived from the pinned archive with every old record byte-equal; `COVERAGE_V2_SHA` changes in `abi_coverage_test.py` and `bootstrap_reference_test.py`. The coverage-to-oracle invariant stays exact: coverage equals the oracle table restricted to coverage ids, and the other oracle ids are exactly the 21 non-derivable Task 18a ids (`CONSTRUCTION_ONLY_ORACLE_IDS`), each bound by `test_construction_literals_match_the_oracles`. Vectors that carry the coverage digest regenerate through the producers. | S5 |
| S2-R80 | Task 18a review, fix round 1. I1: both normalization passes check the archive's root entry (a non-directory or second root is `ARCHIVE_UNSAFE`, a root xattr `XATTR_DENIED`, a root setuid, setgid or sticky bit `ROOT_DENIED`). I2: `_ELF64_HEAD` is bound to Task 10's `EI_NIDENT` and to an independent transcription of `elf64_hdr`'s first three members. Minors m1 (unprinted xattr values refused; the listing keeps length and digest), m2 (README), m3 (the ELF check is `ET_EXEC`, not "static"), m4 (an unreadable directory fails `check-pyc`), m5 (link-target characters; sub-second mtimes refused), m6 (build-record cross-checks), m7 (compare-builds always prints an item) and m9 (`check-ldd` needs one transcript per `lib-dynload` module). m8 goes to Task 19's transcriber and 18b; m10 to final triage. | S5 |
| S2-R81 | Task 18b fix round 1. I1: `/opt/acceptance/package.json` is installed, and a test resolves every relative `require` of every installed `.cjs` module. I2: the prune list is applied by `normalize_rootfs.py prune`, an input edit (one member per entry, no recursion), not a normalization rule. I3: the workflow's key sets, steps, run texts and `${{ }}` expressions are bound exactly. Minors m1–m9: the isolation's real strength stated; on failure only the admission report and logs are kept; the version files of the signed sources checked; the exact Ubuntu Base point-release path; a 16 GiB free-space check; a step-name allowlist; `guest/` regular files only; epoch form; a step-6 refusal names its member. | S5 |
| S2-R82 | Task 18c's NEEDS_CONTEXT, N1–N7. N1: a repository file's `sourceId` is its path relative to `tooling/production-acceptance` with each `/` written `:`; a path holding `:` is refused, so the mapping inverts. N2: build step 8 keeps the `mke2fs` it ran as `OUT/tools/mke2fs`; `finalize` requires both runs' copies equal and equal to `construct.toolSHA256`; version `1.47.0`, `sourceId` `runner:e2fsprogs`. N3: `guestProbes` is the tar of exactly the probe files the image installs. N4: the version/`sourceId` table. N5: the CLI `finalize --artifacts --source --approval-id --host-launcher --host-broker --out` (the run directories replace `--inputs`); the inputs re-verified by SHA-256 against both records and the pin (no gpg on the Mac); the source tar's pax comment is the 40-hex reviewed commit. N6: `finalize` runs `compare-builds` itself and takes replica a's outputs; Task 19 step 5's separate run must agree. N7: the internal inputs document is not written. | S9 |
| S2-R83 | Task 18c review, fix round 1. I1: run-a's base listing, derived on the Mac from the raw debugfs output, must equal the population manifest entry for entry (kind, mode with special bits, owner, size, extended attributes, content SHA-256), so a dropped setuid bit or capability attribute is refused (`BASE_MISMATCH`); this closes m5 for the image. I2: every refusal names its item, and `compare-builds`' differing items pass through. I3: every upstream version is read from `inputs.json`'s and `package.json`'s pins. Minors: m1 `manifest.json` published last; m2 no traceback, every error a named refusal; m3 the components equal run-a's record; m4 the initramfs regenerated and byte-equal; m6 prune's `MEMBER` line restored to the entry as listed; m7 a non-read-back payload mismatch and a tree lacking an upstream file tested; m8 `runTimeoutMs` re-derived from `prepare`. | S5, S9 |
| S2-R84 | Task 18c review, fix round 2. m5 closed: no population entry may carry a setuid, setgid or sticky bit except the setuid marker, matched by path and recorded hash (`SPECIAL_BIT`, naming the path). `finalize` binds its own code to the reviewed commit: the bytes of every file it runs (a derived list: `assemble.py` and every tree module or `Path` its modules reach) must equal the same paths in `--source` (`FINALIZE_CODE_MISMATCH`, naming the path), so a stale or edited Mac checkout writes nothing. S9 states that the base image's link to its listing rests on CI step 9 (`R-REMOTE-CONSTRUCTION`). A `ConstructError` keeps its own code inside `finalize`. | S9 |
| S2-R85 | Task 19 run 1 (both replicas `REFUSED TMPDIR`) → Task 18b fix round 2. glibc's loader removes every `UNSECURE_ENVVARS` name, `TMPDIR` among them, from a set-user-ID program's environment, so sudo never passes it. `build.sh` derives `TMPDIR=$WORK/tmp` itself (root-owned, 0700, exported for its steps) and refuses a `WORK` under `/private/var/folders`. The workflow drops `TMPDIR` from `--preserve-env` and its run text. A text test asserts that no name in glibc 2.39's list (cited by member:line from the pinned tarball) is preserved through sudo or read by `build.sh` from its inherited environment. | S5 |
| S2-R86 | Task 19 run 2 (both replicas `REFUSED ARCHIVE_UNSAFE`, `MEMBER "dev"`, at step 6) → Task 18a fix round 2, owner-approved rounding. Ubuntu Base's pax mtimes are sub-second. The base pass floors them exactly and lists every rounded member, sorted, under `mtimeRounded`, which is not a rule (`RULES` and `applied` stay four). In the check pass a sub-second mtime is `CHECK_CHANGED`. A negative mtime stays refused. `build.sh`'s population steps already end whole-second (the step 7 touch, bound by `POPULATION_MTIME`), so it is unchanged. The real archive's diagnosis and the proposed prune entries go to the owner and are not committed; clearing sticky and setgid leaves `tmp`, `var/tmp` and `run/lock` 0777 and `var/local` and `var/mail` 0775, reported with options and unchanged (P15). | S5 |
| S2-R87 | Task 19 run 3 change, by the owner's decision of 2026-12-02 ("Approve all, option (b)") → Task 18b fix round 3. `rootfs-prune.txt` holds exactly the 64 entries of the run 2 diagnosis, in its normalized form and order. `build.sh` step 7 runs `chmod 0755` on exactly `tmp`, `var/tmp`, `run/lock`, `var/local` and `var/mail` under `$POP`: path-exact, a missing one or a link refused, owners unchanged, after the base is extracted and before the mtime touch, so the population manifest records 0755. Text tests bind the list and the five lines. The diagnosis, re-run offline on the downloaded archive (prune, base pass, admission, the five modes, admission), admits; it is not committed. The four rules and the admission are unchanged. | S5 |
| S2-R88 | Task 19 run 3 (both replicas `REFUSED LDD_MISSING`: `_sqlite3` needs `libsqlite3.so.0`, which the base lacks) → Task 18b fix round 4, by the owner's "Approve option (a) and run 4". CPython's configure gets `py_cv_module_<name>=n/a` for exactly `_sqlite3 _bz2 _lzma _uuid readline _dbm _gdbm _tkinter nis`, one committed list bound by a text test. After configure, `build.sh` keeps configure's module-state lines in `logs/python-modules.txt` and the build record (`toolchain/python-modules`; no schema change) and refuses `PYTHON_MODULE_PIN` unless every listed module reports `n/a`. The line format is the one observed in run 3's log, not transcribed. `check-ldd` is unchanged. | S5 |
| S2-R89 | Task 19 run 4 (both replicas: `mke2fs` could not allocate a block in the fixed 1 GiB image while writing `libpython3.12.a`; `REFUSED TOOL_FAILURE`) → Task 18b fix round 5; the image size and the `mke2fs` argv are unchanged. After `make install`, `build.sh` removes `idlelib`, `tkinter`, `lib2to3`, `turtledemo` and `ensurepip` (path-exact; absent refuses) and every `*.opt-1.pyc` and `*.opt-2.pyc` (none refuses). It then runs `strip --strip-debug` on `python3.12` and every `lib-dynload/*.so`, before the `python3` copy. Every `.pyc` left is still checked; `check-ldd` and the module pin are unchanged. Before `mke2fs`, `logs/population-sizes.txt` gives each part's apparent and allocated bytes. A test shows that no guest Python file imports a removed package. | S5 |
| S2-R91 | The implementer's stop on S2-R89 (run 4's install log shows no `lib/python3.12/test` and no install path for `libpython3.12.a`). N1: `lib/python3.12/test` becomes a must-be-absent check, since `--disable-test-modules` keeps it out (run 4's configure log line 676). N2: configure gains `--without-static-libpython` (line 59 shows the option in 3.12.2), and after `make install` any `libpython*.a` under the prefix refuses (`PYTHON_STATIC_LIBRARY`). This reaches the owner-approved outcome by not building the library. The implementer's defaults stand: trim, then strip, then the `python3` copy; an opt pattern matching nothing refuses; the size-report parts. | S5 |
| S2-R92 | Task 19 run 5 (both replicas built; the population fits at 1,017,663,488 allocated bytes; `compare-builds` found every in-scope item equal except `base-debugfs-listing`, UNREADABLE in both: the real `ls -p` output ends each listing with an empty line and shows `/lost+found`'s empty blocks as `/0/000000/0/0//0/`) → Task 18a fix round 3. `construct_checks.debugfs_listing` follows Task 19's transcription of e2fsprogs 1.47.0 exactly. (a) Exactly one empty line ends each `ls -p` section. (b) An inode-0 entry is accepted only as `/0/000000/0/0/<name>/0/` and skipped. (c) `ea_list` values are printed exactly as debugfs renders them (the hex-or-string rule, the full escape set, `%02x ` hex), and an omitted value stays `DEBUGFS_XATTR_UNREAD`. (d) The echo and the banner are handled as transcribed. (e) Modes come from `ls -p`, never rdump. (f) The formats are R13 rows in S5; INFERENCE stays for what the source does not settle. With the fix, `compare-builds` on run 5 exits 0 and run-a's listing matches its population (diagnostics, not committed). | S5, S9 |
| S2-R94 | Task 19 run 6 built and compared clean. Task 20's `finalize` then refused `SECRET_MATERIAL` on four npm members of the Node runtime tar, npm's TLS documentation and config definitions → the run 7 change, by the owner's "Approve (a), run 7". `build.sh` removes `lib/node_modules/npm`, `bin/npm` and `bin/npx` from the installed Node tree before the population and the tar, refusing a missing one, and records the excluded files' count and digest as the toolchain fact `node-excluded`. `finalize`'s Node upstream correspondence accepts exactly that exclusion, with every other upstream member present and byte-equal, and checks the fact. A test asserts that no guest file names npm or npx. Corepack stays. The `SECRET_MATERIAL` scan is unchanged. | S5, S9 |
| S2-R95 | Task 22, the first-contact fix after Task 21 boot 1, by the owner's "Approve option (a)". (1) The role view's bind list is one constant, `confinement.VIEW_BIND_SOURCES` (`opt usr lib etc`), used by `establish_views`, the mount-table and read-only checks, the view skeleton and the probe family's cleanup scopes; boot 1's `/lib64`, absent from Ubuntu 24.04.3 arm64, is gone, and the fixtures no longer fake it. `/lib`, a link to `usr/lib` that the bind follows, stays: the view's checks and the probe catalogue agree. (2) `assemble.py check-view-sources` reads the list from the code and refuses (`VIEW_SOURCE_MISSING`) unless each source is a directory of the population, itself or through links inside it; `build.sh` runs it before `construct`, and `finalize` repeats it over the population manifest. (3) A measured child that fails between fork and exec writes one 160-byte frame `FAIL{errno, kind, step}` on its ready pipe (step from `PRE_EXEC_STEPS`; errno from the original `OSError`, through `__context__` where `exec_role` replaces it; no pid, path or message); the parent parses it strictly (`FAILURE_FRAME_DENIED` otherwise) and records it in M13 (`failure`, `frameRefusal`, and the probe spawns as `probeSpawns`) and in M14's `step`, `errno` and `exit`. A gate spawn writes and reads no frame: its outcome and codes are unchanged, shown by an AST strip-compare and traces against `28ad9a1`. | S5, S7, S9, S11 |
| S2-R96 | Task 22b, after Task 21 boot 2 (every child failed `FD_DENIED` at `ATTESTATION`: FD0..2, opened before the view, read `/null` once the pivot's detach disconnected their devtmpfs mount copy), by the owner's "Approve". `establish_views` gains `VIEW_STDIO` after the detach and `chdir("/")`: `/dev/null` reopened through the view's own bind (`O_RDWR|O_CLOEXEC|O_NOFOLLOW`; a spare below FD5 is `FD_DENIED`), `dup2` onto FD0..2 inheritable, the spare closed; `VIEW_STDIO` joins `PRE_EXEC_STEPS`. No check changes (P15): the FD0..2 `/dev/null` check, the set check, the PROXY self-audit and S7's "FD0–2 link `/dev/null`". The fixtures take FD0..2's text from the code and hold the ready pipe. A measure-only `site` (which local descriptor check refuses, counts, classes and booleans; replayed, no path, pid or text) joins the failure frame, now 256 bytes, and M13. GATE gains exactly `VIEW_STDIO`: shown by an AST strip-compare and a spawn trace against `381c7e5`, and the identical nine-scenario event trace. | S7, S11 |
| S2-R97 | Task 22c, after Task 21 boot 3, by the owner's "Approve". (A) `browser-worker.cjs` sets `process.env.PLAYWRIGHT_BROWSERS_PATH = '0'` before `require('playwright')`, so playwright's load-time registry directory never asks for the home directory the empty-environment, passwd-less role uid does not have; tests load every Node role entry with `env {}` and `os.homedir` throwing. (B) After `WAITING`, every probe family failure handler writes its result frame and then waits on FD3 (`read(3, 4)`, as the success path) before `_exit(78)`, in both modes, so the parent's post-WAITING `/proc` reads never race a gone family and its result (errno 101) is read. (C) Measure only: one `WNOHANG` wait in the helper's STOP branch keeps an already-ended child's exit code; M13 rows gain `readRefusal` (EOF, TIMEOUT, WRONG_BYTES, NONE) and `failMs`. GATE gains exactly (A) and (B), shown by an AST strip-compare against `c5d7867`, a probe-family trace differing only by (B)'s read on failure paths, and identical spawn and nine-scenario event traces. The `NO_ROUTE` expectation is untouched (Task 23). | S7, S10, S11 |
| S2-R99 | Task 22d, after Task 21 boot 4 (PROXY exited 1 before WAITING, with no failure frame and EOF on its WAITING read), by the owner's "Approve option (a)". (A) `qualify_native_bindings` admits each socket constant as exactly `int` or exactly its family's class (`AddressFamily`, `SocketKind`, `MsgFlag`), read from the same module and itself an IntEnum or IntFlag; `SOL_SOCKET`, `SO_ERROR`, `SHUT_WR`, `EVENT_READ` and `EVENT_WRITE` stay exactly `int`. CPython 3.12's `socket.py` gives the AF_, SOCK_ and MSG_ constants those classes, which the exactly-`int` rule refused. None, `bool`, other `int` subclasses, another family's member, a subclass's member and a class that is not an IntEnum or IntFlag are still refused. The proxy tests' socket doubles now carry the replica's enum types, built with `socket.py`'s own conversions. An audit of the start path found no other enum-typed value reaching an exact check. (B) Each PROXY refusal before WAITING has its own exit code (S7 table: 64, 69, 70, 80–88). 1 is left to CPython, and the codes after WAITING are unchanged. The audit's refusal carries its step. GATE never reads a role's exit code. GATE gains exactly (A) and (B), shown by an AST strip-compare against `a3e7081` and identical spawn and nine-scenario event traces. | S7 |
| S2-R101 | Task 22e, after Task 21 boot 5 (every role WAITING; M18's PROXY stop `TIMEOUT` in 7 ms), by the owner's "Approve option (a)". `_RuntimeDescriptors.retire` proves an endpoint registered as a selector (`PROXY_STOP_SELECTOR`, `PROXY_CONNECT_SELECTOR`; the kind recorded at registration) closed only when `fileno()` raises an exception whose type is exactly `ValueError`, `get_map()` is `None` and its number is absent from `/proc/self/fd`. Sockets keep `fileno() == -1` and the listing. Anything else stays `CLEANUP_UNCERTAIN`. The stop selector is `selectors.DefaultSelector()` (EpollSelector on the guest), whose closed `fileno()` raises, so the socket rule left every PROXY stop's cleanup uncertain; the vsock connector had the same latent defect. The tests' selector double raises and clears its map as the real one does, bound by a test to the host's real `DefaultSelector`. Measure-only: M18 gains `stopPath`, `terminalCode` and `cleanupStatus`, fixed literals through the sealed `observe_stop`. Not included: a MEASURE-only wait for PROXY's exit before the roles' stop. GATE's decisions gain only the retire rule (`stop_owned`'s fact writes are read by nothing in GATE), shown by an AST strip-compare against `578cc82` and identical spawn and nine-scenario event traces. | S7, S11 |
| S2-R102 | Task 22f, after Task 21 boot 5's event install latched `AUDIT_CONFIG_CHANGED`, by the owner's choice of option (a). The cause: the kernel's AUDIT_EXECVE for PID 1, left typed by its exec of `init.py`, was in the owner's AUDIT_SET group, so the count was `configs + 3`. This is an explicit, scoped exception to P86(b′) (CONTRACT:188), recorded in S4b; the Stage 1 contract text is not edited. **The admission:** the AUDIT_SET install group alone admits exactly one AUDIT_EXECVE (1309), only after its one SYSCALL and before its PROCTITLE, whose body is exactly `argc=3` and `a0`–`a2`. `argc` is `_INSTALL_EXECVE_ARGC`, bound by a test to the shipped shebang and boot line. The values are the owner's first three `sys.orig_argv` strings, `os.fsencode`d and in the kernel's quoted-or-UPPERCASE-hex encoding, compared in memory. **The rest:** the count is `configs + 2 + n`. The record is required on the native path. Every other AUDIT_EXECVE shape in an install group, and any other extra kind, stays `AUDIT_CONFIG_CHANGED`. The formats are R13 rows in S4b: no numeric Linux literal and no ABI-PIPELINE dispatch; the v1 event reference and its pins are unchanged. **Measure-only** (MeasureSeal-gated; integers, booleans and fixed tokens):<br>- M09 rows from the claim, with counts by kind, `execveArgc`, `execveFields` and `argvMatch`;<br>- `latchedAt` in M06–M08.<br>Never argv text, a pid, an address or raw audit text. GATE gains only the admission. This is shown by an AST strip-compare against `215ed9e`, by identical spawn and probe-family traces, and by a nine-scenario event trace that differs only by the record's own `recvmsg`, with the same results, codes and kernel order. | S2, S4, S11 |

## Scope and no-weakening

- **P15.** CONTRACT's no-weakening exception scope (P15) is extended only by S2-D1–S2-D21 and Q1–Q12 (Q11 as widened by S2-R2, which the owner kept on 2026-11-28: "Keep it (Recommended)") (Stage 2 plan, Global Constraints; ruling S2-R7). Nothing else may remove or loosen an existing binding, seal, exact-key check or fail-closed path.
  - Ruling S2-R20 removes one check: `guest/confinement.py` `_storage_module`'s "storage module identity mismatch" ImportError, which guarded reuse of the shared storage instance. The reuse path is gone: each confinement instance loads its own instance fresh from the file beside it (a module already registered under the name is replaced, never used) and seals its gate once.
  - The owner's decision of 2026-11-30 ("Adopt from the pipe (Recommended)"; ruling S2-R39; S7, "Proxy child admission") extends the scope by exactly these changes, each named:
    - **removed:** `guest/proxy.py` `inherited_main`'s deny right after WAITING when no independent policy exists (AMEND:128), and the test that pinned it (`test_task8_waiting_precedes_bootstrap_and_operational_entry_fails_closed`, replaced by `test_task8_waiting_precedes_bootstrap_input`, which keeps WAITING before every FD3 read);
    - **loosened, on the native child's path only:** its CompositionProxyPolicy and NativeAdmissionPolicy are no longer independent of the initializer (AMEND:128; AMEND:136's "checks … independently"). There, `_decode_bootstrap`'s binding, childId, pipeId and channel-key equalities and `_admit_native_config`'s field equalities are consistency checks only, and origins, firstSequence and the limits are bounded but adopted. The injected `admitted_inherited_main` path keeps every check unchanged;
    - **removed from INIT:** `proxyPolicy.runtimeIdentity` and its 64-hex check (R-12b-4). The identity is now the proxy program's pin, which `pin_programs` enforces, and the child compares it with its own program digest;
    - **added:** the child's pre-WAITING provenance audit, the sealed one-use adoption, the runtime-identity self-check, and INIT validation of the five `proxyPolicy` values with the proxy's own bounds (stronger than the previous scheme-prefix and integer-type checks).
  - The owner's choice of option (a) for Task 22f (ruling S2-R102; S4b) extends the scope by exactly these changes, each named:
    - **loosened, in the AUDIT_SET install group only:** P86(b′)'s exact group contents and its `configs + 2` count. The group admits one AUDIT_EXECVE of the exact S4b shape, and the count becomes `configs + 2 + n`. Every other record that was terminal stays terminal, with the same code;
    - **added:** the record is required on the native path. A native AUDIT_SET group without it, which P86(b′) admitted, is now refused.
- **P14, restated for Stage 2** (S2-R1, scan X1):
  - a task that edits a `GUEST_MODULES` file, or a file in the probe binding, may adjust the per-site tables in `tests/unit/abi_coverage_test.py`, and lists each edit for its reviewer;
  - inventory, oracle and coverage-digest changes happen only through ABI-PIPELINE, in P44's three dispatches.
- **Values that stay unchanged** (checked by value, not by line, in Task 17):
  - the v1 event reference and its five pin values;
  - `ROLE_FILTER_DIGESTS` and the Swift role digests;
  - the `_FIXED_AUDIT_RULE` bytes;
  - `EgressBroker.swift` against `35daf35`.
- **Evidence.** An injected or offline test is never a receipt, and a measurement record is never gate evidence.

## Carried list

These C10 items are not Stage 2 scope: C10's "Stage 2" means the whole native stage, so its S3 and S4 items are carried (Q5). They are carried unchanged to the stage named, and Task 26's report repeats this list. Classes are RC's.

| C10 id | Class | Obligation (short form; the full text is CONTRACT C10) | Carried to |
|---|---|---|---|
| C10-11 | S3 | C5 under proxy traffic: a PROXY descriptor change between report A and report B is terminal; no current check while the proxy serves clients, or each race ends the run. | Stage 3 |
| C10-35 | S3 | A controller `TOPOLOGY_CURRENT` frame during launch lag fails the role set. | Stage 3 |
| C10-44 | S3 | Family inspection must require `type(kernel) is NativeKernelPort` before a CLEAN result counts. | Stage 3 |
| C10-47 | S3 | WAIT_EXIT stays cleanup-only (P56); no routine role exit uses it. | Stage 3 |
| C10-62 | S3 | T10-11: `_network_rows` refuses TCP states other than LISTEN and ESTABLISHED after the first tunnel closes. | Stage 3 |
| C10-69 | S3 | The operator credential is at most 1023 bytes on the macOS host (C8). | Stage 3 |
| C10-70 | S3 | Host check that no other process holds the serial-input read end. | Stage 3 |
| C10-72 | S3 | After raw mode, `TIOCEXCL` and `TCSAFLUSH`, the guest emits a fixed "credential intake ready" record inside `_read_credential`; the host writes the frame only after reading it. S7 records the Stage 2 hand-over (Q9). | Stage 3 |
| C10-79 | S3 | `role-ports.cjs` abandons, rather than cancels, `authority.activate` on timeout. | Stage 3 |
| C10-80 | S3 | The composition wires `verifyGate` with `createReceiptAdapters` and the snapshot's gates. | Stage 3 |
| C10-81 | S3 | Controller clock and the single-shot AFTER readiness wait. | Stage 3 |
| C10-82 | S3 | The release authority does not bump the DB receipt sequence after a restart. | Stage 3 |
| C10-83 | S3 | `advanceSessionTrust` and the AFTER switch happen in one synchronous step. | Stage 3 |
| C10-84 | S3 | Only ELIGIBLE or DENIED admissions become `budget` events. | Stage 3 |
| C10-85 | S3 | SAFE_SIGN_OUT needs a latch-surviving logout admission, a worker logout action and an interpreter. | Stage 3 |
| C10-06 | S4 | A real Chromium sandbox start (C6). | Stage 4 |
| C10-09 | S4 | Chromium ASSUMPTIONS A1–A9 hold on the pinned Chromium. | Stage 4 |
| C10-10 | S2-GATE in RC; carried under S2-D9 A | The host VZ vsock relay forwards bytes only. No relay exists in Stage 2 (S8); Stage 4 needs S2-D9 option C's receiver-then-broker switch. | Stage 4 |
| C10-12 | S4 | P40/P41 relay lane protocol, launcher obligations (a)–(e). Moved with the relay (S8). | Stage 4 |
| C10-13 | S4 | Task 16c: the bootstrap holds effective CAP_SYS_PTRACE and CAP_DAC_READ_SEARCH (or CAP_DAC_OVERRIDE) for the whole run, and no LSM denies PTRACE_MODE_READ. Observed by M23 if the run reaches it. | Stage 4 |
| C10-14 | S4 | Task 16c Chromium ASSUMPTIONS A1–A10. | Stage 4 |
| C10-15 | S4 | Task 16c limits: inspection holds the controller channel up to 1000 ms; a concurrent barrier cadence is needed on that path. | Stage 4 |
| C10-17 | S4 | Task 16c test: a proxy close with unread data and Chromium's pooled socket. | Stage 4 |
| C10-31 | S4 | A SIGKILLed family member leaves no exit record; reuse of its pid by a non-family process is terminal. | Stage 4 |
| C10-39 | S4 | The pinned Chromium makes no successful bind or listen and execs only the pinned binary. | Stage 4 |
| C10-63 | S4 | A real Chromium TCP connect through the proxy, and its behaviour with no IPPROTO_UDP. | Stage 4 |
| C10-68 | S4 | `/run/acceptance/browser/{profile,support,cache}`: Chromium starts without them, or the worker creates them. | Stage 4 |
| C10-73 | S4 | hvc0 output drain and controlling-terminal status. | Stage 4 |
| C10-74 | S4 | Playwright answers CORS preflights itself. | Stage 4 |
| C10-75 | S4 | P69: every accept row confirmed on Chromium 145.0.7632.6. | Stage 4 |
| C10-76 | S4 | The full Playwright 1.58.2 `request.headers()` set on Chrome 145. | Stage 4 |
| C10-78 | S4 | Every frontend asset is requested during the `/login` load; the manifest lists `/index.html`. | Stage 4 |
| C10-16 | NONE | Task 16c residual: per-thread descriptor tables and zombie leaders. Recorded. | Recorded |
| C10-32 | NONE | `family` collects stale numbers, bounded by the run's process count. Recorded. | Recorded |
| C10-54 | NONE | The `SECCOMP_ARCH_KILL` branch is unreachable natively with no AArch32 EL0. Recorded. | Recorded |
| C10-77 | NONE | P70 residual: a 307/308 hop with its body reaches a run origin before the latch. Recorded. | Recorded |

Also carried to Stage 4 under `NETWORKLESS_V1`: S1's list (owned-fixture receiver rows, the broker-live probe epoch re-run, the port-4050 switch, HELPER_EXIT correlation if wanted, and every Chromium item). The broker is also the independent check of the origins, firstSequence and limits that the native PROXY child adopts from its initializer (S7, "Proxy child admission"; ruling S2-R39), which Stage 2 never exercises.

## Appendix A — Measurement items M01–M28

Task 16's fixed items, in run order. "C10 ids" lists the Stage 2 items whose only placement is that row. "Clause" names the clause that consumes the result.

| Item | Measures | C10 ids | Other source | Clause |
|---|---|---|---|---|
| M01 | Guest wall clock before it is set, against the build epoch | — | Review Focus 2 | S7 |
| M02 | Bootstrap `Seccomp` and `Seccomp_filters` (no ancestor filter) | C10-42 | — | S6 |
| M03 | mountinfo for `/`, its parent, `/dev`, `/run` and the crash tmpfs | C10-07, C10-40, C10-64 | — | S6 |
| M04 | `pid_max` | C10-30 | — | S5 |
| M05 | loginuid and sessionid | C10-20 | — | S6 |
| M06 | AUDIT_GET at registration | C10-22, C10-23 | — | S6 |
| M07 | Held records: kind, order, field names, fixed-literal values of `uid gid auid ses sig arch syscall compat code res`, whether the pair shares a pid, `comm` digit count, and `exe` as a literal path | C10-18, C10-24 | decisions finding X1 (S2-D4) | S4 |
| M08 | Install and drain-close durations | C10-26 | — | S2 |
| M09 | Install-group SYSCALL `a0`–`a3`, items, PROCTITLE length, `exit`; from the group's claim, its counts by kind and its AUDIT_EXECVE's argc, field names and argv match (S2-R102) | C10-28 | — | S2 (Task 23 tightens), S4b |
| M10 | Marker round-trip latency per barrier | C10-34 | F3 (S2-D2) | S2 |
| M11 | Cadence intervals | C10-33 | — | S2 |
| M12 | Each Node role's `(fd, link class, flags)` at WAITING, compared across boots | C10-03 | S2-D11 | S10 |
| M13 | Role start durations; each role and probe-family spawn's exit code and pre-exec failure frame (Task 22) | C10-45 | — | S10 |
| M14 | The 94 operations' errno, exit and basis, on the sample and fork paths | C10-08, C10-49, C10-50, C10-51, C10-52, C10-53 | S2-D17; S2-D6 (AArch32) | S1 |
| M15 | Probe epoch and `begin()` durations | — | Review Focus 3 | S13 |
| M16 | epoll `tfd:` format | C10-57 | — | S11 |
| M17 | CPython `listdir` dup | C10-58 | — | S11 |
| M18 | PROXY READY and TERMINAL latency | C10-59 | — | S11 |
| M19 | `lo` routes | C10-61 | — | S6 |
| M20 | Device and driver list against `HOST_DEVICES`, and the `virtio_blk` disk's `ro` value (S2-R24) | — | T10-14; S2-D6 | S6 |
| M21 | Forks from the threaded bootstrap before install | C10-04 | — | S10 |
| M22 | Routine-step clock delta | C10-46 | — | S11 |
| M23 | Capability sets | — (observes a carried item: the carried-list row that names M23) | — | Carried list |
| M24 | Host: stray console bytes, count only | — | — | S6, S7 |
| M25 | Kill-in-syscall records | — (observes the Appendix B residual `R-KILL-IN-SYSCALL-UNPARSEABLE`) | — | S12 |
| M26 | `/proc/config.gz` SHA-256 against the pinned config | — | S2-D6 | S5 |
| M27 | Host: port-4050 accepts per window | — | S2-D9 | S8 |
| M28 | Host: VZ start latency and stop reason | — | S2-D10 | S9 |

Every item runs in Task 16's mode during Task 21's boots. Task 23 consumes M07, M09, M12, M14, M20 and M26.

## Appendix B — Receipt residual ids

Every receipt carries exactly these ids, in this order (S12).

| Residual id | What it records | Clause |
|---|---|---|
| `R-IP-RECEIVERS-ATTESTED` | The IP receiver rows are attested from the zero-NIC configuration (basis `NO_NETWORK_DEVICE`, count `null`), not observed. | S1 |
| `R-HELPER-SELF-REPORT` | The HELPER_EXIT positions rest on the sample's own FD4 marker and exit code; gap G9 stays open beyond the kill probe. | S1, S4 |
| `R-INFLIGHT-PRODUCER` | Producers between effect and syscall exit, producers in backlog wait, and syscalls in flight at rule installation are detected at a later barrier or as loss, with no time bound. The install order mitigates the last case (ruling S2-R12). | S2, S13 |
| `R-UEVENT-PRE-SEQNUM-DROP` | A uevent can be dropped before its SEQNUM is assigned, with no ENOBUFS and no SEQNUM gap: on an allocation or kset `uevent()` failure (`lib/kobject_uevent.c:523-533`, `:555-564`, `:624-627`), or when `add_uevent_var` overflows the fixed 2048-byte, 64-key buffer (`:536-553`). Owner decisions "Residual + device checks (Recommended)" (2026-11-28) and "Extend the residual (Recommended)" (2026-11-29): every current check re-reads the guest device set, so a missed device change is caught at the next check. | S3 |
| `R-RULE-ENUMERATION-NOT-EXHAUSTIVE` | Under an allocation failure an AUDIT_LIST_RULES enumeration is not exhaustive (`kernel/auditfilter.c:1079-1105`); a matching list cannot certify that no extra rule is installed, and completeness rests on AMEND:152's trust model (only the bootstrap holds CAP_AUDIT_CONTROL). Owner decision 2026-11-29, "Supported, with limit (Recommended)". | S3, S12 |
| `R-FILTER-DIGEST-INTENDED` | `filter_digest` is the intended program's digest, not a kernel read-back; the kernel's one-filter count is shown. | S12 |
| `R-WAITING-MEANS-ONE-FILTER` | C10-41: for an unbound runtime, `waiting` means "exactly one seccomp filter", not an observed lifecycle state; the receipt claims no more. | S12 |
| `R-KILL-IN-SYSCALL-UNPARSEABLE` | C10-29: a task killed inside an audited syscall logs its record without `success=` or `exit=` (`kernel/auditsc.c:1841-1849`); the parser treats it as malformed, so the run ends (fail closed). M25 observes it if the run reaches it. | S12 |
| `R-ADHOC-SIGNATURE` | The launcher is signed ad hoc; entitlement behaviour on macOS 27.2 rests on the first real start. | S9 |
| `R-REMOTE-CONSTRUCTION` | GitHub's runner image and infrastructure are trusted with the integrity of the guest trusted base. | S5 |
| `R-POPULATION-BY-BUILD-READBACK` | Static ownership of the seven installed programs rests on the construction environment's read-back. | S14 |
| `R-NODE-PROFILE-BUILD-SPECIFIC` | The Node descriptor profiles hold for the measured build only; any change to Node or the payloads needs a new measurement. | S10 |

## Amendments from measurement

Reserved for Task 23. It is empty until Phase 4. Each amendment states its value and measurement id.

Who approves an amendment (recorded in full in S11):
- **Old requirement (plan):** the plan asks the owner to approve only "every item that admits something today's code refuses: Node profiles, `NO_ROUTE`, and any timing bound above the measured worst case" (plan line 1310), and otherwise lets Phase 4 "tighten freely" (plan line 20).
- **Newer record:** the owner's approval block says "So does any Phase 4 contract amendment" (`docs/STAGE2_DECISIONS.md:6`), unqualified.
- **Reconciliation (ruling S2-R6):** the owner approves every amendment in this section separately, tightenings included.
