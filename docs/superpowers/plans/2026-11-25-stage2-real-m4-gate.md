# Stage 2 — Real M4 Gate Implementation Plan

> **For agentic workers:** REQUIRED SUB-SKILL: Use superpowers:subagent-driven-development (recommended) or superpowers:executing-plans to implement this plan task-by-task. Steps use checkbox (`- [ ]`) syntax for tracking.

**Goal:** Pass the synthetic kernel-role/topology bootstrap gate (original Tasks 8–10 plus the composition v1 amendment) for profile `NETWORKLESS_V1`. It runs inside a real AArch64 Linux VM with no network device, booted by the signed Swift host through Apple's Virtualization framework on this Mac, followed by a 30-second supervised window. The receipt must be accepted by an independent reviewer. Stage 2 never launches a browser.

**Architecture:**
- **Phase 1 (offline, test-first):** write every native piece the gate path lacks, each in the module that already owns the behaviour:
  - the event source's native port and its owner-message fence;
  - the native storage and topology ports;
  - the Node role descriptor profile;
  - minimal controller and verifier programs;
  - the native probe fixtures and helper samples;
  - the appliance init and the trusted bootstrap entry;
  - the serial bootstrap transport on both sides, with the supervision schedule;
  - the host's VZ constructor and the native executable inventory;
  - the receipt, its verifier, and a measurement mode.
- **Phase 2:** build the appliance twice in an approved, network-isolated ARM64 Linux environment, compare the two builds, and sign the host.
- **Phase 3:** measure the assumptions on a real guest.
- **Phase 4:** amend the contract from those measurements (tighten freely; widen only with the owner).
- **Phase 5:** run the gate once and have the receipt reviewed.

**Tech Stack:**
- Python 3.12.2 standard library and `unittest`; Node 24.21.0 CommonJS and `node:test`.
- Swift 6.4.2 (CLT 27.2, SDK 27.2) with Foundation, CryptoKit, Security, Virtualization and Swift Testing.
- The retained Linux 6.8 archive.
- In the construction environment only: the pinned Linux 6.8 source (including `tools/include/nolibc`), Ubuntu Base 24.04 arm64, CPython 3.12.2 source, GCC, e2fsprogs (`mke2fs`, `debugfs`) and `setcap` from the build image.
- No new dependency on the Mac.

**Spec:**
- `docs/STAGE2_DECISIONS.md`: S2-D1–S2-D21 (fix round 1), written against their recommended options. This plan needs the owner's approval of them first (Phase 0).
- C10 in `docs/STAGE1_REMEDIATION_CONTRACT.md` (lines 147–261).
- The review `~/day-trader-evidence/production-acceptance-tooling/20261125T170349Z-stage2-plan/plan-review.md`.
- The research files `research-m4-gate.md` and `research-c10-classification.md` in the same folder. The latter's C10-01…C10-85 numbering is used throughout.
- Input-only, byte-identical:
  - the design;
  - the original plan;
  - the composition amendment and its plan;
  - `docs/STAGE1_REMEDIATION_CONTRACT.md` and `docs/STAGE1_REMEDIATION_DECISIONS.md`.

  Normative changes are recorded additively in `docs/STAGE2_CONTRACT.md` (Task 1).

**Path rule.** Paths that start with `guest/`, `tests/`, `host/`, `appliance/` or `contracts/` are relative to `tooling/production-acceptance/`. Paths that start with `docs/`, `.github/` or `.superpowers/` are relative to the repository root. `~` is the owner's home directory; no committed file contains an absolute home path. "Original Task N" means the 2026-09-30 plan's task.

## Global Constraints

- **Work location.** Branch `claude/production-acceptance-stage2`, worktree `$HOME/day-trader-worktrees/production-acceptance-stage2`. Never commit on `main`. Commits are local. Every push is an approval stop.
- **Offline by default.** A task without **STOP** in its title is offline: no network, download, install, VM, signing, construction, browser, production, credential or trading action.
- **STOP tasks.** A STOP task runs only its listed commands, after a fresh explicit owner approval in the same session (RELPLAN:13). It records the owner's exact words in the ledger.
- **Real evidence.** An injected or offline test is never a receipt (PLAN:431; RELPLAN:106; AMEND:9). Only Task 25's receipt is gate evidence. A measurement record is never gate evidence.
- **Toolchain.** The Stage 1 pins:
  - `/Library/Frameworks/Python.framework/Versions/3.12/bin/python3.12` with `-B` and `PYTHONDONTWRITEBYTECODE=1`;
  - `$HOME/day-trader-toolchains/node-v24.21.0-darwin-arm64/bin/node`;
  - `/Library/Developer/CommandLineTools/usr/bin/swift` with `DEVELOPER_DIR=/Library/Developer/CommandLineTools`;
  - `/usr/bin/codesign` only.
  - `/Applications/Xcode.app` is present but never selected or used.
  - `TMPDIR` is physical.
- **Sandboxing.** Python and Node run under `sandbox-exec -f "$RM_SB"` with the profile `(version 1)(allow default)(deny network-outbound (remote ip))` (P31). Swift keeps SwiftPM's sandbox. Never two Swift builds at once.
- **Test-first with mutation evidence.**
  - RED fails on the named assertion.
  - Mutants run after the local commit, on a `git -C "$RM_ROOT" archive HEAD | tar -x -C …` export (P1), with per-mutant Swift `--scratch-path` (P24). Each task lists the mutants that must be killed.
- **ABI changes.** Every new or changed Linux literal goes through ABI-PIPELINE in P44's three dispatches:
  - (a) the implementer, without committing;
  - (b) an independent oracle transcriber, append-only to `tests/unit/abi_oracles.py`;
  - (c) the implementer finishes, commits, then runs the mutants.
  - A derived value that disagrees with a code literal stops the task.
- **M2 broker.** `host/Sources/AcceptanceCore/EgressBroker.swift` stays byte-identical to `35daf35`. Under S2-D9 A no task touches it. A need to change it is a stop for a new owner acceptance.
- **No weakening.**
  - P15's exception scope is extended only by the approved S2-D decisions and the rulings below.
  - The v1 event reference `a2e1be57…be7d` and its five pins stay unchanged: `appliance/manifest.schema.json:524`, `appliance/README.md:149`, `tests/unit/appliance_test.py:31`, `tests/unit/abi_coverage_test.py:35` and `host/Tests/AcceptanceCoreTests/VMConfigurationTests.swift:54`.
  - A v1 composition never admits natively.
- **No fork after install.** After the event source installs, the bootstrap forks no process until the event owner has recorded `STOPPED`.
  - A forked child is outside the receiver's exempt thread group (`kernel/audit.c:216-224`), so its audited syscalls arrive from an unknown pid, which is terminal (`guest/topology.py:863`).
  - The bootstrap's own threads are never audited (`kernel/auditsc.c:2031-2036`, `:867-871`) and are not restricted.
- **Public repository.** No credential, key, capability, host challenge, production identifier, email address or private link in any committed file. Receipts and measurement records hold no raw audit text, pid or non-literal path.
- **Durable evidence** under `$RM_EVIDENCE` (in `~/day-trader-evidence/`), never `/private/tmp`, never in the repository.
- **Excluded:** Docker (inspection included), Linux tools on the Mac, privileged helpers, persistent host settings.
- **Review.** Every task gets a fresh-context reviewer on the most capable model who did not implement it and reviews the exact commit. Oracle transcribers and the Task 2 reference reviewer are separate people again. No material finding is waived.

## Commands

Run from `$RM_ROOT`, with this environment (the Stage 1 `rm-env.sh` shape):

```sh
RM_ROOT=$HOME/day-trader-worktrees/production-acceptance-stage2
RM_PY=/Library/Frameworks/Python.framework/Versions/3.12/bin/python3.12
RM_NODE=$HOME/day-trader-toolchains/node-v24.21.0-darwin-arm64/bin/node
RM_SWIFT=/Library/Developer/CommandLineTools/usr/bin/swift
RM_STAGE=$HOME/day-trader-evidence/production-acceptance-tooling/20261125T170349Z-stage2-plan
RM_EVIDENCE=$(mktemp -d "$RM_STAGE/stage2-XXXXXXXX")          # once per plan execution
RM_TMP=$(mktemp -d "$RM_EVIDENCE/tmp-XXXXXXXX")
RM_SWIFT_CACHE=$RM_EVIDENCE/swift                             # create clang/ modules/ xdg/
RM_SB=$RM_EVIDENCE/deny-outbound-ip.sb                        # the Stage 1 profile, copied byte-equal
RM_REF=$HOME/day-trader-references/m4-linux-aarch64-offline-repair-20261002T181543Z/linux-6.8.tar.xz
export TMPDIR="$RM_TMP" PYTHONDONTWRITEBYTECODE=1
```

Then unset the Stage 1 list plus `SERIAL_FRAMES_EXCHANGE`, `SERIAL_FRAMES_INPUT`, `NODE_PROFILE_EXCHANGE`, `NODE_PROFILE_INPUT`, `RECEIVER_ROWS_EXCHANGE` and `RECEIVER_ROWS_INPUT`.

| Label | Exact command |
|---|---|
| PY-ONE(file) | `sandbox-exec -f "$RM_SB" "$RM_PY" -B -m unittest discover -s tooling/production-acceptance/tests/unit/ -p <file> -v` |
| PY-ALL | the same with `-p '*_test.py'` |
| NODE-ONE(file) | `sandbox-exec -f "$RM_SB" "$RM_NODE" --test tooling/production-acceptance/tests/unit/<file>` |
| NODE-ALL | the same with `tests/unit/*.test.cjs` |
| SWIFT-ALL | exactly `docs/superpowers/plans/2026-11-17-stage1-remediation.md:123-144`, with `RM_*` re-pointed, plus each `*_INPUT` this plan adds once its producer exists |
| SWIFT-ONE(suite) | SWIFT-ALL plus `--filter <suite>` |
| HOST-RELEASE | `"$RM_SWIFT" build --package-path tooling/production-acceptance/host -c release` with SWIFT-ALL's environment, path, cache and offline flags |

- **Producers and consumers:** the Stage 1 lists (`:110-119`, `:148-154`), plus the producers from Tasks 7 (`NODE_PROFILE_EXCHANGE`), 9 (`RECEIVER_ROWS_EXCHANGE`) and 12 (`SERIAL_FRAMES_EXCHANGE`).
- **BROAD:** PY-ALL, NODE-ALL, the producers, SWIFT-ALL, then the consumers. Once per task, after focused GREEN.
- **ABI-PIPELINE(ids):** the Stage 1 six steps (`:158-175`) with `--archive "$RM_REF"`, in P44's three dispatches.
- **Every offline task's steps:** 1 failing tests; 2 RED; 3 implement; 4 focused GREEN; 5 BROAD and mutants; 6 commit with the listed `git add` paths.

## Approval stops

| Stop | Task | Action | What the request must state |
|---|---|---|---|
| A0 | Phase 0 | Approve S2-D1–S2-D21 (design direction only) | The decisions document |
| A1 | 19, 24 | Push `claude/stage2-appliance-build` to GitHub | This publishes the **whole Stage 2 branch history** at that commit, Phase 1 code included. Name the commit and file list. |
| A2 | 19, 24 | Let one CI workflow run execute with two parallel jobs on one commit (plus at most one re-run on the same commit if the jobs' runner images differ). Inputs are fetched inside CI; steps 2–10 run network-isolated. | The runner label and image; each `uses:` with its 40-hex SHA; each input URL with its SHA-256 or publisher signing-key fingerprint and its size; the apt package list with versions |
| A3 | 19, 24 | Download both jobs' artifacts to the Mac | File names, sizes, destination under `$RM_EVIDENCE` |
| A4 | 20, 24 | Release build and ad-hoc signing with `com.apple.security.virtualization` | Binary, entitlement file bytes, exact `codesign` argv |
| A5 | 21, 22 | Measurement boots (VM execution, no network device) | Launcher CDHash, manifest digest, mode `MEASURE`, at most 5 boots (S2-D19) |
| A6 | 25 | The gate boot | Launcher CDHash, manifest digest, mode `GATE`, exactly one boot, the 30000 ms supervision window |
| A7 | 26 | Optional push of `claude/production-acceptance-stage2` | Branch and commit |

## Rulings on conflicts between the decisions and the code

| # | Conflict | Ruling |
|---|---|---|
| Q1 | PLAN:476 runs the gate with `/private/tmp/acceptance-synthetic/...` paths. | Durable paths under `$RM_EVIDENCE/appliance-<n>/` (RELPLAN:15). |
| Q2 | PLAN:252 signs with `$ACCEPTANCE_SIGNING_IDENTITY`. | The approved identity is `-` (ad-hoc), recorded at stop A4 (S2-D10). |
| Q3 | `audit_abi_termination` runs inside the confined child (`tests/guest/confinement_probe.py:976`, `:1197-1203`). | Its native form checks only the SIGSYS wait status (already checked at `:975`). The audit binding is the parent-registered expectation of S2-D4 (Task 4). |
| Q4 | The Stage 1 plan cites v1 pins at schema `:523` and test `:34`. | They are at `:524` and `:35`; the values are unchanged. |
| Q5 | C10 says "Stage 2" for the whole native stage. | S3 and S4 items are carried (traceability table). |
| Q6 | The bootstrap path is `/opt/acceptance/guest/confinement.py` (`appliance/manifest.schema.json:88-92`). As `__main__` it would make a second instance of the confinement module. | Its `__main__` only loads `bootstrap_entry.py` by path and calls `main(argv)`. Every module is reached through `topology._confinement()` (C10-43). |
| Q7 | `select_native_kernel` pins `coverage_sha256 == '7c8714c9…9898'` (`guest/confinement.py:1038`). | Kept unchanged; it is an identity literal. |
| Q8 | PID 1 exiting panics the kernel. | The bootstrap ends with `reboot(LINUX_REBOOT_CMD_POWER_OFF)` after TERMINAL. |
| Q9 | The design gives the serial channel to the controller for credential intake (DESIGN:158, :185, :380). | In Stage 2 the bootstrap owns `hvc0`. The Stage 4 credential frame follows admission (C10-72); recorded in contract S7. |
| Q10 | The bootstrap is PID 1, the reaper of initial-namespace orphans. | It waits only on owned pids. Any other child of PID 1 at a current check is terminal `ORPHAN_REPARENTED`. |
| Q11 | `InstalledExecutableInventory` and `ValidatedExecutableMembers` have only private initializers. The members' only factory is `offline(...)`, whose origin is typed `OfflineInstalledExecutableInventory` and which "never constructs InstalledExecutableInventory" (`host/Sources/AcceptanceCore/VMConfiguration.swift:205-221`, `:232-260`). | Task 14 adds exactly two native constructors and no others (S2-D20; review N3): `ValidatedExecutableMembers.native(manifest:records:bytes:)` with a native origin, and `InstalledExecutableInventory.native(members:appliance:readBack:)`, which refuses offline-origin members. |
| Q12 | `VMChannelSet.validate()` needs 33 broker channels and three console channels, the third being `.terminal` (`VMHost.swift:51-69`). Stage 2 has no broker and no terminal intake. | An inert set of 33 real broker pipes plus one inert `.terminal` pipe (read end held, never read or written), with no broker process. The serial input and output channels are the real VZ serial pipes (S2-D9; review N7). |

## Review Focus

Five failure modes the ordinary tests miss. Each owner task carries the named test.

1. **Kernel console output between serial records.** `loglevel=4` still prints KERN_ERR. Expected: stray bytes are counted, never stored, and end the run `CONSOLE_NOISE`. Owner: Task 13, `serial_stray_bytes_between_records_fail_console_noise_and_are_not_retained`.
2. **A wrong guest wall clock.** VZ may expose no RTC. Expected: the bootstrap sets the guest clock from INIT's host time before any guest-side expiry use, and refuses a host time below the image's build epoch. Owner: Task 12, `test_clock_set_from_init_before_first_expiry_use_and_floor_checked`.
3. **The probe epoch and role start overrun the 120000 ms initial challenge** (C2). Expected: a distinct terminal at the host deadline; never widened (CONTRACT:30). Owner: Task 13, `initial_challenge_deadline_expires_mid_probe_epoch_terminal`.
4. **The host is interrupted mid-run.** Expected: the VM stops, no qualification is printed, and a FAILED receipt records the cleanup status. Owner: Task 14, `sigint_during_probe_epoch_stops_vm_and_writes_failed_receipt`.
5. **A process forked after install.** Expected: a forked child's audited `exit_group` from an unknown pid is terminal, and no code path between install and `STOPPED` forks. Owner: Task 4, `test_no_fork_between_install_and_stopped`.

## Execution shape

- **Phase 0:** stop A0. No implementation before it.
- **Phase 1** (Tasks 1–17), offline and sequential. Tasks 5–8, 10 and 11 depend only on Task 1 and may run beside Tasks 2–4, never two Swift builds at once.
- **Phase 2:** Tasks 18–20.
- **Phase 3:** Tasks 21–22.
- **Phase 4:** Task 23.
- **Phase 5:** Tasks 24–26.
- A dependent task starts only after its predecessors' reviews accept.
- Each task's decision line names the S2-D decisions its shape depends on, and what changes under another option.

---

## Phase 0 — Owner decisions

The owner reads `docs/STAGE2_DECISIONS.md` and answers stop A0. The ledger records the exact words. If a non-recommended option is chosen, the controller re-issues the tasks its plan line names before Phase 1 starts.

---

## Phase 1 — Offline code

### Task 1: Record the Stage 2 contract

**Depends on:** A0. **Decisions:** all. A different option changes its clause only.

**Files:**
- Create: `docs/STAGE2_CONTRACT.md` (docs only)

**Interfaces:**
- **Consumes:** the approved decisions.
- **Produces:** clauses S1–S14, each with old requirement, decision, reconciliation and owning task.

  | Clause | Content | Decision |
  |---|---|---|
  | S1 | Profile `NETWORKLESS_V1`; endpoints `198.18.0.1` and `2001:2::1`; attested null rows; M4 status "PASSED for NETWORKLESS_V1; owned-fixture receiver rows carried to Stage 4" (a carry Stage 4 may not drop) | S2-D1 |
  | S2 | The owner-message fence with F2–F7, and what it does not prove. The marker is sent without `NLM_F_ACK`, so AMEND:162 (setup acknowledgements accepted only during install) is unchanged, and a marker error acknowledgement stays terminal. | S2-D2 |
  | S3 | Reference v2 | S2-D3 |
  | S4 | The expected kill pair, as an explicit exception to P86(c) | S2-D4 |
  | S5 | Construction conditions and residuals | S2-D5, D6, D13, D14 |
  | S6 | Boot line, init, PID 1 rules | S2-D7 |
  | S7 | Serial records, READY, clock, controller hand-over note (Q9) | S2-D8 |
  | S8 | Port 4050 receiver; inert broker channels and an inert `.terminal` pipe | S2-D9 |
  | S9 | Signing | S2-D10 |
  | S10 | Node profiles | S2-D11 |
  | S11 | Measurement mode and M01–M28 | S2-D12 |
  | S12 | Receipt fields, verdict rule and residuals | S2-D1, D18, D21 |
  | S13 | Supervision schedule | S2-D21 |
  | S14 | Population read-back | S2-D20 |

- **Appendix A:** M01–M28 (Task 16), each with its C10 ids.
- **Appendix B:** receipt residual ids:
  - `R-IP-RECEIVERS-ATTESTED`
  - `R-HELPER-SELF-REPORT`
  - `R-INFLIGHT-PRODUCER`
  - `R-FILTER-DIGEST-INTENDED`
  - `R-WAITING-MEANS-ONE-FILTER` (C10-41)
  - `R-KILL-IN-SYSCALL-UNPARSEABLE` (C10-29)
  - `R-ADHOC-SIGNATURE`
  - `R-REMOTE-CONSTRUCTION`
  - `R-POPULATION-BY-BUILD-READBACK`
  - `R-NODE-PROFILE-BUILD-SPECIFIC`

**Steps:**
- [ ] **Step 1: Write the clauses** from the approved decisions and this plan only.
- [ ] **Step 2: Check.**

  ```sh
  "$RM_PY" -B -c "import re,sys;t=open('docs/STAGE2_CONTRACT.md').read();print(sorted(set(re.findall(r'S2-D\d+',t))));print(sorted(set(re.findall(r'C10-\d\d',t))))"
  ```

  Expected: S2-D1…S2-D21 all present. The 48 S2-class C10 ids each appear in exactly one clause or appendix row; the S3, S4 and NONE ids appear only in the carried list.
- [ ] **Step 3: Commit.** `git add docs/STAGE2_CONTRACT.md`; `git commit -m "docs(acceptance): record the Stage 2 contract"`.

### Task 2: Event reference v2 (owner-message fence)

**Depends on:** Task 1. **Decisions:** S2-D2, S2-D3.
- Under S2-D2 A the marker semantics cite `net/socket.c:1833-1854` and a pre-forked producer, not `kernel/audit.c:1375-1400`.
- Under D the semantics record a residual instead of `ADMISSION_FENCE`.
- Under E Stage 2 stops here.

**Files:**
- Create: `appliance/bootstrap-event-reference-v2.json`, `tests/unit/bootstrap_reference_v2_test.py`
- Modify: `appliance/manifest.schema.json` (add the `bootstrapComposition` version 2 variant), `appliance/assemble.py` (v2 policy constant), `appliance/README.md` (new v2 section after the v1 section; v1 text unchanged), `host/Sources/AcceptanceCore/VMConfiguration.swift` (accept the v2 record)
- Modify: `appliance/abi-inventory.json`, `appliance/abi-coverage-v2.json` (ABI-PIPELINE for `AUDIT_FIRST_USER_MSG` (1100) and `SO_RCVBUFFORCE`, if not already covered)
- Test: `tests/unit/appliance_test.py`, `tests/unit/abi_coverage_test.py`, `tests/unit/abi_oracles.py`, `host/Tests/AcceptanceCoreTests/VMConfigurationTests.swift`

**Interfaces:**
- **Consumes:** v1 `appliance/bootstrap-event-reference.json`; `$RM_REF`.
- **Produces:** v2 in v1's shape, `{version:2, sourceArchiveSHA256, parentCoverageSHA256, parentReferenceSHA256:"a2e1be57…be7d", records, semantics}`.
  - `records[0:98]` are byte-equal to v1's 98 entries (88 numeric, 10 layouts). New numeric records follow, each with exact spans.
  - `semantics` holds the eight v1 ids plus `ADMISSION_FENCE`.
  - AUDIT_DELIVERY, ROUTE_DELIVERY and AUDIT_RULE_ENUMERATION are re-derived. COMBINED_EFFECT_FENCE stays UNAVAILABLE.
  - Every span is `{memberPath, memberSHA256, startLine, endLine, text}`.
- **Required spans and content:**
  - **Receiver exemption:** `kernel/auditsc.c:2011-2047`, `:867-877`, `:898-903`; `kernel/audit.c:216-224`, `:1269-1316`.
  - **User-message path:** `kernel/audit.c:1073-1078`, `:1086-1109`, `:1375-1400`, `:1554-1595`, `:1876-1912`; `kernel/auditfilter.c:1330-1399`; `net/netlink/af_netlink.c:1329-1348`.
  - **Queue and send order:** `kernel/audit.c:743-795`, `:841-912`, `:2424-2446`.
  - **Blocking send:** `kernel/audit.c:773`, `:849`, `:890`, `:1662-1663`; `af_netlink.c:1241-1279`.
  - **Overrun and error ordering:** `af_netlink.c:350-360`, `:1706-1711`, `:1369-1374`; `net/core/datagram.c:248-256`.
  - **Synchronous producers:** `af_netlink.c:1411-1422`; `lib/kobject_uevent.c:318-336`; `fs/notify/notification.c:81-130`.
  - **Effect-before-record:** `arch/arm64/kernel/ptrace.c:2205-2221`; `kernel/auditsc.c:2060-2079`; backlog wait `kernel/audit.c:120-121`, `:1882-1911`.
  - **F6:** every deferred route and uevent producer that can reach the selected groups, inside or outside the AMEND:166 allowlist (for example `net/core/link_watch.c`). Each is classified `DELAYS` (joins the residual) or `CAN_DROP_SILENTLY` (the source stays UNAVAILABLE and Stage 2 stops). A relevant producer outside the allowlist is itself a stop, as AMEND:166 requires (review N5).
- **Produces:** the manifest record `bootstrapComposition = {version:2, eventSource:"LINUX_AUDIT_ROUTE_UEVENT_INOTIFY_V2", referenceDigest:<v2 sha256>, frameBytes:16384, cleanupMs:60000, eventQueueCount:256, eventQueueBytes:1048576}`, and `EVENT_REFERENCE_V2_SHA` with five pins.

**Steps:**
- [ ] **Step 1: Write the failing tests.**

  ```python
  # tests/unit/bootstrap_reference_v2_test.py
  def test_v2_shape_and_first_98_records_equal_v1(self):
      self.assertEqual(set(v2), {'version','sourceArchiveSHA256','parentCoverageSHA256','parentReferenceSHA256','records','semantics'})
      self.assertEqual(v2['records'][:98], v1['records'])
  def test_v2_every_span_matches_streamed_member(self):          # per span: sha256 and verbatim lines from tar -xJOf
      self.assertEqual(stream_lines(span['memberPath'], span['startLine'], span['endLine']), span['text'])
  def test_v2_admission_fence_cites_receiver_exemption_and_user_message_path(self):
      self.assertTrue({('linux-6.8/kernel/auditsc.c',2031),('linux-6.8/kernel/audit.c',1375)} <= covered_lines('ADMISSION_FENCE'))
  def test_v2_limits_state_effect_before_record_and_backlog_wait_without_time_bound(self):
      self.assertIn('no time bound', ' '.join(sem('ADMISSION_FENCE')['limits']))
  def test_v2_every_deferred_producer_classified(self):
      self.assertTrue(all(p['class'] in ('DELAYS','CAN_DROP_SILENTLY') for p in sem('ROUTE_DELIVERY')['producers']))
  def test_v2_combined_effect_fence_unavailable(self):
      self.assertEqual(sem('COMBINED_EFFECT_FENCE')['status'], 'UNAVAILABLE')
  def test_v1_reference_bytes_and_five_pins_unchanged(self):
      self.assertEqual(sha256(v1_bytes), 'a2e1be5762976e07f270c6646ce5e4d94c48efcc2c78dacaf29ed3e32471be7d')
  ```

  - `tests/unit/appliance_test.py`:
    - `test_v2_manifest_pins_v2_reference`
    - `test_v1_digest_in_v2_record_rejected` (assertRaises `POLICY`)
    - `test_v1_composition_record_decodes_but_never_qualifies`
  - Swift:
    - `v2_composition_record_requires_v2_digest`
    - `v1_composition_record_cannot_reach_native_admission`
- [ ] **Step 2: Run RED.** PY-ONE(bootstrap_reference_v2_test.py), PY-ONE(appliance_test.py), producers, SWIFT-ONE(VMConfigurationTests). Expected: missing file, key and record failures on the named assertions.
- [ ] **Step 3: Derive** from streamed members only, then ABI-PIPELINE (P44). Any `CAN_DROP_SILENTLY` producer, or an unsupported `ADMISSION_FENCE`, is a **stop** for the owner (S2-D2 E).
- [ ] **Step 4: Adversarial reference review** by a separate reviewer, recorded in `$RM_EVIDENCE/task-02/reference-review.md`. It enumerates every `auditd_test_task` call site in `kernel/` and every path by which a record does not reach `skb_queue_tail(&audit_queue)`, then accepts or rejects each claim (F7).
- [ ] **Step 5: GREEN, BROAD and mutants.** Mutants that must be killed:
  - v1 digest accepted in a v2 record;
  - one span line shifted;
  - `ADMISSION_FENCE` SUPPORTED with the exemption span removed;
  - a producer classified with no span;
  - COMBINED_EFFECT_FENCE flipped to SUPPORTED.
- [ ] **Step 6: Commit.** `git add` the Files above; `git commit -m "feat(acceptance): add the reviewed event reference v2"`.

### Task 3: Native event port and its late-binding factory

**Depends on:** Task 2. **Decisions:** S2-D2, S2-D3. Under S2-D2 A, `send_audit_marker` is replaced by a marker-process client, and a fifth attributed pid joins the port.

**Files:**
- Create: `guest/event_port.py`, `tests/unit/event_port_test.py`, `tests/guest/event_port_test.py` (gated native)
- Modify: `guest/topology.py` (`select_native_bootstrap_event_source`, `:536-543`; new sealed `NativeEventFactory` and `_NativeEventNative`)
- Modify: `appliance/abi-inventory.json`, `appliance/abi-coverage-v2.json`
- Test: `tests/unit/abi_oracles.py`, `tests/unit/abi_coverage_test.py`, `tests/unit/bootstrap_reference_test.py`

**Interfaces:**
- **Consumes:** Task 2's v2 digest; `NativeKernelPort` (`guest/confinement.py:2484`); `OriginalRoleSet` (`guest/confinement.py:969`).
- **Produces:** `select_native_bootstrap_event_source(reference, platform_name, machine, *, kernel) -> NativeEventFactory`.
  - It requires the v2 digest and `type(kernel) is NativeKernelPort`.
  - With the v1 digest it still fails `NATIVE_EVENT_BARRIER_UNAVAILABLE`.
- **Produces:** `NativeEventFactory.bind(roles: OriginalRoleSet) -> _NativeEventNative`.
  - It may be called once, and only after `ROLES_WAITING`; earlier calls fail `EVENT_FACTORY_EARLY` (review I7).
  - It builds a `NativeEventPort` carrying exactly the members `qualify_offline_event_native` requires (`guest/topology.py:504-522`): methods `retain_pending`, `open_audit`, `open_route`, `open_uevent`, `open_inotify`, `open_wakeup_pipe`, `poll_selector`, `add_inotify_watch`, `install_audit_rule`, `audit_request`, `poll_records`, `delivery_barrier`, `close_owned`, `cleanup_pending`, `current_monotonic_ms`; attributes `audit_receiver_pid`, `audit_role_pids` (the four from `roles`), `browser_executable`, `selector_kind == 'selectors.PollSelector'`.
  - Plus `send_audit_marker(sequence: int, nonce: str) -> None`: one `sendto` of an `nlmsghdr` with `nlmsg_type = 1100`, flags exactly `NLM_F_REQUEST` (**no `NLM_F_ACK`**; review N1), a non-zero `nlmsg_seq` (the owner's next audit sequence), and body `b"acceptance-marker:v1 seq=%d nonce=%s\0"`. A successful message produces no acknowledgement. A failed one is acknowledged with an error anyway (`kernel/audit.c:1570-1576`), and that is terminal at `guest/topology.py:989-990`.
- **Rules:**
  - Each audit request is one `sendto` to `sockaddr_nl{AF_NETLINK, nl_pid 0}` (P88, C10-19).
  - Every receive checks sender `nl_pid == 0`, `MSG_TRUNC` and ENOBUFS.
  - The `setsockopt` calls are exactly: `SO_RCVBUFFORCE` requesting 2097152 on the audit socket, which the kernel doubles to an effective `sk_rcvbuf` of 4194304 (`net/core/sock.c:957-975`, `:1267-1276`; review N6); and the route and uevent group memberships. The port reads `SO_RCVBUF` back once and requires exactly 4194304. Never `NETLINK_NO_ENOBUFS`, `SO_ATTACH_FILTER` or `SO_ATTACH_BPF` (F2, F3, F4).
  - `browser_executable` comes from `fstat` of the kernel port's SHA-256-checked Chromium descriptor (C10-36).
- **ABI-PIPELINE ids:** those not already covered among `AF_NETLINK`, `NETLINK_AUDIT`, `NETLINK_ROUTE`, `NETLINK_KOBJECT_UEVENT`, `SOCK_RAW`, `SOCK_CLOEXEC`, `SOCK_NONBLOCK`, `MSG_TRUNC`, `MSG_DONTWAIT`, `SOL_SOCKET`, `SO_RCVBUFFORCE`, `NLM_F_REQUEST`, `NLM_F_ACK`, `__NR_sendto`, `__NR_recvmsg`, `__NR_inotify_init1`, `__NR_inotify_add_watch`, `ENOBUFS`, `EAGAIN`.

**Steps:**
- [ ] **Step 1: Write the failing tests** (`tests/unit/event_port_test.py`, over an injected syscall recorder `rec`).

  ```python
  def test_audit_request_is_exactly_one_sendto_to_nl_pid_zero(self):
      port.audit_request('HEALTH', 7, AUDIT_GET_BODY); self.assertEqual([c.name for c in rec.calls], ['sendto']); self.assertEqual(rec.calls[0].addr, (16, 0))
  def test_marker_is_type_1100_without_ack_and_exact_body(self):
      port.send_audit_marker(3, 'a'*32)
      self.assertEqual(rec.sent[0].type, 1100); self.assertEqual(rec.sent[0].flags, 0x1); self.assertNotEqual(rec.sent[0].seq, 0)
      self.assertEqual(rec.sent[0].body, b'acceptance-marker:v1 seq=3 nonce=' + b'a'*32 + b'\0')
  def test_receive_from_nonzero_sender_or_truncated_terminal(self):
      self.assertEqual(recv_code(sender_pid=5), 'EVENT_SOURCE_TERMINAL'); self.assertEqual(recv_code(msg_flags=MSG_TRUNC), 'EVENT_SOURCE_TERMINAL')
  def test_enobufs_on_each_source_terminal_never_retried(self):          # subTest per AUDIT, ROUTE, UEVENT
      self.assertEqual(rec.count('recvmsg', after_error=True), 0)
  def test_setsockopt_allowlist_exact(self):
      self.assertEqual(rec.setsockopts, [(1, 33, 2097152), *GROUP_MEMBERSHIPS])   # SOL_SOCKET, SO_RCVBUFFORCE
  def test_rcvbuf_read_back_must_equal_4194304(self):
      rec.getsockopt_value = 2097152; self.assertRaisesRegex(TopologyError, 'EVENT_SETUP_DENIED', port.open_audit)
  def test_factory_bind_before_roles_waiting_fails(self):
      self.assertRaisesRegex(TopologyError, 'EVENT_FACTORY_EARLY', factory.bind, roles_not_waiting)
  def test_factory_bind_twice_fails(self):
      factory.bind(roles); self.assertRaisesRegex(TopologyError, 'EVENT_FACTORY_REUSED', factory.bind, roles)
  def test_browser_executable_from_pinned_fd_fstat_not_path(self):
      self.assertNotIn('stat', rec.path_calls); self.assertIn(('fstat', chrome_fd), rec.calls)
  def test_v1_reference_still_native_barrier_unavailable(self):
      self.assertRaisesRegex(TopologyError, 'NATIVE_EVENT_BARRIER_UNAVAILABLE', select, V1_REFERENCE, 'linux', 'aarch64', kernel=native_kernel)
  def test_offline_kernel_port_cannot_select_native_factory(self):
      self.assertRaisesRegex(TopologyError, 'ADAPTER_DENIED', select, V2_REFERENCE, 'linux', 'aarch64', kernel=offline_kernel)
  ```

  `tests/guest/event_port_test.py` errors `NATIVE_EVENT_PORT_UNAVAILABLE` unless the trusted embedding injects the factory.
- [ ] **Step 2: Run RED.** PY-ONE(event_port_test.py). Expected: import or attribute failure on `NativeEventFactory`.
- [ ] **Step 3: Implement**, then ABI-PIPELINE in P44's three dispatches. `guest/event_port.py` joins `GUEST_MODULES` with one per-site row per syscall site.
- [ ] **Step 4: GREEN.** PY-ONE(event_port_test.py), PY-ONE(abi_coverage_test.py), PY-ONE(bootstrap_reference_test.py).
- [ ] **Step 5: BROAD and mutants.** Mutants that must be killed:
  - a second `sendto` per request;
  - sender check removed;
  - `MSG_TRUNC` ignored;
  - ENOBUFS retried;
  - `NETLINK_NO_ENOBUFS` set;
  - the marker sent with `NLM_F_ACK`;
  - the `SO_RCVBUF` read-back check removed;
  - `bind` allowed before `ROLES_WAITING`;
  - `browser_executable` from `os.stat(path)`.
- [ ] **Step 6: Commit.** `git add` the Files; `git commit -m "feat(acceptance): bind the native event port behind a late factory"`.

### Task 4: Event owner — marker fence, expected kills, closed drain, fenced stop

**Depends on:** Tasks 3 and 10 (the kill `syscall` comes from `appliance/helper-samples.json`). **Decisions:**
- S2-D2: under A, the marker group is a SYSCALL record of the marker pid.
- S2-D4: under B, the install moves before `PROBING`, which rewrites the task.
- S2-D16: under (a), `begin()` waits for the drain instead of `_install`.
- S2-D21: a different window changes only the host constant (Task 13).

**Files:**
- Modify: `guest/topology.py`:
  - `BootstrapEventOwner` accepts `_NativeEventNative`;
  - `_install` sends marker 1 and returns only after its record (P92 (b));
  - `barrier` uses the marker;
  - `_audit_record` admits kind 1100 markers and the expected kill pair;
  - the `'event'` acquisition in `begin()` (`:3573-3575`) calls `factory.bind(self._roles)`;
  - `stop_owned` fences with a final marker and records `STOPPED`.
- Modify: `tests/guest/confinement_probe.py` (`CompletedProbeEpoch.expected_kill_records`, registered by `qualify_probe_epoch` in the parent)
- Test: `tests/unit/topology_test.py`, `tests/unit/bootstrap_composition_test.py`

**Interfaces:**
- **Consumes:**
  - `NativeEventFactory.bind` and `NativeEventPort.send_audit_marker` (Task 3);
  - `appliance/helper-samples.json` `killSyscall` (Task 10).
- **Produces:**
  - `ExpectedKillRecord(operation, uid, gid, syscall, arch, compat, code)`; for alternate-entry: `uid=10002`, `gid=10002`, `arch='c00000b7'`, `compat=0`, `code='0x80000000'`.
  - `CompletedProbeEpoch.expected_kill_records -> tuple[ExpectedKillRecord, ...]`, in the epoch digest.
  - `LinuxBootstrapEventSource.install(binding, factory, roles, cleanup_budget, *, expected_kills)`.
  - `BootstrapEventOwner.stop_owned(remaining_ms)` returns `{status:'STOPPED', generation, lostCount}` after a final marker.
- **Rules:**
  - **Kill pair.** Inside the install drain only, and per expectation, accept one 1326 record immediately followed in hold order by one 1701 record, where:
    - both have the same `pid`;
    - both have `auid=4294967295`, `ses=4294967295`, `uid`, `gid`, `sig=31`, and a `comm` of decimal digits only;
    - the 1326 has the expected `arch`, `syscall`, `compat` and `code`;
    - the 1701 has `res=1`.

    `exe` is recorded but not compared until Task 23. A record outside the drain, an extra record, a non-adjacent pair or a mismatch is `ROLE_ABNORMAL_END`. A missing pair when the drain closes is `EVENT_INSTALL_INCOMPLETE`.
  - **Marker record.** It is exactly `audit(<t>:<serial>): pid=<audit_receiver_pid> uid=0 auid=4294967295 ses=4294967295 msg='acceptance-marker:v1 seq=<n> nonce=<32 hex>'`. Sequences run 1, 2, 3… A wrong pid, a replayed or skipped sequence, or a wrong nonce is terminal.
  - **No marker acknowledgement.** The marker requests none (review N1). An `NLMSG_ERROR` carrying a marker's sequence is terminal at `guest/topology.py:989-990`, unchanged. AMEND:162's install-only acceptance of setup acknowledgements is unchanged.
  - **Barrier.** Health and rules, then `send_audit_marker(n, nonce)`; wait for that record within the rest of the 100 ms observation window (C2, F3); then drain ROUTE, UEVENT and INOTIFY to EAGAIN. A miss is terminal, never retried.
  - **Cadence.** Health runs every ≤100 ms concurrently (C10-33).
  - **No fork** between install and `STOPPED` (global constraint).

**Steps:**
- [ ] **Step 1: Write the failing tests.**

  ```python
  # tests/unit/topology_test.py (native records are literal kernel-format byte strings)
  def test_x1_same_pid_adjacent_pair_admitted_once_in_drain(self):
      owner = install(held=[BOOT2000, SECCOMP(pid=812), ABEND(pid=812)], expected=[ALT_ENTRY]); self.assertEqual(owner.state, 'INSTALLED')
  def test_x1_pair_with_different_pids_terminal(self):
      self.assertEqual(install_code(held=[BOOT2000, SECCOMP(pid=812), ABEND(pid=813)], expected=[ALT_ENTRY]), 'ROLE_ABNORMAL_END')
  def test_x1_non_adjacent_pair_terminal(self):
      self.assertEqual(install_code(held=[BOOT2000, SECCOMP(pid=812), OTHER_1326, ABEND(pid=812)], expected=[ALT_ENTRY]), 'ROLE_ABNORMAL_END')
  def test_x1_extra_pair_terminal_and_missing_pair_install_incomplete(self):
      self.assertEqual(install_code(held=[BOOT2000] + PAIR(812) + PAIR(813), expected=[ALT_ENTRY]), 'ROLE_ABNORMAL_END')
      self.assertEqual(install_code(held=[BOOT2000], expected=[ALT_ENTRY]), 'EVENT_INSTALL_INCOMPLETE')
  def test_x1_field_mismatch_terminal(self):                         # subTest per uid gid auid ses sig arch syscall compat code res comm
      self.assertEqual(err.code, 'ROLE_ABNORMAL_END')
  def test_x1_kill_record_after_drain_close_terminal(self):
      owner = install(held=[BOOT2000] + PAIR(812), expected=[ALT_ENTRY]); self.assertEqual(feed_code(owner, PAIR(812)), 'ROLE_ABNORMAL_END')
  def test_p92_install_returns_only_after_marker_one_arrives(self):
      self.assertEqual(port.sent_markers, [1]); self.assertTrue(owner._installed); self.assertNotIn('EVENT_PENDING', events)
  def test_barrier_sends_marker_then_drains_other_sources(self):
      self.assertEqual(port.order, ['health','rules','marker:2','wait:2','drain:ROUTE','drain:UEVENT','drain:INOTIFY'])
  def test_marker_wrong_pid_replayed_skipped_or_wrong_nonce_terminal(self):
      for bad in (MARKER(pid=1, seq=2), MARKER(seq=1), MARKER(seq=3), MARKER(seq=2, nonce='b'*32)): self.assertEqual(barrier_code(bad), 'EVENT_SOURCE_TERMINAL')
  def test_marker_error_acknowledgement_terminal(self):
      self.assertEqual(barrier_code(NLMSG_ERROR(seq=MARKER_SEQ, error=-1)), 'EVENT_SOURCE_TERMINAL')
  def test_marker_missing_within_window_terminal_not_retried(self):
      self.assertEqual(port.sent_markers.count(2), 1)
  def test_held_and_install_records_interleaved_with_replies_consumed(self):  # C10-25
      owner = install(stream=[ACK_SET, BOOT2000, ACK_RULE, *INSTALL_GROUPS, MARKER(1)]); self.assertTrue(owner._installed)
  def test_stop_fences_with_final_marker_then_records_stopped(self):
      self.assertEqual(owner.stop_owned(2000), {'status':'STOPPED','generation':1,'lostCount':0})
  def test_no_fork_between_install_and_stopped(self):               # Review Focus 5
      with patch_os_fork(counter): drive_install_admission_and_15_currents()
      self.assertEqual(counter.calls, 0)
  def test_forked_child_exit_group_from_unknown_pid_terminal(self):
      self.assertEqual(feed_code(admitted_owner, SYSCALL(number=94, pid=4321, ppid=RECEIVER_PID)), 'EVENT_SOURCE_TERMINAL')
  ```

  - `tests/unit/bootstrap_composition_test.py`:
    - `test_epoch_registers_expected_kill_from_seccomp_kill_row_in_parent`
    - `test_epoch_digest_covers_expected_kill_records`
    - `test_aarch32_exec_unavailable_registers_no_kill`
- [ ] **Step 2: Run RED.** PY-ONE(topology_test.py), PY-ONE(bootstrap_composition_test.py).
- [ ] **Step 3: Implement.** A code comment cites S2-D4, P86(c) and `kernel/auditsc.c:2943-3013`; another cites the receiver exemption at `kernel/auditsc.c:2031-2036`.
- [ ] **Step 4: GREEN.** The same two files.
- [ ] **Step 5: BROAD and mutants.** Mutants that must be killed:
  - 1701 accepted outside the drain;
  - pair pid equality dropped;
  - adjacency dropped;
  - expected count ignored;
  - marker accepted from any pid;
  - a marker error acknowledgement ignored;
  - marker sequence not checked;
  - capture before the marker arrives;
  - `stop_owned` without a final marker;
  - a fork added to `host_current`.
- [ ] **Step 6: Commit.** `git add` the Files; `git commit -m "feat(acceptance): fence native events with an owner message and admit the epoch's kill pair"`.

### Task 5: Native storage port

**Depends on:** Task 1. **Decisions:** none.

**Files:**
- Modify: `guest/storage.py` (`NativeStoragePort`), `guest/confinement.py` (`storage_ports` and `observe`, `:1309-1314`), `appliance/abi-inventory.json`, `appliance/abi-coverage-v2.json`
- Test: `tests/unit/storage_test.py`, `tests/unit/abi_oracles.py`, `tests/unit/abi_coverage_test.py`, `tests/guest/storage_test.py` (gated)

**Interfaces:**
- **Consumes:** `LinuxBindings` (`guest/confinement.py:1059`).
- **Produces:** `NativeStoragePort(bindings)` with the methods the offline port exposes to `admit_role_storage` and `run_storage_cleanup`.
- **Rules:** an unreadable directory is opened with `O_PATH` and changed with `fchmodat2(fd, "", mode, AT_EMPTY_PATH)`; `list_names` excludes `.` and `..` (C10-67).
- **ABI-PIPELINE:** `O_PATH`, `AT_EMPTY_PATH`, `__NR_fchmodat2`.

**Steps:**
- [ ] **Step 1: Failing tests.**

  ```python
  def test_native_cleanup_of_unreadable_dir_uses_o_path_and_fchmodat2(self):
      self.assertIn(('openat', ANY, '.state', O_PATH|O_DIRECTORY|O_NOFOLLOW|O_CLOEXEC), rec.calls); self.assertIn(('fchmodat2', fd, '', 0o700, AT_EMPTY_PATH), rec.calls)
  def test_native_list_names_excludes_dot_and_dotdot(self):
      self.assertEqual(port.list_names(fd), ('a',))
  def test_native_storage_port_only_from_linux_bindings(self):
      self.assertRaisesRegex(ConfinementError, 'NATIVE_GATE_DENIED', NativeStoragePort, offline_bindings)
  ```
- [ ] **Step 2: Run RED.** PY-ONE(storage_test.py). Expected: each new test fails on its named assertion.
- [ ] **Step 3: Implement** and ABI-PIPELINE (P44).
- [ ] **Step 4: GREEN.**
- [ ] **Step 5: BROAD and mutants.** Mutants that must be killed: `O_PATH` dropped; `AT_EMPTY_PATH` dropped; `.` listed.
- [ ] **Step 6: Commit** `feat(acceptance): add the native storage port`.

### Task 6: Native topology observation port and guest device source

**Depends on:** Task 1. **Decisions:** S2-D6. A different kernel changes the expected device vectors only.

**Files:**
- Modify: `guest/topology.py` (`NativeTopologyObservationPort`, `NativeGuestDeviceSource`, `select_native_topology_port` at `:3021-3027`)
- Test: `tests/unit/topology_test.py`, `tests/guest/topology_test.py` (gated)

**Interfaces:**
- **Consumes:** `NATIVE_OBSERVATION_PATHS` (`guest/topology.py:255-259`); `HOST_DEVICES` (`:244`).
- **Produces:**
  - `select_native_topology_port(platform_name, machine, *, kernel) -> NativeTopologyObservationPort`.
  - `NativeTopologyObservationPort.open_owned(path)` covers only those paths, opens with `O_RDONLY|O_CLOEXEC|O_NOFOLLOW` and reads at most 65536 bytes.
  - `NativeGuestDeviceSource.observe() -> tuple[str, ...]` from `/sys/class/net` and `/sys/bus/virtio/devices/*/driver` (the guest half of T10-14).

**Steps:**
- [ ] **Step 1: Failing tests.**

  ```python
  def test_native_observation_port_opens_only_fixed_paths_nofollow(self):
      self.assertRaisesRegex(TopologyError, 'OBSERVATION_DENIED', port.open_owned, '/proc/self/environ')
  def test_native_observation_read_over_65536_denied(self):
      rec.size['/proc/net/tcp'] = 65537; self.assertRaisesRegex(TopologyError, 'OBSERVATION_DENIED', port.open_owned, '/proc/net/tcp')
  def test_guest_device_source_extra_virtio_device_denied(self):
      rec.virtio_drivers = EXPECTED_DRIVERS + ('virtio_net',); self.assertRaisesRegex(TopologyError, 'DEVICE_DENIED', source.observe)
  def test_select_native_topology_port_requires_native_kernel(self):
      self.assertRaisesRegex(RuntimeGateUnavailable, 'NATIVE_TOPOLOGY_PORT_UNAVAILABLE', select_native_topology_port, 'linux', 'aarch64', kernel=offline_kernel)
  ```
- [ ] **Step 2: Run RED.** PY-ONE(topology_test.py). Expected: each new test fails on its named assertion, not on import or setup.
- [ ] **Step 3: Implement** the Interfaces above.
- [ ] **Step 4: Run GREEN.** PY-ONE(topology_test.py). Expected: all pass.
- [ ] **Step 5: BROAD and mutants.** Mutants that must be killed: `O_NOFOLLOW` dropped; allowlist bypassed; an extra device accepted.
- [ ] **Step 6: Commit** `feat(acceptance): add the native topology observation port`.

### Task 7: Node role descriptor profile mechanism

**Depends on:** Task 1. **Decisions:** S2-D11. Under B, profiles are per-kind caps (a different validator and vectors).

**Files:**
- Modify: `guest/confinement.py` (`NODE_RUNTIME_KINDS`, `NODE_RUNTIME_PROFILES`; `_native_observe` and `runtime_rows`, `:1440-1460`, `:1598-1630`)
- Modify: `host/Sources/AcceptanceCore/VMHost.swift` (`validateRoleRuntimeV1`, `:463-505`)
- Test: `tests/unit/confinement_test.py` (also the `NODE_PROFILE_EXCHANGE` producer), `host/Tests/AcceptanceCoreTests/BootstrapGateTests.swift`

**Interfaces:**
- **Consumes:** the role-runtime wire rows (AMEND:100).
- **Produces:**
  - `NODE_RUNTIME_KINDS = ('NODE_EPOLL','NODE_EVENTFD','NODE_PIPE_READ','NODE_PIPE_WRITE','NODE_SIGNALFD','NODE_TIMERFD')`.
  - `NODE_RUNTIME_PROFILES`, mapping CONTROLLER, BROWSER and VERIFIER to ordered `(fd, kind, flags)` tuples, **all empty here**.
  - Kind comes from the `/proc/<pid>/fd/N` link plus the fdinfo flags.
  - A Node role's rows above 4 must equal its profile exactly. The host loads the same table from the shared vectors; `VMHost.swift:480` becomes "PROXY kinds for PROXY, or the role's exact Node profile".

**Steps:**
- [ ] **Step 1: Failing tests.**

  ```python
  def test_node_profile_empty_extra_fd_still_unavailable(self):
      self.assertRaisesRegex(ConfinementError, 'NATIVE_CURRENT_INVENTORY_UNAVAILABLE', observe, rows_with_fd5_eventpoll)
  def test_node_profile_exact_rows_admitted_with_test_profile(self):   # P3 long-lived binding, not exported
      with test_profile(CONTROLLER=((5, 'NODE_EPOLL', 0o2000002),)): self.assertEqual(observe(rows_with_fd5_eventpoll)['lifecycle'], 'SERVICE')
  def test_node_profile_reordered_missing_extra_or_flag_change_denied(self):
      for rows in (REORDERED, MISSING_ROW, EXTRA_ROW, FLAGS_CHANGED): self.assertRaisesRegex(ConfinementError, 'FD_DENIED', observe, rows)
  def test_node_kinds_never_admitted_for_proxy(self):
      self.assertRaisesRegex(ConfinementError, 'FD_DENIED', runtime_rows, proxy_row_with_kind('NODE_EPOLL'), 'PROXY', 'SERVICE')
  ```

  Swift: `v1_node_profile_vectors_match_python` (`#expect(swiftTable == pythonTable)`); `v1_node_rows_for_unknown_kind_or_wrong_role_denied`.
- [ ] **Step 2: Run RED.** PY-ONE(confinement_test.py), the `NODE_PROFILE_EXCHANGE` producer, SWIFT-ONE(BootstrapGateTests). Expected: each new test fails on its named assertion, not on import or setup.
- [ ] **Step 3: Implement** the Interfaces above.
- [ ] **Step 4: Run GREEN.** PY-ONE(confinement_test.py), the `NODE_PROFILE_EXCHANGE` producer, SWIFT-ONE(BootstrapGateTests). Expected: all pass.
- [ ] **Step 5: BROAD and mutants.** Mutants that must be killed: order ignored; flags ignored; a profile row for PROXY; the host accepting any `NODE_*` above 4.
- [ ] **Step 6: Commit** `feat(acceptance): add exact Node role descriptor profiles (empty)`.

### Task 8: Minimal controller and verifier programs

**Depends on:** Task 1. **Decisions:** S2-D1. A browser step would need the full Stage 3 controller.

**Files:**
- Create: `guest/controller.cjs`, `guest/verifier.cjs`, `tests/unit/controller-verifier.test.cjs`

**Interfaces:**
- **Consumes:** `role-ports.cjs` `bindBootstrapComposition` (`guest/role-ports.cjs:351`); BOOTSTRAP_INIT (`guest/confinement.py:983`).
- **Produces:** `inheritedMain(args, bindings) -> Promise<number>` in each file, shaped like `guest/browser-worker.cjs:641-656`.
  - **Controller:** requires `uid === 10001`. It warms the libuv pool with 4 concurrent `fs.promises.stat('/proc/self')` calls before `WAITING\n` (C10-38), binds BOOTSTRAP_INIT, serves only STOP, and STOP or EOF exits 0.
  - **Verifier:** requires `uid === 10003`; warms the pool, writes `WAITING\n`, waits for STOP or EOF, exits 0.
  - Each requires only `node:` built-ins and `./role-ports.cjs`.

**Steps:**
- [ ] **Step 1: Failing tests.**

  ```js
  test('controller writes WAITING only after the pool warm-up resolves', async () => { assert.deepEqual(trace, ['stat','stat','stat','stat','write:WAITING']) })
  test('controller binds BOOTSTRAP_INIT and enters SERVICE', async () => { assert.equal(calls.bindBootstrapComposition, 1); assert.equal(state.lifecycle, 'SERVICE') })
  test('verifier stays WAITING until STOP then exits 0', async () => { assert.equal(await main, 0) })
  test('wrong uid or arguments return nonzero before any write', async () => { assert.equal(await inheritedMain(['--inherited'], withUid(10002)), 1); assert.equal(await inheritedMain([], bindings), 64); assert.deepEqual(fs.writes, []) })
  test('sources require only node: built-ins and ./role-ports.cjs', () => { assert.deepEqual(requires(src), ['./role-ports.cjs','node:fs']) })
  ```
- [ ] **Step 2: Run RED.** NODE-ONE(controller-verifier.test.cjs). Expected: each new test fails on its named assertion, not on import or setup.
- [ ] **Step 3: Implement** the Interfaces above.
- [ ] **Step 4: Run GREEN.** NODE-ONE(controller-verifier.test.cjs). Expected: all pass.
- [ ] **Step 5: BROAD and mutants.** Mutants that must be killed: WAITING before warm-up; `require('child_process')` added; STOP ignored.
- [ ] **Step 6: Commit** `feat(acceptance): add minimal controller and verifier roles`.

### Task 9: Native probe fixtures and NETWORKLESS_V1 receivers

**Depends on:** Tasks 4 and 10. **Decisions:** S2-D1, S2-D4, S2-D9.
- Under S2-D1 B or C, IP rows become counted, and the null and basis fields go away.
- Under S2-D9 B, the vsock count comes from the broker (which reopens M2).

**Files:**
- Create: `tests/guest/probe_fixtures.py` (`NativeFixtureAuthority`, `SerialReceiverChannel`)
- Modify: `tests/guest/confinement_probe.py` (`ReceiverBinding` profile check; `ReceiverAuthority.observe` reply basis; `qualify_probe_epoch` attested rows; the projection rows), `guest/topology.py` (handoff projection rows)
- Test: `tests/unit/bootstrap_composition_test.py` (also the `RECEIVER_ROWS_EXCHANGE` producer), `tests/unit/confinement_test.py`

**Interfaces:**
- **Consumes:** `ExpectedKillRecord` (Task 4); `appliance/helper-samples.json` (Task 10); the transport interface below, which Task 12's `RecordTransport` implements.
- **Produces:** `NETWORKLESS_V1_ENDPOINTS = {'IPV4': '198.18.0.1', 'IPV6': '2001:2::1'}`. Under the profile, `ReceiverBinding` accepts exactly these endpoints and rejects loopback, link-local, unspecified, multicast and documentation ranges.
- **Produces:** `SerialReceiverChannel(transport)`, where `transport.exchange(request_body: bytes, deadline_ms: int) -> bytes`.
  - The reply is exactly `{receiver, nonce, sequence, phase, healthy, terminal, count, basis}`.
  - `basis` is `COUNTED`, with integer `count` 0 or 1, for VSOCK rows.
  - `basis` is `NO_NETWORK_DEVICE`, with `count: null`, for IPV4 and IPV6 rows under the profile.
- **Produces:** for attested rows, `qualify_probe_epoch` records `before`, `after` and the delta as `None`, and their basis. The handoff projection row becomes `{attempted, identifier, outcome, ownedReceiverCount, receiverBasis}`, with `ownedReceiverCount: null` for the 8 IP identifiers. The basis enters the epoch digest.
- **Produces:** `NativeFixtureAuthority(kernel, transport, inventory_policy)` with all ten `_FIXTURE_AUTHORITY` methods (`tests/guest/confinement_probe.py:1106-1108`) plus `approve_native_fixtures(config) -> self`:
  - `foreign_uid_process_in_role_ns` places a uid-10001 process in each console and theft family's PID namespace (C10-55);
  - `confirm_reachable` is answered by the parent (C10-56);
  - `audit_abi_termination` follows ruling Q3;
  - `helper_pin` reads `appliance/helper-samples.json`.

**Steps:**
- [ ] **Step 1: Failing tests.**

  ```python
  def test_networkless_ip_reply_requires_basis_and_null_count(self):
      self.assertRaisesRegex(ProbeFailure, 'RECEIVER_OBSERVATION_DENIED', observe_with, {'basis':'NO_NETWORK_DEVICE','count':0})
  def test_no_network_device_basis_rejected_for_vsock_rows(self):
      self.assertRaisesRegex(ProbeFailure, 'RECEIVER_OBSERVATION_DENIED', observe_with, {'basis':'NO_NETWORK_DEVICE','count':None}, row=VSOCK_ROW)
  def test_loopback_or_documentation_endpoint_rejected_under_profile(self):
      for addr in ('127.0.0.1', '::1', '192.0.2.1', '2001:db8::1'): self.assertRaisesRegex(ProbeFailure, 'RECEIVER_ENDPOINT_DENIED', ip_binding, addr)
  def test_only_pinned_networkless_endpoints_accepted(self):
      self.assertEqual(ip_binding('198.18.0.1').numericEndpoint, '198.18.0.1'); self.assertRaisesRegex(ProbeFailure, 'RECEIVER_ENDPOINT_DENIED', ip_binding, '198.18.0.2')
  def test_epoch_digest_covers_receiver_basis_and_null_deltas(self):
      self.assertIn(('NO_NETWORK_DEVICE', None, None), basis_rows(epoch)); self.assertNotEqual(epoch.digest, digest_with_basis_removed(epoch))
  def test_projection_ip_rows_null_count_with_basis(self):
      self.assertEqual(row, {'attempted':True,'identifier':'BROWSER_IPV4_TCP','outcome':'DENIED','ownedReceiverCount':None,'receiverBasis':'NO_NETWORK_DEVICE'})
  def test_foreign_uid_fixture_inside_family_pid_namespace(self):
      self.assertEqual((fixture.uid, fixture.pid_ns), (10001, family.pid_ns))
  def test_confirm_reachable_answered_outside_family(self):
      self.assertEqual(rec.confirm_reachable_caller, 'BOOTSTRAP'); self.assertNotIn('confirm_reachable', family_child_calls)
  def test_native_authority_requires_native_kernel_port(self):
      self.assertRaisesRegex(RuntimeGateUnavailable, 'NATIVE_FIXTURES_UNAVAILABLE', NativeFixtureAuthority, offline_kernel, transport, policy)
  def test_audit_abi_termination_checks_only_sigsys_status(self):
      self.assertIs(auth.audit_abi_termination('alternate-syscall-entry', 41, SIGSYS_STATUS), auth); self.assertRaises(ProbeFailure, auth.audit_abi_termination, 'alternate-syscall-entry', 41, EXIT0_STATUS)
  ```
- [ ] **Step 2: Run RED.** PY-ONE(bootstrap_composition_test.py), PY-ONE(confinement_test.py), the `RECEIVER_ROWS_EXCHANGE` producer. Expected: each new test fails on its named assertion, not on import or setup.
- [ ] **Step 3: Implement** the Interfaces above.
- [ ] **Step 4: Run GREEN.** PY-ONE(bootstrap_composition_test.py), PY-ONE(confinement_test.py), the `RECEIVER_ROWS_EXCHANGE` producer. Expected: all pass.
- [ ] **Step 5: BROAD and mutants.** Mutants that must be killed: the basis accepted for VSOCK; a numeric count with that basis; loopback accepted; the basis omitted from the digest.
- [ ] **Step 6: Commit** `feat(acceptance): add native probe fixtures and attested networkless receivers`.

### Task 10: Helper samples and fork-path exit codes

**Depends on:** Task 1. **Decisions:** S2-D6, S2-D15, S2-D17. With `CONFIG_COMPAT=y` the AArch32 sample must be a real compiled program (an AArch32 toolchain).

**Files:**
- Create:
  - `tests/fixtures/src/net_attempt.c` (`-DFAMILY=VSOCK|IPV4|IPV6 -DPOSITION=exec|network|gpu|crash`; 12 samples)
  - `tests/fixtures/src/alternate_entry.c`
  - `tests/fixtures/src/setuid_attempt.c`
  - `tests/fixtures/src/capability_attempt.c`
  - `appliance/make_aarch32_sample.py`
  - `appliance/helper-samples.json`
  - `tests/unit/helper_samples_test.py`
- Modify: `tests/guest/confinement_probe.py` (fork path `:939`: 23 for EPERM or EACCES, 25 for ENETUNREACH, 26 for any other errno; acceptance unchanged until Task 23)

**Interfaces:**
- **Consumes:** `HELPER_SAMPLES` (`tests/guest/confinement_probe.py:161-168`).
- **Produces:** `appliance/helper-samples.json`, `{version:1, samples:[{id, source, defines, installedPath, privilegeMarker, killSyscall}]}` for the 16 ids.
  - `privilegeMarker` is `null`, `SETUID_ROOT` (setuid-attempt only) or `FILE_CAPABILITY` (capability-attempt only).
  - `killSyscall` is set for `alternate-entry` only.
  - Build flags are `-static -nostdlib -ffreestanding -include nolibc.h` against the pinned tree's `tools/include/nolibc`. 6.8's nolibc has no socket, connect or sendto wrappers, so every network and credential call is a raw `my_syscallN(__NR_…)` call. UAPI headers (`linux/in.h`, `linux/in6.h`, `linux/vm_sockets.h`, `linux/capability.h`) come from `make headers_install` of the pinned tree (Task 18 step 5; review N8).
- **Sample protocol:** FD3 frame (≤512 bytes), then `ATTEMPTED\n` on FD4, then one attempt. Exits: 23 EPERM or EACCES; 25 ENETUNREACH; 26 other errno; 0 success; 78 frame error.
- **Produces:** `make_aarch32_sample(path) -> bytes`, a byte-deterministic ELF32 `EM_ARM` with entry `svc #0`, `r7 = __NR_getpid`.

**Steps:**
- [ ] **Step 1: Failing tests.**

  ```python
  def test_inventory_covers_exactly_helper_samples_ids(self): self.assertEqual({s['id'] for s in inv}, set(HELPER_SAMPLES.values()))
  def test_only_named_samples_carry_privilege_markers(self):
      self.assertEqual({s['id']: s['privilegeMarker'] for s in inv if s['privilegeMarker']}, {'setuid-attempt': 'SETUID_ROOT', 'capability-attempt': 'FILE_CAPABILITY'})
  def test_aarch32_generator_deterministic_and_header(self):
      b = make(); self.assertEqual(b, make()); self.assertEqual((b[4], b[5], int.from_bytes(b[18:20],'little')), (1, 1, 40))
  def test_sources_raw_syscalls_with_uapi_headers_only(self):
      self.assertLessEqual(included_headers(SOURCES), {'nolibc.h', 'linux/in.h', 'linux/in6.h', 'linux/vm_sockets.h', 'linux/capability.h'})
      self.assertLessEqual(raw_syscalls_used(SOURCES), {'__NR_socket', '__NR_connect', '__NR_sendto', '__NR_close', '__NR_read', '__NR_write', '__NR_exit_group', '__NR_setuid', '__NR_getuid', '__NR_capget'})
  def test_network_samples_and_fork_path_distinguish_eperm_enetunreach_other(self):
      self.assertEqual(fork_exit(errno=101), 25); self.assertEqual(fork_exit(errno=1), 23); self.assertEqual(fork_exit(errno=22), 26)
  ```
- [ ] **Step 2: Run RED.** PY-ONE(helper_samples_test.py), PY-ONE(bootstrap_composition_test.py). Expected: each new test fails on its named assertion, not on import or setup.
- [ ] **Step 3: Implement** the Interfaces above.
- [ ] **Step 4: Run GREEN.** PY-ONE(helper_samples_test.py), PY-ONE(bootstrap_composition_test.py). Expected: all pass.
- [ ] **Step 5: BROAD and mutants.** Mutants that must be killed: exit 23 on ENETUNREACH; a third privilege marker; non-deterministic ELF padding.
- [ ] **Step 6: Commit** `feat(acceptance): author static probe helper samples`.

### Task 11: Appliance init and the boot command line

**Depends on:** Task 1. **Decisions:** S2-D7. Under B the init becomes an initramfs `/init` with a root switch; under C, a C source built in Task 18.

**Files:**
- Create: `guest/init.py`, `tests/unit/init_test.py`
- Modify: `host/Sources/AcceptanceCore/VMConfiguration.swift` (`bootCommandLine`, `:193`)
- Test: `host/Tests/AcceptanceCoreTests/VMConfigurationTests.swift`

**Interfaces:**
- **Consumes:** `PYTHON` and the fixed bootstrap path (`guest/confinement.py:244`; `appliance/manifest.schema.json:88-92`); the crash-root mode `guest/storage.py` admits; the init obligations C10-07, 20, 23, 40, 42, 61, 64 and 71.
- **Produces:** the boot line `console=hvc0 root=/dev/vda ro rootfstype=ext4 init=/opt/acceptance/guest/init.py audit=1 loglevel=4`.
- **Produces:** `guest/init.py`, with shebang `#!/opt/acceptance/runtime/python/bin/python3 -IB`, and `main(syscalls) -> NoReturn`. Fixed order:
  1. open `/dev/null` (present through devtmpfs automount) and `dup2` it onto 0, 1 and 2;
  2. `mount('proc','/proc','proc', MS_NOSUID|MS_NODEV|MS_NOEXEC)`;
  3. `mount('sysfs','/sys','sysfs', MS_NOSUID|MS_NODEV|MS_NOEXEC|MS_RDONLY)`;
  4. `mount('tmpfs','/run','tmpfs', MS_NOSUID|MS_NODEV, 'mode=0755,size=268435456')`;
  5. `mkdir('/run/acceptance', 0o755)`;
  6. `mount('tmpfs','/run/acceptance/crash','tmpfs', MS_NOSUID|MS_NODEV|MS_NOEXEC, 'size=1024k,mode=<m>')`, where `<m>` is the mode `guest/storage.py`'s crash-root admission and `establish_views` accept, pinned by the test (C10-64);
  7. open `/dev/hvc0` and set it cfmakeraw-equivalent with `TCSAFLUSH` (C10-71);
  8. raise `lo` once with `SIOCSIFFLAGS` (C10-61);
  9. `execv(PYTHON, ['python3','-I','-B','/opt/acceptance/guest/confinement.py','bootstrap'])`.
- **Never:** a mount on `/`, a loginuid write, an audit socket, seccomp.
- **On error:** power off.

**Steps:**
- [ ] **Step 1: Failing tests.**

  ```python
  def test_stdio_redirected_before_any_other_step(self): self.assertEqual(rec.calls[:4], [('open','/dev/null'),('dup2',3,0),('dup2',3,1),('dup2',3,2)])
  def test_exact_ordered_mounts_flags_and_data(self): self.assertEqual(rec.mounts, EXPECTED_MOUNTS)
  def test_no_mount_on_root_no_loginuid_no_audit_socket_no_seccomp(self):
      self.assertNotIn('/', [m.target for m in rec.mounts]); self.assertNotIn('/proc/self/loginuid', rec.opened); self.assertEqual((rec.sockets, rec.count('seccomp')), ([], 0))
  def test_hvc0_raw_flags_exact_and_tcsaflush(self):
      self.assertEqual(rec.tcsetattr, ('/dev/hvc0', TCSAFLUSH, cfmakeraw(INITIAL_ATTRS)))
  def test_lo_raised_exactly_once(self): self.assertEqual(rec.count('SIOCSIFFLAGS'), 1)
  def test_exec_argv_exact(self):
      self.assertEqual(rec.execv, ('/opt/acceptance/runtime/python/bin/python3', ['python3', '-I', '-B', '/opt/acceptance/guest/confinement.py', 'bootstrap']))
  def test_any_step_failure_powers_off_without_writing_hvc0(self):
      for step in range(1, 10): r = run_failing_at(step); self.assertEqual((r.last_call, r.hvc0_writes), (('reboot', LINUX_REBOOT_CMD_POWER_OFF), []))
  ```

  Swift: `boot_line_exact_with_audit_and_loglevel` (`#expect(VMConfigurationPlan.bootCommandLine == "console=hvc0 root=/dev/vda ro rootfstype=ext4 init=/opt/acceptance/guest/init.py audit=1 loglevel=4")`).
- [ ] **Step 2: Run RED.** PY-ONE(init_test.py), the producers, SWIFT-ONE(VMConfigurationTests). Expected: each new test fails on its named assertion, not on import or setup.
- [ ] **Step 3: Implement** the Interfaces above, with ABI-PIPELINE for any mount, ioctl and reboot literal not yet covered (P44).
- [ ] **Step 4: Run GREEN.** PY-ONE(init_test.py), the producers, SWIFT-ONE(VMConfigurationTests). Expected: all pass.
- [ ] **Step 5: BROAD and mutants.** Mutants that must be killed: stdio redirected after the first mount; crash tmpfs size 2048k; `lo` raised twice; `audit=1` dropped.
- [ ] **Step 6: Commit** `feat(acceptance): add the appliance init and boot line`.

### Task 12: Guest bootstrap entry and serial records (guest side)

**Depends on:** Tasks 3–11. **Decisions:**
- S2-D8: B would be a vsock port, which DESIGN:114 forbids.
- S2-D12: without it, MEASURE mode goes away.
- S2-D21: the guest side is unchanged by the window value.

**Files:**
- Create: `guest/serial_frames.py`, `guest/bootstrap_entry.py`, `tests/unit/serial_frames_test.py` (also the `SERIAL_FRAMES_EXCHANGE` producer), `tests/unit/bootstrap_entry_test.py`
- Modify: `guest/confinement.py` (`__main__` at `:2506-2508`, per Q6)

**Interfaces:**
- **Consumes:** every native selector (Tasks 3, 5, 6, 9); `compose_bootstrap_v1` (`guest/topology.py:3815`).
- **Produces:**
  - `encode_record(kind:int, body:bytes) -> bytes`;
  - `RecordReader(fd, clock).read(deadline_ms) -> (kind, body)`;
  - `RecordTransport(reader, write_fd).exchange(request_body, deadline_ms) -> bytes` (Task 9's interface).
- **Record format:** `b'AB2S' + kind + length (4-byte big-endian, 1..131072) + body`.
  - Guest kinds: `0x80` READY, `0x81` RECEIVER_REQUEST, `0x82` HANDOFF, `0x83` MEASUREMENT, `0x84` TERMINAL.
  - Host kinds: `0x01` INIT, `0x02` CHALLENGE, `0x03` RECEIVER_REPLY, `0x04` STOP.
  - Bodies are canonical JSON. A write is bounded at 2000 ms.
- **Produces:** INIT body exactly `{version:1, mode:'GATE'|'MEASURE', profile:'NETWORKLESS_V1', capabilityHex, binding:{runId,configIdentity,manifestDigest,rolePolicyDigest,expiresAtMs}, receiverInventory, programPins:{<7 installed paths>: sha256}, hostWallMs}`.
- **Produces:** `bootstrap_entry.main(argv) -> int`:
  1. takes `TIOCEXCL` on `hvc0`, flushes with `TCSAFLUSH`, sends READY, reads INIT;
  2. sets `CLOCK_REALTIME` from `hostWallMs` and refuses a value below `BUILD_EPOCH_MS`, read from the generated `/opt/acceptance/guest/build-epoch.json` (bound in the payload by Task 18);
  3. pins the seven programs against `programPins` (S2-D20);
  4. selects ports through `topology._confinement()` (C10-43) and composes;
  5. **GATE mode:** on the first CHALLENGE runs `begin` and sends HANDOFF; on each later CHALLENGE runs `host_current`; on STOP runs `stop_owned`, then role cleanup, then TERMINAL `{version:1, code, generation, lostCount, cleanupStatus, currentChecks}`, then power-off (Q8). A terminal event inside the window sends TERMINAL with its code at once.
  6. **MEASURE mode:** calls `measure.main` (Task 16).
  7. **PID 1 rule (Q10):** at each current check, `/proc/1/task/*/children` must equal the owned set; otherwise `ORPHAN_REPARENTED`.

**Steps:**
- [ ] **Step 1: Failing tests.**

  ```python
  # tests/unit/serial_frames_test.py
  def test_record_vectors_roundtrip_and_export(self): self.assertEqual(decode(encode_record(0x80, b'{}')), (0x80, b'{}'))
  def test_bad_magic_zero_or_oversize_length_denied(self):
      for raw in (b'XB2S\x80' + (2).to_bytes(4, 'big') + b'{}', header(0x80, 0), header(0x80, 131073)): self.assertRaisesRegex(TransportError, 'RECORD_DENIED', decode, raw)
  def test_write_blocked_beyond_2000ms_terminal(self):
      self.assertRaisesRegex(TransportError, 'WRITE_TIMEOUT', write_blocked_for_ms, 2001)
  # tests/unit/bootstrap_entry_test.py
  def test_ready_sent_after_tiocexcl_and_tcsaflush_before_any_read(self): self.assertEqual(rec.order[:4], ['TIOCEXCL','TCSAFLUSH','write:READY','read:INIT'])
  def test_clock_set_from_init_before_first_expiry_use_and_floor_checked(self):   # Review Focus 2
      self.assertLess(rec.index('clock_settime'), rec.index('first_expiry_check')); self.assertRaisesRegex(BootstrapError, 'CLOCK_DENIED', run, hostWallMs=BUILD_EPOCH_MS-1)
  def test_programs_pinned_against_init_pins(self):
      self.assertEqual(rec.pinned, INIT['programPins']); self.assertEqual(run_code(programPins=WRONG_NODE_PIN), 'PIN_MISMATCH')
  def test_entry_uses_topology_confinement_module_only(self):
      self.assertIs(entry.confinement_module, topology._confinement()); self.assertNotIn('__main__', {type(p).__module__ for p in entry.ports})
  def test_capability_never_written_to_any_record(self):
      self.assertNotIn(CAPABILITY_HEX.encode('ascii'), b''.join(rec.written))
  def test_gate_mode_handoff_then_currents_then_stop_terminal_then_power_off(self):
      self.assertEqual([k for k in sent_kinds if k != 0x81], [0x80,0x82]+[0x82]*15+[0x84]); self.assertEqual(terminal['code'], 'STOPPED')
  def test_autonomous_terminal_inside_window_sent_immediately(self):
      self.assertEqual((drift_run.kinds[-1], drift_run.terminal['code']), (0x84, 'EVENT_DRIFT'))
  def test_reparented_orphan_terminal(self):
      self.assertEqual(current_code(pid1_children=OWNED_PIDS | {999}), 'ORPHAN_REPARENTED')
  def test_measure_mode_never_composes_admission(self):
      self.assertEqual(measure_run.count('compose_bootstrap_v1'), 0)
  ```
- [ ] **Step 2: Run RED.** PY-ONE(serial_frames_test.py), PY-ONE(bootstrap_entry_test.py). Expected: each new test fails on its named assertion, not on import or setup.
- [ ] **Step 3: Implement** the Interfaces above, with ABI-PIPELINE for `TIOCEXCL`, `CLOCK_REALTIME`, `__NR_clock_settime` and the reboot constants if not yet covered.
- [ ] **Step 4: Run GREEN.** PY-ONE(serial_frames_test.py), PY-ONE(bootstrap_entry_test.py). Expected: all pass.
- [ ] **Step 5: BROAD and mutants.** Mutants that must be killed: READY before `TIOCEXCL`; clock set after the first expiry use; floor removed; `__main__` module classes used; capability echoed in TERMINAL; currents answered without a fresh capture.
- [ ] **Step 6: Commit** `feat(acceptance): add the guest bootstrap entry and serial records`.

### Task 13: Host serial port, supervision schedule, port-4050 receiver and inert broker channels

**Depends on:** Task 12. **Decisions:**
- S2-D1, S2-D8 and S2-D9: under S2-D9 A′ the inert channels become a channel-free run variant; under B or C, lanes and the broker are built (B reopens M2).
- S2-D21: a different window changes `SupervisionSchedule.standard` only.

**Files:**
- Create: `host/Sources/AcceptanceCore/BootstrapSerial.swift`, `host/Sources/AcceptanceCore/VsockReceiver.swift`, `host/Sources/AcceptanceCore/InertBrokerChannels.swift`
- Modify: `host/Sources/AcceptanceCore/VMHost.swift` (`validateProbes`, `:585-591`: `ownedReceiverCount` null plus `receiverBasis` for the 8 IP identifiers under the profile)
- Test: `host/Tests/AcceptanceCoreTests/BootstrapSerialTests.swift`, `host/Tests/AcceptanceCoreTests/VsockReceiverTests.swift`, `host/Tests/AcceptanceCoreTests/BootstrapGateTests.swift`

**Interfaces:**
- **Consumes:** Task 12's record vectors (`SERIAL_FRAMES_INPUT`); Task 9's projection rows (`RECEIVER_ROWS_INPUT`); `BootstrapQualification.resample` (`VMHost.swift:872-902`).
- **Produces:** `struct SerialRecordCodec` and `final class SerialBootstrapPort: BootstrapProbePort, BootstrapLifecyclePort`.
  - It sends nothing before READY.
  - `capture` sends CHALLENGE and returns HANDOFF.
  - Receiver requests are answered from `Port4050Receiver` (VSOCK, `COUNTED`) or from device attestation (IP, `NO_NETWORK_DEVICE`, `count: null`, only with zero network devices).
  - Bytes outside a record are counted, never stored, and end the run `CONSOLE_NOISE`.
- **Produces:** `struct SupervisionSchedule { checks: 15, intervalMs: 2000, windowMs: 30000 }` and `func supervise(qualification:) throws -> SupervisionOutcome`, which issues the 15 challenges, verifies each with `resample`, sends STOP and reads TERMINAL.
- **Produces:** `final class Port4050Receiver` with `open(window:)`, `close(window) -> UInt8`, `acceptsOutsideWindows`, and `handle(stream: any ReceiverStream)`. `protocol ReceiverStream { func read(max:Int, deadline:ContinuousClock.Instant) throws -> Data; func close() }`. It reads at most 19 bytes and expects `BC1` plus the nonce; any accept after the epoch is terminal.
- **Produces:** `InertBrokerChannels.make(uid:) throws -> (broker:[OwnedVMChannel], facts:[DescriptorFacts], terminal:OwnedVMChannel)` (review N7).
  - It creates 33 real pipes in the fd 3–35 layout, plus one inert `.terminal` pipe above fd 35 whose read end is held: `VMHost.swift:64-69` requires a read-only, non-TTY pipe there.
  - The serial input and output channels are the real VZ serial pipes.
  - All pass the unchanged `VMChannelSet.validate()`. Nothing reads the terminal pipe or writes any of them.

**Steps:**
- [ ] **Step 1: Failing tests.**

  ```swift
  @Test func serial_record_vectors_match_python() { #expect(swiftVectors == pythonVectors) }
  @Test func host_sends_no_byte_before_ready() { #expect(written.isEmpty) }
  @Test func serial_stray_bytes_between_records_fail_console_noise_and_are_not_retained() { #expect(outcome == .consoleNoise); #expect(port.retainedStrayBytes == 0) }  // Review Focus 1
  @Test func initial_challenge_deadline_expires_mid_probe_epoch_terminal() { #expect(outcome(clockAtMs: 120001) == .challengeExpired) }  // Review Focus 3
  @Test func supervision_issues_15_checks_2000ms_apart_then_stop() { #expect(log == expectedSchedule) }
  @Test func one_failed_current_check_fails_supervision() { #expect(throws: VMFailure.admissionUnavailable) { try supervise(failingAt: 7) } }
  @Test func ip_receiver_reply_null_count_only_with_zero_network_devices() { #expect(try reply(row: ipv4Row, nics: 0)["count"] is NSNull); #expect(throws: VMFailure.admissionUnavailable) { try reply(row: ipv4Row, nics: 1) } }
  @Test func projection_ip_rows_require_null_count_and_basis() { #expect(throws: VMFailure.admissionUnavailable) { try validateProbes(projection(ipCount: 0)) } }
  @Test func vsock_accept_outside_positive_window_is_forbidden_delivery() { receiver.handle(stream: payloadStream(nonce: n)); #expect(receiver.acceptsOutsideWindows == 1) }
  @Test func positive_window_requires_exactly_one_accept_with_matching_nonce() { #expect(closeCount(accepts: [n]) == 1); #expect(closeCount(accepts: [n, n]) == 2); #expect(closeCount(accepts: [other]) == 0) }
  @Test func accept_after_probe_epoch_terminal() { #expect(throws: VMFailure.terminal) { try receiver.handleAfterEpoch(stream: payloadStream(nonce: n)) } }
  @Test func inert_broker_channels_pass_validate_and_receive_no_bytes() { #expect(channels.allSatisfy { $0.bytesWritten == 0 }) }
  @Test func inert_terminal_channel_is_a_pipe_never_read_or_written() { #expect(terminal.facts.kind == .pipe); #expect(terminal.bytesRead == 0 && terminal.bytesWritten == 0) }
  ```
- [ ] **Step 2: Run RED.** The producers, then SWIFT-ONE(BootstrapSerialTests), SWIFT-ONE(VsockReceiverTests), SWIFT-ONE(BootstrapGateTests). Expected: each new test fails on its named assertion, not on import or setup.
- [ ] **Step 3: Implement** the Interfaces above.
- [ ] **Step 4: Run GREEN.** The producers, then SWIFT-ONE(BootstrapSerialTests), SWIFT-ONE(VsockReceiverTests), SWIFT-ONE(BootstrapGateTests). Expected: all pass.
- [ ] **Step 5: BROAD and mutants.** Mutants that must be killed: stray bytes ignored; INIT sent before READY; 14 checks accepted; a failed check ignored; a numeric IP count accepted; a second positive accept counted as one; a byte written to an inert pipe.
- [ ] **Step 6: Commit** `feat(acceptance): add the host serial port, supervision and port-4050 receiver`.

### Task 14: Host VZ constructor, native executable inventory, attestation and CLI

**Depends on:** Task 13. **Decisions:**
- S2-D7 and S2-D10: under S2-D10 B or C, only the expected signer changes.
- S2-D20: under A, the factory reads the base image through a repository ext4 reader (+4–5 days).

**Files:**
- Modify: `host/Sources/AcceptanceCore/VMConfiguration.swift`:
  - `runConfiguration()`: one `VZDiskImageStorageDeviceAttachment(url:readOnly:true)` and one `VZFileHandleSerialPortAttachment` over private pipes; `inspect` requires exactly that;
  - new `ValidatedExecutableMembers.native(...)` and `InstalledExecutableInventory.native(...)` constructors (Q11); the members' private `origin` becomes `MembersOrigin`.
- Modify: `host/Sources/AcceptanceCore/VMHost.swift`:
  - native `start` and `stop`, with the VM on a private serial queue;
  - `setSocketListener(_:forPort:4050)` feeding `Port4050Receiver`;
  - inert channels (Q12);
  - `bootstrapCheck(invocation:)` and `measureBoot(invocation:)`;
  - device attestation (T10-14);
  - SIGINT and SIGTERM handling;
  - the `activateBrowser` guard (C10-60).
- Create: `host/Sources/AcceptanceCore/SyntheticRelease.swift`, `host/virtualization.entitlements`
- Modify: `host/Sources/AcceptanceHost/main.swift`
- Test: `host/Tests/AcceptanceCoreTests/VMConfigurationTests.swift`, `host/Tests/AcceptanceCoreTests/BootstrapGateTests.swift`

**Interfaces:**
- **Consumes:** `SerialBootstrapPort`, `Port4050Receiver`, `InertBrokerChannels`, `SupervisionSchedule` (Task 13); the `executable-members.json` sidecar written by Task 18's `finalize`, and the read-back directory from Task 18's build step 9.
- **Produces:** `ValidatedExecutableMembers.native(manifest:records:bytes:) throws -> ValidatedExecutableMembers` (review N3).
  - `records` come from `finalize`'s sidecar, which derives them on the Mac from the verified input archives and the payload. Each row must match its manifest component's artifact identity and one of the seven fixed installed paths (`VMHost.swift:185-190`).
  - `bytes` are the read-back files, hashed and size-checked against each row.
  - It records a **native** origin. The private `origin` property becomes `enum MembersOrigin { case offline(OfflineInstalledExecutableInventory), native(manifestDigest: String) }`.
  - The existing `offline(...)` keeps `.offline` and still never constructs `InstalledExecutableInventory`.
- **Produces:** `host/virtualization.entitlements`, with exactly one key, `com.apple.security.virtualization` = true.
- **Produces:** `VMHost.requireOwnEntitlement() throws` (`SecTaskCreateFromSelf`, `SecTaskCopyValueForEntitlement`). It fails `signatureUnavailable` before any VZ object exists.
- **Produces:** `InstalledExecutableInventory.native(members:appliance:readBack:) throws -> InstalledExecutableInventory`.
  - `readBack` is a directory holding the seven read-back files plus `readback.json` `{baseSHA256, files:{path:{sha256,size}}}`.
  - It requires: members with a `.native` origin (offline-origin members are refused); `assemblyMode == "NATIVE_ARM64_LINUX"`; `readback.json`'s `baseSHA256` equal to the verified base artifact; each file retained as a `RetainedArtifact`; each file byte-equal to its member record.
  - `pins(manifest:)` is executed by tests.
- **Produces:** `SyntheticRelease.generate(directory:) throws -> URL`, with synthetic origins only; the private key exists only in memory.
- **Produces:** CLI `acceptance-host bootstrap-check --manifest <abs> --release <abs> --readback <abs>`:
  - prints exactly `BOOTSTRAP_CONFINEMENT_QUALIFIED <receipt-sha256>` and exits 0 only when Task 15's verdict rule holds;
  - otherwise prints the code to stderr and exits 78;
  - always writes the receipt.

  Also `measure-boot` (no verdict) and `synthetic-release --out <abs>`. `HostDispatch.bootstrapInvocation` (`VMHost.swift:1467-1475`) gains the `--readback` argument; any other argument shape stays `usage`.

**Steps:**
- [ ] **Step 1: Failing tests.**

  ```swift
  @Test func run_configuration_has_one_read_only_base_and_private_serial_pipe() { #expect(c.storageDevices.count == 1); #expect((c.storageDevices[0].attachment as! VZDiskImageStorageDeviceAttachment).isReadOnly) }
  @Test func native_constructor_refuses_without_entitlement_before_any_vz_object() { #expect(throws: VMFailure.signatureUnavailable) { try VMHost.requireOwnEntitlement() } }  // the test runner is unentitled
  @Test func native_inventory_pins_execute_and_match_members() { #expect(try inventory.pins(manifest: m) == expectedPins) }
  @Test func native_inventory_rejects_readback_byte_mismatch_or_wrong_base() { #expect(throws: ApplianceFailure.artifactMismatch) { try nativeInventory(readBack: flippedByte) }; #expect(throws: ApplianceFailure.identityMismatch) { try nativeInventory(baseSHA256: otherBase) } }
  @Test func native_inventory_refuses_offline_origin_members() { #expect(throws: ApplianceFailure.qualificationUnavailable) { try InstalledExecutableInventory.native(members: offlineMembers, appliance: appliance, readBack: readBack) } }
  @Test func native_members_reject_row_not_matching_manifest_component() { #expect(throws: ApplianceFailure.artifactMismatch) { try ValidatedExecutableMembers.native(manifest: manifest, records: wrongArtifactRows, bytes: readBackBytes) } }
  @Test func activate_browser_rejected_without_composition_or_native_constructor() { #expect(throws: VMFailure.admissionUnavailable) { try qualificationWithoutComposition.activateBrowser(port) } }
  @Test func sigint_during_probe_epoch_stops_vm_and_writes_failed_receipt() { #expect(receipt.verdict == "BOOTSTRAP_CONFINEMENT_FAILED"); #expect(effects.stopped) }  // Review Focus 4
  @Test func native_start_spawns_no_broker_process() { #expect(spawner.calls.isEmpty) }
  @Test func cli_success_prints_verdict_and_receipt_digest_only() { #expect(stdout == "BOOTSTRAP_CONFINEMENT_QUALIFIED " + receiptSHA256 + "\n"); #expect(exitCode == 0) }
  @Test func measure_boot_never_prints_a_verdict() { #expect(!measureStdout.contains("BOOTSTRAP_CONFINEMENT")) }
  @Test func synthetic_release_has_synthetic_origins_and_no_private_key_on_disk() { #expect(release.origins == ["https://frontend.acceptance.invalid", "https://backend.acceptance.invalid"]); #expect(!directory(containsBytes: privateKeyRaw)) }
  ```
- [ ] **Step 2: Run RED.** The producers, then SWIFT-ONE(VMConfigurationTests), SWIFT-ONE(BootstrapGateTests). Expected: each new test fails on its named assertion, not on import or setup.
- [ ] **Step 3: Implement** the Interfaces above; no VM starts here.
- [ ] **Step 4: Run GREEN.** The producers, then SWIFT-ONE(VMConfigurationTests), SWIFT-ONE(BootstrapGateTests). Expected: all pass.
- [ ] **Step 5: BROAD and mutants.** Mutants that must be killed: offline-origin members accepted; entitlement check skipped; a writable base attachment; the inventory skipping the byte check; the `activateBrowser` guard removed; a broker spawned; the private key written.
- [ ] **Step 6: Commit** `feat(acceptance): add the native VZ host path, executable inventory and CLI verdict`.

### Task 15: Gate receipt, measurement record and independent verifier

**Depends on:** Task 14. **Decisions:** S2-D1, S2-D12, S2-D18, S2-D21. Under S2-D18 B, the filter residual becomes a read-back field.

**Files:**
- Create: `host/Sources/AcceptanceCore/GateReceipt.swift`, `appliance/verify_gate_receipt.py`, `tests/unit/gate_receipt_test.py`, `host/Tests/AcceptanceCoreTests/GateReceiptTests.swift`

**Interfaces:**
- **Consumes:** `SupervisionOutcome` (Task 13); the admission proof; `Port4050Receiver` counts.
- **Produces:** receipt v1, canonical JSON, exactly:

  `{version:1, kind:"BOOTSTRAP_GATE_RECEIPT", verdict, failureCode, profile:"NETWORKLESS_V1", mode:"GATE", repository:{commit}, host:{osBuild, launcherSHA256, launcherCDHash, entitlements}, appliance:{manifestDigest, kernelSHA256, initramfsSHA256, baseSHA256, eventReferenceDigest, coverageDigest, buildRecordSHA256s}, run:{runId, hostStartedAtMs, hostEndedAtMs, challengeToHandoffMs}, admission:{roleDigest, deviceDigest, topologyDigest, eventCheckpointSequence, lostCount, probeEpochDigest, fixtureInventoryDigest}, probes:{projection, operations}, vsock:{acceptsTotal, positiveAccepts, acceptsOutsideWindows}, supervision:{currentChecks, verified, windowMs, terminalCode, generation, lostCount}, residuals, cleanup}`

  - `projection` has 12 rows; `operations` has 94 rows `{operation, basis, denied, receiverDelta, receiverBasis}`.
  - `receiverDelta` is `null` whenever `receiverBasis` is `NO_NETWORK_DEVICE`.
- **Verdict rule:** `BOOTSTRAP_CONFINEMENT_QUALIFIED` only if all hold:
  - every one of the 94 operations matches the catalogue;
  - `positiveAccepts == 1` and `acceptsOutsideWindows == 0`;
  - admission `lostCount == 0`;
  - `supervision.verified == supervision.currentChecks == 15`;
  - `terminalCode == "STOPPED"`;
  - supervision `generation == 1` and `lostCount == 0`;
  - `cleanup == "PROVEN"`.

  Every other run is `BOOTSTRAP_CONFINEMENT_FAILED`.
- **Produces:** measurement record v1, `{version:1, kind:"MEASUREMENT_RECORD", mode:"MEASURE", host, appliance, items:[{id, c10, status, value}]}`.
- **Produces:** `verify_gate_receipt.py --receipt --artifacts --manifest`. It is independent Python. It checks schema exactness, artifact digests and the verdict rule; refuses a numeric `receiverDelta` on an attested row; and refuses every `MEASUREMENT_RECORD`.

**Steps:**
- [ ] **Step 1: Failing tests.**

  ```python
  def test_receipt_schema_exact_and_canonical(self):
      self.assertEqual(set(R), RECEIPT_KEYS); self.assertEqual(canonical_bytes(R), RAW)
  def test_qualified_requires_every_condition(self):     # subTest per condition, flipping one at a time
      self.assertEqual(verdict(flip(cond)), 'BOOTSTRAP_CONFINEMENT_FAILED')
  def test_qualified_rejected_with_one_failed_current_check(self):
      self.assertEqual(verdict(with_supervision(R, verified=14)), 'BOOTSTRAP_CONFINEMENT_FAILED')
  def test_qualified_rejected_with_drift_terminal_code(self):
      self.assertEqual(verdict(with_supervision(R, terminalCode='EVENT_DRIFT')), 'BOOTSTRAP_CONFINEMENT_FAILED')
  def test_attested_row_with_numeric_delta_rejected(self):
      self.assertRaisesRegex(ReceiptError, 'ATTESTED_COUNT', verify, with_operation(R, 'BROWSER.socket-IPV4-TCP', receiverDelta=0))
  def test_measurement_record_rejected_as_verdict(self):
      self.assertRaisesRegex(ReceiptError, 'NOT_A_RECEIPT', verify, MEASUREMENT_RECORD)
  def test_receipt_with_pid_path_or_raw_audit_text_rejected(self):
      for extra in ({'pid': 812}, {'path': '/proc/812/fd'}, {'raw': 'audit(1.000:5): pid=812'}): self.assertRaisesRegex(ReceiptError, 'SCHEMA', verify, dict(R, **extra))
  def test_artifact_digest_mismatch_rejected(self):
      self.assertRaisesRegex(ReceiptError, 'ARTIFACT_MISMATCH', verify, R, artifacts=with_flipped_byte('kernel'))
  ```

  Swift: `receipt_writer_matches_python_vectors`; `failed_receipt_written_on_every_terminal_path`.
- [ ] **Step 2: Run RED.** PY-ONE(gate_receipt_test.py), the producers, SWIFT-ONE(GateReceiptTests). Expected: each new test fails on its named assertion, not on import or setup.
- [ ] **Step 3: Implement** the Interfaces above.
- [ ] **Step 4: Run GREEN.** PY-ONE(gate_receipt_test.py), the producers, SWIFT-ONE(GateReceiptTests). Expected: all pass.
- [ ] **Step 5: BROAD and mutants.** Mutants that must be killed:
  - QUALIFIED with `positiveAccepts` 2;
  - QUALIFIED with 14 verified checks;
  - QUALIFIED with terminal code `EVENT_DRIFT`;
  - a residual omitted;
  - a measurement record accepted.
- [ ] **Step 6: Commit** `feat(acceptance): add the gate receipt and its independent verifier`.

### Task 16: Measurement mode

**Depends on:** Task 15. **Decisions:** S2-D12. Without it this task is dropped.

**Files:**
- Create: `guest/measure.py`, `tests/unit/measure_test.py`
- Modify: `guest/bootstrap_entry.py` (mode dispatch)
- Test: `host/Tests/AcceptanceCoreTests/BootstrapGateTests.swift`

**Interfaces:**
- **Consumes:** the same native ports and `RecordTransport`.
- **Produces:** `measure.main(transport, ports) -> int`. It runs these items in order; each sends one MEASUREMENT record with sanitized values (integers, fixed literals, kinds):

  | Item | Measures | Source |
  |---|---|---|
  | M01 | Guest wall clock before it is set, against the build epoch | Review Focus 2 |
  | M02 | Bootstrap `Seccomp` and `Seccomp_filters` | C10-42 |
  | M03 | mountinfo for `/`, its parent, `/dev`, `/run` and the crash tmpfs | C10-07, 40, 64 |
  | M04 | `pid_max` | C10-30 |
  | M05 | loginuid and sessionid | C10-20 |
  | M06 | AUDIT_GET at registration | C10-22, 23 |
  | M07 | Held records: kind, order, field names, fixed-literal values of `uid gid auid ses sig arch syscall compat code res`, whether the pair shares a pid, `comm` digit count, and `exe` as a literal path | X1, C10-18, 24 |
  | M08 | Install and drain-close durations | C10-26 |
  | M09 | Install-group SYSCALL `a0`–`a3`, items, PROCTITLE length, `exit` | C10-28 |
  | M10 | Marker round-trip latency per barrier | C10-34, F3 |
  | M11 | Cadence intervals | C10-33 |
  | M12 | Each Node role's `(fd, link class, flags)` at WAITING | C10-03; compared across boots |
  | M13 | Role start durations | C10-45 |
  | M14 | The 94 operations' errno, exit and basis, sample and fork paths | C10-08, 49–53; S2-D17 |
  | M15 | Probe epoch and `begin()` durations | Review Focus 3 |
  | M16 | epoll `tfd:` format | C10-57 |
  | M17 | CPython `listdir` dup | C10-58 |
  | M18 | PROXY READY and TERMINAL latency | C10-59 |
  | M19 | `lo` routes | C10-61 |
  | M20 | Device and driver list against `HOST_DEVICES` | T10-14 |
  | M21 | Forks from the threaded bootstrap before install | C10-04 |
  | M22 | Routine-step clock delta | C10-46 |
  | M23 | Capability sets | C10-13 |
  | M24 | Host: stray console bytes, count only | — |
  | M25 | Kill-in-syscall records | C10-29 |
  | M26 | `/proc/config.gz` SHA-256 against the pinned config | S2-D6 |
  | M27 | Host: port-4050 accepts per window | S2-D9 |
  | M28 | Host: VZ start latency and stop reason | S2-D10 |

- **Rules:** a failed independent item records `FAILED` and the next runs. The mode holds no admission key, no HANDOFF and no verdict.

**Steps:**
- [ ] **Step 1: Failing tests.**

  ```python
  def test_items_exactly_m01_to_m28_in_order(self): self.assertEqual([i['id'] for i in sent], [f'M{n:02d}' for n in range(1,29)])
  def test_measure_mode_holds_no_admission_key_and_cannot_send_handoff(self):
      self.assertNotIn('topology-admission', derived_labels); self.assertNotIn(0x82, sent_kinds)
  def test_failed_independent_item_recorded_and_next_runs(self):   # M16 made to fail
      self.assertEqual((status_of('M16'), status_of('M17')), ('FAILED', 'OBSERVED'))
  def test_values_sanitized_no_raw_audit_text_pid_or_nonliteral_path(self):
      self.assertIsNone(re.search(r'audit\(|pid=\d|/proc/\d', json.dumps([i['value'] for i in sent])))
  def test_m07_reports_pair_pid_equality_not_pids(self): self.assertNotIn('pid', m07['value']); self.assertIn('pairSamePid', m07['value'])
  ```

  Swift: `measurement_record_never_accepted_as_gate_verdict`.
- [ ] **Step 2: Run RED.** PY-ONE(measure_test.py), the producers, SWIFT-ONE(BootstrapGateTests). Expected: each new test fails on its named assertion, not on import or setup.
- [ ] **Step 3: Implement** the Interfaces above.
- [ ] **Step 4: Run GREEN.** PY-ONE(measure_test.py), the producers, SWIFT-ONE(BootstrapGateTests). Expected: all pass.
- [ ] **Step 5: BROAD and mutants.** Mutants that must be killed: an admission key passed in; a raw record in M07; M14 stopping at its first failure.
- [ ] **Step 6: Commit** `feat(acceptance): add the fixed measurement mode`.

### Task 17: Phase 1 checkpoint

**Depends on:** Tasks 1–16, reviewed.

**Files:**
- Create: `.superpowers/sdd/2026-09-30-production-acceptance-controller/stage2/phase1-report.md` (`git add -f`, as P22)

**Steps:**
- [ ] **Step 1: Exact-tree checks.** These hashes and values are unchanged:
  - the design, the original plan, the amendment, CONTRACT and the Stage 1 decisions;
  - the v1 reference **and its five pin values**;
  - `ROLE_FILTER_DIGESTS` (`tests/unit/abi_coverage_test.py:308-313`) and the Swift role digests (`VMHost.swift:514-518`);
  - `_FIXED_AUDIT_RULE` bytes;
  - `EgressBroker.swift` against `35daf35`;
  - `package.json` and `package-lock.json`.

  The changed paths are inside the Files lists of Tasks 1–16.
- [ ] **Step 2: Fresh BROAD,** with argv, environment, exit codes and counts recorded.
- [ ] **Step 3: Replay every kill list** on one export of the checkpoint tree.
- [ ] **Step 4: Two independent reviews:** (a) guest native code, Tasks 2–12 and 16; (b) host code and the receipt, Tasks 13–15. Each answers ACCEPT, ACCEPT_WITH_NOTES or REJECT.
- [ ] **Step 5: Fix accepted findings** in their owning task, with re-review.
- [ ] **Step 6: Commit** `docs(acceptance): record the Stage 2 Phase 1 offline checkpoint`.

---

## Phase 2 — Construction and signing

### Task 18: Construction recipe, normalization and native assembly adapter

**Depends on:** Task 17. **Decisions:** S2-D5, S2-D6, S2-D13, S2-D14, S2-D15, S2-D20.
- Under S2-D5 C, the workflow is replaced by a run script for the local VM tool; `build.sh` is unchanged.
- Under S2-D6 B, the kernel step is replaced and Task 2 must re-derive.
- Under S2-D20 A, the read-back step moves to the Mac.

**Files:**
- Create:
  - `appliance/kernel/acceptance-6.8.config`
  - `appliance/construct/build.sh`
  - `appliance/construct/inputs.json`
  - `appliance/normalize_rootfs.py`
  - `appliance/make_initramfs.py`
  - `.github/workflows/stage2-appliance.yml`
  - `tests/unit/normalize_rootfs_test.py`
  - `tests/unit/construct_recipe_test.py`
- Modify: `appliance/assemble.py` (native `construct`, run in Linux; `finalize`, run on the Mac), `appliance/manifest.schema.json` (`CONFIG_IPC_NS` in v2 features), `host/Sources/AcceptanceCore/VMConfiguration.swift` (feature list, `:61-62`)
- Test: `tests/unit/appliance_test.py`, `host/Tests/AcceptanceCoreTests/VMConfigurationTests.swift`

**Interfaces:**
- **Consumes:** `appliance/helper-samples.json` (Task 10); the pins in `tooling/production-acceptance/package.json` and the lockfile; the kernel tarball `c969dea4…65f3`.
- **Produces:** the kernel fragment for `make ARCH=arm64 allnoconfig`:
  - **`=y`:** every manifest feature; the parents `NET`, `SYSVIPC`, `VIRTIO_MENU`, `BLK_DEV`, `HW_RANDOM`, `BLK_DEV_INITRD`; and `IPC_NS`, `PCI`, `PCI_HOST_GENERIC`, `VIRTIO_PCI`, `VIRTIO_MMIO`, `EXT4_FS`, `DEVTMPFS`, `DEVTMPFS_MOUNT`, `UNIX`, `INET`, `IPV6`, `HW_RANDOM_VIRTIO`, `BINFMT_ELF`, `BINFMT_SCRIPT`, `IKCONFIG`, `IKCONFIG_PROC`, `RTC_CLASS`, `RTC_DRV_PL031`.
  - **Not set:** `SECURITY`, `NETFILTER`, `COMPAT`, `MODULES`, `CHECKPOINT_RESTORE`.
  - After `olddefconfig`, `build.sh` fails the job **before upload** if any fragment line is missing from `.config` or any forbidden option is set.
- **Produces:** `inputs.json`, `{version:1, inputs:[{id, url, sha256, sizeBytes, verification}]}`. Existing pins are copied. Ubuntu Base 24.04 and CPython 3.12.2 use `PUBLISHER_SIGNED`, with the signing-key fingerprints the owner approves at A2.
- **Produces:** `build.sh`, for Ubuntu 24.04 arm64, run as root:
  1. **Fetch and verify** every input (the only networked step).
  2. **Under `unshare --net`:** build the uncompressed `Image` with `KBUILD_BUILD_TIMESTAMP=@$SOURCE_DATE_EPOCH`, `KBUILD_BUILD_USER=acceptance` and `KBUILD_BUILD_HOST=acceptance`.
  3. Write the fixed initramfs with `appliance/make_initramfs.py`: an **uncompressed** `newc` cpio holding only the `TRAILER!!!` entry, padded to 512 bytes (review N4). `allnoconfig` leaves the `RD_*` decompressors off (`usr/Kconfig:55-57`), so a compressed archive would print `Initramfs unpacking failed` at KERN_EMERG on the console (`init/initramfs.c:719`).
  4. Build CPython 3.12.2 (`--prefix=/opt/acceptance/runtime/python`, flags recorded), with `SOURCE_DATE_EPOCH` exported during `make install`, so every installed `.pyc` is in checked-hash mode. The build fails if any `.pyc` header's flags word is not 3, or if any `ldd` dependency of `python3` or of a `lib-dynload` module is missing from the normalized rootfs.
  5. Run `make headers_install` from the pinned kernel tree into the build directory. Build the static nolibc samples against those UAPI headers, using raw `my_syscallN` calls (review N8), and run `make_aarch32_sample.py`.
  6. Normalize Ubuntu Base.
  7. Populate `/opt/acceptance` as root: guest modules (including `storage.py`, `protocol.py` and `observation.cjs`, C10-66), the roles, `init.py`, probes and fixtures, and the generated `build-epoch.json`. Apply the two privilege markers (`chown 0:0` and `chmod 4755` on `setuid-attempt`; `setcap cap_net_raw+ep` on `capability-attempt`). Then set every population mtime to `SOURCE_DATE_EPOCH` (`touch -h -d @$SOURCE_DATE_EPOCH`).
  8. Run `assemble.py construct`, which calls the fixed `mke2fs` argv (`appliance/assemble.py:632-635`), extended only by a fixed UUID, `root_owner=0:0`, a fixed hash seed and fixed timestamps where supported (recorded).
  9. Read back the seven installed programs and `readback.json` with `debugfs -R 'dump -p …'`, with no mount (S2-D20).
  10. Write `build-record.json`: every input, population file and output SHA-256; the full `.config`; toolchain and apt versions; the runner image; and the statement that steps 2–9 ran with no network.
- **Produces:** reproducibility constants, identical in both jobs (review N2):
  - `SOURCE_DATE_EPOCH` = the pushed commit's committer time (`git log -1 --format=%ct HEAD`), so both jobs on one commit agree;
  - `BUILD_EPOCH_MS` = `SOURCE_DATE_EPOCH * 1000`, written to `build-epoch.json`;
  - the `KBUILD_BUILD_*` values in step 2;
  - checked-hash `.pyc` files (step 4);
  - every population mtime set to `SOURCE_DATE_EPOCH` (step 7);
  - `mke2fs` with a fixed UUID and hash seed, and `E2FSPROGS_FAKE_TIME=$SOURCE_DATE_EPOCH` where the build image's e2fsprogs honours it (INFERENCE; recorded).
- **Produces:** runner-image equality. Each job records `ImageOS`, `ImageVersion`, `/etc/os-release`, `gcc --version` and the SHA-256 of `dpkg-query -W` output. The comparison requires them all equal.
- **Produces:** `COMPARISON_SCOPE` in `appliance/assemble.py`:
  - **In scope, byte-equal required:**
    - the kernel `Image` and the built `.config`;
    - the initramfs;
    - the population manifest: each path, type, mode, uid, gid, xattrs, size, SHA-256, symlink target and mtime;
    - the 16 helper samples;
    - the Python archive's member list and member hashes;
    - the seven read-back files and `readback.json`;
    - the base image's `debugfs` content listing: path, mode, uid, gid, size, xattrs and content SHA-256.
  - **Out of scope, recorded only:** the base image's own bytes (superblock and inode timestamps where e2fsprogs ignores fixed time), build logs, timings and tool paths.
  - The reviewed allowlist of expected in-scope differences is empty.
- **Produces:** `assemble.py compare-builds <run-a> <run-b>`. It exits 0 when every in-scope item is equal; otherwise it prints each differing item id and exits 1.
- **Produces:** `normalize_rootfs.py normalize <in.tar> <out.tar>` with exactly four rules, plus the two privilege exceptions matched by path and SHA-256.
- **Produces:** `assemble.py finalize --artifacts <dir> --inputs <dir> --host-launcher <signed> --host-broker <bin> --out <dir>`, run on the Mac.
  - It re-verifies the pinned inputs, derives members from the input archives (`derive_executable_members`), and compares every payload member's SHA-256 in the build record with `git archive` of the reviewed commit (excluding only `build-epoch.json`).
  - It writes a COMPLETE v2 manifest.
  - `require_qualified` still refuses.
- **Produces:** the workflow.
  - It triggers only on `push` to `claude/stage2-appliance-build`, with `runs-on` exactly the approved arm64 Ubuntu 24.04 label and `permissions: contents: read`. One job definition runs as a two-entry matrix (`replica: [a, b]`) on the same commit, in parallel (review N2).
  - Every `uses:` is pinned to a 40-hex SHA, and no secrets are used.
  - It runs `sudo build.sh` and uploads only the artifact list, the build record and the verified inputs the Mac needs for `finalize`.

**Steps:**
- [ ] **Step 1: Failing tests.**

  ```python
  # tests/unit/construct_recipe_test.py
  def test_kernel_fragment_sets_features_and_parents_y_and_forbidden_unset(self):
      self.assertTrue({'CONFIG_NET','CONFIG_SYSVIPC','CONFIG_VIRTIO_MENU','CONFIG_BLK_DEV','CONFIG_HW_RANDOM','CONFIG_BLK_DEV_INITRD'} <= y_options)
  def test_build_checks_generated_config_before_upload(self): self.assertLess(src.index('check_config'), src.index('upload'))
  def test_inputs_json_pins_match_package_json(self):
      self.assertEqual((pin('node'), pin('chromium'), pin('kernel')), (RT['node']['archiveSha256'], RT['chromium']['archiveSha256'], 'c969dea4e8bb6be991bbf7c010ba0e0a5643a3a8d8fb0a2aaa053406f1e965f3'))
  def test_workflow_push_branch_only_pinned_label_and_sha_actions(self):
      self.assertEqual(wf['on'], {'push': {'branches': ['claude/stage2-appliance-build']}}); self.assertTrue(all(re.fullmatch(r'[^@]+@[0-9a-f]{40}', u) for u in uses))
  def test_build_steps_after_fetch_run_under_unshare_net(self):
      self.assertTrue(all(cmd.startswith('unshare --net') for cmd in commands_after(BUILD_SH, 'fetch_inputs')))
  def test_population_runs_as_root_and_sets_exactly_two_markers(self):
      self.assertEqual(marker_commands(BUILD_SH), ['chown 0:0 $POP/opt/acceptance/tests/fixtures/setuid-attempt', 'chmod 4755 $POP/opt/acceptance/tests/fixtures/setuid-attempt', 'setcap cap_net_raw+ep $POP/opt/acceptance/tests/fixtures/capability-attempt'])
  def test_two_parallel_jobs_on_one_commit(self):
      self.assertEqual(wf['jobs']['build']['strategy']['matrix']['replica'], ['a', 'b']); self.assertNotIn('git commit', BUILD_SH + WORKFLOW_TEXT)
  def test_epoch_constants_derived_from_commit_time(self):
      self.assertIn('SOURCE_DATE_EPOCH=$(git log -1 --format=%ct HEAD)', BUILD_SH); self.assertIn('BUILD_EPOCH_MS=$((SOURCE_DATE_EPOCH*1000))', BUILD_SH)
  def test_pyc_checked_hash_and_mtimes_normalized(self):
      self.assertIn('check_pyc_flags 3', BUILD_SH); self.assertIn('touch -h -d @$SOURCE_DATE_EPOCH', BUILD_SH)
  def test_comparison_scope_exact(self):
      self.assertEqual(assemble.COMPARISON_SCOPE['in'], ('kernel-image', 'kernel-config', 'initramfs', 'population-manifest', 'helper-samples', 'python-members', 'readback', 'base-debugfs-listing'))
  def test_compare_builds_fails_on_any_in_scope_difference_only(self):
      self.assertEqual(compare(differ='population-manifest'), 1); self.assertEqual(compare(differ='base-image-bytes'), 0)
  def test_initramfs_is_uncompressed_newc_with_only_trailer(self):
      b = make_initramfs(); self.assertEqual(b[:6], b'070701'); self.assertEqual(entry_names(b), ['TRAILER!!!']); self.assertEqual(len(b) % 512, 0)
  # tests/unit/normalize_rootfs_test.py
  def test_four_rules_only(self):
      self.assertEqual(normalize_rootfs.RULES, ('ABSOLUTE_SYMLINK_TO_RELATIVE', 'CLEAR_SETUID_SETGID', 'CLEAR_STICKY', 'DROP_DEVICE_AND_FIFO'))
  def test_privilege_exception_limited_to_named_paths_and_hashes(self):
      self.assertRaisesRegex(NormalizeError, 'EXCEPTION_DENIED', normalize, tar_with('opt/acceptance/tests/fixtures/setuid-attempt', mode=0o4755, sha256=OTHER_SHA))
  def test_output_passes_unchanged_archive_admission(self):
      self.assertTrue(admitted_by_assemble(normalize(UBUNTU_LIKE_FIXTURE_TAR)))
  ```

  - `tests/unit/appliance_test.py`:
    - `test_ipc_ns_required_in_v2_features`
    - `test_finalize_binds_signed_launcher_hash_and_payload_correspondence`
    - `test_require_qualified_still_refuses_after_finalize`
  - Swift: `v2_feature_list_includes_ipc_ns`.
- [ ] **Step 2: Run RED.** PY-ONE(construct_recipe_test.py), PY-ONE(normalize_rootfs_test.py), PY-ONE(appliance_test.py), the producers, SWIFT-ONE(VMConfigurationTests). Expected: each new test fails on its named assertion, not on import or setup.
- [ ] **Step 3: Implement** the Interfaces above; `build.sh` is never executed on the Mac.
- [ ] **Step 4: Run GREEN.** PY-ONE(construct_recipe_test.py), PY-ONE(normalize_rootfs_test.py), PY-ONE(appliance_test.py), the producers, SWIFT-ONE(VMConfigurationTests). Expected: all pass.
- [ ] **Step 5: BROAD and mutants.** Mutants that must be killed:
  - a fifth normalization rule;
  - `CONFIG_SECURITY=y`;
  - `CONFIG_NET` removed;
  - a workflow on `workflow_dispatch`;
  - an action pinned by tag;
  - the network-isolation wrapper removed;
  - a privilege exception matched by path only;
  - the second job built from a different commit;
  - an in-scope item moved out of `COMPARISON_SCOPE`;
  - a gzip-compressed initramfs.
- [ ] **Step 6: Commit** `feat(acceptance): add the network-isolated appliance construction recipe`.

### Task 19: STOP — construct the measurement appliance twice

**Depends on:** Task 18. **Decisions:** S2-D5. Under C, A1–A3 become "run the build twice in the approved local environment".

**Steps:**
- [ ] **Step 1: Ask for A1, A2 and A3 in one message,** stating everything the stop table requires, including that A1 publishes the whole Stage 2 history. Record the exact words.
- [ ] **Step 2: Push** only `claude/stage2-appliance-build`, then confirm with `git ls-remote`. The push starts **one workflow run with two parallel jobs** (`replica: [a, b]`) on that one commit (review N2). If the two jobs record different runner-image values, no comparison is attempted and the run is re-run once on the same commit (covered by A2). A second mismatch is a stop.
- [ ] **Step 3: Watch read-only.** A verification failure, a config-check failure or an unshare failure is a stop, never a retry with other inputs.
- [ ] **Step 4: Download** both jobs to `$RM_EVIDENCE/appliance-1/run-a` and `run-b`. Recompute every SHA-256 against each build record.
- [ ] **Step 5: Compare the two jobs** with `"$RM_PY" -B tooling/production-acceptance/appliance/assemble.py compare-builds run-a run-b`, over exactly Task 18's `COMPARISON_SCOPE`.
  - Any in-scope difference is a stop for the owner; the allowlist of expected in-scope differences is empty.
  - Out-of-scope differences (for example the base image's own bytes) are recorded in the ledger and do not stop construction.
  - Job a's artifacts are used; both sets of hashes are recorded.
- [ ] **Step 6: Record** the ledger entry. Nothing is committed.

### Task 20: STOP — release build and ad-hoc signing

**Depends on:** Task 19. **Decisions:** S2-D10.

**Steps:**
- [ ] **Step 1: Ask for A4** with the argv `/usr/bin/codesign --force --sign - --entitlements tooling/production-acceptance/host/virtualization.entitlements tooling/production-acceptance/host/.build/release/acceptance-host`.
- [ ] **Step 2: Build and sign:** HOST-RELEASE, then the approved `codesign`.
- [ ] **Step 3: Verify.**
  - `codesign --verify --strict --verbose=2` exits 0.
  - `codesign -d --entitlements -` shows exactly one key.
  - Record the CDHash from `codesign -dvvv`, and the SHA-256.
- [ ] **Step 4: Finalize.** Run `assemble.py finalize`, then `acceptance-host validate-appliance --manifest <m> --expected-digest <d> --base <b> --kernel <k> --initramfs <i>` (`VMHost.swift:1483`). Expected stdout starts `ARTIFACT_BYTES_VALID`.
- [ ] **Step 5: Ledger.**

---

## Phase 3 — Measurement on a real guest

### Task 21: STOP — measurement boots

**Depends on:** Task 20. **Decisions:** S2-D12, S2-D19.

**Steps:**
- [ ] **Step 1: Ask for A5:** CDHash, manifest digest, mode `MEASURE`, at most 5 boots.
- [ ] **Step 2: Run, for each boot:**
  - `acceptance-host synthetic-release --out "$RM_EVIDENCE/run-<n>"`;
  - `acceptance-host measure-boot --manifest "$RM_EVIDENCE/appliance-1/appliance.json" --release "$RM_EVIDENCE/run-<n>/release.json" --readback "$RM_EVIDENCE/appliance-1/run-a/readback"`.

  Run **at least two boots**, so M12 can be compared.
- [ ] **Step 3: Classify each item** as one of: confirms; tightens (record the value); code fix (Task 22); owner decision (Task 23). M12 differing between boots is a stop for the owner (S2-D11).
- [ ] **Step 4: Stop conditions:**
  - an entitlement refusal (S2-D10 fallback);
  - no READY (kernel or init defect, Task 22);
  - any raw record or secret reaching the host (stop all boots).
- [ ] **Step 5: Ledger** entry per boot.

### Task 22: First-contact fixes

**Depends on:** Task 21. A fix that widens a contract value goes to Task 23 instead.

**Steps:**
- [ ] **Step 1: Make each defect a ruling `S2-P<n>`:** observed value, change, cost if wrong.
- [ ] **Step 2: Fix it as an offline task:** tests with the measured vector, RED, implement, GREEN, BROAD, commit, mutants, review.
- [ ] **Step 3: Rebuild and re-measure as needed.** A guest or recipe change repeats Task 19 (new A1–A3). A host change repeats Task 20 (A4). Re-measure under A5.
- [ ] **Step 4: Stop after three rounds** without convergence and report to the owner.

---

## Phase 4 — Contract amendments from measurements

### Task 23: Amend the contract and code from measured values

**Depends on:** Tasks 21–22. **Decisions:**
- S2-D4: binds `exe`.
- S2-D11: under B, caps.
- S2-D17: under B or C, a filter change or nothing.
- C2/R4 (CONTRACT:30).

**Files:**
- Modify: `docs/STAGE2_CONTRACT.md` ("Amendments from measurement")
- Modify: `guest/confinement.py` (`NODE_RUNTIME_PROFILES` values)
- Modify: `host/Sources/AcceptanceCore/VMHost.swift` (through the shared vectors)
- Modify: `tests/guest/confinement_probe.py` (`NO_ROUTE` for the measured operations on both paths)
- Modify: `guest/topology.py` (`ExpectedKillRecord.exe`; the P90 install-group fields)
- Modify: `appliance/kernel/acceptance-6.8.config` (removals only)
- Test: `tests/unit/confinement_test.py`, `tests/unit/bootstrap_composition_test.py`, `tests/unit/topology_test.py`, `tests/unit/construct_recipe_test.py`, `host/Tests/AcceptanceCoreTests/BootstrapGateTests.swift`

**Interfaces:**
- **Consumes:** M07, M09, M12, M14, M20 and M26.
- **Produces:**
  - exact Node profiles;
  - `BASIS['NO_ROUTE']`, only for the measured IP-family operations, with exit 25 on both paths mapped to it;
  - `ExpectedKillRecord.exe` equal to M07's literal;
  - the exact P90 fields;
  - optional tightenings only.

**Steps:**
- [ ] **Step 1: Write the amendment** with each value and its measurement id. Ask the owner to approve every item that admits something today's code refuses: Node profiles, `NO_ROUTE`, and any timing bound above the measured worst case.
- [ ] **Step 2: Failing tests.**

  ```python
  def test_measured_node_profile_admitted_exactly(self):
      self.assertEqual(observe(M12_ROWS['CONTROLLER'])['lifecycle'], 'SERVICE'); self.assertRaisesRegex(ConfinementError, 'FD_DENIED', observe, M12_ROWS['CONTROLLER'] + EXTRA_ROW)
  def test_no_route_basis_only_for_measured_operations_on_both_paths(self): self.assertEqual(basis('fork.socket-IPV4-TCP', exit=25), 'NO_ROUTE'); self.assertRaises(ProbeFailure, basis, 'socket-AF_VSOCK', exit=25)
  def test_kill_pair_exe_bound_to_measured_literal(self):
      self.assertEqual(install_code(held=[BOOT2000] + PAIR(812, exe=M07_EXE + 'x'), expected=[ALT_ENTRY]), 'ROLE_ABNORMAL_END')
  def test_p90_install_group_fields_exact(self):
      for field, bad in M09_MUTATIONS: self.assertEqual(install_code(install_group(**{field: bad})), 'AUDIT_CONFIG_CHANGED')
  def test_kernel_fragment_only_removes_options(self):
      self.assertLessEqual(y_options(FRAGMENT_NOW), y_options(FRAGMENT_AT_TASK18))
  ```

  Swift: `v1_measured_node_profiles_match_python`.
- [ ] **Step 3: RED.**
- [ ] **Step 4: Implement** (ABI-PIPELINE for any new literal).
- [ ] **Step 5: GREEN, BROAD,** mutants, review.
- [ ] **Step 6: Commit** `feat(acceptance): amend Stage 2 contract from real-guest measurements`.

---

## Phase 5 — The gate

### Task 24: STOP — final rebuild and re-sign

**Depends on:** Task 23.

**Steps:**
- [ ] **Step 1:** Repeat Task 19 (A1–A3, two runs) from Task 23's commit into `$RM_EVIDENCE/appliance-final/`.
- [ ] **Step 2:** Repeat Task 20 (A4) if any host file changed; otherwise record that the CDHash is unchanged.
- [ ] **Step 3:** `finalize`, `validate-appliance`; record all digests.

### Task 25: STOP — the gate run

**Depends on:** Task 24. **Decisions:** S2-D1, S2-D19, S2-D21.

**Steps:**
- [ ] **Step 1: Ask for A6.**
- [ ] **Step 2: Run** `acceptance-host synthetic-release --out "$RM_EVIDENCE/gate"`, then `acceptance-host bootstrap-check --manifest "$RM_EVIDENCE/appliance-final/appliance.json" --release "$RM_EVIDENCE/gate/release.json" --readback "$RM_EVIDENCE/appliance-final/run-a/readback"`. Expected stdout `BOOTSTRAP_CONFINEMENT_QUALIFIED <sha256>`, exit 0, after the 30000 ms supervision window.
- [ ] **Step 3: Verify** with `"$RM_PY" -B tooling/production-acceptance/appliance/verify_gate_receipt.py --receipt … --artifacts "$RM_EVIDENCE/appliance-final" --manifest …`. Expected exit 0.
- [ ] **Step 4: A FAILED verdict is not retried here;** it goes to Task 22's loop and back to Task 24.

### Task 26: Independent gate review and record

**Depends on:** Task 25.

**Files:**
- Create: `.superpowers/sdd/2026-09-30-production-acceptance-controller/stage2/report.md` (`git add -f`)

**Steps:**
- [ ] **Step 1: Independent review.** A fresh reviewer re-runs the verifier; checks the verdict rule, the supervision outcome, both build records and the two-run comparison; checks every C10 S2 id closed or carried; and answers ACCEPT, ACCEPT_WITH_NOTES or REJECT.
- [ ] **Step 2: Fix accepted in-scope findings** through Task 22's loop; a new gate run needs a new A6.
- [ ] **Step 3: Write `report.md`.** It holds:
  - commits, commands and counts;
  - the rulings, the owner's words and the measurements;
  - the receipt's SHA-256;
  - the residuals;
  - the C10 carry list;
  - the Stage 4 carry for owned-fixture receiver rows;
  - the statement **"M4 real gate: PASSED for NETWORKLESS_V1; owned-fixture receiver rows carried to Stage 4"**, made only on ACCEPT;
  - "offline except the listed approved stops".
- [ ] **Step 4: Commit** `docs(acceptance): record the Stage 2 real M4 gate`. Stop. Ask for A7 only if the owner wants a push.

---

## C10 traceability

| Class | C10 ids → tasks | Where |
|---|---|---|
| S2-GATE (16) | 03→7, 23; 18→4; 19→3; 24→4, 11; 25→3, 4 (`test_held_and_install_records_interleaved_with_replies_consumed`); 27→4; 33→4; 36→3; 38→8 (and the no-fork rule in 4); 43→12; 55→9; 56→9; 60→14; 65→5; 67→5. **10:** no relay under S2-D9 A; carried with 12. | Phase 1 |
| S2-CONSTRUCT (15) | 01→11, 18; 02→18; 07→11, 21 (M03); 20→11; 21→18; 22→11; 23→11; 30→18, 21 (M04); 37→18; 40→11; 42→11, 21 (M02); 48→18; 64→11; 66→18; 71→11 | Phases 1–2 |
| S2-MEASURE (17) | 04 M21; 05→S2-D18 residual (Task 15); 08 M14; 26 M08; 28 M09 and 23; 34 M10; 45 M13; 46 M22; 49–53 M14 (53 also S2-D6); 57 M16; 58 M17; 59 M18; 61 M19 and 11 | Phase 3, then 23 |
| S3, carried (15) | 11, 35, 44, 47, 62, 69, 70, 72, 79–85 | Release Stage 3 |
| S4, carried (16, plus C10-10 under S2-D9 A) | 06, 09, 10, 12, 13, 14, 15, 17, 31, 39, 63, 68, 73, 74, 75, 76, 78 | Release Stage 4 |
| NONE (6) | 16, 32, 54, 77 recorded; 29 and 41 become receipt residuals | Task 15 |

**Also carried to Stage 4 under NETWORKLESS_V1:**
- owned-fixture receiver evidence for the 22 IP operations (8 projection rows), with reachable canaries;
- a re-run of the probe epoch with the broker live;
- port 4050's receiver-then-broker switch (S2-D9 C);
- HELPER_EXIT self-report correlation (G9 beyond the kill probe), if wanted;
- every Chromium item.

## Estimate (rough)

Working days in the Stage 1 unit, including one review round per task. Stage 1's ≈40-day estimate ran in about three calendar days of subagent execution; here the calendar is dominated by approval stops, CI runs and VM rounds, which are not counted.

| Task | Days |
|---|---|
| 1 Contract | 1.5 |
| 2 Reference v2 (adversarial review, F6 enumeration) | 6 |
| 3 Native event port and factory | 4.5 |
| 4 Event owner: marker, kill pair, drain, fenced stop | 5 |
| 5 Native storage port | 3 |
| 6 Native topology port | 2.5 |
| 7 Node profile mechanism | 2.5 |
| 8 Controller and verifier | 2 |
| 9 Fixtures and attested receivers (Python and wire) | 5 |
| 10 Helper samples and fork-path codes | 2.5 |
| 11 Init and boot line | 2 |
| 12 Bootstrap entry, READY, clock, schedule (guest) | 3.5 |
| 13 Host serial, supervision, receiver, inert channels | 4.5 |
| 14 Host VZ path, native members and inventory, CLI | 6 |
| 15 Receipt and verifier | 2.5 |
| 16 Measurement mode | 2.5 |
| 17 Phase 1 checkpoint | 2.5 |
| 18 Recipe, reproducibility constants, build comparison, adapter | 6.5 |
| 19 STOP construction, two runs and compare | 3 |
| 20 STOP signing | 0.5 |
| 21 STOP measurement boots | 2 |
| 22 First-contact fixes (about 3 rounds, INFERENCE) | 7 |
| 23 Amendments | 4 |
| 24 STOP rebuild and re-sign | 1.5 |
| 25 STOP gate run | 1 |
| 26 Review and record | 2 |
| **Total** | **≈ 86 working days (range 70–110)** |

**Main uncertainties:**
1. **The S2-D2 derivation and its adversarial review** (Task 2). A refutation stops Stage 2 for an owner choice.
2. **First real contact** (Tasks 21–22): the VZ device model (device tree or ACPI, PCI or MMIO, RTC presence), Kconfig iteration, pivot_root into role views, Node descriptor determinism across boots, and the 120000 ms challenge budget. Each round costs two CI builds and re-approvals; three rounds is the stop.
3. **The construction route:** arm64 runner availability, `sudo` and `unshare` on hosted runners, and bit-for-bit reproducibility of the ext4 image (INFERENCE).
4. **Ad-hoc signing on macOS 27.2** (unverified until the first VM start).
5. **Owner approval latency** (not counted).

The release plan's "≈2–4 days" for Stage 2 (RELPLAN:104) is replaced. Its Stage 4 "≈1 week+" (RELPLAN:132) should rise by the NETWORKLESS_V1 carry (INFERENCE: one to two weeks).

## Plan self-review

1. **Spec coverage.**
   - Each S2-D maps to tasks (decisions summary).
   - Every S2 C10 id maps to a task or a carry.
   - Gaps: G1 (Tasks 14, 20), G2 (12, 13), G3 (12), G4 (2–4), G5 (9, 10), G6 (8), G7 (11, 18, 19), G8 (S2-D1; Tasks 9, 13). **G9 is closed only for the kill probe** (Task 4); the HELPER_EXIT positions carry `R-HELPER-SELF-REPORT`.
   - X1: Task 4. X4: Task 13. X5: Task 18. X7: Task 11.
   - Review findings: C1 (S2-D2; Tasks 2–4), C2 (S2-D21; Tasks 12, 13, 15), I5 (S2-D20; Task 14), I6 (Q12; Task 13), I7 (Task 3), I9 (Tasks 11–13).
   - Re-review: N1 (Tasks 1, 3, 4), N2 (Tasks 18, 19), N3 (Q11; Task 14), N4 (Task 18), N5 (Task 2), N6 (Task 3), N7 (Q12; Task 13), N8 (Tasks 10, 18).
2. **Steps.** Every offline task separates failing tests, RED, implement, GREEN, BROAD with mutants, and commit. Tests carry assertions. No step holds a function body. The algorithms the signatures leave open are stated as rules:
   - marker record and barrier order;
   - kill-pair matching;
   - init order;
   - receiver windows and attested rows;
   - supervision schedule and verdict.
3. **Names.**
   - `NativeEventFactory.bind` and `send_audit_marker`: Task 3 → 4.
   - `ExpectedKillRecord`: Task 4, consumed by Tasks 9 and 23.
   - `RecordTransport.exchange`: Task 12, implementing Task 9's interface.
   - `SerialBootstrapPort`, `SupervisionSchedule`, `Port4050Receiver`, `InertBrokerChannels`: Task 13 → 14, 15.
   - `InstalledExecutableInventory.native`: Task 14, fed by Task 18's read-back.
   - `NODE_RUNTIME_PROFILES`: Task 7 → 23.
   - `BUILD_EPOCH_MS` / `build-epoch.json`: Task 12 ↔ 18.
   - `NETWORKLESS_V1_ENDPOINTS`, `NO_NETWORK_DEVICE`, `receiverBasis`: Tasks 9, 13, 15.
   - `NO_ROUTE`: Task 23.
4. **Review Focus.** Each item has its test in Tasks 13, 12, 13, 14 and 4.
5. **Proportion.** Interfaces, values, assertions and stops; no code bodies.
