# Stage 2 Phase 1 offline checkpoint — record

## 1. Header

| | |
|---|---|
| **Status** | Phase 1 offline checkpoint complete (plan Task 17, Steps 1–6). Committed with this record; nothing pushed. |
| **Date** | 2026-12-02 (UTC) |
| **Branch** | `claude/production-acceptance-stage2` (local; nothing pushed) |
| **Checkpoint tree** | `a7fd46b` (`a7fd46bacb790f315ff446b0f9a51aab81a86921`). This record is committed on top of it. |
| **Steps 1–3 tree** | `dc62a21` (`dc62a21c3361d067e89cbfc90288502fa3ecf4c2`), the head after Tasks 1–16; Steps 1–3 (§2–§4) and Step 4's reviews (§4A) ran on it |
| **Step 5 commits** | 13, `dc62a21..a7fd46b`: the guest set `ef97fed`, `f34f679`, `a3c3a32`, `4c980b6`, `2c415a5`, `5a7f689`, `cedf7ca`, `1f59b8a` (`dc62a21..1f59b8a`), then the host set `ae04c55`, `23076eb`, `2e1184e`, `d3dfe94`, `a7fd46b` (`1f59b8a..a7fd46b`); ruling S2-R74 (§4B) |
| **Phase 1 BASE** | `0c591c7`, the approved Stage 2 decisions commit; every "unchanged" comparison in Step 1 is against it |
| **Commits in Phase 1** | 74 (`git log 0c591c7..a7fd46b`), no merges: 61 for Tasks 1–16 (`0c591c7..dc62a21`; Tasks 1–13, 15, 14a, 14b, 16a, 16b-1, 16b-2 in ledger order, S2-R4, S2-R27, S2-R50, S2-R59, S2-R66) and Step 5's 13 |
| **Plan** | `docs/superpowers/plans/2026-11-25-stage2-real-m4-gate.md`, Task 17; scope `task-17-carries.md`; Step 4 split S2-R72; Step 5 scope S2-R74, S2-R75 |
| **Contract** | `docs/STAGE2_CONTRACT.md` at `a7fd46b` (S2-R74's row records Step 5) |
| **Toolchain** | Python 3.12.2 and Node 24.21.0, only under `sandbox-exec -f $RM_SB` (outbound IP denied); Swift 6.4.2, CLT 27.2, `-j 1`, never two builds at once |
| **Evidence** | `$RM_EVIDENCE` = `~/day-trader-evidence/production-acceptance-tooling/20261125T170349Z-stage2-plan/stage2-OjYgb55f`; Task 17's records are in `$RM_EVIDENCE/task-17/` (Steps 1–3: `step1/`, `broad/`, `step3*/`; Step 4: `review-guest/`, `review-host/`; Step 5: `step5-guest/`, `step5-host/`). The ledger, reviews and reports are in the workspace `.superpowers/sdd/2026-11-25-stage2-real-m4-gate/` (git-ignored). |
| **Scope kept** | Offline only: no VM, signing, network or download in any step. Steps 1–3 changed no repository file; Step 5's changes are its 13 commits. |

## 2. Step 1 — exact-tree checks at `dc62a21`: PASS, no finding

Record: `$RM_EVIDENCE/task-17/step1/step1-results.md` (all hashes, the 80-row path table and the 107-row touch table).

| Check | Result |
|---|---|
| DESIGN, PLAN, AMEND and its plan (`2026-10-03-bootstrap-composition-v1.md`), CONTRACT, the Stage 1 decisions | Byte-identical at BASE and the checkpoint. SHA-256: DESIGN `61fb4ab7…73a6`, PLAN `3a194c81…4eaa`, AMEND `72075bae…92bc`, AMEND plan `3a9c511e…f5aa`, CONTRACT `a725cd04…34bf`, Stage 1 decisions `fe488d46…9142`. Also identical: `docs/STAGE2_DECISIONS.md` `7d69a97f…a78c` and the Stage 2 plan `82681329…0a84`. |
| v1 event reference `appliance/bootstrap-event-reference.json` | `a2e1be57…be7d` at both trees (blob unchanged). |
| Its five pins (values compared, not lines) | `manifest.schema.json` :524 → :526; `README.md` :149 → :171 (the whole line identical); `appliance_test.py` :31 → :32; `abi_coverage_test.py` :35; `VMConfigurationTests.swift` :54. Each holds exactly `a2e1be57…be7d`. The schema's `referenceDigest` enum gained the v2 digest as a second value (Task 2, scan X9); the v1 value is unchanged. Two further, non-pin occurrences were added by Task 2: v2's `parentReferenceSHA256` and `bootstrap_reference_v2_test.py`'s `V1_SHA`. |
| `ROLE_FILTER_DIGESTS` | BASE `abi_coverage_test.py:308-313` → checkpoint `:352-357`; the four values (and `RETIRED_BROWSER_FILTER_DIGESTS`) identical, read by AST. |
| Swift role digests | BASE `VMHost.swift:513-518` → checkpoint `BootstrapHandoff.swift:133-138` (Task 16a move-only split `db9d216`); the six lines are identical. |
| `_FIXED_AUDIT_RULE` | Built by `topology._fixed_audit_rule()`; imported from each tree's export: 1040 bytes, SHA-256 `1ecdd78a…1ab4` at both, full hex identical. |
| `EgressBroker.swift` | Blob `6fdb15d0…959e` at `35daf35`, BASE and the checkpoint; SHA-256 `2d9101f9…ef62`. |
| `package.json`, `package-lock.json` | All six tracked copies (`backend/`, `frontend/`, `tooling/production-acceptance/`) have the same blob at both trees. |
| Changed paths in some task's Files list | 80 paths changed (`git diff --name-status 0c591c7..dc62a21`). 62 are in a brief's Files list. The other 18 each have a recorded addition (table below). **0 paths without authority.** |

The 18 paths outside every brief's Files list, and what authorises each:

| Path (under `tooling/production-acceptance/`) | Touched by | Recorded authority |
|---|---|---|
| `guest/browser-worker.cjs`, `tests/unit/browser.test.cjs` | 8 | Task 8 binding X20 (scan, adopted by S2-R1; ledger :155) and S2-R26 |
| `host/Sources/AcceptanceCore/BootstrapInit.swift`, `SerialJSON.swift` | 13 | Move-only split `ef393ed` of `BootstrapSerial.swift`, S2-R41 M5 |
| `host/Sources/AcceptanceCore/BootstrapSupervisor.swift` | 13, 14b | `ef393ed` (S2-R41 M5); S2-R44 N1 adds it to Task 14's Files |
| `host/Sources/AcceptanceCore/NativeSidecars.swift` | 14a, 14b | Task 14a report §7 (S2-R46, S2-R51 readers); 14b fix round 1 (S2-R56 m10) |
| `host/Sources/AcceptanceCore/HostCLI.swift`, `NativeHost.swift`, `NativeRun.swift` | 14b, 16a, 16b-1 | Task 14b report §7 "new sources" (S2-R50 split); Task 16a (S2-R60, S2-R61, S2-R64); Task 16b-1 (S2-R65, S2-R69) |
| `host/Sources/AcceptanceCore/BootstrapHandoff.swift`, `BootstrapPorts.swift`, `HostDispatch.swift`, `MeasurementRecord.swift`; `host/Tests/AcceptanceCoreTests/BootstrapNativeRunTests.swift`; `tests/unit/gate_receipt_reference.py` | 16a (16b-1) | Move-only split `db9d216` (task-16-carries file splits; S2-R47 M10, S2-R53 M7, S2-R56 carry; Task 16 report §8) |
| `host/Tests/AcceptanceCoreTests/MeasureBootTests.swift` | 16a, 16b-1, 16b-2 | Task 16 report §8 "New"; 16b-1 §10; 16b-2 §16b2-11 |
| `tests/unit/measure_composition_test.py`, `tests/unit/measure_events_test.py` | 16b-1, 16b-2 | Task 16b reports' Files sections (S2-R66 split) |

A second, stricter check looked at every touch by a task outside its *own* brief's Files list (107 task/path pairs: the contract, the ABI files, splits, carries). Each has a recorded authority (ruling, binding or report Files section; `step1-results.md` §4b). One is noted, not a finding: Task 12b changed `guest/confinement.py` (the m5 `__main__` guard) although its brief listed that file under "Unchanged. A need to change any of these is a stop". The authority is S2-R38 m5, routed into 12b by S2-R39; the 12b report states the deviation (C4) and its review accepted the one-hunk change. No ruling explicitly lifted the brief's stop for that file.

Step 5's fixed points were re-checked by each fix set at its head: `EgressBroker.swift` identical to `35daf35` and the v1 reference and its five pins unchanged at `1f59b8a` and `a7fd46b` (Step 5 reports §6 and §5; the controller re-checked `EgressBroker.swift`, ledger :436, :445); no new Linux literal, so no ABI-PIPELINE stop.

## 3. Step 2 — fresh BROAD at `dc62a21`: PASS

Record: `$RM_EVIDENCE/task-17/broad/` (`run-broad.sh`, `broad-environment.txt`, `broad-run.txt`, `broad-*.txt`).

- **Script.** `$RM_EVIDENCE/task-17/broad.sh`, a byte copy of the newest `task-16b/broad.sh` (the 16b-2 BROAD ran it with `OUT_DIR`), with only its header comment and default output directory changed. It runs every producer, including `NATIVE_SIDECARS_EXCHANGE` (S2-R54) and `MEASUREMENT_EXCHANGE`, and unsets the `GATE_RECEIPT_*`, `NATIVE_SIDECARS_*` and `MEASUREMENT_*` pairs; `rm-env.sh` unsets every earlier pair. No later pair exists: every `*_EXCHANGE`/`*_INPUT` name in the tests is in one of those lists.
- **argv.** `zsh $RM_EVIDENCE/task-17/broad.sh`, through `task-17/broad/run-broad.sh`, cwd the worktree at `dc62a21` (clean before and after).
- **Environment.** `TMPDIR=$RM_TMP` (physical), `PYTHONDONTWRITEBYTECODE=1`, `DEVELOPER_DIR=/Library/Developer/CommandLineTools`; `RM_PY`, `RM_NODE`, `RM_SWIFT` the pinned paths; sandbox profile SHA-256 `fdec1ca3…7357`; every exchange/input variable unset before the run (names recorded in `broad-environment.txt`).
- **Started** 07:02:48 UTC; `broad.sh` exit 0 after 146 s.

| Suite | Exit | Count |
|---|---|---|
| PY-ALL | 0 | 956 tests, OK, 1 skip (the old `CREDENTIAL_FRAME_INPUT absent`) |
| NODE-ALL | 0 | 514 tests: 512 pass, 2 skip, 0 fail |
| Producers (10) | all 0 | appliance 63, topology 153, receipts 149 (Node), composition 95, node-profile 159, receiver-rows 95, serial-frames 7, gate-receipt 17, native-sidecars 63, measurement 22; each file written |
| SWIFT-ALL | 0 | 354 tests in 11 suites passed, 2 known issues (ConsoleTests, as before) |
| Consumers (3) | all 0 | composition 41, receipts 150, intake 15 |

- **Leak counts** (before → after): `native-run-*` 0 → 0, `synthetic-*` 0 → 0, `manifest-*` 36 → 36, `readback-*` 0 → 0 in `$RM_TMP`; per-user temp `readback-*` 4005 → 4005.
- **Warnings.** One line in all logs: `warning: '--skip-update' option is deprecated` (SWIFT-ALL). SwiftPM reused the scratch build (no source change since the 16b-2 BROAD: "Build complete! (0.29 sec)"), so the ld search-path warnings that earlier BROADs printed while linking did not appear. Step 3's Swift control compiled the export from an empty scratch path (§4).
- **Flakes.** None. No suite failed, so nothing was re-run.

## 4. Step 3 — every kill list replayed on one export of `dc62a21`

Records: `$RM_EVIDENCE/task-17/step3/` (every recorded recipe), `step3-rt/` and `step3-rt2/` (stale recipes re-targeted by Task 17), `step3-rv/` (the Task 10 re-review's escape attempts), `step3-probe/` (one finding check). Per-recipe outcomes: `step3/all-results.tsv`; totals: `step3/summary.json`, `per-task-table.md`; each applied mutation's diff: `*/patches/<job>.diff`; each run's log: `*/logs/`.

### 4.1 Method

- **One export.** `git -C "$RM_ROOT" archive dc62a21 | tar -x -C $RM_EVIDENCE/task-17/export` (1211 files; their SHA-256 list is `export-manifest.sha256`). Every control and every mutant ran on its own fresh copy of that one export, removed afterwards.
- **Recipes collected.** Every mutant table under `$RM_EVIDENCE/task-*/` for Tasks 1–16, fix rounds included: 40 Python recipe files read without running their own main (`extract_py_recipes.py`), the Task 8 and Task 10 shell recipes read through stub functions (`extract_sh_recipes.zsh`), Task 2's code recipe run as its own applier, and Task 1's eight mutated contract copies (`$RM_TMP/task01-mutants/`) reduced to their one hunk. The Task 10 re-review's five escape attempts, kept only as outputs (`task-10/review-mutants-fix2/`), were rebuilt from the review's table (`step3-rv/`). 47 sets, 688 recipes; 196 are exact re-runs of an earlier recipe (same edits, target and suites), so 492 are unique.
- **Runs.** Python and Node only under `sandbox-exec` with the pinned interpreters; one Swift lane, one build at a time, each mutant with its own `--scratch-path` (P24), inputs from the Step 2 BROAD's producers (no Swift mutant edits a file outside `host/`). Python and Node ran in a second lane alongside it.
- **Kill rule (carries item 5).** A named target test must fail on an assertion (Python `FAIL`) or an expectation (Swift issue that is not a caught error), with no compile error. A recipe that names no test (Tasks 3–5, 8, 10–12b, Task 13 round 0, the Task 7 and 9 Swift sets) is killed when a test in its recorded suites fails on an assertion. A target that fails only by an error, a crash or a caught error is `ERROR_ONLY`, not a kill.
- **Stale recipes (carries item 4).** A recipe whose anchor is no longer in its named file is stale. When the ledger's two move-only splits (`ef393ed`, `db9d216`) carried the anchor unchanged into a new file, the same text was applied there (`step3/splits.py`; nothing else is relocated automatically). Every other stale recipe was re-targeted by hand with the same intent (`step3-rt/build_retargets.py`, each with the reason its anchor moved), or matched to the later recipe its own task wrote to replace it, or to the ruling that removed its behaviour. Two recipes still matched once but no longer compiled in their new context; they are counted as stale and re-targeted.

### 4.2 Controls

All passed on the unmutated export: 19 Python test files and 2 Node files whole (counts in `step3/controls-py.txt`, equal to Step 2's), the contract check (`task-02/check_contract.py`, PASS), and SWIFT-ALL from an empty scratch path (build 68.9 s; 354 tests in 11 suites, 2 known issues). The re-target runs repeated their own controls (9 Python files, the contract check, SWIFT-ALL twice): all passed.

### 4.3 Totals

| | Count |
|---|---|
| Recipes found | 688 in 47 sets (492 unique; 196 exact re-runs) |
| Applied | 484 (432 in place; 22 relocated through a split; 30 re-targeted by Task 17) |
| Killed | 473 (one of them, Task 10 re-review C, only by a synthetic subtest; see §8) |
| Error only (not a kill) | 6 |
| Survived | 5 (2 expected under S2-R30, 1 documented equivalent, 2 new) |
| Stale and re-targeted | 52 (22 through a split, 30 by hand) — plus 7 that their own task had already re-targeted in a later set |
| Stale with a ruling | 1 (S2-R61) |
| Stale in all | 60 = 22 + 30 + 7 + 1 |
| Controls | 19 Python files, 2 Node files, the contract check, SWIFT-ALL (11 suites); repeated by the re-target runs |

Wall time: 07:18–11:31 UTC; 165 mutant Swift builds at about 68 s each.

### 4.4 Per task

| Task | Recipe sets | Recipes (unique) | Applied | Killed | Error only | Survived | Stale: relocated / re-targeted by Task 17 / superseded / ruling |
|---|---|---|---|---|---|---|---|
| 1 | 1 | 8 (8) | 8 | 8 | 0 | 0 | 0 / 1 / 0 / 0 |
| 2 | 1 | 8 (8) | 8 | 8 | 0 | 0 | 0 / 0 / 0 / 0 |
| 3 | 1 | 11 (11) | 11 | 10 | 1 | 0 | 0 / 0 / 0 / 0 |
| 4 | 2 | 21 (21) | 21 | 20 | 1 | 0 | 0 / 2 / 0 / 0 |
| 5 | 2 | 8 (8) | 8 | 6 | 2 | 0 | 0 / 0 / 0 / 0 |
| 6 | 3 | 24 (13) | 13 | 11 | 1 | 1 | 0 / 0 / 0 / 0 |
| 7 | 4 | 36 (25) | 23 | 23 | 0 | 0 | 8 / 0 / 2 / 0 |
| 8 | 1 | 9 (9) | 9 | 9 | 0 | 0 | 0 / 0 / 0 / 0 |
| 9 | 2 | 9 (9) | 9 | 8 | 1 | 0 | 2 / 1 / 0 / 0 |
| 10 | 4 | 24 (18) | 18 | 16 | 0 | 2 | 0 / 0 / 0 / 0 |
| 11 | 3 | 13 (13) | 13 | 13 | 0 | 0 | 0 / 0 / 0 / 0 |
| 12 | 1 | 15 (15) | 15 | 15 | 0 | 0 | 0 / 2 / 0 / 0 |
| 12b | 1 | 19 (19) | 19 | 19 | 0 | 0 | 0 / 1 / 0 / 0 |
| 13 | 3 | 86 (51) | 50 | 50 | 0 | 0 | 4 / 2 / 1 / 0 |
| 14a | 3 | 38 (27) | 26 | 25 | 0 | 1 | 3 / 1 / 1 / 0 |
| 14b | 3 | 43 (43) | 43 | 43 | 0 | 0 | 3 / 1 / 0 / 0 |
| 15 | 2 | 73 (43) | 41 | 41 | 0 | 0 | 2 / 0 / 2 / 0 |
| 16a | 5 | 126 (62) | 61 | 60 | 0 | 1 | 0 / 12 / 0 / 1 |
| 16b-1 | 3 | 73 (46) | 46 | 46 | 0 | 0 | 0 / 2 / 0 / 0 |
| 16b-2 | 2 | 44 (43) | 42 | 42 | 0 | 0 | 0 / 5 / 1 / 0 |
| **Total** | 47 | 688 (492) | 484 | 473 | 6 | 5 | 22 / 30 / 7 / 1 |

Task 11's three sets count its `m4` twice on purpose: once through the Python suites and once through SWIFT-ONE(VMConfigurationTests), as its own runs did. Task 10's count includes the five rebuilt re-review attempts.

### 4.5 Stale recipes

- **Relocated through a split (22, all killed except Task 14a `t12`, the documented equivalent).** Task 7's Swift sets (8) and Task 9's two Swift mutants, Task 14a's `t12`, `t13b` and fix-round `m3`, from `VMHost.swift` to `BootstrapHandoff.swift`; Task 13's `b3`, `b4`, `c7`, `m2` from `BootstrapSerial.swift` to `BootstrapSupervisor.swift`; Task 15's `ms`, `ms3` from `GateReceipt.swift` to `MeasurementRecord.swift`; Task 14b's `m12`, `m18` from `VMHost.swift` to `HostDispatch.swift`; Task 14b fix-2 `h1` from `BootstrapGateTests.swift` to `BootstrapNativeRunTests.swift`.
- **Re-targeted by Task 17 (30; 28 killed, 1 error only, 1 survived its named test).** Each entry in `step3-rt/build_retargets.py` (and `step3-rt2/build.py`) states what moved the anchor. By task: 1 `drop-owning-task-S9` (14b edited S9's owning-task line); 4 `M9` (the stop's final marker moved into `_final_fence`), `M14` (the measurement composition repeats the line; error only, as at `cc37141`); 9 `release-unix-targets-skipped` (S2-R32 I2 split the release); 12 `m3` (the floor check reads `self.build_epoch_ms`), `m11` (MEASURE dispatch is real since 16a); 12b `m6` (one code rule, `confinement.FAILURE_CODE`, S2-R69 m9); 13 fix-1 `i1m` (14a N2 added a second identical line), `i1n`; 14a fix-1 `f1` (`serialIO()` one-use, S2-R55); 14b `m6` (S2-R56 m4); 16a `key`, `p05` (MeasureSeal moved to `confinement.py`), `p10`, `p11` (S2-R62 `newline` argument), `p19`, `p01` (in context: the line now sits in an `else` branch and the recorded edit raised IndentationError); 16a fix-1 `s04`, `s12`, `s10` (in context: the recorded edit left a closure without its argument, a compile error); 16a fix-2 `r01`, `r02`, `r05`; 16b-1 `m14` (S2-R69 m1), `s01` (S2-R69 m3); 16b-2 `p06`, `p10`, `p14`, `p17`, `p22` (S2-R71).
- **Superseded by the task's own later recipe (7; each later version applied and was killed).** Task 7 `unbound path skips kinds and flags (extra)` and Swift `host-alias-inherited` (re-run "on the new code" in fix round 1); Task 13 `b1` (round-0 set re-run with updated strings); Task 14a `t13` (moved into the shared helper, fix-round `m3`); Task 15 `i1-py`, `h1-sw` (fix round 1); Task 16b-2 `b-raw-record-in-m07` (fix round 1).
- **Removed by a ruling (1).** Task 16a `s10-recheck-only-at-init`: S2-R61 ("supersedes the 29-point reading") removed the per-record recheck on the reader thread, and its test no longer exists. The replacing per-gap sequence is bound by Task 16a fix-1 `s01`–`s12` and fix-2 `r01`–`r05`, all killed here.

## 4A. Step 4 — two independent reviews of `dc62a21`

Split by path (S2-R72): (a) guest native code (`appliance/` except the verifier, `guest/`, `tests/guest/`, `tests/fixtures/`, `tests/unit/` except the two gate-receipt files); (b) host code and the receipt (`host/`, `appliance/verify_gate_receipt.py`, the two gate-receipt test files). Both read the contract. Together they cover all 80 changed paths.

**(a) Guest — `task-17-review-guest.md`: ACCEPT_WITH_NOTES; 0 Critical, 1 Important, 8 Minor.** Verified: measurement never admits; nothing forks after install; task interfaces fit (ledger :432).
- I1 (Task 6): no test binds the exact virtio driver set (= F1).
- m1 (16b-2): M06's measure-only AUDIT_GET can latch the port and fail the install, then report `latched: STOPPED`.
- m2 (16b-2): the `struct audit_status` layout `'<11I'` and its word order are not bound mechanically.
- m3 (16b-2): S11's M25 line misstates what `admitted` means.
- m4 (16b-1): the WAITING enforcement switch follows the kernel port's measuring state, not the caller's seal (unreachable).
- m5 (12): a silent host before INIT ends `READ_TIMEOUT`; S7 said `HOST_TIMEOUT`.
- m6 (3): the gated `tests/guest/event_port_test.py` type-checks against its own topology instance, so it cannot pass with the real factory.
- m7 (8): S10's "no thread creation follows install" is stated as fact, not as an inference until Phase 3.
- m8 (3, 5): two F2 tests pre-empt their own assertions (Task 3 `M9`, Task 5 `registered storage reused`).

**(b) Host — `task-17-review-host.md`: ACCEPT_WITH_NOTES; 0 Critical, 1 Important, 8 Minor.** No path to a false QUALIFIED, a capability or pid leak, or a measurement passing as a verdict (ledger :430).
- I1 (15): nothing checks the receipt's `host.launcherSHA256` against the manifest's `hostLauncher` component.
- m1 (14b): on the drift path `cleanupProven` is read before the drift latch settles (S13 over-claims).
- m2 (14b): a signal during the bounded guest wait is honoured only when the wait ends (S13 said "at once").
- m3 (14b): the production signal-source maker is never executed by a test.
- m4 (16a): M24 counts at most one header's worth of stray bytes (S11 called it a count).
- m5 (16a): a MEASURE run's INIT carries a freshly minted capability, and nothing tests that it stays out of measure-boot's files.
- m6 (13, 15): S13 says one constant changes the window; the 15 lives in three places.
- m7 (14b): S12's signal promise starts at the run identity, not at the command's start.
- m8 (14b, 17): two real-run assumptions are not labelled inferences (VZ's serial attachment; the ad-hoc launcher's signing information).

Both reviews also triaged Step 3's findings (§8) and the deferred minors (§5). The host review checked S2-R73's single `finalize --out` layout against every host reader (no collision) and noted S7 :518 and S12 :1047 need the S2-R73 update in Task 18.

## 4B. Step 5 — fixes (S2-R74), two sets, each re-reviewed

**Scope (S2-R74, ledger :434).** Fixed: guest I1, Task 12b m6 (promoted from §5), m1, m2, m3, m5, m6, m7, m8; host I1, m1, m2, m4, m5, m6, m7, m8, F3's `vmRunning == false` assertion, S2-R49 N2. Deferred to final triage: guest m4 and host m3; every other "keep deferred" destination stands as the reviews wrote it (§5). Carried to Task 26: check that `launcherCDHash` equals the CDHash A6 approved. Two sequential fresh implementers (guest, then host; S2-R75 let the host set start while the guest re-review read its static diff), one commit per owning task, each set re-reviewed by its own Step 4 reviewer.

**Guest set, `dc62a21..1f59b8a`** (`task-17-step5-guest-report.md`; evidence `$RM_EVIDENCE/task-17/step5-guest/`):

| Commit | Task, finding |
|---|---|
| `ef97fed` | 6 I1: duplicate entropy, console and vsock devices refused; contract S6 |
| `f34f679` | 12b m6: CapInh, CapPrm, CapAmb each denied in the PROXY child's self-audit |
| `a3c3a32` | 16b-2 m1 (M06's exchange never latches the port; four failure kinds recorded), m2 (`'<11I'` and word order bound to v2's `audit_status`), m3 (S11 M25); S11 also states the deferred :418 point |
| `4c980b6` | 12 m5: the code is right; S7 corrected to `READ_TIMEOUT`, test pins both waits |
| `2c415a5` | 3 m6 (the gated file takes the factory's own topology instance) and m8 (`M9` reaches its assertion) |
| `5a7f689` | 8 m7: S10's Node claim labelled INFERENCE (and §7 of this record) |
| `cedf7ca` | 5 m8: the planted storage module carries a no-op gate, so reuse fails the assertion |
| `1f59b8a` | Contract rulings row S2-R74 |

- **BROAD at `1f59b8a`:** PY-ALL 963 OK (+1 skip); NODE-ALL 514 (512 pass, 2 skip); producers 10/10 (measurement 23); SWIFT-ALL 354 (2 known issues); consumers 41, 150, 15. Leak counts flat: `native-run-*` 46 → 46 (Step 3's leftovers, §8), `synthetic-*` 0, `manifest-*` 36, `readback-*` 0, per-user `readback-*` 4005.
- **Mutants:** 18/18 killed on assertions, 8 controls, including the replays of `t06`, Task 3 `M9` and Task 5 `registered storage reused`.
- **Gate path (m1):** AST strip-compare EQUAL against `dd2f2fe` and `dc62a21` (controls DIFFERENT); the gate owner's syscall trace over the literal kernel identical in nine scenarios (729 lines each; control differs). Contract check PASS.
- **Re-review (`task-17-rereview-guest-1.md`):** all nine items ADDRESSED, no new Critical or Important; the reviewer re-compared the nine traces byte for byte and re-ran its m1 probe (install succeeds).

**Host set, `1f59b8a..a7fd46b`** (`task-17-step5-host-report.md`; evidence `$RM_EVIDENCE/task-17/step5-host/`):

| Commit | Task, finding |
|---|---|
| `ae04c55` | 15 I1 (the verifier binds `host.launcherSHA256` to the manifest's one `hostLauncher` → `ARTIFACT_MISMATCH`) and S2-R49 N2 (port codes exhaustive through `SerialPortFailure.allCases`) |
| `23076eb` | 13, 15 m6: the 15 checks are one number in four places, bound by one test |
| `2e1184e` | 14b m1, m2, m7, m8: S7, S9, S12, S13 corrected to the code; two inferences labelled (and §7 of this record) |
| `d3dfe94` | 16a m5 (a MEASURE INIT carries no capability: the host mints and sends none, the guest refuses one), m4 (S11 states M24's cap), F3 (`vmRunning == false` in the cancellation join test) |
| `a7fd46b` | Contract: the S2-R74 row extended with the host set |

- **BROAD at `a7fd46b`:** PY-ALL 965 OK (+1 skip); NODE-ALL 514 (512 pass, 2 skip); producers 10/10; SWIFT-ALL 358 (2 known issues); consumers 41, 150, 15. Leak counts flat (the same as the guest set's).
- **Mutants:** 12/12 killed on assertions or expectations (2 Python, 10 Swift), 3 controls; `r02` now killed by the new assertion; the N2 mutant survives the old hand list and is killed by the new test.
- **Gate path (m5):** the GATE INIT vector's bytes are identical at `1f59b8a` and `a7fd46b`, and a decode trace over 139 GATE INITs is identical (130 refused, 9 accepted; control differs). Contract check PASS on all five commits.
- **Re-review (`task-17-rereview-host-1.md`):** all ten items ADDRESSED, no new breakage; `test_measure_mode_never_composes_admission` still meaningful.

## 5. Deferred minors, with the Step 4 dispositions

Every `minor (deferred)` line in the ledger (`progress.md`) through Task 16, the items rulings sent to "final triage", and the new ones from Step 5. The ledger has no line marked "parked". Line numbers are the ledger's. Disposition: **fixed** (in Step 5), **keep deferred → where**, or **not a defect**, as review (a) or (b) wrote it.

- **Task 1** — :20 (S4/S1 lack a pointer to the S2-R3 hooks), :21 (R-ADHOC-SIGNATURE wording), :22 (M23/M25 header sentence), :23 (S7 "Stage 4" vs C10-72 "Stage 3"), :24 (polish). Contract text only; neither review's triage lists these lines, so they remain deferred with no destination named (final triage).
- **Task 2**
  - :62 (citation spans; fork-failure fact; AUDIT_HEALTH's "unchanged lost") — keep deferred → the next v2 revision.
  - :70 R1 (five-pin test skips `.superpowers/sdd/`) — keep deferred → its docstring at the next touch.
  - :71 R2 (S3 "ip= and exe are not compared") — not a defect.
  - :72 R3 (S2-R9 row "two" vs four) — keep deferred (wording).
- **Task 3**
  - :87 (`NativeEventPort` accepts any bindings) — not a defect (`_PORT_SEAL` admits only the factory's own bindings).
  - :88 (gated-test cases, public set, `_SOCKOPT_INT` citation) — keep deferred (not folded into m6's fix; outside S2-R74).
- **Task 4** — :105 (S2-R19 "never past the cap") keep deferred (contract wording); :106 (S4 could name the NONE item) not a defect.
- **Task 6** — :134 process slip (§6); :139 (placement citations not re-streamed) keep deferred → Phase 3 M20.
- **Task 7** — :147 (report misstates a code) not a defect; :148 process slip.
- **Task 8** — :165 (a) non-canonical INIT survivor keep deferred → Stage 4 controller work; (b) computed `require` keep deferred; (c) length prefix 0 or > 16384 keep deferred (fails closed); (d) bare `python3` process slip.
- **Task 9** — :192, :204 process slips; :208 (fixture readiness wait inside the parent's 2000 ms) keep deferred → Tasks 22/23 with M13/M14.
- **Task 10** — :176 (AArch32 ELF constants) keep deferred (no gate effect); S2-R30 C2/D keep deferred → Task 18, before any helper-source edit (replayed in §4: still not caught).
- **Task 11** — :229 (`park`'s back-edge) not a defect; :232 (Task 11 C2 `check_appliance` tightening) keep deferred → Task 23 with M03.
- **Task 12** — :239 process slip.
- **Task 12b** — :262 m4 (`provenance._os is bindings.os`) not a defect; :262 m6 (CapInh/CapPrm/CapAmb untested) **fixed** (`f34f679`).
- **Task 13** — :273 M12 (build notices) not a defect.
- **Task 14a** — :306 `t12` equivalent, :312 M7 (done by `db9d216`), :313 M8 (slip), :314 M9 (notices), :322 (offline v1 recheck hashes twice), :323 (`native()` no closing recheck): each not a defect.
- **Task 14b** — :331 (spawner seam) not a defect (no `Process`/`posix_spawn`/`fork`/`exec` in the host; revisit with the Stage 4 broker); :335 (BrokerTests load flake) keep deferred → Stage 4's M2 reopening; :339 (m4 residual) not a defect; :347 (`manifest-*` leftovers; pre-start hashing outside S7) not a defect.
- **Task 15**
  - :291 / S2-R47 M6 (TERMINAL `currentChecks` never compared) — keep deferred → Task 23.
  - S2-R49 N1 (`_catalogue()` code misattribution) — keep deferred → Task 25's preparation.
  - S2-R49 N2 (hand-listed port codes; `measurementTimeout` was the predicted 15th) — **fixed** (`ae04c55`).
  - S2-R49 F_FULLFSYNC — keep deferred → the first host change after Phase 3, before Task 24's re-sign.
  - :294 (I1's type check and backstop each survive a single removal) — not a defect.
- **Task 16a** — :356 (second broker load flake) keep deferred → Stage 4; :357 (4005 `readback-*`) not a defect; :363 m10 (notices not a defect; the flake as :356).
- **Task 16b-1** — :393 m11 (flake keep deferred → Stage 4; notices not a defect); :394 m13 (slip) not a defect; :399: late expiry drops facts not a defect; `ports.topology._CONFINEMENT` keep deferred; the m3 test's 250 ms signal not a defect; the m11 identity check keep deferred (guest) / not a defect (host): it can false-fail, never false-pass; Harness cleanups keep deferred; `--skip-update` not a defect.
- **Task 16b-2** — :418 (a) the early AUDIT_GET vs P87's 1000 ms and marker 1's window — **fixed** (stated in S11 by `a3c3a32`); (b) the retry guard checks source text only — keep deferred.
- **New in Step 5 (Task 17 lines, all → final triage):**
  - :441 16b-2 m1's reporting half: after a gate-path install failure M06–M08 still show `latched: STOPPED` (M15's event row is right; measure-only).
  - :442 Task 3 m8: the shared fake now answers a path `stat`, and only one test checks `path_calls`; a shared `path_calls == []` check would close it.
  - :449 three sentences still say every run gets a fresh capability (`SyntheticRelease.swift:9`, `VMHost.swift:856`, contract S14 :1232), and S7 :421 lists `capabilityHex` in INIT without "GATE only" (next touch or final triage).
  - :450 the m6 binding test depends on the exact backticked spelling of S12's rule and S13's schedule line.
  - :451 host m3 (no test of `SystemRunSignals.dispatchSource`) and guest m4 (enforcement keyed on the port's measuring state), deferred by S2-R74.

## 6. Process slips the ledger records

No slip changed a repository file or reached the network.

| Task | Ledger | Slip |
|---|---|---|
| 6 | :129, :134 | One evidence-script edit outside sandbox-exec |
| 7 | :142, :148 | One evidence-script edit outside sandbox-exec; two commits where the brief names one |
| 8 | :157–:158 | Evidence incident: ran Task 7's `broad.sh` by mistake; `task-07/broad-py-all.txt` truncated and kept as found; the controller re-ran PY-ALL on an export of `f6d28a2` (741 + 1 skip) |
| 8 | :165 | `mutants.sh` calls bare `python3` (on an export copy) |
| 10 | :171 | Three read-only coverage reads and one test-file text edit with system `python3` outside sandbox-exec |
| 9 | :192, :204 | System `python3` with empty stdin (executed nothing) |
| 11 | :218 | Oracle transcriber returned only "placeholder" as its final message (its report and append were complete; controller checked) |
| 12 | :239 | One system-python3 text edit; one pinned-Python comparison without sandbox-exec |
| 12b | :257 | One read-only system-python3 JSON lookup (C6) |
| 13 | :265 | One test-file edit with system `python3` outside sandbox-exec; a leftover `tail -f` monitor, killed by the controller |
| 15 | :280, :292 | One stray system `python3 -` (implementer); one `python3 -c "print()"` (reviewer) |
| 14a | :306, :313, :316 | One bare system `python3`; fix round 1 interrupted when the session ended (resumed) |
| 14b | :326, :333, :341 | Stub-RED tree built after implementing; fix round 1 cut off by an API usage limit (resumed); one bare `python3 -` with an empty heredoc |
| 16 | :350 | One bare `python3 -` with an empty heredoc, denied (nothing ran) |
| 16b-1 | :384, :385, :387, :394 | Cut off by an API usage limit (resumed); the fourth bare `python3 -`; the format transcriber streamed six archive members into its session scratchpad, then deleted them |
| 16b-2 | :402 | The fifth: a leftover `python3 -c 1` ran bare (no code, no files) |
| 17 Steps 1–3 | — | None for Python or Node. `git status` (read-only, but it may refresh the index's stat cache) was run three times to confirm the worktree clean. |
| 17 Step 4 | :433 | The sixth: the guest reviewer ran one bare `python3 -c 1` (no code, nothing written; recorded in its review) |
| 17 Step 5 | :437 | The seventh: the guest implementer ran one bare `python3 -c 1` (nothing read or written; `step5-guest/process-slips.txt`) |
| 17 Step 5 | :446 | The eighth: the host implementer ran one bare `python3` with an empty heredoc (nothing ran; `step5-host/process-slips.txt`) |

## 7. What remains unproved offline

Everything above is offline evidence over injected or literal ports. No VM has booted, nothing is signed, nothing ran on a guest. These are the items the contract and the task reports name as inferences or provisional until Phase 3 (or later):

- **Every Appendix A item, M01–M28.** Each is measured only in Task 21's boots; Task 23 consumes M07, M09, M12, M14, M20 and M26 and may amend the contract (S2-R6: every Phase 4 amendment needs owner approval).
- **The S2-D2 fence (S2).** Judged sound with conditions by Task 2's adversarial review; on a real kernel it is shown only by a boot. The receipt residuals (Appendix B) name what it cannot detect.
- **Entitlement on an ad-hoc binary (S9, "Unverified (INFERENCE)").** That macOS 27.2 honours it without a profile, that `codesign --verify --strict` accepts it, that OS updates keep it. First real start (Task 21, M28); residual `R-ADHOC-SIGNATURE`.
- **The launcher's own signing information (S9, INFERENCE; checkpoint review m8(b), S2-R74).** That `SecCodeCopySigningInformation` on the ad-hoc-signed launcher returns its 20-byte code directory hash and an entitlements dictionary holding exactly the virtualization key, which the receipt's host block reads. Offline only the unentitled test runner's own signature has been read. A missing hash stops the run before its identity; a missing or different dictionary makes the identity `IDENTITY_DENIED`; either way no receipt (fail closed). Task 20 Step 3 can compare it offline with `codesign -dvvv` before any boot.
- **VZ's serial attachment (S7, INFERENCE; checkpoint review m8(a), S2-R74).** That `VZFileHandleSerialPortAttachment` over the private pipes carries every record byte unchanged in both directions and adds no byte of its own before READY. Every offline serial IO is the scripted guest or a plain pipe pair. A violation fails closed (`CONSOLE_NOISE`, or a refused record); a real boot's READY, INIT exchange and M24 show it.
- **VZ's read-only disk offers VIRTIO_BLK_F_RO (S6, S2-R24).** M20 records `ro`; `ro` = 0 is an owner stop. Until then every real admission depends on it (Task 6 report).
- **The VZ vsock accept ordering (S8, S2-R40).** The SDK headers imply, but do not state, it; M27 confirms.
- **The hash budget (S7, S2-R52).** The 2 GiB base, 0.5 GB programs and 1.5 GB/s floor are assumptions; at the floor the worst gap (HANDOFF → first current CHALLENGE) already predicts the 8000 ms owner stop (S2-R55 N1). Phase 3 reads the host log's per-gap totals.
- **Provisional bounds.** tmpfs `nr_inodes=4096` (S2-R21); the READY wait 60000 ms and post-TERMINAL wait 10000 ms (S2-R43); the measurement recheck budget 60000 ms (S2-R64); the measurement-phase deadline (S2-R60 Q5); the 2000 ms R5 hold (S2-R67).
- **Kernel and image construction (S5).** CONFIG_COMPAT unset (INFERENCE: Apple silicon has no AArch32 EL0), the uncompressed `Image` for `VZLinuxBootLoader`, `mke2fs -d` keeping the capability attribute, CONFIG_SWAP (S2-R22), CONFIG_COREDUMP with EXPERT unset (S2-R11 C5), `/etc/resolv.conf` a regular file (Task 6 carry), `init.py` mode 0755 (Task 11 C9): Tasks 18–19.
- **Formats not transcribed (S11).** Whether `show_options` output begins with a comma (M03's super-option split depends on it); `alloc_file_pseudo`'s dentry name and mount-root status and `prepend_path` outside the reader's root (M12); `subj=`/`tty=` character sets (refused or avoided); `AUDIT_FEATURE_BITMAP_ALL`'s value (recorded, never compared).
- **Task 2 reference inferences.** Producer reachability for every route and uevent producer (loopback-only netns, no NIC, trusted VZ host), the `GFP_KERNEL` pre-SEQNUM failure, `seccomp_log`'s mapping and `auditsc_get_stamp`'s standalone stamp (task-2-report); the residuals `R-UEVENT-PRE-SEQNUM-DROP`, `R-RULE-ENUMERATION-NOT-EXHAUSTIVE`, `R-INFLIGHT-PRODUCER` stay.
- **Native process facts.** The PROXY child's `/proc/self` facts inside its pivoted view (12b C1); the unbounded `tcdrain` at power-off (12b C2, S6); the fifth pipe, the helper EXIT frame, the thread count at fork and real `/proc` link texts (16b-1 §6); Node role descriptor profiles stay empty until M12 (S10, Task 23; residual `R-NODE-PROFILE-BUILD-SPECIFIC`).
- **Node roles start no thread after install (S10, INFERENCE; Task 8; checkpoint review m7, S2-R74).** That the four awaited `fs.promises.stat('/proc/self')` calls in the controller, the verifier and the browser worker start every thread a Node role will ever start (libuv starts its whole pool on first use, and nothing else in Node, V8 included, starts one lazily later) is an inference about Node's internals. Phase 3 sees it in M06–M08 `latched` over R5's hold: a role thread created after install is an audited `clone` outside the browser transition, which the owner refuses (`EVENT_SOURCE_TERMINAL`), so the measuring owner latches.
- **Stage 1's C10 real-run obligations** carried in the contract's carried list (Stage 3 and Stage 4 items) are outside Phase 1.

## 8. Step 3 findings and their closure

- **F1 — survivor, a test gap (Task 6). Closed.** `pinned drivers need only be present (extra)` replaced the exact driver-list check with "the expected drivers are a subset" and survived `test_guest_device_source_extra_virtio_device_denied` (recorded killed at `770b51e`): since `c97bb18`'s `ro` check the test's only duplicate case, a second `virtio_blk`, was refused on the `ro` path, and the probe (`step3-probe/dup-driver-probe.txt`) showed the mutant admitting a second `virtio_rng`, `virtio_console` or vsock device. Promoted to guest I1; fixed by `ef97fed` (three duplicate-device subtests); `t06` replayed and killed on its assertion (Step 5 guest §3).
- **F2 — six recipes "killed" only by errors.** Each was recorded KILLED by its task with the same errors. Review (a)'s disposition per mutant:
  - Task 3 `M9` — not a protection gap (any path `stat` breaks every port build); the test fixed to reach its own assertion (m8, `2c415a5`); killed on the assertion in Step 5.
  - Task 4 `M14` (re-targeted) — no fix: the mutant breaks the positive control, so it fails closed; the negative subtests bind the opposite mutant.
  - Task 5 `gate seal skipped (S2-R20)` — no fix: every native port construction refuses `NATIVE_GATE_DENIED`, which is the detection.
  - Task 5 `registered storage reused (S2-R20, extra)` — small real gap, fixed: the planted module carries a no-op gate (m8, `cedf7ca`); killed on `assertIsNot` in Step 5.
  - Task 6 `selector accepts any kernel object (extra)` — no fix: the inner observation-port check still refuses (ADAPTER_DENIED); the test's `assertRaisesRegex` sees the wrong exception type.
  - Task 9 fix-1 `release-replaces-in-flight-failure` — no fix: the escaping `ProbeFailure` is the parent class, so `assertRaises(ProbeCleanupFailure)` is the expectation that fails.
- **F3 — re-targeted `r02-join-before-the-stop` survived its named test (Task 16a fix 2). Closed.** Review (b): equivalent for `measure_boot_cancellation_stop_is_not_delayed_by_a_slow_recheck` since S2-R65 N6, and killed by three other tests. Host F3 (`d3dfe94`) added `vmRunning == false` to `measure_boot_cancellation_closes_the_recheck_join_at_once`; `r02` replayed and killed by that assertion (Step 5 host §3a).
- **Expected, already ruled or documented:** the Task 10 re-review's `C2` and `D` still pass every test (S2-R30 carries their fix to Task 18), and `C` is caught only by the synthetic subtest `bound='two lines joined'` (S2-R30's note); Task 14a `t12` survives as the documented equivalent (ledger :306); Task 16a `s10` is removed by S2-R61.
- **Documented survivors with no recipe file:** Task 12b m6 (one of CapInh/CapPrm/CapAmb dropped) — fixed by `f34f679` (§5); Task 8 `controller.cjs:58`'s canonical check — keep deferred → Stage 4 (§5, :165); Task 15 fix 1's single removals — not a defect (§5, :294).
- **Test scratch from Step 3.** The mutant runs left 46 `native-run-*` directories in `$RM_TMP` (mutated code whose cleanup failed; every BROAD and control left none, and both Step 5 BROADs counted 46 → 46) and about 1080 SwiftPM `TemporaryDirectory.*` directories holding only `.keep-directory` (not counted by the standing leak check). Names in `step3/rm-tmp-new-entries.txt`; left in place. The controller then removed 237 per-mutant SwiftPM scratch folders under `$RM_EVIDENCE/swift/` to free the evidence volume (ledger :424).

## 9. Status

The Phase 1 offline checkpoint is complete at `a7fd46b`: Steps 1–3 passed on `dc62a21` with three Step 3 findings; both Step 4 reviews returned ACCEPT_WITH_NOTES; Step 5 fixed every accepted finding in 13 commits, each set re-reviewed clean; this record is Step 6's commit. Nothing is pushed. What remains unproved offline is §7; it waits for Phase 2's construction and Phase 3's measurement boots, each behind its own owner approval.
