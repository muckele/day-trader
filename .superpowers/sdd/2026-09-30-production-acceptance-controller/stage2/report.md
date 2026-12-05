# Stage 2 record: the real M4 confinement gate (NETWORKLESS_V1)

Plan: `docs/superpowers/plans/2026-11-25-stage2-real-m4-gate.md`. Decisions: `docs/STAGE2_DECISIONS.md` (S2-D1–S2-D21, approved 2026-11-25). Contract: `docs/STAGE2_CONTRACT.md`. Phase 1 record: `phase1-report.md` beside this file (committed in `49be69d`). Ledger: `.superpowers/sdd/2026-11-25-stage2-real-m4-gate/progress.md` (git-ignored workspace; line numbers below are the ledger's).

## 1. Header

| Item | Value |
|---|---|
| Goal | Close M4 for real: boot the reproducibly built (base image reproducible at listing level; kernel and initramfs byte-identical, §5.5), ad-hoc-signed appliance once in GATE mode and obtain a verified `BOOTSTRAP_CONFINEMENT_QUALIFIED` receipt under profile `NETWORKLESS_V1` (S2-D1), with every C10 S2-class obligation closed or carried. |
| Repository / branch | this repository, `claude/production-acceptance-stage2` (local, not pushed). Its history up to `ac814d9` is public through `claude/stage2-appliance-build`, which was fast-forwarded to `ac814d9` for the Task 24 construction run. |
| Worktree | `~/day-trader-worktrees/production-acceptance-stage2` |
| Base | `c61b11b` (Stage 1 head) |
| Head | `ac814d955c1760b842397bf0d1299a5d1d5c52ad` (`ac814d9`), tree clean |
| Commits | 106 in `c61b11b..ac814d9`, no merges |
| Evidence root | `$RM_EVIDENCE` = `~/day-trader-evidence/production-acceptance-tooling/20261125T170349Z-stage2-plan/stage2-OjYgb55f` |
| Final appliance | `$RM_EVIDENCE/appliance-final/finalized` (S2-R73 layout), manifest SHA-256 `6373708ef58032417f1c49ace81f90cd32ea819210b7f7931c1371597c96eaca` |
| Launcher | `$RM_EVIDENCE/task-24/signed-ac814d9/acceptance-host`, ad-hoc signed, CDHash `9f47a19567dd1e2b270eb2100649350beba0bf71`, SHA-256 `56f69d9fa7a6112c538e16a43fdde65caf3d92dee020c1a332bf09bb8bd74ece` |
| Gate receipt | `$RM_EVIDENCE/gate/gate-receipt.json`, 15,827 B, SHA-256 `3a9a3f4477c43d08d36e4ea941ca6f302baa3c6a74bf77d31b3e9445da706a25` |
| Verdict (host and verifier) | `BOOTSTRAP_CONFINEMENT_QUALIFIED`, profile `NETWORKLESS_V1` |

**Offline except the listed approved stops.** Every other step ran offline on this Mac with test doubles. The approved stops, each covered by the owner's exact words in §7:

1. **Pushes** of `claude/stage2-appliance-build`, 13 in all, one per construction run: `76af80e`, `3e0c440`, `5485691`, `1c5045d`, `ce1bc27`, `3f8c227`, `28ad9a1`, `381c7e5`, `c5d7867`, `a3e7081`, `578cc82`, `59581d6`, `ac814d9`.
2. **CI construction runs** (A2), 13 in all, each two replicas on `ubuntu-24.04-arm` (§2.2). No same-commit re-run was used.
3. **Downloads** (A3) of each run's artifacts into `$RM_EVIDENCE`, sizes reported first; plus one diagnostic download of the public Ubuntu Base 24.04.3 arm64 tarball and its SHA256SUMS ("Yes, both"), used for diagnosis only.
4. **Ad-hoc signing** (A4) of the host launcher, twice: at `3f8c227` (Task 20, reused for runs 7–12) and at `ac814d9` (Task 24).
5. **MEASURE boots** of the appliance on this Mac: eight (boots 1–7 under A5 and A5b; boot 8, the D12 B rehearsal).
6. **One GATE run** (A6, Task 25).
7. **Two deletions** of superseded raw build downloads (runs 5–7 and runs 8–10, about 22.8 GB each); finalized folders, records and logs kept.

Nothing touched production, Fly, a database, the broker, SMTP, real credentials or a network device. `claude/production-acceptance-stage2` itself was not pushed; nothing was merged.

## 2. Commits

### 2.1 Commits by task

Tasks 19–21 and 24–26 made no commits (construction, signing, boots, gate run, review and this record). The 87 commits up to `76af80e` are the ones the first push published; the 19 after it were each pushed with their construction run.

| Task | Range | Commits | What it did |
|---|---|---|---|
| Planning | `c61b11b..0c591c7` | `f1a345e`, `0c591c7` | Plan and decisions proposed (2026-11-25); owner approval recorded |
| 1 | `0c591c7..66f5abc` | `13757bb`, `4303a63`, `66f5abc` | Stage 2 contract; Phase 4 amendment approval scope (S2-R6) |
| 2 | `66f5abc..8ae06a1` | `8215274`, `8ae06a1` | Event reference v2 (adversarial review, conditions C1–C11) |
| 3 | `8ae06a1..a8587bd` | `a8587bd` | Native event port behind a late factory |
| 4 | `a8587bd..0d6bb47` | `cc37141`, `0d6bb47` | Owner-message fence, epoch kill pair, observed loss, fenced stop |
| 5 | `0d6bb47..a8e297c` | `7084d85`, `a8e297c` | Native storage port |
| 6 | `a8e297c..c97bb18` | `770b51e`, `c97bb18` | Native topology port; block disk `ro` attested |
| 7 | `c97bb18..f6d28a2` | `b374261`, `28a2929`, `f6d28a2` | Node role descriptor profiles (empty); identity rules on both twins |
| 8 | `f6d28a2..59c9956` | `521bc49`, `59c9956` | Minimal controller and verifier roles; EOF fail-open fixed in both readers |
| 10 | `59c9956..e49861d` | `afb011a`, `5653d62`, `e49861d` | Static probe helper samples, bound errno→exit code |
| 9 | `e49861d..a6c4d50` | `439eb3f`, `a6c4d50` | Native probe fixtures; attested networkless receivers |
| 11 | `a6c4d50..4a1715a` | `434d606`, `a207853`, `4a1715a` | Appliance init and boot line |
| 12 | `4a1715a..0c6d727` | `0c6d727` | Guest bootstrap entry and serial records |
| 12b | `0c6d727..aa7faf7` | `aa7faf7` | Native PROXY child admitted from its audited initializer |
| 13 | `aa7faf7..a1a996d` | `5be0b27`, `2b27c24`, `ef393ed` (move only), `a1a996d` | Host serial port, supervision, port-4050 receiver |
| 15 | `a1a996d..2a10e2e` | `f810faf`, `7acf4d1`, `2a10e2e` | Gate receipt and its independent verifier |
| 14a | `2a10e2e..5ce0c3e` | `28e2e39`, `d77b953`, `5ce0c3e` | Native executable inventory, sidecars, native composition |
| 14b | `5ce0c3e..d474904` | `cd40a36`, `55004a0`, `9a833f8`, `159075f`, `d474904` | Native VZ host path and CLI verdict |
| 16a | `d474904..2d284fc` | `db9d216` (move only), `1034b69`, `ad10655`, `8d4599e`, `e02c916`, `cf5ada7`, `b0763fb`, `7565c57`, `405aebc`, `2d284fc` | Measurement mode framework, standalone items, host record |
| 16b-1 | `2d284fc..dd2f2fe` | `b46971d`, `baf7e68`, `32aab15`, `2d3e841`, `dd2f2fe` | Probe epoch, role waits, measurement composition |
| 16b-2 | `dd2f2fe..dc62a21` | `1510f85`, `4191299`, `d1ceea4`, `dc62a21` | Event-owner measurement |
| 17 Step 5 | `dc62a21..a7fd46b` | guest `ef97fed`, `f34f679`, `a3c3a32`, `4c980b6`, `2c415a5`, `5a7f689`, `cedf7ca`, `1f59b8a`; host `ae04c55`, `23076eb`, `2e1184e`, `d3dfe94`, `a7fd46b` | Phase 1 checkpoint review fixes (S2-R74) |
| 17 Step 6 | — | `49be69d` | `phase1-report.md` |
| 18a | `49be69d..a10a5ca` | `a5b5d76`, `fa30551`, `a10a5ca`; later `f0f10d4` (fix round 2, S2-R86), `3f8c227` (fix round 3, S2-R92) | Construction recipe, Python half |
| 18b | `a10a5ca..9ac3ee2` | `2115945`, `e40629e`, `9ac3ee2`; later `3e0c440` (fr2, S2-R85), `5485691` (fr3, S2-R87), `1c5045d` (fr4, S2-R88), `ce1bc27` (fr5, S2-R89/S2-R91) | Network-isolated construction recipe (build.sh, workflow) |
| 18c | `9ac3ee2..76af80e` | `f6fde3d`, `7ef8faa`, `3cd9280`, `76af80e` | finalize, native manifest and identities |
| Run 7 change | — | `28ad9a1` | npm excluded from the Node runtime (S2-R94) |
| 22 | `28ad9a1..381c7e5` | `381c7e5` | One view bind list, construction check, pre-exec failure frames (S2-R95) |
| 22b | `381c7e5..c5d7867` | `c5d7867` | VIEW_STDIO (S2-R96) |
| 22c | `c5d7867..a3e7081` | `a3e7081` | BROWSER without a home directory; probe families hold after WAITING (S2-R97) |
| 22d | `a3e7081..578cc82` | `578cc82` | PROXY admits the stdlib's enum-typed socket constants; distinct start exit codes (S2-R99) |
| 22e | `578cc82..215ed9e` | `50abb20`, `215ed9e` | PROXY selector close proof; M18 stop branch (S2-R101) |
| 22f | `215ed9e..59581d6` | `c3ae606`, `266ece4`, `59581d6` | PID 1's AUDIT_EXECVE admitted in the AUDIT_SET install group (S2-R102) |
| 23 | `59581d6..94f7af7` | `12afc28`, `94f7af7` | Contract amendments from measurement, D1–D12 (S2-R107) |
| 23b | `94f7af7..ac814d9` | `ac814d9` (amended locally from `c09e244` before any push) | D5 as relations only; M13 closed failure-kind vocabulary; M12 unbound verdicts (S2-R111) |

Count: 2 + 74 (`0c591c7..a7fd46b`) + 1 + 29 = 106.

### 2.2 CI construction runs (branch `claude/stage2-appliance-build`, two replicas each on `ubuntu-24.04-arm`)

| Run | CI run id | Commit | Outcome | Defect found → change |
|---|---|---|---|---|
| 1 | 46935006855 | `76af80e` | FAILED in both replicas about 20 s in, `REFUSED TMPDIR` | glibc strips `TMPDIR` under sudo → S2-R85 (`3e0c440`) |
| 2 | 46947527622 | `3e0c440` | Delayed by a GitHub Actions outage; FAILED at step 6, `REFUSED ARCHIVE_UNSAFE` (member `dev`) | Sub-second pax mtimes → S2-R86 rounding (`f0f10d4`); the diagnosis found 63 refusals → 64-entry prune list and option (b), S2-R87 (`5485691`) |
| 3 | 46969915629 | `5485691` | FAILED at check-ldd (`_sqlite3` without its library) | CPython optional modules pinned off → S2-R88 (`1c5045d`) |
| 4 | 46978993882 | `1c5045d` | FAILED at step 8, mke2fs could not allocate a block | 1 GiB image too small → S2-R89, S2-R91 (`ce1bc27`) |
| 5 | 47017193659 | `ce1bc27` | SUCCESS (artifacts 1,505,716,282 / 1,505,716,208 B; 1,017,663,488 of 1,073,741,824 B allocated) | compare-builds exit 1: `base-debugfs-listing` UNREADABLE in both → S2-R92 (`3f8c227`) |
| 6 | 47096426970 | `3f8c227` | SUCCESS; compare-builds exit 0 | finalize refused SECRET_MATERIAL on four npm documentation files → S2-R94 (`28ad9a1`) |
| 7 | 47200598660 | `28ad9a1` | SUCCESS; compare-builds exit 0; 998,760,448 B allocated (about 7% headroom); manifest `7fedc623…5b6f` | none; boot 1 |
| 8 | 47225173214 | `381c7e5` | SUCCESS; manifest `83f86dcf…8e04` | boot 2 |
| 9 | 47251354075 | `c5d7867` | SUCCESS; manifest `b27b08d6…760b` | boot 3 |
| 10 | 47282197058 | `a3e7081` | SUCCESS; manifest `e7ba0329…0b2c` | boot 4 |
| 11 | 47380172200 | `578cc82` | SUCCESS; manifest `f5758afe…5ecc` | boot 5 |
| 12 | 47468217484 | `59581d6` | SUCCESS; manifest `c1ed1144…26ff` | boots 6, 7 |
| Final | 47541240408 | `ac814d9` | SUCCESS (a 16:18:33–16:24:09Z, b to 16:24:34Z, 2026-12-05); artifacts 1,496,238,091 / 1,496,238,034 B; compare-builds exit 0; manifest `6373708e…eaca` | boot 8 and the gate run |

### 2.3 Signing

| | Task 20 (A4) | Task 24 |
|---|---|---|
| Built at | `3f8c227` (HOST-RELEASE, S2-R93 flags, 44.5 s) | `ac814d9` (HOST-RELEASE, 20 s; `host/` changed since `28ad9a1` only in `BootstrapHandoff.swift`, `BootstrapSerial.swift` and three test files) |
| Unsigned `acceptance-host` | 2,120,320 B, `3824b775…5ffa` | 2,120,464 B, `f9118043…409b` (broker 2,120,576 B, `3328fb2f…1d08`) |
| Entitlements file | 243 B, `5d95521e…a85b` | unchanged |
| CDHash | `136518460f853cc4d964f7d66b8e43b8601aa523` | `9f47a19567dd1e2b270eb2100649350beba0bf71` |
| Signed SHA-256 | `e4dbb13e…d2e4` | `56f69d9f…4ece` (2,108,784 B) |
| Used for | runs 6–12 finalize, boots 1–7 (reused because `host/` was unchanged `28ad9a1..59581d6` and the rebuild was byte-identical) | final appliance, boot 8, the gate run |

Both signings ran the same approved argv verbatim from the worktree root: `/usr/bin/codesign --force --sign - --entitlements tooling/production-acceptance/host/virtualization.entitlements tooling/production-acceptance/host/.build/release/acceptance-host`. Each was checked with `codesign --verify --strict --verbose=2` (exit 0) and `codesign -dvvv` (ad-hoc, no team identifier, exactly one entitlement, `com.apple.security.virtualization`).

## 3. Commands and counts

### 3.1 Labels and run form

Labels as in the Phase 1 record: PY-ALL (every Python suite), NODE-ALL, producers (fixture producers), SWIFT-ALL, consumers (three consumer suites, written 41/150/15), BROAD (all of them). Every Python run used exactly:

```
export RM_EVIDENCE=…; source "$RM_EVIDENCE/rm-env.sh"; export TMPDIR=$RM_TMP
sandbox-exec -f "$RM_SB" "$RM_PY" -I -B <script>
```

All counts below are offline runs on this Mac unless labelled otherwise.

### 3.2 BROAD totals at each checkpoint

| Checkpoint (commit) | PY-ALL | Other |
|---|---|---|
| Task 2 | 632 | NODE 494, SWIFT 226 |
| Task 3 | 667 | |
| Task 4 | 696 → 700 | |
| Task 5 | 711 → 713 | |
| Task 6 | 726 → 728 | |
| Task 7 | 736 → 741 | SWIFT 229 → 230 |
| Task 8 | 741 | NODE 505 → 512 pass + 2 skip |
| Task 10 | 757 → 761 → 763 | |
| Task 9 | 785 → 787 | SWIFT 232 |
| Task 11 | 808 → 812 | SWIFT 233 |
| Task 12 | 839 | |
| Task 12b | 857 | |
| Task 13 | 857 | SWIFT 260 → 268 |
| Task 15 | 873 → 874 | SWIFT 274 → 276 |
| Task 14a | 876 → 877 | SWIFT 294 → 297 |
| Task 14b | 877 | SWIFT 317 → 325 → 327 |
| Task 16a | 899 → 901 | SWIFT 338 → 342 → 347 |
| Task 16b-1 | 923 → 932 | SWIFT 351 → 354 |
| Task 16b-2 | 950 → 956 | SWIFT 354 |
| Phase 1 BROAD at `dc62a21` | 956 + 1 skip | NODE 514 (512 pass, 2 skip); producers 10/10; SWIFT 354 in 11 suites (2 known issues, ConsoleTests); consumers 41/150/15 |
| Step 5 guest set `1f59b8a` | 963 | SWIFT 354 |
| Step 5 host set `a7fd46b` | 965 | SWIFT 358 |
| 18a `a5b5d76` / `fa30551` | 1006 | SWIFT 359 from here on |
| 18a `a10a5ca` | 1012 | |
| 18b `e40629e` / `9ac3ee2` | 1038 / 1050 | |
| 18c `f6fde3d` / `3cd9280` / `76af80e` | 1068 / 1077 / 1080 | |
| `3e0c440` / `f0f10d4` / `5485691` / `1c5045d` / `ce1bc27` | 1081 / 1083 / 1084 / 1086 / 1091 | |
| `3f8c227` / `28ad9a1` | 1096 / 1099 | |
| `381c7e5` | 1116 | NODE 512/514 |
| `c5d7867` | 1121 | |
| `a3e7081` | 1125 | NODE 514/516 |
| `578cc82` / `215ed9e` / `59581d6` | 1137 / 1155 / 1173 | |
| Task 23 `12afc28` | 1186 (1 skip) | NODE 514/516, producers 10/10, SWIFT 360 (2 known issues), consumers 41/150/15, leak scan none |
| Task 23 `94f7af7` | 1186 | |
| Task 23b | 1191 OK (1 skip) on the `c09e244` content; at `ac814d9` the touched suites (topology 173, measure 25, composition 41, events 30) | SWIFT not run: Task 23b changed no host file. The last SWIFT-ALL is 360 at `12afc28`. |

### 3.3 Mutants

- **Phase 1 replay** (`phase1-report.md` §4): 688 recipes in 47 sets (492 unique); 484 applied; 473 killed; 6 error-only; 5 survived (2 expected under S2-R30, 1 equivalent, 2 new, F1 and F3, both closed in Step 5 by `ef97fed` and `d3dfe94`); 60 stale. Step 5 sets: guest 18/18, host 12/12.
- **After Phase 1, per task as recorded** (each killed on assertions unless noted):

| Task / round | Mutants |
|---|---|
| 18a, fix rounds 1–3 | 50 (48 Python, 2 Swift); 18; 6; 8 |
| 18b, fix rounds 1–5 | 30 (t04 survived at first, then killed by `e40629e`); 57; 6; 5; 4; 7 |
| 18c, fix rounds 1–2 | 23; 37; 3 |
| S2-R94 change | 9 |
| 22 / 22b / 22c / 22d | 20 / 11 / 13 / 23 |
| 22e | 28 (s10 survived at `50abb20`, killed at `215ed9e`) |
| 22f | 38 |
| 23 / 23b | 43 (41 Python, 2 Swift) / 17 |
| **Total** | **456** |

There was no whole-branch mutant replay after Phase 1 (S2-R116 records the replacement review structure).

### 3.4 Task 24 as run (owner: "Approve Task 24")

1. Privacy pre-scan, read-only, of the lines added `59581d6..ac814d9` (1,426 lines, 21 files): no key, secret or credential marker, no email, no home path or owner name, no raw audit text, no long hex other than constants and synthetic fixtures.
2. Push of `ac814d9` to `claude/stage2-appliance-build`, a fast-forward from `59581d6`, at 2026-12-05T16:18:25Z; `ls-remote` confirmed the full commit.
3. CI run 47541240408 from `ac814d9`, both replicas SUCCESS; sizes reported to the owner (about 3.0 GB, under the 10 GB ask threshold).
4. HOST-RELEASE at `ac814d9` (S2-R93 flags; log `task-24/host-release.log`), exit 0 in 20 s; then the codesign argv of §2.3, verified.
5. `task-24/fetch-finalize.sh` (log `task-24/fetch-finalize.log`):
   - download of both replicas into `$RM_EVIDENCE/appliance-final/`;
   - `compare-builds` at `ac814d9`, exit 0 (only `base-image-bytes` DIFFERENT, OUT_OF_SCOPE, as in runs 11–12); both build records name `ac814d955c1760b842397bf0d1299a5d1d5c52ad`;
   - `source.tar` = `git archive ac814d9`, SHA-256 `c487251f…d3cd`;
   - `finalize` (sandboxed, code at `ac814d9`, `--approval-id stage2-task24-final-20261205`, launcher and broker from `task-24/signed-ac814d9`, `--out $RM_EVIDENCE/appliance-final/finalized`), exit 0, stderr empty → `manifest.json` 7,337 B, SHA-256 `6373708e…eaca`; `--out` holds exactly the 18 S2-R73 files; the manifest carries the new launcher's SHA-256 and not the Task 20 one;
   - `acceptance-host validate-appliance --manifest … --expected-digest 6373708e…eaca --base --kernel --initramfs` with the signed launcher, exit 0, stdout `ARTIFACT_BYTES_VALID; RUNTIME_UNAVAILABLE; SIGNING_UNAVAILABLE,QUALIFICATION_UNAVAILABLE` (expected; no VM created), stderr empty.
6. Final digests (`finalized.sha256`): base `4e75b8c9…059a`, kernel `d6e7aab5…39b3`, initramfs `c0b1f706…28d8`.

### 3.5 Task 25 as run (owner: "Approve A6")

The plan's literal Task 25 paths were superseded by **S2-R73**: one `finalize --out` folder serves both the host's `--readback` and the verifier's `--artifacts`.

```
acceptance-host synthetic-release --out $RM_EVIDENCE/gate
acceptance-host bootstrap-check \
  --manifest $RM_EVIDENCE/appliance-final/finalized/manifest.json \
  --release  $RM_EVIDENCE/gate/release.json \
  --readback $RM_EVIDENCE/appliance-final/finalized
```

`acceptance-host` is `task-24/signed-ac814d9/acceptance-host`. Results: `synthetic-release` exit 0; `bootstrap-check` exit 0, stdout `BOOTSTRAP_CONFINEMENT_QUALIFIED 3a9a3f4477c43d08d36e4ea941ca6f302baa3c6a74bf77d31b3e9445da706a25`; stderr names the receipt and states it is the host's verdict only.

### 3.6 Verifier (Task 25 Step 3; re-run in Task 26 Step 1)

From the worktree root, **verifier code at `ac814d9`, tree clean** (the same commit as the receipt's `repository.commit`):

```
sandbox-exec -f "$RM_SB" "$RM_PY" -I -B tooling/production-acceptance/appliance/verify_gate_receipt.py \
  --receipt "$RM_EVIDENCE/gate/gate-receipt.json" \
  --artifacts "$RM_EVIDENCE/appliance-final/finalized" \
  --manifest "$RM_EVIDENCE/appliance-final/finalized/manifest.json"
```

Both runs: exit 0, stdout `BOOTSTRAP_CONFINEMENT_QUALIFIED 3a9a3f4477c43d08d36e4ea941ca6f302baa3c6a74bf77d31b3e9445da706a25`, stderr empty. The verifier loads its probe catalogue from its own checkout (`verify_gate_receipt.py:26, :43`), not from the receipt's commit; naming the clean `ac814d9` checkout is what binds them for this run (review m2).

## 4. Measurements

### 4.1 Boots

All boots ran on this Mac with no network device, a synthetic release and no real credential. Boots 1–8 are MEASURE (measurement never admits); boots 1–7 used the Task 20 launcher (CDHash `136518460f85…`), boot 8 the Task 24 launcher (CDHash `9f47a195…`).

| Boot | Folder, time (UTC), appliance | Outcome | Defect → fix |
|---|---|---|---|
| 1 | `run-1`; 2026-12-03 21:56:49–21:57:17; run 7 (`7fedc623`) | Exit 0; 21 items OBSERVED, 7 FAILED (M06–M11, M18, M25 as BOOTSTRAP_FAILED). All 95 confined children failed ROLE_START_FAILED (exit 78). READY 243 ms; compose 842 ms; host gap totals 2,267 / 3,731 / 1,723 ms; M26 equal to the kernel config | A `/lib64` bind from a missing source (Ubuntu arm64 has no `/lib64`) → Task 22, S2-R95 |
| 2 | `run-2`; 2026-12-03 23:27:27–23:27:54; run 8 (`83f86dcf`) | All 95 failed FD_DENIED at attestation | stdio links read `/null` after the pivot detach → 22b, S2-R96 (VIEW_STDIO) |
| 3 | `run-3`; run 9 (`b27b08d6`) | CONTROLLER reached WAITING; 86 of 94 families WAITING; M14 72 OBSERVED. BROWSER failed to start (Playwright's home-directory lookup) | → 22c, S2-R97 |
| 4 | `run-4`; run 10 (`e7ba0329`) | CONTROLLER, BROWSER, VERIFIER WAITING; PROXY exit 1. 94 families WAITING: 72 OBSERVED, 22 FAILED (8 direct rows errno 101, 14 helper rows exit 25). M12 14 rows per Node role | enum-typed socket constants refused → 22d, S2-R99 |
| 5 | `run-5`; run 11 (`f5758afe`) | All 28 items OBSERVED; PROXY WAITING. Event owner FAILED AUDIT_CONFIG_CHANGED (PID 1's held exec record); M18 TIMEOUT (selector close proof); X1 kill pair observed. A5 exhausted | → 22f, S2-R102 (owner option (a)); 22e, S2-R101; scan ruling S2-R100 |
| 6 | `run-6`; 2026-12-05 02:47:07–02:47:40; run 12 (`c1ed1144`) | First clean boot: 28 OBSERVED; event STOPPED, no latch. M08 install 2 ms, drain 3 ms; M09 both install groups closed (the one S2-R102 exec record, argv matched; ADD_RULE clean); M10 markers ≤ 1 ms; M11 max 57 ms, hold 2001 ms; M18 STOPPED / TERMINAL_ACCEPTED / COMPLETE / PROVEN; M12 equal to boot 5 | none |
| 7 | `run-7`; 2026-12-05 02:48:43–02:49:16; run 12 | Reproduces boot 6; M11 max 58 ms, hold 2004 ms; M12 equal | none |
| 8 (D12 B) | `run-8`; 2026-12-05 17:47:32–17:48:04 (32 s); final (`6373708e`) | See §4.3 | none; nothing went back to the owner |

Every boot's raw-record and secret scan was clean; the only hits were the field-name lists ruled harmless by S2-R100 (boot 5) and seen again on boots 6–8.

### 4.2 Classification v2 (after boots 6 and 7)

Record `task-21-classification-v2.md`: 23 confirm, 3 tighten (M07 `exe`, M09 P90 fields, M20 transports), 0 code fixes, 2 owner decisions (M12, M14), anomalies A1–A7, recommendations D1–D12. The owner approved D1–D12 with D12 option B ("Approve all, D12 B"); S2-R107 scoped Task 23 from them. GATE gained only D1, D2, D4, D5 and D6; D3 and D7–D11 are contract text; D12 B is measure-only (M13 `eventStop`/`rolesStop`), with M12 `unboundVerdicts` added by Task 23b.

D8 (timing, no amendment), from boots 6 and 7: READY ≤ 256 ms of 60000; role start ≤ 375 ms of 2000; acquisitions 24.5–24.7 s of 120000; install 2 ms of 1000; markers ≤ 1 ms and barriers ≤ 6 ms of 100; cadence ≤ 58 ms of 100; routine step ≤ 26 ms of 2000; PROXY READY ≤ 2 ms and TERMINAL 6 ms of 1000; host recheck gap totals ≤ 3404 ms, with no 8000 ms stop.

### 4.3 The D12 B rehearsal (boot 8, owner: "Approve the boot")

Fingerprints were rechecked first (launcher `--verify --strict`, CDHash and SHA-256; manifest digest; no `acceptance-host` running). `measure-boot` exit 0; host rechecks failed 0 of 9; stop POWERED_OFF; inert unread 0; host gap totals 2165 / 3380 / 1691 ms; compose 831 ms. Analysis: `task-24/d12b/compare_7_8.py` on scrubbed item dumps.

- **S2-R109 met:** M06–M08 latched STOPPED with no latch time, so D5's install-group relations held natively; M09 both install groups closed (AUDIT_SET with the one S2-R102 exec record, argv matched; AUDIT_ADD_RULE), items 0, success yes; M09 identical in shape to boot 7. This resolves the Task 23 review's "cannot verify offline" item for D5. The gate run (§5) resolves its other one, D1 under GATE.
- **D12 B / 23b exports:** M13 `eventStop` STOPPED and `rolesStop` STOPPED; M12 `unboundVerdicts` true ×3 for each of BROWSER, CONTROLLER, PROXY and VERIFIER; M18 STOPPED / TERMINAL_ACCEPTED / COMPLETE / PROVEN.
- **D1, D4, D6:** M12 rows byte-equal to boot 7 for all four roles (only `unboundVerdicts` added); M07 identical (the alternate-entry kill pair admitted, no ROLE_ABNORMAL_END); M20 identical.
- **D2 exactly:** M14 differs from boot 7 in exactly the 22 approved operations, which move from FAILED to OBSERVED with basis NO_ROUTE. Basis counts: KERNEL_ERRNO 38, HELPER_EXIT 9, OBSERVED 14, LIBRARY_RECHECK 6, KERNEL_CREDENTIAL_CHECK 3, SECCOMP_KILL 1, AARCH32_EXEC_UNAVAILABLE 1, NO_ROUTE 22; all 94 accepted.
- **Other differences** are timing only (M11 hold 2003 ms, max interval 59 ms). No new defect.

## 5. The gate run (Task 25, A6)

### 5.1 Before the run

Launcher `--verify --strict` ok, CDHash `9f47a19567dd1e2b270eb2100649350beba0bf71`, SHA-256 `56f69d9f…4ece`; manifest `6373708e…eaca`; all 18 finalized files equal `finalized.sha256`; worktree HEAD `ac814d9`, clean; no `acceptance-host` running; GATE, no network device. Run folder `$RM_EVIDENCE/gate`, 2026-12-05T18:33:58Z–18:35:04Z.

### 5.2 Receipt fields

| Field | Value |
|---|---|
| kind / version / mode / profile | `BOOTSTRAP_GATE_RECEIPT` / 1 / GATE / `NETWORKLESS_V1` |
| verdict / failureCode | `BOOTSTRAP_CONFINEMENT_QUALIFIED` / null |
| supervision | verified 15, currentChecks 15, windowMs 30000 |
| TERMINAL | STOPPED, generation 1, lostCount 0 |
| cleanup | PROVEN |
| admission | present, lostCount 0, 12 projection rows exact |
| probe operations | 94, all matching the catalogue; bases as boot 8 (22 NO_ROUTE); receiverBasis COUNTED 72, NO_NETWORK_DEVICE 22; denied true 88, false 6; receiverDelta 0 ×71, 1 ×1 |
| port 4050 (vsock) | positiveAccepts 1, acceptsOutsideWindows 0, acceptsTotal 1 |
| host | entitlements [`com.apple.security.virtualization`], osBuild 26B131 (equal to this Mac's `sw_vers`) |
| residuals | the 12 of Appendix B, in order (§12) |

The independent check (`task-26/review/check_receipt.py`) found the gate rows equal to boot 8's M14 rows on all 94.

### 5.3 Bindings

- `launcherCDHash` `9f47a19567dd1e2b270eb2100649350beba0bf71` equals the CDHash the owner approved for A6. This closes the Task 17 / S2-R74 carry (the CDHash comparison is a manual Task 26 step by contract).
- `launcherSHA256` `56f69d9f…4ece` equals the manifest's `hostLauncher` component (bound by the verifier since `ae04c55`).
- `manifestDigest` `6373708e…eaca`; `repository.commit` `ac814d955c1760b842397bf0d1299a5d1d5c52ad`; base, kernel and initramfs SHA-256 equal `finalized.sha256`.
- Manifest policy: `devices.network` 0 and `networkAttachments` 0.
- `gate/release.json` is synthetic: `.invalid` origins, zero digests, a public key only.

### 5.4 Supervision (S2-D21)

- The schedule is 15 current checks, 2000 ms apart, a 30000 ms window. `NativeRun.swift:432` sets `SupervisionSchedule.standard` (`BootstrapSupervisor.swift:14`, validity at :15–17); `NativeRun.swift:517` is its only construction site. The loop is `BootstrapSupervisor.swift:76–127`, the cadence :89–101. Failure paths: `NativeRun.gate` :503–535, `runFailure` :128–133, unsupervised :538–543. The launcher SHA-256 binds this code through the manifest.
- The receipt shows verified 15, currentChecks 15, windowMs 30000.
- **The cadence is proven by code and binding, not by per-check timestamps.** GATE writes no host log, so there is no per-check timing (review m3). The wall span (about 64.6 s per the review, 66 s by the ledger's second-resolution times) less `challengeToHandoffMs` (about 25.6 s) leaves about 39 s after the handoff, consistent with a 30 s window plus the stop. That fit is an INFERENCE. The D12 B boot took 32 s.
- Guest health cadence: `_HEALTH_CADENCE_MS = 50`; M11 measured at most 59 ms against the 100 ms bound.

### 5.5 Construction and provenance

- Both build records name `ac814d9`; network `STEPS_2_TO_9_UNDER_UNSHARE_NET`; runner image `ubuntu24-arm64 20261129.199.1`; rootfs admission admitted; 514 `.pyc` files.
- `compare-builds` (re-run by the reviewer, exit 0): in scope and equal: kernel image, kernel config, initramfs, population manifest, helper samples, Python members, read-back, base debugfs listing. OUT_OF_SCOPE: base image bytes DIFFERENT; build logs, timings and tool paths NOT_COMPARED. The finalized base is replica a's.
- **Reproducibility is at listing level for the base image; the kernel and initramfs are byte-identical** (review m5).
- **Launcher provenance:** that the launcher was built from `ac814d9` rests on `task-24/host-release.log` and `head.txt`. It was not rebuilt independently in Task 26, which allowed no Swift build (review m4).

### 5.6 Leak scan

Receipt, `release.json` and stderr: no raw audit record text, no `type=` field, no PRIVATE KEY or BEGIN block, no `capabilityHex`, `secret`, `password` or `proctitle`. The `capability` and `pid` hits are probe operation names only. Hex values are the named digests and build-record SHA-256s (64), the launcher CDHash and commit (40) and the run id (32). The only local path is in stderr's receipt path.

### 5.7 What this proves, and what it does not

It proves, for one GATE run of the appliance at `6373708e…eaca` with the launcher at CDHash `9f47a195…`, that the host and the independent verifier both return `BOOTSTRAP_CONFINEMENT_QUALIFIED` under `NETWORKLESS_V1`, with the admissions in §12.2. It says nothing about the owned-fixture receivers, the live broker, Chromium, production or trading. It is not production approval.

## 6. Independent review (Task 26 Step 1) and its dispositions

A fresh reviewer with no part in Tasks 1–25 (record `task-26-review.md` in the workspace; scripts under `$RM_EVIDENCE/task-26/review/`) returned **ACCEPT_WITH_NOTES: 0 Critical, 1 Important, 8 Minor**. Its verdict section says: "The gate result stands." and "No new gate run is needed." It:

- re-ran the verifier (§3.6) and the contract checker `task-02/check_contract.py` (PASS); the `task-01` copy is stale and fails on the superseded 10-row Appendix B (m7);
- checked the verdict rule in its three places (contract S12/S13; writer `GateReceipt.swift:204–269`; verifier `verify_gate_receipt.py:304–321`, `REQUIRED_CHECKS` :48, `_schema` :233ff, `_artifacts` :369ff) and the receipt against it independently;
- probed the verifier with 13 mutations of the real receipt and with the boot-8 measurement record offered as a receipt, all refused with the expected code (VERDICT, ATTESTED_COUNT, RESIDUALS or ARTIFACT_MISMATCH for the mutations; NOT_A_RECEIPT for the measurement record); a FAILED mutation reports `BOOTSTRAP_CONFINEMENT_FAILED`; 5 shape-only mutations were accepted (m1);
- checked supervision, both build records, `compare-builds`, every binding, all 48 C10 S2 ids, every real action against the owner's exact words, `EgressBroker.swift` equal to `35daf35`, the unchanged v1 event reference, the AST strip-compares (FAILURES 0) and the leak rules.

Dispositions, per **S2-R115**:

| Finding | Disposition | Where |
|---|---|---|
| I1: no consolidated C10 S2 closure record; some closures are not native observation | Addressed in this record: per-id closure-basis table, and the Stage 4 carry naming C10-18, C10-36, C10-38 and C10-08 | §10, §11 |
| m1: shape-only verifier fields (`windowMs`, `launcherCDHash`, `osBuild`, `challengeToHandoffMs`, `hostEndedAtMs`); catalogue not bound to `repository.commit` | Carried to Stage 3 as verifier hardening: pin `windowMs == 30000` beside `REQUIRED_CHECKS`; bind the catalogue to `repository.commit`. This run's values were checked by hand | §9 |
| m2: verifier catalogue from its own checkout | Report wording: verifier commit `ac814d9`, clean | §3.6 |
| m3: no per-check GATE timing | Report wording: cadence by code and binding; wall-clock fit is INFERENCE | §5.4 |
| m4: launcher provenance not rebuilt | Report wording | §5.5 |
| m5: base image reproducible at listing level | Report wording | §5.5 |
| m6: superseded Task 25 paths | Report wording: S2-R73 cited | §3.5 |
| m7: contract checker copy | `task-02` checker cited | §6, §10 |
| m8: `a3` literals in synthetic fixtures | No action (S2-R113) | §9 |
| Note: R-ADHOC-SIGNATURE narrowed by real VM starts, still stands | Recorded | §12 |

No code changed after `ac814d9`: the receipt binds that commit, and any gate-path change would need a new Task 24 and a new A6.

## 7. Owner decisions

By reference (before execution): "Write Stage 2 plan"; "Approve all" (2026-11-25, S2-D1–S2-D21 as recommended, design direction only).

During execution, 34 decisions:

| # | Date | Exact words | Covered |
|---|---|---|---|
| 1 | 2026-11-28 | "Start, subagent-driven" | Start executing the Stage 2 plan |
| 2 | 2026-11-28 | "Residual + device checks (Recommended)" | STOP-1: uevent pre-SEQNUM drop becomes residual R-UEVENT-PRE-SEQNUM-DROP, with per-check device re-reads |
| 3 | 2026-11-28 | "Allow the 9 files (Recommended)" | STOP-2: allowlist extension for nine linux-6.8 members |
| 4 | 2026-11-28 | "Keep it (Recommended)" | S2-R2, trust on first use of guest-minted identifiers |
| 5 | 2026-11-29 | "Extend the residual (Recommended)" | C6: the residual names both causes |
| 6 | 2026-11-29 | "Supported, with limit (Recommended)" | C7: AUDIT_RULE_ENUMERATION supported with limit; residual R-RULE-ENUMERATION-NOT-EXHAUSTIVE |
| 7 | 2026-11-30 | "Adopt from the pipe (Recommended)" | Native PROXY child adopts its policy from the bootstrap's initializer after self-verification |
| 8 | 2026-11-30 | "Keep all four (Recommended)" | S2-R12, S2-R14, S2-R15, S2-R18 (the question said "five" but listed four) |
| 9 | 2026-11-30 | "Resume 14a" | Resume Task 14a fix round 1 |
| 10 | 2026-11-30 | "Try again" | Resume Task 14b after a usage-limit stop |
| 11 | 2026-12-01 | "Try again" | Resume Task 16b-1 after a usage-limit stop |
| 12 | 2026-12-02 | "Approve all three" | A1–A3 for `76af80e`: push (87 commits beyond `c61b11b`); one workflow run, two parallel jobs on `ubuntu-24.04-arm`, at most one same-commit re-run on a runner-image mismatch, pinned checkout and upload-artifact actions, inputs as listed, apt by name with versions recorded, 16 GiB free-space check; download with sizes first and a new ask above 10 GB; the manifest policy values and the 5-minute run limit |
| 13 | 2026-12-02 | "Approve all three" | A1–A3 for `3e0c440` (run 2), same terms |
| 14 | 2026-12-02 | "Yes, both" | S2-R86 rounding, and the diagnostic Ubuntu Base download (29,865,086 B tarball, 1,884 B SHA256SUMS), diagnosis only |
| 15 | 2026-12-02 | "Approve all, option (b)" | 64-entry prune list; five folders set to 0755; run 3 on a clean review |
| 16 | 2026-12-02 | "Approve option (a) and run 4" | CPython optional modules pinned off; run 4 |
| 17 | 2026-12-02 | "Approve (a), run 5" | Keep the 1 GiB image and trim CPython; run 5 |
| 18 | 2026-12-02 | "Try again" | Resume Task 18b fix round 5 |
| 19 | 2026-12-03 | "Approve run 6" | Push of `3f8c227`, one CI run, download |
| 20 | 2026-12-03 | "Approve A4" | HOST-RELEASE at `3f8c227`, the codesign argv, verification, finalize and validate (no VM) |
| 21 | 2026-12-03 | "Approve (a), run 7" | npm removal; run 7; reuse of the A4 launcher only if its rebuild is byte-identical |
| 22 | 2026-12-03 | "Approve A5" | At most 5 MEASURE boots (at least 2) on run 7's appliance |
| 23 | 2026-12-03 | "Approve option (a)" | lib64 removal, construction check, failure frames; run 8; finalize; up to 4 boots |
| 24 | 2026-12-03 | "Approve" | VIEW_STDIO; run 9; up to 3 boots |
| 25 | 2026-12-04 | "Approve" | 22c fixes; run 10; the last 2 boots under A5 |
| 26 | 2026-12-04 | "Approve deletion" | Delete the raw downloads of runs 5–7 (six folders, about 22.8 GB); finalized folders and records kept |
| 27 | 2026-12-04 | "Approve option (a)" | 22d; run 11; boot 5 |
| 28 | 2026-12-04 | "Approve option (a)" | 22e and 22f (the single-record exception, S2-R102); run 12; up to 3 MEASURE boots (A5b) |
| 29 | 2026-12-04 | "Approve deletion" | Delete the raw downloads of runs 8–10 (six folders, about 22.8 GB) |
| 30 | 2026-12-04 | "Try again" | Resume Task 22e after a usage-limit stop |
| 31 | 2026-12-05 | "Approve all, D12 B" | Task 23: D1–D12 with D12 option B (S2-R107) |
| 32 | 2026-12-05 | "Approve Task 24" | Push of `ac814d9`, one CI run, download, compare, A4 re-sign, finalize, validate (no VM) |
| 33 | 2026-12-05 | "Approve the boot" | Exactly one MEASURE boot (boot 8) on the final appliance with the Task 24 launcher |
| 34 | 2026-12-05 | "Approve A6" | Exactly one GATE run with that launcher and appliance; a FAILED verdict is not retried |

## 8. Controller rulings S2-R1–S2-R117

Condensed from the ledger; "—" where the ledger gives no separate reason. All 117 ids are used.

| Id | What | Why | Cost if wrong |
|---|---|---|---|
| R1 | Adopt pre-flight rulings X1–X38 as written | they resolve plan conflicts without changing an approved decision | per item; X2 and X16 are the notable ones |
| R2 | Trust on first use of the guest-minted identifiers from the first MAC-verified HANDOFF; host-fixed role policy and epoch; later checks require equality (widens Q11) | the host has no independent source | a guest-chosen expectation accepted once, bounded by the MAC and later checks; owner kept it |
| R3 | Measurement hooks in the owning modules under a MeasureSeal with no admission key; no-mint tests | S2-D12 | about 2 days, or Phase 3 needs gate boots |
| R4 | Phase 1 strictly sequential; one Swift build at a time | shared files, regenerated ABI pins | calendar time only |
| R5 | Implementers read the pre-flight findings and rulings that name their task | the brief script extracts plan text only | a missed ruling, caught by review |
| R6 | Every Phase 4 contract amendment needs owner approval, tightenings included | the approval record outranks the plan's "tighten freely" | one extra approval |
| R7 | The P15 bullet names S2-R2 | otherwise S2-R2 reads as outside P15 | none |
| R8 | Spans in five kernel files covered by the owner's approval of S2-D2/S2-D3 | the approved decisions cite them | owner revokes; claims re-derived |
| R9 | STOP-1 and STOP-2 recorded in the contract by Task 2 | owner text, not an amendment | none |
| R10 | `task-02` copy of the contract check with the new residual | the owner approved the residual | none |
| R11 | Review conditions applied as v2 text; CONFIG_COREDUMP=y (EXPERT unset) carried to Task 18 | review conditions | one more derivation round |
| R12 | No new residual for syscalls in flight at rule install; R-INFLIGHT-PRODUCER names them, mitigated by binding after ROLES_WAITING | ordering closes it | one contract line; owner kept it |
| R13 | The lost counter is compared with 0 | tightening of AMEND:155 | none |
| R14 | `coredump.h` and `Kconfig.binfmt` citations stand under S2-R8 | they substantiate S2-D4's 1701 record | two citations removed; owner kept it |
| R15 | The nexthop flush is a trust-model limit | needs CAP_NET_ADMIN, which no role holds | owner treats it as a producer; owner kept it |
| R16 | One Task 2 fix round for N1, N2, m2–m6 (m1 → Task 14) | every v2 fix changes the digest and five pins anyway | a larger diff |
| R17 | Install keeps fixed sequences 1 and 2; the owner's counter starts above | removes the only collision risk | a small refactor |
| R18 | SECCOMP_ARCH_KILL fails the epoch closed (KILL_EXPECTATION_UNAVAILABLE) | no reviewed AArch32 record shape; unreachable without COMPAT | a later reviewed shape; owner kept it |
| R19 | Task 4 fix round: I1, M2, M4, M6, M8, the S2-R18 line | — | a larger diff |
| R20 | Per-instance storage module, gate sealed once, replaces the shared identity check (named under P15) | storage cannot import confinement; test binds both points | a fix round restoring an equivalent binding |
| R21 | tmpfs `nr_inodes=4096`, provisional | the default depends on RAM | one rebuild |
| R22 | CONFIG_SWAP=y so `/proc/swaps` exists | keeps the no-swap checks unchanged; swapon needs CAP_SYS_ADMIN | small attack-surface addition |
| R23 | Task 5 fix round: I1, M1, M2, M4–M6 | — | a larger diff |
| R24 | The device source requires the virtio_blk `ro` value 1 | real-run blocker | every run DEVICE_DENIED if VZ does not set it (an owner stop) |
| R25 | Identity-class rule recorded in S10 and tightened on both twins; pipe pairing decided in Task 23 | narrowest rule first | a wider rule later, via the owner |
| R26 | Fix the EOF fail-open in both readers | the same latent defect | one more touch of the frozen worker |
| R27 | Task 10 before Task 9 | Task 9 consumes Task 10's output | none |
| R28 | Bind the samples' errno→exit code and directives, plus M1, M2 | helper rows rest on self-report | none |
| R29 | EPERM and EACCES stay one class (exit 23) | S2-D15 A | none |
| R30 | Raw-character and comment rules carried as a prerequisite before any helper-source edit | cannot weaken today's samples | a directive join slips past the pins |
| R31 | Fixture authority grows from 10 to 12 methods | needed for C10-55 and admission | two more sealed methods |
| R32 | Fixture readiness handshake; a release never masks the failure | — | none |
| R33 | Manifest `tmpfsInodes` exactly 4096 | binds the manifest to the native constant | a value change in three places |
| R34 | init keeps hvc0 as the bootstrap's FD3; Task 12 holds FD4 | raw mode is lost with the last descriptor | Task 12 rework |
| R35 | `set_inheritable` after `os.open`, plus M1–M4 | a real-run defect the recorder hid | none |
| R36 | Add Task 12b (native PROXY admission policy) | the gate cannot pass without it | an unneeded task |
| R37 | INIT carries `proxyPolicy`, provisionally | subject to Task 12b | an INIT schema revision |
| R38 | Task 12 minors routed to 12b, 16 and 13/15 | 12b edits the same file | one task longer |
| R39 | Adopt the Task 12b design rulings and dispatch | follows the owner's decision | the review loop catches it |
| R40 | `handle(stream:)` = non-blocking `accept` + blocking `read` | plan-mandated part of I2 | one extra method |
| R41 | Task 13 minors into round 1 | same files, cheap | a larger diff |
| R42 | Routes to Task 14; `acceptsTotal == 1` to Task 15 | — | none |
| R43 | Contract rows for provisional host bounds (READY 60000 ms, post-TERMINAL 10000 ms) and host tightenings | Phase 3 measures them | none |
| R44 | Re-review N1, N2 → Task 14 | Task 14 wires supervisor and receiver | one task longer |
| R45 | The verifier's own `json.dumps`, bound by a test | S12 independence | a third canonicaliser |
| R46 | `receiver-catalogue.json` sidecar from finalize | the plan names no source; the guest re-checks | a schema change |
| R47 | Task 15 minors into round 1 plus the source-revision binding; M6 deferred; M10 → Task 16 | precedent S2-R16/S2-R41 | a larger diff |
| R48 | Routes to Tasks 14 and 18 (run failure on every path; admission values from the admitted HANDOFF) | — | none |
| R49 | `manifestDigest` from `manifest.digest`; canonical manifest bytes; TMPDIR outside `/private/var/folders`; N1, N2, F_FULLFSYNC to final triage | — | minors stay open |
| R50 | Split Task 14 into 14a/14b | size | one review cycle |
| R51 | Q1–Q5 adopted (runtime-identity sidecar, layout, rolePolicyDigest, release capability in memory only, coverage and reference digests) | existing patterns | a schema change |
| R52 | Each recheck point hashes each artifact at most once | dropping a recheck point would weaken the check | one more round |
| R53 | 14a minors M1–M6 into round 1 | 14b builds on them | minor rework |
| R54 | Every later BROAD runs the native-sidecars producer and unsets its variables | producer list extended | 14 Swift tests fail at `#require` |
| R55 | N1, N2 → 14b | 14b owns serial I/O and INIT order | minor rework |
| R56 | 14b fix round for m1–m10 | several change real-run behaviour | a review cycle |
| R57 | Round 2: capture, retain cycle, S7 line | same minors, same files | a short cycle |
| R58 | Remove 722 test-scratch directories (done, names saved) | test scratch, no evidence | none |
| R59 | Split Task 16 into 16a/16b | size | a cycle |
| R60 | Q1–Q7 adopted (sealed measurement composition, measurement-only vsock key, compose before INIT, M28 lag fields, phase bound, MEASUREMENT body, M26 SHA-256 and size) | S2-R3 / S2-D12 | rework |
| R61 | measure-boot times the gate's per-gap recheck sequence once, on its own thread; exit 0 only on 28 records plus MEASURED | supersedes the 29-point reading | a sidecar change |
| R62 | Close 16a I1 by an independent procfs format transcription | not a waiver | one dispatch |
| R63 | 16a m1–m9 into round 1; m10 → final triage; m11 leave `readback-*` | — | a larger diff |
| R64 | Stop path first; bounded join; N2–N4 | reviewer's proposal | a short round |
| R65 | N5, N6 carried to 16b | 16b touches the same path | minor |
| R66 | Split 16b into 16b-1/16b-2 | larger than Task 14; trusted guest code | a cycle |
| R67 | Measure-mode rules R1–R8; the sealed caller chooses the decode mode | — | hook rework |
| R68 | Measure-only child-result keys `branch` and `step` | extends S2-R67 R1 | one row |
| R69 | 16b-1 round 1: one shared row-decision function plus minors | fresh code; child-input trust | a larger diff |
| R70 | Adopt the 16b-2 readings as built | — | fewer M10/M11 samples |
| R71 | The measuring path runs the gate's own pair check first; M25 non-latching; MAX_PROCTITLE_AUDIT_LEN through ABI-PIPELINE | — | a short round |
| R72 | Task 17 Step 4 review split by path (guest; host and receipt) | size | a reviewer sees half |
| R73 | One `finalize --out` folder for `--readback` and `--artifacts` | one layout | a reader change or a second copy |
| R74 | Step 5 scope; guest m4 and host m3 → final triage; CDHash check carried to Task 26 | — | a round per set |
| R75 | The host set starts before the guest re-review | parallel review | a rebase |
| R76 | Split Task 18 into 18a/18b/18c | size | a cycle |
| R77 | Q1–Q8, X34, resolv.conf, CONFIG_NET_NS carry | — | rework or an owner decision |
| R78 | Two extra files accepted; `.pyc` values cited from the pinned interpreter; prune list plus full refusal listing | — | one more A1–A3 cycle |
| R79 | Seven defines added to coverage, old records byte-equal; 21 named non-derivable ids | option A | one re-derivation |
| R80 | 18a round 1 (I1, I2, m1–m7, m9) | — | a short round |
| R81 | 18b round 1 (I1 package.json, I2 prune, I3 workflow, m1–m9) | — | one round |
| R82 | 18c N1–N7 (sourceId mapping and related) | — | rework |
| R83 | 18c round 1 (I1 base against population, I2, I3, minors) | — | one round |
| R84 | Special bits; finalize's own code bound to the reviewed commit; R-REMOTE-CONSTRUCTION in S9 | — | a short round |
| R85 | build.sh derives its own TMPDIR | run 1 | one run |
| R86 | Floor sub-second mtimes visibly | run 2; owner-approved | one round |
| R87 | Commit the 64-entry prune list; chmod 0755 the five folders | owner option (b) | one run |
| R88 | Pin nine CPython optional modules off, with a guard | run 3 | one run |
| R89 | Trim and strip CPython; size report | run 4 | not recorded |
| R90 | Task 19's real-run findings are separate fix cycles; same implementer | not one non-converging loop | a fresh implementer rebuilds the context |
| R91 | `test` must be absent; `--without-static-libpython`, with a guard | — | one run |
| R92 | The debugfs parser follows the transcription exactly | run 5 | one round |
| R93 | HOST-RELEASE builds into the default scratch path, so the approved codesign argv applies verbatim | — | none |
| R94 | npm excluded from the Node runtime, declared | run 6 finalize refusal | one run |
| R95 | One view bind list without lib64; construction check; pre-exec failure frame | boot 1 | one boot cycle |
| R96 | VIEW_STDIO | boot 2 | one boot cycle |
| R97 | `PLAYWRIGHT_BROWSERS_PATH='0'`; probe families hold after WAITING; measure-only start-failure detail | boot 3 | one boot cycle |
| R98 | Push run 10 without 22c m1; read boot 4's M13 with the reviewer's rule | saves a fix cycle | one ambiguous refusal class |
| R99 | Exact int or exact stdlib enum class for the socket constants; distinct PROXY start exit codes | boot 4 | a fix cycle and a new boot approval |
| R100 | Boot 5 scan hits are field-name lists, not a stop | no raw record or secret reached the host | a guest pid in a local evidence file |
| R101 | Selector close proven by its own closed contract; M18 stop facts | boot 5 | a fix cycle |
| R102 | Admit exactly one PID 1 exec record (1309) in the AUDIT_SET install group, required natively; contract S4b | boot 5; owner option (a) | the next boot latches again |
| R103 | The selector proof is not a weakening | the old check could never be met | a selector counted closed, which the listing still refuses |
| R104 | 22f concerns 1, 2, 5, 6 consistent with S2-R102 | — | a less precise code |
| R105 | Third A5b boot held in reserve | boots 6–7 suffice for Task 21 Step 2 | a later sample |
| R106 | Recommend D12 B to the owner | cleanup exports plus one rehearsal boot | an extra approval and boot |
| R107 | Task 23 scope: D1–D12 as approved | owner decisions | a native difference fails closed (fix cycle, new A6) |
| R108 | The Swift twin's location and SYSCALL-before-PROCTITLE inside D5 accepted. Separately: a test literal in already-pushed history coincides with a measured descriptor number, is not a secret, and was disclosed to the owner; history is not rewritten | — | one small descriptor number from a public guest build stays public |
| R109 | D5 relations are modelled, not measured; the D12 B boot must show no latch | kernel-source model | one rehearsal boot |
| R110 | M12 octal flags are measurement-bound, not ABI-pipeline literals | measured on boots 5–7 | checked only by measurement; fails closed |
| R111 | Task 23b (m4 relations only; m6 vocabulary; m1 unbound verdicts) before Task 24 | they change what Task 24 freezes | a small diff and re-review |
| R112 | 23b concerns 1–3 accepted | class names are code identifiers | a class name in a local record |
| R113 | Fixture literals outside D5 need no change | not install-group values; predate Task 23 | a fixture value stays public |
| R114 | The reserved A5b boot is superseded | that appliance lacks Task 23's code | none |
| R115 | Task 26 dispositions (§6); the plan's Step 3 statement only on ACCEPT | the plan allows it only on ACCEPT | verifier hardening waits for Stage 3 |
| R116 | The whole-branch final review is replaced by the plan's reviews plus a final triage of every deferred minor (§9) | the plan ends at Task 26 Step 4; about 53k diff lines; a gate-path change voids A6 | a cross-task defect stays unfound until Stage 3/4; disclosed to the owner, who can order one |
| R117 | The workspace is kept, then copied to `$RM_EVIDENCE/workspace-final-<commit>/` after this record's commit | durable ledgers; deletion is outside every approval | disk space only |

### 8.1 Process slips

None changed a repository file or reached the network.

- **Phase 1** (`phase1-report.md` §6): Task 6, one evidence-script edit outside sandbox-exec. Task 7, two commits where one was named; one evidence-script edit outside sandbox-exec. Task 8, Task 7's `broad.sh` run by mistake (overwrote a Task 7 evidence file; restored by a re-run on an export of `f6d28a2`), and `mutants.sh` calling bare `python3`. Task 10, three reads and one edit with system `python3`. Task 9, two empty-stdin system `python3` runs. Task 11, the transcriber returned "placeholder" (its work was complete). Task 12, a system-`python3` edit and a pinned-Python comparison without sandbox-exec. Task 12b, one read-only system-`python3` lookup. Task 13, one test-file edit outside sandbox-exec and a leftover `tail -f`, killed. Task 15, two. Task 14a, one, plus an interruption. Task 14b, three. Task 16, one. Task 16b-1, the "fourth" bare `python3 -`, a usage-limit cut and scratchpad streaming. Task 16b-2, the "fifth". Task 17, the sixth (reviewer), seventh and eighth (implementers).
- **Later:** ninth and tenth (18a: bare `python3 --version`, `python3 -c 1`); eleventh (18c: a schema probe without sourcing `rm-env.sh`); twelfth (18c fix round 2: `/usr/bin/python3 --version`); fourteenth (22c: `python3 -` while preparing an edit script); fifteenth (controller, run 11: `python3 -` with an empty heredoc); slip 16 (Task 23 implementer: one bare `python3` background command, stopped at once). No thirteenth is recorded.
- **Other events:** usage-limit stops at 14b, 16b-1, 18b fix round 5 and 22e (each resumed on the owner's "Try again"); the 22e harness refused the report write, and the controller saved it.

## 9. Deferred minors: final triage (S2-R116)

Every `minor (deferred)` line in the ledger and every item a ruling sent to "final triage", by task. Destinations: **Closed** (only with evidence checked for this record), **Stage 3** (the next offline touch of that code or text), **Stage 4** (needs the broker, Chromium or a real run), **No action** (with the reason). Phase 1 items keep the Step 4 dispositions of `phase1-report.md` §5 unless stated.

| # | Task, ledger line | Item | Destination |
|---|---|---|---|
| 1 | 1, :20 | S4/S1 lack a pointer to the S2-R3 hooks | Stage 3 (contract wording; no destination was named in Phase 1) |
| 2 | 1, :21 | R-ADHOC-SIGNATURE should carry the post-first-start wording | Stage 3 (wording; the residual is narrowed by real starts and stands, §12) |
| 3 | 1, :22 | M23/M25 header sentence | Stage 3 |
| 4 | 1, :23 | S7 "Stage 4" against C10-72's "Stage 3" | Stage 3 (C10-72 is an S3 item) |
| 5 | 1, :24 | Contract polish (four items) | Stage 3 |
| 6 | 2, :62 | Citation spans, fork-failure fact, AUDIT_HEALTH "unchanged lost" | Stage 3, at the next event-reference revision (the v2 digest is pinned in five places) |
| 7 | 2, :70 | Five-pin test skips `.superpowers/sdd/`; docstring | Stage 3 |
| 8 | 2, :71 | S3 "ip= and exe are not compared" | No action (not a defect, review (a)) |
| 9 | 2, :72 | S2-R9 row says "two" decisions | Stage 3 (wording) |
| 10 | 3, :87 | `NativeEventPort` accepts any bindings | No action (not a defect: `_PORT_SEAL`) |
| 11 | 3, :88 | Gated-test cases, public set, a citation | Stage 3 |
| 12 | 4, :105 | S2-R19 row "never past the cap" | Stage 3 (wording) |
| 13 | 4, :106 | S4 could name the NONE item | No action (not a defect) |
| 14 | 6, :134 | Evidence-script edit outside sandbox-exec | No action (process slip, §8.1) |
| 15 | 6, :139 | Placement citations not re-streamed | No action: superseded by native observation (M20 on boots 6–8; D6 binds the transport in `12afc28`); the citations themselves were not re-streamed |
| 16 | 7, :147 | Report misstates one code | No action (not a defect) |
| 17 | 7, :148 | Two commits; script edit outside sandbox-exec | No action (process slip) |
| 18 | 8, :165(a) | No valid-but-non-canonical INIT test | Stage 4 (controller work, as review (a) routed it) |
| 19 | 8, :165(b) | Template-literal or computed `require` not listed | Stage 3 |
| 20 | 8, :165(c) | Length prefix 0 or > 16384 untested on the real reader | Stage 3 (fails closed) |
| 21 | 8, :165(d) | `mutants.sh` calls bare `python3` | No action (process slip) |
| 22 | 9, :192 | System `python3` with empty stdin | No action (process slip) |
| 23 | 9, :204 | RED positive controls; system `python3` | No action (process notes) |
| 24 | 9, :208 | Fixture readiness wait inside the parent's 2000 ms wait | No action: fails closed either way, and not hit natively (all 94 probe families reached WAITING on boots 4–8 and in the gate) |
| 25 | 10, :176 | AArch32 ELF constants bound only by citation | No action (no gate effect; the gate row is AARCH32_EXEC_UNAVAILABLE) |
| 26 | 10, S2-R30 | Raw-character and comment rules (C2/D) before any helper-source edit | Stage 4, or earlier at the first helper-source edit (no helper C source changed `49be69d..ac814d9`, checked with `git diff --stat`) |
| 27 | 11, :229 | `park`'s back-edge outside its try | No action (not a defect) |
| 28 | 11, :224 | Optional `check_appliance` tightening (mount rows, root stats) | Stage 3 (routed to Task 23 with M03; not recorded done) |
| 29 | 12, :239 | Two process deviations | No action (process slips) |
| 30 | 12b, :262 m4 | `provenance._os is bindings.os` not checked | No action (not a defect) |
| 31 | 12b, :262 m6 | CapInh/CapPrm/CapAmb untested | Closed by `f34f679` |
| 32 | 13, :273 | Build notices in test output | No action |
| 33 | 14a, :306 | Mutant t12 equivalent | No action |
| 34 | 14a, :312 M7 | `VMHost.swift` size | Closed by `db9d216` (the Task 16a move-only split) |
| 35 | 14a, :313 M8 | Bare system `python3` | No action (process slip) |
| 36 | 14a, :314 M9 | Build notices | No action |
| 37 | 14a, :322 | Offline v1 recheck hashes twice | No action (offline and injected only) |
| 38 | 14a, :323 | `native()` has no closing recheck | No action (every consumer goes through `pins`) |
| 39 | 14b, :331 | Broker-spawner seam sees only routed spawns | Stage 4 (revisit with the broker; not a defect today) |
| 40 | 14b, :335 | BrokerTests lane-pipe test flakes under load | Stage 4 (M2 reopening) |
| 41 | 14b, :339 | m4 residual reads CANCELLED | No action (FAILED either way) |
| 42 | 14b, :347 | `manifest-*` leftovers; pre-start hashing outside S7 | No action |
| 43 | 15, :291 (S2-R47 M6) | TERMINAL `currentChecks` never compared with supervision's | Stage 3 (routed to Task 23; not recorded done there) |
| 44 | 15, S2-R49 N1 | `_catalogue()` checks only PROBES and `receiver_shape`, so a bad catalogue gets the wrong code | Stage 3, with review m1 (routed to Task 25's preparation; not done: `verify_gate_receipt.py:101–113` unchanged in substance) |
| 45 | 15, S2-R49 N2 | Hand-listed port codes | Closed by `ae04c55` |
| 46 | 15, S2-R49 | F_FULLFSYNC instead of fsync for the receipt | Stage 3 (routed to "before Task 24's re-sign"; not done: no `F_FULLFSYNC` under `host/Sources`) |
| 47 | 15, :294 | Type check and backstop each survive one removal | No action (not a defect) |
| 48 | 16a, :356 | Second BrokerTests load flake | Stage 4 |
| 49 | 16a, :357 | 4005 `readback-*` leftovers | No action |
| 50 | 16a, :363 m10 | BROAD noise (flake, notices) | Stage 4 for the flake (as #48); notices no action |
| 51 | 16b-1, :393 m11 | Third flake sighting; notices | Stage 4 for the flake; notices no action |
| 52 | 16b-1, :394 m13 | Bare `python3 -` | No action (process slip) |
| 53 | 16b-1, :399 | A late expiry drops a row's observed facts | No action (not a defect) |
| 54 | 16b-1, :399 | `measure.py` reads `ports.topology._CONFINEMENT` | Stage 3 |
| 55 | 16b-1, :399 | m3 test's 250 ms real-time signal | No action |
| 56 | 16b-1, :399 | m11 identity check can false-fail (never false-pass) | Stage 3 (the stricter of the two reviews) |
| 57 | 16b-1, :399 | Harness cleanups run only for a running test | Stage 3 |
| 58 | 16b-1, :399 | `--skip-update` notice | No action |
| 59 | 16b-2, :418(a) | Early AUDIT_GET against P87's bound, stated in S11 | Closed by `a3c3a32` |
| 60 | 16b-2, :418(b) | Retry guard test checks source text only | Stage 3 |
| 61 | 17, :441 | After a gate-path install failure M06–M08 still show STOPPED (measure-only) | Stage 3 |
| 62 | 17, :442 | Shared fake answers path `stat`; one `path_calls` check | Stage 3 |
| 63 | 17, :449 | Three sentences say every run gets a fresh capability; S7 lists `capabilityHex` without "GATE only" | Stage 3 (wording) |
| 64 | 17, :450 | m6 binding test depends on exact backticked spelling | Stage 3 |
| 65 | 17, :451 | Host m3: no test of `SystemRunSignals.dispatchSource` | Stage 3 |
| 66 | 17, :451 | Guest m4: waiting-inventory enforcement keyed on measuring state | Stage 3 |
| 67 | 18a, :491 m10 | Swift notices; `make_initramfs` usage; a reused constant | Stage 3 |
| 68 | 18a, :492 (carry m8) | debugfs trailing blank line and stderr banner | Closed by `3f8c227` (S2-R92); compare-builds exit 0 on runs 7, 12 and the final run |
| 69 | 18a, :498 | m7's last CLI guard untested; direct `compare_builds` can raise; zero-length xattr UNREAD | Stage 3 |
| 70 | 18a, :571 | Root entry skips `_mtime`; fixture summaries lack `mtimeRounded`; stale S2-R80 row | Stage 3 |
| 71 | 18a, :628 | stderr must equal the banner; leading zeros; S5 `.pyc` tense; larger test | Stage 3 |
| 72 | 18b, :508 m10 | Small text-test gaps | Stage 3 |
| 73 | 18b, :513 d3, d4 | Name the kept link; tests require some 40-hex SHA | Stage 3 |
| 74 | 18b, :552 d1 | Fixed PATH in setup; PAM note in S5 | Stage 3 |
| 75 | 18b, :552 d3 | `/var/folders` alias passes on macOS (cannot happen on the runner) | Stage 3 |
| 76 | 18b, :552 d4 | `curl -q` | Stage 3 |
| 77 | 18b, :552 d5 | Assert no `eval` in build.sh | Stage 3 |
| 78 | 18b, :553 d2 | ImageOS/ImageVersion crossing sudo | Closed (ledger :612: runs 2–4 passed `start`) |
| 79 | 18b, :581 d1–d4 | Modes note; per-component link check; `chmod =755`; prune-list citation | Stage 3 |
| 80 | 18b, :594 d1–d3 | Bind the whole CPython module set; compare the module summary; S5 wording | Stage 3 |
| 81 | 18b, :612 d2–d4 | Refuse a dangling `test` link; derive the base size; record `strip --version` | Stage 3 |
| 82 | 18c, :531 | Version-bump test covers three inputs only | Stage 3 |
| 83 | 18c, :538 | S9 drift-only wording; FINALIZE_INTERNAL; R-REMOTE-CONSTRUCTION names only S5; schema binding optional | Stage 3 |
| 84 | S2-R94 review, :650 | S9 wording; required `records` argument; diagnostics record their code hash | Stage 3 |
| 85 | 22, :670 m1 | `resolve_population_path` has no link-count bound (fails closed by hanging) | Stage 3 |
| 86 | 22, :670 m2 | Overflow fallback writes a step the parser refuses (unreachable) | Stage 3 |
| 87 | 22, :670 m3 and notes | `/lib` claim uncited (the bind worked natively from boot 2 on); M13 shape bound via the shared vector; construction check proves directories only; 2 s post-frame wait; two step vocabularies; GATE pre-exec shows exit 78 by design | Stage 3 |
| 88 | 22b, :686 | fstat before readlink; overflow fallback; NONE site; `observed_native` placement; one extra descriptor | Stage 3 |
| 89 | 22c, :708 m1 | Stale `_PortMeasure.reads` entries (measure-only) | Stage 3 (S2-R98) |
| 90 | 22c, :708 m2, m3, nit | S11 wording on the 2000 ms wait and null exit code; computation order | Stage 3 |
| 91 | 22d, :733 m1 | Exit 69 does not name which refusal | No action (informational; S2-R99 defines it) |
| 92 | 22e, :774 | M18 note wording; strip-compare coverage; nit | Stage 3 |
| 93 | 22f, :783 m1–m7 | P15/S4b wording; R13 citation; fixture default depends on argv; argc test scope; M09 pass-through; duplicated extraction; `match.start()==0` path | Stage 3 |
| 94 | 23, :827 m1, m4, m6 | Unbound verdicts; D5 as relations only; closed failure-kind vocabulary | Closed by `ac814d9` (Task 23b, S2-R111; re-review: all three addressed) |
| 95 | 23, :827 m2 | Kill-pair exe prefix built in three places | Stage 3 |
| 96 | 23, m3 | M12 octal flags not ABI-pipeline literals | No action (S2-R110) |
| 97 | 23, :827 m5 | Wording of the S2-R108 disclosure | No action (S2-R108) |
| 98 | 23b, :836 | M12 `unboundVerdicts` merge replaces per kernel | Stage 3 |
| 99 | 23b, :837 | Fixture literals outside D5 | No action (S2-R113) |
| 100 | 26, m1 | Verifier hardening: pin `windowMs == 30000`; bind the catalogue to `repository.commit` | Stage 3 (S2-R115) |
| 101 | 26, m8 | `a3` literals in synthetic fixtures | No action (S2-R113) |

Totals: 101 rows. **Closed 7** (#31, #34, #45, #59, #68, #78, #94; #94 covers three minors). **Carried 60**: Stage 3 53, Stage 4 7. **No action 34**. Several rows group more than one ledger item. The four lapsed routes are listed in §12.4.

## 10. C10: closure basis per S2-class id (I1)

Placement checked by `task-02/check_contract.py` (PASS: 47 ids plus C10-10; 19 placed in clauses, 28 in Appendix A; a carried list of 36; Appendix B C10 ids 29 and 41). Classes as in the plan's traceability table: S2-GATE 16 (with C10-10), S2-CONSTRUCT 15, S2-MEASURE 17.

Basis key: **N** native observation (boots 6–8 and the gate run); **C** construction evidence (CI build records, finalize read-back, M26's equality with the built config); **† D** closed by decision; **† R** closed by record (natively unobserved); **† O** offline evidence only; **† U** the path is likely natively unexercised. Every † basis is not native observation.

| C10 | Class | Closed where (evidence) | Basis | Carried |
|---|---|---|---|---|
| 01 | CONSTRUCT | Boot line `audit=1` (`VMConfiguration.swift:377`); M07 | C + N | — |
| 02 | CONSTRUCT | Kernel config PROC_CHILDREN=y, IPC_NS=y, COMPAT unset; M26 | C + N | — |
| 03 | GATE | D1, the 14 measured Node rows (`12afc28`); M12 `unboundVerdicts` all true (boots 5–8); gate QUALIFIED | N | residual S10(c) pipe pairing; R-NODE-PROFILE-BUILD-SPECIFIC |
| 04 | MEASURE | M21: single-threaded fork origin | N | — |
| 05 | MEASURE | S2-D18 A; receipt residual R-FILTER-DIGEST-INTENDED | **† D** | — |
| 07 | CONSTRUCT | M03 | N | — |
| 08 | MEASURE | unshare-CLONE_NEWUSER OBSERVED (not denied) in M14 and the gate | N | Chromium's use of it → Stage 4 (§11) |
| 10 | GATE | — (no relay exists under S2-D9 A) | — | Stage 4 |
| 18 | GATE | Probe-epoch half: M07 and the D4 kill pair; gate rows | N | Chromium helper-crash half → Stage 4 (§11) |
| 19 | GATE | P88 single `sendto`; D5 relations; M09 both groups closed (boot 8); gate admission | N | — |
| 20 | CONSTRUCT | M05 | N | — |
| 21 | CONSTRUCT | CONFIG_SECURITY unset; exact install bodies matched natively | C + N | — |
| 22 | CONSTRUCT | M06 (backlog limit 64) | N | — |
| 23 | CONSTRUCT | M06 (no prior AUDIT_SET) | N | — |
| 24 | GATE | Held records; M07; with the S2-D4 kill-pair and S2-R102 PID 1 exec admissions | N (with named admissions) | — |
| 25 | GATE | `test_held_and_install_records_interleaved_with_replies_consumed`; M08; boots 6–8 and gate lostCount 0 | N | — |
| 26 | MEASURE | M08 | N | — |
| 27 | GATE | Install returns after marker 1 (Task 4); boots 6–8; gate | N | — |
| 28 | MEASURE | M09 / D5 | N | — |
| 30 | CONSTRUCT | M04 (`pid_max`) | N | — |
| 33 | GATE | M11 at most 59 ms; native 100 ms bound in `_verify_health_and_rules` | N | — |
| 34 | MEASURE | M10 | N | — |
| 36 | GATE | Identity bound at bind (M15 re-hash) | N | Match against a Chromium exec → Stage 4 (§11) |
| 37 | CONSTRUCT | CONFIG_OVERLAY_FS unset | C | — |
| 38 | GATE | Idle roles; 2 s holds; the 30 s gate window | N | Browser after transition (D10, INFERENCE) → Stage 4 (§11) |
| 40 | CONSTRUCT | M03 | N | — |
| 42 | CONSTRUCT | M02 (seccomp 0, filters 0 before install) | N | — |
| 43 | GATE | Task 12; native probe epoch in the gate | N | — |
| 45 | MEASURE | M13 `eventStop` / `rolesStop` STOPPED | N | — |
| 46 | MEASURE | M22 | N | — |
| 48 | CONSTRUCT | `checks.config` in both build records | C | — |
| 49 | MEASURE | M14; gate rows | N | — |
| 50 | MEASURE | D11: unreachable on the measured view | **† R** | — |
| 51 | MEASURE | M14; gate rows | N | — |
| 52 | MEASURE | D11: unreachable on the measured view | **† R** | — |
| 53 | MEASURE | M14; gate rows; S2-D6 | N | — |
| 55 | GATE | Task 9; epoch rows in the gate | N | — |
| 56 | GATE | Task 9; epoch rows in the gate | N | — |
| 57 | MEASURE | M16 | N | — |
| 58 | MEASURE | M17 | N | — |
| 59 | MEASURE | First half: M18 (TERMINAL_ACCEPTED / COMPLETE / PROVEN). Second half: D9, natively unobserved for PROXY | N; **† R** for the second half | — |
| 60 | GATE | Offline guard only (`composition != nil`) | **† O** | — |
| 61 | MEASURE | M19 (and Task 11) | N | — |
| 64 | CONSTRUCT | M03 (crash tmpfs mounted) | N | — |
| 65 | GATE | Native storage port; gate cleanup PROVEN; M18 | N | — |
| 66 | CONSTRUCT | Read-back; roles loaded in the gate | C + N | — |
| 67 | GATE | `list_names` natively; the `fchmodat2` path is likely natively unexercised | N; **† U** for `fchmodat2` | — |
| 71 | CONSTRUCT | init step 8; M24 = 0; the serial channel worked | N | — |

**Not native observation (I1):** C10-05 (decision), C10-50 and C10-52 (record D11), C10-59 second half (record D9), C10-60 (offline only), C10-67 `fchmodat2` path (likely unexercised); construction evidence only: C10-37 and C10-48.

**Carried, not Stage 2 scope** (`docs/STAGE2_CONTRACT.md` "Carried list", unchanged):

- **Stage 3 (15):** C10-11 (C5 under proxy traffic), C10-35 (controller `TOPOLOGY_CURRENT` during launch lag), C10-44 (family inspection requires `NativeKernelPort`), C10-47 (WAIT_EXIT cleanup-only), C10-62 (T10-11 TCP states), C10-69 (credential ≤ 1023 bytes), C10-70 (serial-input read-end holder check), C10-72 (credential-intake-ready record), C10-79 (`role-ports.cjs` abandons activation), C10-80 (composition wires `verifyGate`), C10-81 (controller clock, single-shot AFTER wait), C10-82 (DB receipt sequence after restart), C10-83 (`advanceSessionTrust` in one step), C10-84 (only ELIGIBLE or DENIED become `budget`), C10-85 (SAFE_SIGN_OUT).
- **Stage 4 (16, plus C10-10):** C10-06 (real Chromium sandbox start), C10-09 (Chromium assumptions A1–A9), C10-10 (VZ relay forwards bytes only; S2-D9 C switch), C10-12 (relay lane protocol, launcher obligations (a)–(e)), C10-13 (bootstrap ptrace and read-search capabilities), C10-14 (Task 16c Chromium assumptions A1–A10), C10-15 (inspection holds the controller channel up to 1000 ms), C10-17 (proxy close with unread data), C10-31 (SIGKILLed member pid reuse), C10-39 (no Chromium bind/listen; pinned exec only), C10-63 (real Chromium TCP connect; no IPPROTO_UDP), C10-68 (browser profile directories), C10-73 (hvc0 drain and controlling terminal), C10-74 (Playwright answers CORS preflights), C10-75 (P69 accept rows on Chromium 145.0.7632.6), C10-76 (Playwright 1.58.2 header set), C10-78 (every frontend asset during the `/login` load).
- **NONE (6):** C10-16, C10-32, C10-54, C10-77 recorded; C10-29 and C10-41 are receipt residuals (R-KILL-IN-SYSCALL-UNPARSEABLE, R-WAITING-MEANS-ONE-FILTER).

Count: 48 S2-class + 15 S3 + 16 S4 + 6 NONE = 85.

## 11. Stage 4 carry

Under `NETWORKLESS_V1`, these are carried to Stage 4 (full synthetic qualification):

1. **Owned-fixture receiver evidence** for the 22 IP operations (the 8 projection rows), with reachable canaries. The gate attests them as `NO_NETWORK_DEVICE` with null counts (S2-D1).
2. **A probe-epoch re-run with the broker live.**
3. **Port 4050's receiver-then-broker switch** (S2-D9 C), and with it C10-10 and C10-12.
4. **HELPER_EXIT self-report correlation** beyond the kill probe (R-HELPER-SELF-REPORT), if wanted.
5. **Every Chromium item,** including these halves of S2 ids closed here only for the probe and role paths:
   - **C10-18:** whether a Chromium helper crash is caught (P86(c) ends the run on any standalone abnormal end);
   - **C10-36:** the identity match against a real Chromium exec;
   - **C10-38:** the browser after transition (D10 is an INFERENCE);
   - **C10-08:** Chromium's use of the user-namespace `unshare` observed as allowed;
   - and the S4 ids C10-06, C10-09, C10-13, C10-14, C10-15, C10-17, C10-31, C10-39, C10-63, C10-68, C10-73–C10-76, C10-78.
6. **CONFIG_NET_NS** (D3, S2-R107): `NO_ROUTE` attests a zero-NIC guest with one network namespace, not per-family network isolation; whether families get their own network namespaces is a Stage 4 decision.
7. **The broker as the independent check** of the origins, firstSequence and limits the native PROXY child adopts from its initializer (S7; S2-R39), which Stage 2 never exercised.
8. **Deferred minors routed to Stage 4** (§9 rows #18, #26, #39, #40, #48, #50, #51).

Estimate effect, from the plan (INFERENCE): the release plan's Stage 4 "≈1 week+" should rise by one to two weeks for this carry.

## 12. Residuals and admissions

### 12.1 The 12 receipt residuals (Appendix B order)

Short forms of `docs/STAGE2_CONTRACT.md` Appendix B, "What it records" (kernel line citations omitted):

1. R-IP-RECEIVERS-ATTESTED (S1): the IP receiver rows are attested from the zero-NIC configuration (basis `NO_NETWORK_DEVICE`, count null), not observed.
2. R-HELPER-SELF-REPORT (S1, S4): the HELPER_EXIT positions rest on the sample's own FD4 marker and exit code; gap G9 stays open beyond the kill probe.
3. R-INFLIGHT-PRODUCER (S2, S13): producers between effect and syscall exit, producers in backlog wait, and syscalls in flight at rule installation are detected at a later barrier or as loss, with no time bound. The install order mitigates the last case (S2-R12).
4. R-UEVENT-PRE-SEQNUM-DROP (S3): a uevent can be dropped before its SEQNUM is assigned, with no ENOBUFS and no SEQNUM gap: on an allocation or kset `uevent()` failure, or when `add_uevent_var` overflows its fixed 2048-byte, 64-key buffer. Every current check re-reads the guest device set, so a missed device change is caught at the next check (owner decisions "Residual + device checks (Recommended)" and "Extend the residual (Recommended)").
5. R-RULE-ENUMERATION-NOT-EXHAUSTIVE (S3, S12): under an allocation failure an AUDIT_LIST_RULES enumeration is not exhaustive; a matching list cannot certify that no extra rule is installed, and completeness rests on AMEND:152's trust model (only the bootstrap holds CAP_AUDIT_CONTROL) (owner decision "Supported, with limit (Recommended)").
6. R-FILTER-DIGEST-INTENDED (S12, C10-05): `filter_digest` is the intended program's digest, not a kernel read-back; the kernel's one-filter count is shown.
7. R-WAITING-MEANS-ONE-FILTER (S12, C10-41): for an unbound runtime, `waiting` means "exactly one seccomp filter", not an observed lifecycle state; the receipt claims no more.
8. R-KILL-IN-SYSCALL-UNPARSEABLE (S12, C10-29): a task killed inside an audited syscall logs its record without its success and exit fields; the parser treats it as malformed, so the run ends (fail closed). M25 observes it if the run reaches it.
9. R-ADHOC-SIGNATURE (S9): the launcher is signed ad hoc; entitlement behaviour on macOS 27.2 rests on the first real start. The real VM starts recorded in this Stage (boots 1–8 and the gate run, each with an ad-hoc-signed launcher) narrow it, as the Task 26 review notes; the residual still stands.
10. R-REMOTE-CONSTRUCTION (S5): GitHub's runner image and infrastructure are trusted with the integrity of the guest trusted base.
11. R-POPULATION-BY-BUILD-READBACK (S14): static ownership of the seven installed programs rests on the construction environment's read-back.
12. R-NODE-PROFILE-BUILD-SPECIFIC (S10): the Node descriptor profiles hold for the measured build only; any change to Node or the payloads needs a new measurement.

### 12.2 Admissions the QUALIFIED verdict rests on

- **S2-D1:** the 22 IP receiver rows are attested from the zero-NIC configuration (`NETWORKLESS_V1`).
- **S2-D4:** the kill-pair exception to P86(c) (records 1326 and 1701 from the alternate-entry fixture).
- **S2-R102:** one PID 1 exec record admitted in the AUDIT_SET install group, a scoped exception to P86(b′) (contract S4b; owner option (a)).
- **D1:** the 14 measured Node descriptor rows per Node role, with the S10(c) pipe-pairing residual.
- **D2:** `NO_ROUTE` for exactly the 22 IP operations (14 helper rows on exit 25, 8 direct rows on errno 101), the direct path approved by name.
- **D3:** a single network namespace; CONFIG_NET_NS carried to Stage 4.

The P15 scope bullets name these, S2-R20 and the Task 12b proxy-adoption changes as the only loosenings; the AST strip-compares at Task 23 and 23b show no other gate change.

### 12.3 Other limits of the evidence

- Base image reproducible at listing level only; kernel and initramfs byte-identical (§5.5).
- Supervision cadence proven by code and binding; the wall-clock fit is an INFERENCE (§5.4).
- Launcher provenance rests on `task-24/host-release.log` (§5.5).
- The verifier checks five fields by shape only and trusts the writer for run failure, ADMISSION_MISMATCH, `cleanupProven` and guest power-off (review §2.4); hardening carried (§9 #100).
- The final SWIFT-ALL is at `12afc28`; Task 23b changed no host file.
- Offline success is labelled offline throughout; the only native evidence is boots 1–8 and the gate run.

### 12.4 Record gaps and inconsistencies

- Four routed items lapsed: S2-R47 M6 (to Task 23), S2-R49 N1 (to Task 25's preparation), F_FULLFSYNC (before Task 24's re-sign) and the Task 11 `check_appliance` tightening (to Task 23). None was done; each is now Stage 3 (§9 #28, #43, #44, #46). None of the four affects the A6 verdict or the receipt's standing (Task 26 re-check R3): the TERMINAL comparison is an optional extra tightening outside the S12/S13 verdict conditions; a malformed catalogue would get a wrong refusal code, never a pass; F_FULLFSYNC concerns durability across power loss only, and the receipt was read back equal to the printed digest twice; the `check_appliance` tightening is an optional offline check, and M03 observed the mounts natively.
- Slip ordinals: the ledger starts numbering at the "fourth" bare `python3` in Task 16b-1, although earlier tasks record more than three system-`python3` slips; no "thirteenth" is recorded; the sixteenth is written "slip 16".
- Owner decision #8: the question said "five" rulings but listed four.
- D8's measured worst case comes from boots 6 and 7; boot 1 (a failed boot) had a host gap total of 3,731 ms, above D8's 3404 ms but far inside the 8000 ms stop.
- The ledger writes consumers as "3/3" at some 18a checkpoints instead of 41/150/15.
- Not recorded: per-check GATE timing; the cost of S2-R89; a whole-branch mutant replay after Phase 1; the Task 1 minors' handling before this triage.

## 13. Status

- **Independent review:**
  - Task 26 Step 1 returned ACCEPT_WITH_NOTES: 0 Critical, 1 Important (I1), 8 Minor. I1 is addressed in §10 and §11; the minors are disposed in §6 under S2-R115.
  - The same reviewer's scoped re-check of this report returned ACCEPT_WITH_NOTES, with one must-fix: RC-I1, the §12.1 residual wording. The reviewer stated that with RC-I1 fixed the verdict is ACCEPT, and that a controller diff against Appendix B is enough to confirm it.
  - RC-I1 is fixed in §12.1, and the controller's diff against `docs/STAGE2_CONTRACT.md` Appendix B found all 12 rows equal in substance.
  - The four re-check minors are applied (§6, §12.4, Goal).
  - **Verdict: ACCEPT.**
- **Gate:** A6 at `ac814d9`, receipt SHA-256 `3a9a3f4477c43d08d36e4ea941ca6f302baa3c6a74bf77d31b3e9445da706a25`. The host printed `BOOTSTRAP_CONFINEMENT_QUALIFIED`, and `verify_gate_receipt.py` accepted it at `ac814d9` (exit 0, re-run by the reviewer).
- **M4 real gate: PASSED for NETWORKLESS_V1; owned-fixture receiver rows carried to Stage 4.**
- **Scope:** offline except the listed approved stops (§1). This proves the pre-browser NETWORKLESS_V1 profile only. It proves nothing about:
  - the owned-fixture receivers, the live broker or Chromium (§11);
  - the production deployment, real credentials or trading.
- **Not done here:**
  - Nothing in Stage 2 is merged.
  - `claude/production-acceptance-stage2` is not pushed. Its history up to `ac814d9` is on `claude/stage2-appliance-build`.
  - A7 (a push of this record) is asked for only if the owner wants it.
