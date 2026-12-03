#!/bin/bash
# The measurement appliance's construction recipe (Stage 2 Task 18b; contract S5; rulings S2-R76 to S2-R80).
#
# Run by the workflow .github/workflows/stage2-appliance.yml on a pinned GitHub-hosted arm64 Ubuntu 24.04 runner, as
# root, once per replica, on one commit:
#
#   sudo --preserve-env=SOURCE_DATE_EPOCH,REPLICA,COMMIT,ImageOS,ImageVersion build.sh OUT WORK
#
# OUT is the run directory contract S5 names (the artifact CI keeps, which compare-builds and finalize read); WORK is
# scratch. No variable in glibc's UNSECURE_ENVVARS crosses sudo: the loader removes them from a set-user-ID program's
# environment, so build.sh derives its own TMPDIR (ruling S2-R85).
# Step 1 is the only networked step: it fetches and verifies every input of appliance/construct/inputs.json. Steps 2-10
# each run as `unshare --net -- build.sh step NAME`, in a new network namespace with no interface up. That keeps out
# accidental network use only: each step still runs as root and could deliberately re-enter the host's namespace, so the
# control against a hostile input is step 1's pins and signatures (ruling S2-R81 m1). The Python checks
# are appliance/assemble.py's construction subcommands (Task 18a), run with the runner's own python3. Nothing here is
# ever run on the Mac; tests/unit/construct_recipe_test.py checks it as text.
set -euo pipefail
umask 022
export LC_ALL=C TZ=UTC

refuse() { printf 'REFUSED %s\n' "$*" >&2; exit 1; }

setup() {
  [ "$#" = 2 ] || refuse 'usage: build.sh OUT WORK'
  OUT=$1; WORK=$2
  case "$OUT" in /*) ;; *) refuse 'OUT is not absolute';; esac
  case "$WORK" in /*) ;; *) refuse 'WORK is not absolute';; esac
  [ "$(id -u)" = 0 ] || refuse 'not root'
  # X34 (ruling S2-R1): the workflow computes the epoch as the runner user and passes it in; build.sh never does. It
  # must be what build_record accepts (1 to 13 digits, no leading zero, which $((...)) would read as octal; S2-R81 m8).
  case "${SOURCE_DATE_EPOCH:-}" in ''|0*|*[!0-9]*|??????????????*) refuse 'SOURCE_DATE_EPOCH';; esac
  export SOURCE_DATE_EPOCH
  BUILD_EPOCH_MS=$((SOURCE_DATE_EPOCH*1000))
  case "${REPLICA:-}" in a|b) ;; *) refuse 'REPLICA is not a or b';; esac
  case "${COMMIT:-}" in *[!0-9a-f]*|'') refuse 'COMMIT is not lower-case hex';; esac
  [ "${#COMMIT}" = 40 ] || refuse 'COMMIT is not 40 hex'
  # S2-R85: TMPDIR is never read from the inherited environment. glibc's UNSECURE_ENVVARS (unsecvars.h) holds it, so
  # sudo never sees it (Task 19 run 1 stopped here). build.sh derives it under WORK, exports it for its own steps, and
  # start creates it root-owned, mode 0700. A WORK under the per-user temporary folders is refused (S2-R49 N3's intent).
  case "$WORK" in /private/var/folders/*) refuse 'WORK under /private/var/folders';; esac
  TMPDIR=$WORK/tmp
  export TMPDIR
  HERE=$(cd "$(dirname "$0")" && pwd -P)
  TP=$(cd "$HERE/../.." && pwd -P)
  APPLIANCE=$TP/appliance
  FRAGMENT=$APPLIANCE/kernel/acceptance-6.8.config
  PRUNE_LIST=$HERE/rootfs-prune.txt
  FACTS=$WORK/facts
  POP=$WORK/population
  KSRC=$WORK/kernel/linux-6.8
  PY_PREFIX=/opt/acceptance/runtime/python
  PY_ROOT=$WORK/python-root
  E2FSPROGS_VERSION=1.47.0
  # S2-R91: --without-static-libpython (run 4's configure log line 59, "checking for --with-static-libpython... yes",
  # shows the option in 3.12.2): the static library is neither built nor installed (Task 19 run 4's full image).
  PY_CONFIGURE_FLAGS='--without-ensurepip --disable-test-modules --without-static-libpython'
  # S2-R89: the packages build_python removes from lib/python3.12 after make install, path-exact (the one list).
  PY_TRIM_PACKAGES='idlelib tkinter lib2to3 turtledemo ensurepip'
  # S2-R94: the paths populate removes from the installed Node tree (the one list; finalize's RUNTIME_EXCLUSIONS).
  NODE_EXCLUDED='lib/node_modules/npm bin/npm bin/npx'
  # S2-R88: CPython's optional modules pinned off (configure's py_cv_module_<name>=n/a), the one committed list. Each
  # would otherwise be built from whatever -dev package the runner has preinstalled and link a library Ubuntu Base may
  # lack (Task 19 run 3: _sqlite3 and libsqlite3). build_python refuses unless configure reports each n/a.
  PY_DISABLED_MODULES='_sqlite3 _bz2 _lzma _uuid readline _dbm _gdbm _tkinter nis'
  SAMPLE_CFLAGS='-static -nostdlib -ffreestanding -fno-stack-protector -fno-asynchronous-unwind-tables -fno-ident -s -Os'
  # S2-R81 m5: the free space start requires on each file system holding OUT or WORK: 16 GiB. INFERENCE: the run holds
  # about 10-11 GB at once (sources, build trees, the population and its two check-pass tars, the 1 GiB base, the
  # rdump tree and the tars).
  MIN_FREE_KIB=16777216
}

assemble() { python3 -I -B "$APPLIANCE/assemble.py" "$@"; }

start() {
  [ ! -e "$OUT" ] || refuse 'OUT exists'
  [ ! -e "$WORK" ] || refuse 'WORK exists'
  install -d -m 0755 "$OUT" "$OUT/runtime" "$OUT/helper-samples" "$OUT/readback" "$OUT/debugfs" "$OUT/logs"
  install -d -m 0755 "$WORK" "$FACTS" "$FACTS/runner" "$FACTS/checks" "$FACTS/toolchain"
  install -d -m 0700 -o 0 -g 0 "$TMPDIR"
  # S2-R81 m5: fail closed before any download unless each file system has MIN_FREE_KIB free; df's output is kept.
  local dir
  for dir in "$(dirname "$OUT")" "$(dirname "$WORK")"; do
    df -Pk -- "$dir" | tee -a "$OUT/logs/free-space.txt" \
      | awk -v min="$MIN_FREE_KIB" 'NR == 2 { ok = $4 ~ /^[0-9]+$/ && $4 + 0 >= min + 0 } END { exit !(NR == 2 && ok) }' \
      || refuse "FREE_SPACE (each needs $MIN_FREE_KIB KiB: logs/free-space.txt)"
  done
  printf '%s\n' "$REPLICA" > "$FACTS/replica"
  printf '%s\n' "$COMMIT" > "$FACTS/commit"
  printf '%s\n' "$SOURCE_DATE_EPOCH" > "$FACTS/source-date-epoch"
  # The runner image (compare-builds requires both replicas' to be equal).
  [ -n "${ImageOS:-}" ] && [ -n "${ImageVersion:-}" ] || refuse 'ImageOS and ImageVersion unset'
  printf '%s\n' "$ImageOS" > "$FACTS/runner/image-os"
  printf '%s\n' "$ImageVersion" > "$FACTS/runner/image-version"
  cp /etc/os-release "$FACTS/runner/os-release"
  gcc --version > "$FACTS/runner/gcc-version"
  dpkg-query -W > "$FACTS/runner/dpkg-query"
  # Q8 (ruling S2-R77): the installed e2fsprogs must be the release whose source is fetched; otherwise a Task 19 stop.
  case "$(dpkg-query -W -f='${Version}' e2fsprogs)" in "$E2FSPROGS_VERSION"-*) ;; *) refuse 'E2FSPROGS_VERSION';; esac
  debugfs -V > "$FACTS/toolchain/debugfs-V" 2>&1
  mke2fs -V > "$FACTS/toolchain/mke2fs-V" 2>&1
  make --version > "$FACTS/toolchain/make"
  ld --version > "$FACTS/toolchain/ld"
  tar --version > "$FACTS/toolchain/tar"
  python3 --version > "$FACTS/toolchain/python3"
  printf '%s\n' "$SAMPLE_CFLAGS" > "$FACTS/toolchain/sample-cflags"
}

fetch() {
  curl --proto '=https' --proto-redir '=https' --tlsv1.2 --fail --location --silent --show-error \
    --retry 3 --max-time 1800 --output "$2" -- "$1"
}

verify_signature() {
  # $1 id, $2 file, $3 kind, $4 signature URL, $5 checksum-file URL, $6 signing-key URL, $7 pinned fingerprint.
  # The signature must verify against exactly the pinned key: the fetched key material is imported into a fresh home,
  # only the key with the pinned fingerprint is exported into the keyring gpgv uses, and an empty export refuses.
  local dir home
  dir=$(dirname "$2"); home=$WORK/gnupg/$1
  [ -n "$7" ] && [ "$7" != - ] || refuse "UNPINNED_INPUT $1"
  install -d -m 0700 "$home"
  fetch "$6" "$dir/signing-key.asc"
  gpg --batch --quiet --homedir "$home" --import "$dir/signing-key.asc"
  gpg --batch --quiet --homedir "$home" --export "$7" > "$home/pinned.gpg"
  [ -s "$home/pinned.gpg" ] || refuse "SIGNING_KEY_NOT_PINNED $1"
  case "$3" in
    DETACHED)
      fetch "$4" "$2.sig"
      gpgv --keyring "$home/pinned.gpg" "$2.sig" "$2" || refuse "SIGNATURE $1";;
    DETACHED_UNCOMPRESSED)
      fetch "$4" "$2.sig"
      xz -dc "$2" | gpgv --keyring "$home/pinned.gpg" "$2.sig" - || refuse "SIGNATURE $1";;
    CHECKSUM_FILE)
      fetch "$5" "$dir/SHA256SUMS"
      fetch "$4" "$dir/SHA256SUMS.gpg"
      gpgv --keyring "$home/pinned.gpg" "$dir/SHA256SUMS.gpg" "$dir/SHA256SUMS" || refuse "SIGNATURE $1"
      local name line
      name=$(basename "$2")
      line=$(grep -E "^[0-9a-f]{64} [ *]${name//./\\.}\$" "$dir/SHA256SUMS") || refuse "CHECKSUM_MISSING $1"
      [ "$(printf '%s\n' "$line" | wc -l)" = 1 ] || refuse "CHECKSUM_AMBIGUOUS $1"
      (cd "$dir" && printf '%s\n' "$line" | sha256sum --check --strict --status -) || refuse "CHECKSUM $1";;
    *) refuse "SIGNATURE_KIND $1";;
  esac
}

# Step 1, the only networked step: fetch and verify every input. check-inputs refuses, before any download, an input
# whose sha256 is null unless it is PUBLISHER_SIGNED with a fingerprint; record-inputs then re-checks every pinned
# SHA-256 and size and writes the verified list the build record keeps.
fetch_inputs() {
  assemble check-inputs "$HERE/inputs.json" > "$WORK/inputs.tsv"
  local id file url sha size verification kind sig_url sum_url key_url fpr
  while IFS=$'\t' read -r id file url sha size verification kind sig_url sum_url key_url fpr; do
    install -d -m 0755 "$OUT/inputs/$id"
    fetch "$url" "$OUT/inputs/$id/$file"
    case "$verification" in
      SHA256_PINNED) [ "$sha" != - ] || refuse "UNPINNED_INPUT $id";;
      PUBLISHER_SIGNED) verify_signature "$id" "$OUT/inputs/$id/$file" "$kind" "$sig_url" "$sum_url" "$key_url" "$fpr";;
      *) refuse "VERIFICATION $id";;
    esac
  done < "$WORK/inputs.tsv"
  assemble record-inputs "$HERE/inputs.json" "$OUT/inputs" "$FACTS/inputs-verified.json"
  check_source_versions
}

# S2-R81 m3: a detached signature binds the bytes, not the release, so each signed source's own version file must name
# the pinned release before anything is built (INFERENCE: the two line formats; a mismatch fails closed).
check_source_versions() {
  install -d -m 0755 "$WORK/versions"
  tar -xJOf "$(input cpython Python-3.12.2.tar.xz)" Python-3.12.2/Include/patchlevel.h \
    > "$WORK/versions/cpython-patchlevel.h" || refuse 'SOURCE_VERSION cpython'
  grep -Eq '^#define[[:space:]]+PY_VERSION[[:space:]]+"3\.12\.2"$' "$WORK/versions/cpython-patchlevel.h" \
    || refuse 'SOURCE_VERSION cpython'
  tar -xJOf "$(input e2fsprogs "e2fsprogs-$E2FSPROGS_VERSION.tar.xz")" "e2fsprogs-$E2FSPROGS_VERSION/version.h" \
    > "$WORK/versions/e2fsprogs-version.h" || refuse 'SOURCE_VERSION e2fsprogs'
  grep -Eq '^#define[[:space:]]+E2FSPROGS_VERSION[[:space:]]+"1\.47\.0"$' "$WORK/versions/e2fsprogs-version.h" \
    || refuse 'SOURCE_VERSION e2fsprogs'
}

input() { printf '%s/inputs/%s/%s' "$OUT" "$1" "$2"; }

# Step 2: the kernel, from allnoconfig plus the committed fragment; the generated config is checked before anything
# else is built, so a missing or forbidden option fails the job before the run directory is kept.
check_config() {
  assemble check-config "$KSRC/.config" "$FRAGMENT" > "$FACTS/checks/config.json"
}

build_kernel() {
  install -d -m 0755 "$WORK/kernel"
  tar -xJf "$(input kernel linux-6.8.tar.xz)" -C "$WORK/kernel"
  export KBUILD_BUILD_TIMESTAMP="@$SOURCE_DATE_EPOCH" KBUILD_BUILD_USER=acceptance KBUILD_BUILD_HOST=acceptance
  make -C "$KSRC" ARCH=arm64 KCONFIG_ALLCONFIG="$FRAGMENT" allnoconfig > "$OUT/logs/kernel-config.log" 2>&1
  make -C "$KSRC" ARCH=arm64 olddefconfig >> "$OUT/logs/kernel-config.log" 2>&1
  check_config
  make -C "$KSRC" ARCH=arm64 -j"$(nproc)" Image > "$OUT/logs/kernel-build.log" 2>&1
  check_config
  cp "$KSRC/arch/arm64/boot/Image" "$OUT/kernel"
  cp "$KSRC/.config" "$OUT/kernel.config"
}

# Step 3: the fixed empty initramfs (an uncompressed newc archive holding only TRAILER!!!).
make_initramfs() {
  python3 -I -B "$APPLIANCE/make_initramfs.py" "$OUT/initramfs"
}

# Step 4: CPython 3.12.2 from its verified source, installed with SOURCE_DATE_EPOCH set so every .pyc is checked-hash.
check_pyc_flags() {
  [ "$1" = 3 ] || refuse 'check_pyc_flags expects 3'
  assemble check-pyc "$PY_ROOT$PY_PREFIX" > "$FACTS/checks/pyc.json"
}

build_python() {
  install -d -m 0755 "$WORK/python-src" "$WORK/ldd"
  tar -xJf "$(input cpython Python-3.12.2.tar.xz)" -C "$WORK/python-src"
  local pins='' name state
  for name in $PY_DISABLED_MODULES; do pins="$pins py_cv_module_$name=n/a"; done
  (cd "$WORK/python-src/Python-3.12.2" && ./configure --prefix="$PY_PREFIX" $PY_CONFIGURE_FLAGS $pins) \
    > "$OUT/logs/python-configure.log" 2>&1
  printf '%s\n' "--prefix=$PY_PREFIX $PY_CONFIGURE_FLAGS$pins" > "$FACTS/python-configure"
  # S2-R88's guard. Every module state configure printed, as "<name> <state>", is kept in logs/ and in the build record
  # (facts toolchain/python-modules); then each pinned module must report exactly n/a, else PYTHON_MODULE_PIN. The line
  # format, "checking for stdlib extension module <name>... <state>", is as OBSERVED in Task 19 run 3's
  # logs/python-configure.log (for example "... _scproxy... n/a", "... _sqlite3... yes"), not transcribed from CPython's
  # source; a line in any other form leaves its module absent, which refuses.
  sed -n 's/^checking for stdlib extension module \([^ ]*\)\.\.\. \(.*\)$/\1 \2/p' \
    "$OUT/logs/python-configure.log" > "$OUT/logs/python-modules.txt"
  cp "$OUT/logs/python-modules.txt" "$FACTS/toolchain/python-modules"
  for name in $PY_DISABLED_MODULES; do
    state=$(awk -v m="$name" '$1 == m { $1 = ""; sub(/^ /, ""); print }' "$OUT/logs/python-modules.txt")
    [ "$state" = n/a ] || refuse "PYTHON_MODULE_PIN $name ${state:-absent}"
  done
  make -C "$WORK/python-src/Python-3.12.2" -j"$(nproc)" > "$OUT/logs/python-build.log" 2>&1
  SOURCE_DATE_EPOCH=$SOURCE_DATE_EPOCH make -C "$WORK/python-src/Python-3.12.2" install DESTDIR="$PY_ROOT" \
    > "$OUT/logs/python-install.log" 2>&1
  # S2-R89/S2-R91: the trim, so the population fits the fixed 1 GiB image (Task 19 run 4). No static library may be
  # installed (PYTHON_STATIC_LIBRARY). The test suite is never installed (--disable-test-modules; run 4's configure log
  # line 676, "checking for --disable-test-modules... no") and must be absent. Each of PY_TRIM_PACKAGES must be a
  # directory and is removed; every optimized .pyc (opt-1, opt-2) is removed, and a pattern matching nothing refuses
  # (PYTHON_TRIM). Then the debug information of the program and of every lib-dynload module is stripped, before
  # python3 is copied from python3.12. Every .pyc left is still checked (check_pyc_flags 3).
  local lib="$PY_ROOT$PY_PREFIX/lib/python3.12" item found
  found=$(find "$PY_ROOT$PY_PREFIX" -name 'libpython*.a' -print)
  [ -z "$found" ] || refuse "PYTHON_STATIC_LIBRARY $found"
  [ ! -e "$lib/test" ] || refuse 'PYTHON_TRIM test is present'
  for item in $PY_TRIM_PACKAGES; do
    [ -d "$lib/$item" ] && [ ! -L "$lib/$item" ] || refuse "PYTHON_TRIM $item"
    rm -r "$lib/$item"
  done
  for item in opt-1 opt-2; do
    [ -n "$(find "$PY_ROOT$PY_PREFIX" -name "*.$item.pyc" -print -quit)" ] || refuse "PYTHON_TRIM *.$item.pyc"
    find "$PY_ROOT$PY_PREFIX" -name "*.$item.pyc" -type f -delete
  done
  strip --strip-debug "$PY_ROOT$PY_PREFIX/bin/python3.12" "$lib"/lib-dynload/*.so
  # bin/python3 is installed as a link to python3.12; the fixed member and installed path bin/python3 must be a regular
  # file (EXECUTABLE_MAPPING, the read-back), so the link is replaced by a copy of the program.
  [ -L "$PY_ROOT$PY_PREFIX/bin/python3" ] && [ -f "$PY_ROOT$PY_PREFIX/bin/python3.12" ] || refuse 'python3 layout'
  rm "$PY_ROOT$PY_PREFIX/bin/python3"
  cp -p "$PY_ROOT$PY_PREFIX/bin/python3.12" "$PY_ROOT$PY_PREFIX/bin/python3"
  check_pyc_flags 3
  # ldd transcripts, one per object, named exactly python3 and each lib-dynload module's file name (stdout only; the
  # check is step 6's, against the normalized root filesystem).
  ldd "$PY_ROOT$PY_PREFIX/bin/python3" > "$WORK/ldd/python3"
  local module
  for module in "$PY_ROOT$PY_PREFIX"/lib/python3.12/lib-dynload/*.so; do
    ldd "$module" > "$WORK/ldd/$(basename "$module")"
  done
}

# Step 5: the 16 helper samples. The UAPI headers come from the pinned tree; each C sample is built static against its
# nolibc with raw my_syscallN calls; the AArch32 sample is generated; check-elf-exec checks all 16 and writes the
# exceptions file (the two marked samples' SHA-256).
build_samples() {
  make -C "$KSRC" ARCH=arm64 headers_install INSTALL_HDR_PATH="$WORK/uapi" > "$OUT/logs/headers.log" 2>&1
  install -d -m 0755 "$WORK/samples"
  python3 -I -B -c 'import json, sys
for sample in json.load(open(sys.argv[1]))["samples"]:
    print(sample["id"], sample["source"], " ".join("-D" + d for d in sample["defines"]), sep="\t")' \
    "$APPLIANCE/helper-samples.json" > "$WORK/samples.tsv"
  local id source defines
  while IFS=$'\t' read -r id source defines; do
    case "$source" in
      *.c) gcc $SAMPLE_CFLAGS -include "$KSRC/tools/include/nolibc/nolibc.h" -I "$KSRC/tools/include/nolibc" \
             -I "$WORK/uapi/include" $defines -o "$WORK/samples/$id" "$TP/$source" -lgcc;;
      appliance/make_aarch32_sample.py) python3 -I -B "$APPLIANCE/make_aarch32_sample.py" "$WORK/samples/$id";;
      *) refuse "SAMPLE_SOURCE $id";;
    esac
  done < "$WORK/samples.tsv"
  assemble check-elf-exec "$WORK/samples" "$FACTS/exceptions.json" > "$FACTS/checks/elf-exec.json"
  cp -p "$WORK/samples"/* "$OUT/helper-samples/"
}

# Step 6: Ubuntu Base. The committed prune list is applied first (rulings S2-R78, S2-R81 I2): an input edit, not a
# normalization rule; each entry, in the admission report's normalized form, deletes exactly one member, with no
# recursion. Then the base pass of the four-rule normalization, then the unchanged root filesystem admission, which
# reports every refused member into the run directory before failing. A prune or base-pass refusal names its entry or
# member in logs/ (S2-R81 m9). The population root is created 0755 and owned 0:0, then the base is extracted into it.
normalize_base() {
  gzip -dc "$(input ubuntu-base ubuntu-base-24.04.3-base-arm64.tar.gz)" > "$WORK/ubuntu-base.tar"
  if ! python3 -I -B "$APPLIANCE/normalize_rootfs.py" prune "$WORK/ubuntu-base.tar" "$PRUNE_LIST" "$WORK/ubuntu-base-pruned.tar" \
      > "$OUT/logs/rootfs-prune.json" 2> "$OUT/logs/rootfs-prune.stderr.txt"; then
    cat "$OUT/logs/rootfs-prune.stderr.txt" >&2
    refuse 'ROOTFS_PRUNE (the entry: logs/rootfs-prune.stderr.txt)'
  fi
  if ! python3 -I -B "$APPLIANCE/normalize_rootfs.py" normalize "$WORK/ubuntu-base-pruned.tar" "$OUT/rootfs.tar" \
      > "$FACTS/normalize-base.json" 2> "$OUT/logs/normalize-base.stderr.txt"; then
    cat "$OUT/logs/normalize-base.stderr.txt" >&2
    refuse 'ROOTFS_NORMALIZATION (the member: logs/normalize-base.stderr.txt)'
  fi
  if ! assemble admit-rootfs "$OUT/rootfs.tar" "$FACTS/checks/rootfs-admission.json"; then
    cp "$FACTS/checks/rootfs-admission.json" "$OUT/rootfs-admission.json"
    refuse 'ROOTFS_ADMISSION (every refused member: rootfs-admission.json)'
  fi
  install -d -m 0755 -o 0 -g 0 "$POP"
  tar --numeric-owner -xpf "$OUT/rootfs.tar" -C "$POP"
  assemble check-ldd "$POP" "$PY_ROOT$PY_PREFIX" "$WORK/ldd"/* > "$FACTS/checks/ldd.json"
}

# Step 7: the population, as root. Then the two privilege markers, then the five base directory modes (S2-R87), then
# every mtime set to the epoch, then the check pass of the normalization over the whole population (its output must
# equal its input).
runtime_tar() {
  # A deterministic tar of one installed tree, member names relative to it, GNU format, uncompressed.
  (cd "$1" && find . -mindepth 1 -printf '%P\n' | sort > "$WORK/members.txt")
  tar --create --format=gnu --no-recursion --numeric-owner --owner=0 --group=0 --mtime="@$SOURCE_DATE_EPOCH" \
    --sort=name -C "$1" --verbatim-files-from --files-from="$WORK/members.txt" --file="$2"
}

populate() {
  local acc=$POP/opt/acceptance f
  install -d -m 0755 -o 0 -g 0 "$POP/opt" "$acc" "$acc/guest" "$acc/contracts" "$acc/appliance" "$acc/tests" \
    "$acc/tests/guest" "$acc/tests/fixtures" "$acc/runtime" "$acc/runtime/node" "$acc/runtime/python" \
    "$acc/runtime/chromium" "$acc/node_modules" "$acc/node_modules/playwright" "$acc/node_modules/playwright-core"
  install -d -m 0755 -o 0 -g 0 "$POP/proc" "$POP/sys" "$POP/run" "$POP/dev"
  # Runtimes (ruling S2-R77 Q1): node and chromium from their verified upstream archives, python from step 4.
  install -d -m 0755 "$WORK/node" "$WORK/chromium"
  tar -xJf "$(input node node-v24.21.0-linux-arm64.tar.xz)" -C "$WORK/node"
  cp -a "$WORK/node/node-v24.21.0-linux-arm64/." "$acc/runtime/node/"
  # S2-R94: npm leaves the Node tree before its tar and the population. Its TLS documentation carries a key-like marker
  # the unchanged SECRET_MATERIAL scan refuses (run 6's finalize), and no guest file uses npm or npx. Each listed path
  # must be there; the excluded files and links, sorted, are kept in logs/, and their count and SHA-256 become the
  # toolchain fact node-excluded, which finalize checks against its own upstream correspondence.
  for f in $NODE_EXCLUDED; do
    [ -e "$acc/runtime/node/$f" ] || [ -L "$acc/runtime/node/$f" ] || refuse "NODE_EXCLUDED $f"
  done
  (cd "$acc/runtime/node" && find $NODE_EXCLUDED \( -type f -o -type l \) -print | LC_ALL=C sort) \
    > "$OUT/logs/node-excluded.txt"
  printf 'count %s\nsha256 %s\n' "$(wc -l < "$OUT/logs/node-excluded.txt" | tr -d ' ')" \
    "$(sha256sum "$OUT/logs/node-excluded.txt" | cut -d' ' -f1)" > "$FACTS/toolchain/node-excluded"
  (cd "$acc/runtime/node" && rm -r $NODE_EXCLUDED)
  unzip -q "$(input chromium chromium-linux-arm64.zip)" -d "$WORK/chromium"
  cp -a "$WORK/chromium/chrome-linux/." "$acc/runtime/chromium/"
  cp -a "$PY_ROOT$PY_PREFIX/." "$acc/runtime/python/"
  # Playwright (Q6): the two verified npm tarballs, extracted with their package/ prefix stripped. No npm, no install
  # scripts.
  tar -xzf "$(input playwright playwright-1.58.2.tgz)" -C "$acc/node_modules/playwright" --strip-components=1
  tar -xzf "$(input playwright-core playwright-core-1.58.2.tgz)" -C "$acc/node_modules/playwright-core" \
    --strip-components=1
  # The payload: every file of guest/ (the set the guest code imports, GUEST_MODULES among them), the package manifest
  # browser.cjs and browser-worker.cjs read at load (S2-R81 I1), the two fixed probe dependencies, the contracts, the
  # manifest schema, the samples and their inventory, and the build epoch.
  for f in "$TP"/guest/*; do
    [ -f "$f" ] && [ ! -L "$f" ] || refuse "PAYLOAD $f"
    install -m 0644 -o 0 -g 0 "$f" "$acc/guest/"
  done
  chmod 0755 "$acc/guest/init.py"
  install -m 0644 -o 0 -g 0 "$TP/package.json" "$acc/package.json"
  install -m 0644 -o 0 -g 0 "$TP/tests/guest/confinement_probe.py" "$TP/tests/guest/probe_fixtures.py" "$acc/tests/guest/"
  install -m 0644 -o 0 -g 0 "$TP"/contracts/*.json "$acc/contracts/"
  install -m 0644 -o 0 -g 0 "$APPLIANCE/manifest.schema.json" "$acc/appliance/manifest.schema.json"
  install -m 0644 -o 0 -g 0 "$APPLIANCE/helper-samples.json" "$acc/tests/fixtures/helper-samples.json"
  install -m 0755 -o 0 -g 0 "$WORK/samples"/* "$acc/tests/fixtures/"
  printf '{"buildEpochMs":%s,"version":1}' "$BUILD_EPOCH_MS" > "$acc/guest/build-epoch.json"
  # The fixed empty resolver file (ruling S2-R77): a regular file, never a link.
  rm -f "$POP/etc/resolv.conf"
  install -m 0644 -o 0 -g 0 /dev/null "$POP/etc/resolv.conf"
  chown -R 0:0 "$acc"
  # BEGIN PRIVILEGE MARKERS
  chown 0:0 $POP/opt/acceptance/tests/fixtures/setuid-attempt
  chmod 4755 $POP/opt/acceptance/tests/fixtures/setuid-attempt
  setcap cap_net_raw+ep $POP/opt/acceptance/tests/fixtures/capability-attempt
  # END PRIVILEGE MARKERS
  # Option (b) (owner decision of 2026-12-02; ruling S2-R87): the base pass clears the sticky bit of tmp, var/tmp and
  # run/lock (left 0777) and the setgid bit of var/local and var/mail (left 0775); each becomes 0755 before the mtimes
  # are set, so the population manifest records 0755. Path-exact: a missing one, or a link, refuses. Owners unchanged.
  for f in tmp var/tmp run/lock var/local var/mail; do
    [ -d "$POP/$f" ] && [ ! -L "$POP/$f" ] || refuse "BASE_DIRECTORY $f"
  done
  chmod 0755 "$POP/tmp"
  chmod 0755 "$POP/var/tmp"
  chmod 0755 "$POP/run/lock"
  chmod 0755 "$POP/var/local"
  chmod 0755 "$POP/var/mail"
  find "$POP" -exec touch -h -d @$SOURCE_DATE_EPOCH {} +
  # The check pass over the whole population.
  tar --create --format=posix --pax-option='exthdr.name=%d/PaxHeaders/%f,delete=atime,delete=ctime' --xattrs \
    --xattrs-include='*' --numeric-owner --sort=name -C "$POP" --file="$WORK/population.tar" .
  python3 -I -B "$APPLIANCE/normalize_rootfs.py" normalize "$WORK/population.tar" "$WORK/population-checked.tar" \
    --exceptions "$FACTS/exceptions.json" > "$FACTS/normalize-check.json"
  # The runtime trees as deterministic tars (Q1, Q6): python.tar is uncompressed, as compare-builds reads it.
  runtime_tar "$acc/runtime/python" "$OUT/runtime/python.tar"
  runtime_tar "$acc/runtime/node" "$OUT/runtime/node.tar"
  runtime_tar "$acc/runtime/chromium" "$OUT/runtime/chromium.tar"
  runtime_tar "$acc/node_modules" "$OUT/runtime/playwright.tar"
}

# Step 8: the base image, from the fixed mke2fs argv (construct), with the population manifest and its record. The
# exact mke2fs binary construct ran is kept as OUT/tools/mke2fs (ruling S2-R82 N2): finalize pins the manifest's tool by
# its bytes, which must be construct.json's toolSHA256 in both runs. Before mke2fs, logs/population-sizes.txt gives each
# part's size (rulings S2-R89, S2-R91), so an image the population does not fit is quantified; logs/ reaches the Mac on
# failure.
part_size() {
  # One line of logs/population-sizes.txt: NAME, then du -s over the rest (one path, with any --exclude), in
  # apparent bytes and in allocated bytes.
  local name=$1; shift
  printf '%s\t%s\t%s\n' "$name" "$(du -s -B1 --apparent-size "$@" | cut -f1)" "$(du -s -B1 "$@" | cut -f1)"
}

construct_image() {
  local acc=$POP/opt/acceptance
  {
    printf 'part\tapparentBytes\tallocatedBytes\n'
    part_size base --exclude="$acc" "$POP"
    part_size node "$acc/runtime/node"
    part_size chromium "$acc/runtime/chromium"
    part_size python "$acc/runtime/python"
    part_size playwright "$acc/node_modules"
    part_size guest --exclude="$acc/runtime" --exclude="$acc/node_modules" "$acc"
    part_size total "$POP"
  } > "$OUT/logs/population-sizes.txt"
  # S2-R95 (Task 22): every directory a role view binds read-only (guest/confinement.py VIEW_BIND_SOURCES, read from the
  # copy the image installs) is a directory of the population, itself or through links inside it; else the build stops.
  assemble check-view-sources "$POP" "$POP/opt/acceptance/guest/confinement.py" > "$FACTS/checks/view-sources.json"
  local tool
  tool=$(command -v mke2fs)
  assemble construct --population "$POP" --base "$OUT/base" --epoch "$SOURCE_DATE_EPOCH" \
    --mke2fs "$tool" --manifest "$OUT/population-manifest.json" --record "$FACTS/construct.json"
  install -d -m 0755 "$OUT/tools"
  install -m 0644 "$tool" "$OUT/tools/mke2fs"
}

# Step 9: read back with debugfs, never a mount (S2-D20 B). The seven installed programs and readback.json; then the
# raw debugfs outputs the base image's listing is derived from, stdout and stderr each in its own file and kept exactly
# as debugfs wrote them (m8: a trailing blank line or a version banner is for the Mac-side parser, after Task 19's
# transcription).
read_back() {
  debugfs -R "dump -p /opt/acceptance/guest/browser-worker.cjs $OUT/readback/browser-worker.cjs" "$OUT/base"
  debugfs -R "dump -p /opt/acceptance/runtime/chromium/chrome $OUT/readback/chrome" "$OUT/base"
  debugfs -R "dump -p /opt/acceptance/guest/controller.cjs $OUT/readback/controller.cjs" "$OUT/base"
  debugfs -R "dump -p /opt/acceptance/runtime/node/bin/node $OUT/readback/node" "$OUT/base"
  debugfs -R "dump -p /opt/acceptance/guest/proxy.py $OUT/readback/proxy.py" "$OUT/base"
  debugfs -R "dump -p /opt/acceptance/runtime/python/bin/python3 $OUT/readback/python3" "$OUT/base"
  debugfs -R "dump -p /opt/acceptance/guest/verifier.cjs $OUT/readback/verifier.cjs" "$OUT/base"
  assemble readback "$OUT/base" "$OUT/readback"
  python3 -I -B -c 'import json, sys
entries = json.load(open(sys.argv[1]))["entries"]
paths = [e["path"] for e in entries] + ["/lost+found"]
if any(chr(34) in p or chr(92) in p for p in paths): sys.exit("UNQUOTABLE PATH")
with open(sys.argv[2], "x") as ls, open(sys.argv[3], "x") as ea:
    for e in entries + [{"path": "/lost+found", "type": "directory"}]:
        if e["type"] == "directory": ls.write("ls -p \"%s\"\n" % e["path"])
    for p in paths: ea.write("ea_list \"%s\"\n" % p)' \
    "$OUT/population-manifest.json" "$WORK/debugfs-ls.cmd" "$WORK/debugfs-ea.cmd"
  debugfs -f "$WORK/debugfs-ls.cmd" "$OUT/base" > "$OUT/debugfs/ls.txt" 2> "$OUT/debugfs/ls.stderr.txt"
  debugfs -f "$WORK/debugfs-ea.cmd" "$OUT/base" > "$OUT/debugfs/ea.txt" 2> "$OUT/debugfs/ea.stderr.txt"
  install -d -m 0755 "$WORK/rdump"
  (cd "$POP" && find . -mindepth 1 -maxdepth 1 -printf '%f\n' | sort; echo lost+found) > "$WORK/top-level.txt"
  grep -q '[[:space:]]' "$WORK/top-level.txt" && refuse 'TOP_LEVEL_NAME'
  local name
  while IFS= read -r name; do
    debugfs -R "rdump /$name $WORK/rdump" "$OUT/base" >> "$OUT/debugfs/rdump.stdout.txt" \
      2>> "$OUT/debugfs/rdump.stderr.txt"
  done < "$WORK/top-level.txt"
  tar --create --format=gnu --numeric-owner --owner=0 --group=0 --mtime="@$SOURCE_DATE_EPOCH" --sort=name \
    -C "$WORK/rdump" --file="$OUT/debugfs/contents.tar" .
}

# Step 10: the build record, from the run directory and the facts.
write_record() {
  assemble build-record "$OUT" "$FACTS" "$OUT/build-record.json"
}

# --- main: the ten steps in order (contract S5); every step after fetch_inputs runs with no network ------------------
if [ "${1:-}" = step ]; then
  STEP=$2; shift 2
  # S2-R81 m6: only the nine steps below.
  case "$STEP" in
    build_kernel|make_initramfs|build_python|build_samples|normalize_base|populate|construct_image|read_back|write_record) ;;
    *) refuse "STEP $STEP";;
  esac
  setup "$@"; "$STEP"; exit 0
fi
setup "$@"
start
fetch_inputs
unshare --net -- "$0" step build_kernel "$OUT" "$WORK"
unshare --net -- "$0" step make_initramfs "$OUT" "$WORK"
unshare --net -- "$0" step build_python "$OUT" "$WORK"
unshare --net -- "$0" step build_samples "$OUT" "$WORK"
unshare --net -- "$0" step normalize_base "$OUT" "$WORK"
unshare --net -- "$0" step populate "$OUT" "$WORK"
unshare --net -- "$0" step construct_image "$OUT" "$WORK"
unshare --net -- "$0" step read_back "$OUT" "$WORK"
unshare --net -- "$0" step write_record "$OUT" "$WORK"
