#!/usr/bin/env bash
# mayhem/build.sh — builds the sc fuzz harnesses, their standalone reproducers,
# upstream's own module tests and the known-answer program test.sh runs.
# Upstream sc is a set of standalone .c/.h modules with no installable library,
# so each module source is compiled straight into the binaries that use it.
# Outputs go to /mayhem/build-mayhem (covered by upstream's `**/build*` gitignore).
set -euo pipefail
[ -n "${SOURCE_DATE_EPOCH:-}" ] || unset SOURCE_DATE_EPOCH

: "${SANITIZER_FLAGS=-fsanitize=address,undefined -fno-sanitize-recover=all -fno-omit-frame-pointer}"
: "${DEBUG_FLAGS:=-g -gdwarf-3}"
: "${CC:=clang}" ; : "${CXX:=clang++}" ; : "${LIB_FUZZING_ENGINE:=-fsanitize=fuzzer}"
: "${MAYHEM_JOBS:=$(nproc)}"
: "${COVERAGE_FLAGS=}"
: "${SRC:=/mayhem}"

cd "$SRC"
OUT="$SRC/build-mayhem"
mkdir -p "$OUT/obj" "$OUT/test"

# name:dir:source-of-module
MODULES="ini:ini:sc_ini.c uri:uri:sc_uri.c str:string:sc_str.c buf:buffer:sc_buf.c size:sc:sc.c option:option:sc_option.c"

# lsan_off: leaks are not the bug class fuzzed here (SPEC §6.2 item 15).
# shellcheck disable=SC2086
$CC $SANITIZER_FLAGS $DEBUG_FLAGS -c mayhem/lsan_off.c -o "$OUT/obj/lsan_off.o"
# shellcheck disable=SC2086
$CC $SANITIZER_FLAGS $DEBUG_FLAGS -c "$STANDALONE_FUZZ_MAIN" -o "$OUT/obj/standalone_main.o"

for m in $MODULES; do
  IFS=: read -r name dir srcf <<<"$m"
  # 1) the module itself, sanitized + DWARF 3
  # shellcheck disable=SC2086
  $CC -std=c99 -D_GNU_SOURCE $SANITIZER_FLAGS $DEBUG_FLAGS -fsanitize=fuzzer-no-link \
      -I"$dir" -c "$dir/$srcf" -o "$OUT/obj/sc_$name.o"
  # shellcheck disable=SC2086
  $CC $SANITIZER_FLAGS $DEBUG_FLAGS -I"$dir" -c "mayhem/harnesses/fuzz_$name.c" \
      -fsanitize=fuzzer-no-link -o "$OUT/obj/fuzz_$name.o"
  # 2) fuzzer + standalone reproducer
  # shellcheck disable=SC2086
  $CC $SANITIZER_FLAGS $DEBUG_FLAGS $LIB_FUZZING_ENGINE "$OUT/obj/fuzz_$name.o" \
      "$OUT/obj/sc_$name.o" "$OUT/obj/lsan_off.o" -lm -o "$OUT/fuzz_$name"
  # shellcheck disable=SC2086
  $CC $SANITIZER_FLAGS $DEBUG_FLAGS "$OUT/obj/standalone_main.o" "$OUT/obj/fuzz_$name.o" \
      "$OUT/obj/sc_$name.o" "$OUT/obj/lsan_off.o" -lm -o "$OUT/fuzz_$name-standalone"
done

# 3) Tests with NORMAL flags: ALL of upstream's tests, built by upstream's own CMake the way
#    its CI does (Debug, SC_BUILD_TEST=ON, SC_USE_WRAP=ON: on Linux each test gets its
#    -D limits plus -DSC_HAVE_WRAP -fno-builtin -Wl,--wrap=... libc-failure mocks), out of
#    tree in build-mayhem/cmake. test.sh runs them with ctest (22 tests). Then the
#    known-answer program.
cmake -S . -B "$OUT/cmake" -DCMAKE_BUILD_TYPE=Debug -DSC_BUILD_TEST=ON -DSC_USE_WRAP=ON \
      -DCMAKE_C_FLAGS="${COVERAGE_FLAGS}"
cmake --build "$OUT/cmake" -j"$MAYHEM_JOBS"
# shellcheck disable=SC2086
$CC -std=c99 -D_GNU_SOURCE -O1 -g $COVERAGE_FLAGS -Iini -Iuri -Istring -Ibuffer -Isc -Ioption \
    mayhem/kat.c ini/sc_ini.c uri/sc_uri.c string/sc_str.c buffer/sc_buf.c sc/sc.c \
    option/sc_option.c -lm -o "$OUT/test/kat"
echo "build.sh: done"
