#!/usr/bin/env bash
#
# mayhem/build.sh — build mavlink-router's fuzz harnesses and its gtest suite.
#
# Upstream builds with meson; the base image has no meson, and the build is a flat list of C++
# sources with no generated code beyond config.h and git_version.h (both reproduced below from
# meson.build / src/version.h.in), so this compiles the same sources directly:
#   - the router sources (src/*.cpp minus main.cpp/tests, src/common/*.cpp) with $SANITIZER_FLAGS,
#     $DEBUG_FLAGS and SanitizerCoverage, into mayhem/build/fuzz/libmavlink-router.a
#   - src/main.cpp a second time with -Dmain=router_main for fuzz_config / fuzz_cli
#   - the same sources with NORMAL flags + src/endpoints_test.cpp / src/mainloop_test.cpp against
#     the Debian libgtest-dev static libs, into mayhem/build/test/ (mayhem/test.sh runs them)
# MAVLink headers come from the modules/mavlink_c_library_v2 submodule (checked out by CI).
# All outputs are under mayhem/build/ (gitignored by mayhem/.gitignore); re-running rebuilds.
set -euo pipefail

[ -n "${SOURCE_DATE_EPOCH:-}" ] || unset SOURCE_DATE_EPOCH

: "${SANITIZER_FLAGS=-fsanitize=address,undefined -fno-sanitize-recover=all -fno-omit-frame-pointer}"
: "${DEBUG_FLAGS:=-g -gdwarf-3}"
: "${CC:=clang}" ; : "${CXX:=clang++}" ; : "${LIB_FUZZING_ENGINE:=-fsanitize=fuzzer}"
: "${MAYHEM_JOBS:=$(nproc)}"
: "${COVERAGE_FLAGS=}"
: "${SRC:=/mayhem}"
: "${STANDALONE_FUZZ_MAIN:=/opt/mayhem/StandaloneFuzzTargetMain.c}"
export SANITIZER_FLAGS DEBUG_FLAGS CC CXX LIB_FUZZING_ENGINE MAYHEM_JOBS COVERAGE_FLAGS

cd "$SRC"

MAV_INC="$SRC/modules/mavlink_c_library_v2/ardupilotmega"
if [ ! -f "$MAV_INC/mavlink.h" ]; then
  echo "missing $MAV_INC/mavlink.h — check out the modules/mavlink_c_library_v2 submodule" >&2
  exit 1
fi

B="$SRC/mayhem/build"
GEN="$B/gen"
mkdir -p "$GEN" "$B/fuzz" "$B/test"

# config.h as meson.build's configure_file() would write it.
have_aio_init=0
if printf '#include <aio.h>\nint main(void){(void)aio_init;return 0;}\n' \
     | $CC -x c -fsyntax-only - 2>/dev/null; then have_aio_init=1; fi
cat > "$GEN/config.h.new" <<EOF
#pragma once
#define BINDIR "/usr/bin"
#define HAVE_DECL_AIO_INIT $have_aio_init
#define HAVE_WADDRESS_OF_PACKED_MEMBER 1
#define PACKAGE "mavlink-router"
#define VERSION "3"
EOF
cmp -s "$GEN/config.h.new" "$GEN/config.h" || mv "$GEN/config.h.new" "$GEN/config.h"
rm -f "$GEN/config.h.new"
# git_version.h from src/version.h.in (meson's vcs_tag); a fixed tag keeps the build reproducible.
sed 's/@VCS_TAG@/mayhem/' src/version.h.in > "$GEN/git_version.h"

LIB_SRCS=(src/autolog.cpp src/binlog.cpp src/dedup.cpp src/endpoint.cpp src/git_version.cpp
          src/logendpoint.cpp src/mainloop.cpp src/pollable.cpp src/timeout.cpp src/ulog.cpp
          src/tlog.cpp src/common/conf_file.cpp src/common/log.cpp src/common/util.cpp
          src/common/xtermios.cpp)
CPPFLAGS=(-std=gnu++14 -D_GNU_SOURCE -include "$GEN/config.h" -I"$GEN" -I"$SRC/src" -I"$MAV_INC"
          -Wno-address-of-packed-member)

# compile_set <outdir> <flags...> : compile LIB_SRCS + main.cpp(as router_main) in parallel
compile_set() {
  local out="$1"; shift
  local flags="$*"
  export out flags CXX
  export CPPFLAGS_STR="${CPPFLAGS[*]}"
  printf '%s\n' "${LIB_SRCS[@]}" | xargs -P "$MAYHEM_JOBS" -I{} bash -c '
    s="{}"; o="$out/$(echo "$s" | tr / _).o"
    $CXX $CPPFLAGS_STR $flags -c "$s" -o "$o"'
  rm -f "$out/libmavlink-router.a"
  ar rcs "$out/libmavlink-router.a" "$out"/src_*.o
  # main.cpp as a callable router_main() for the harnesses (kept out of the archive).
  $CXX ${CPPFLAGS[*]} $flags -Dmain=router_main -c src/main.cpp -o "$out/main_router.o"
}

# 1) Sanitized + coverage-instrumented project build.
# UBSan's `alignment` check is relaxed (only that one): the router reads every MAVLink payload by
# casting rx_buf + 10 (the v2 header size) to the generated mavlink_*_t structs, which clang lays out
# 4/8-byte aligned (e.g. autolog.cpp:45 `(mavlink_heartbeat_t *)buffer->curr.payload`), so UBSan
# halts on the first heartbeat of almost every input. Benign on the x86 hosts we fuzz on; ASan and
# the rest of UBSan stay on and halting.
FUZZ_FLAGS="-O1 $SANITIZER_FLAGS $DEBUG_FLAGS -fsanitize=fuzzer-no-link"
case "$SANITIZER_FLAGS" in *undefined*) FUZZ_FLAGS="$FUZZ_FLAGS -fno-sanitize=alignment" ;; esac
compile_set "$B/fuzz" $FUZZ_FLAGS
FUZZLIB="$B/fuzz/libmavlink-router.a"

$CXX $SANITIZER_FLAGS $DEBUG_FLAGS -c mayhem/lsan_off.cc -o "$B/fuzz/lsan_off.o"
$CC $SANITIZER_FLAGS $DEBUG_FLAGS -c "$STANDALONE_FUZZ_MAIN" -o "$B/fuzz/standalone_main.o"
LIBS=(-lrt -lpthread -lm)

# 2) Harnesses: fuzzer + -standalone reproducer for each.
build_harness() { # name source extra-flags... ; extra objects via $EXTRA_OBJS
  local name="$1" src="$2"; shift 2
  $CXX ${CPPFLAGS[*]} $FUZZ_FLAGS "$@" -c "$src" -o "$B/fuzz/$name.o"
  $CXX $SANITIZER_FLAGS $DEBUG_FLAGS $LIB_FUZZING_ENGINE "$B/fuzz/$name.o" ${EXTRA_OBJS:-} \
    "$FUZZLIB" "$B/fuzz/lsan_off.o" "${LIBS[@]}" -o "$SRC/$name"
  $CXX $SANITIZER_FLAGS $DEBUG_FLAGS "$B/fuzz/standalone_main.o" "$B/fuzz/$name.o" ${EXTRA_OBJS:-} \
    "$FUZZLIB" "$B/fuzz/lsan_off.o" "${LIBS[@]}" -o "$SRC/$name-standalone"
}
EXTRA_OBJS= build_harness fuzz_stream mayhem/harnesses/fuzz_stream.cpp -DFUZZ_DIALECT=Auto -DFUZZ_TLOG=1 -DFUZZ_CRC_MUTATOR
EXTRA_OBJS= build_harness fuzz_ulog mayhem/harnesses/fuzz_stream.cpp -DFUZZ_DIALECT=Common -DFUZZ_CRC_MUTATOR
EXTRA_OBJS= build_harness fuzz_binlog mayhem/harnesses/fuzz_stream.cpp -DFUZZ_DIALECT=Ardupilotmega -DFUZZ_CRC_MUTATOR
EXTRA_OBJS="$B/fuzz/main_router.o" build_harness fuzz_config mayhem/harnesses/fuzz_main.cpp
EXTRA_OBJS="$B/fuzz/main_router.o" build_harness fuzz_cli mayhem/harnesses/fuzz_main.cpp -DFUZZ_CLI

# 3) Upstream gtest suite with NORMAL flags (meson's buildtype=debugoptimized: -O2 -g).
TEST_FLAGS="-O2 -g $COVERAGE_FLAGS"
compile_set "$B/test" $TEST_FLAGS
for t in endpoints_test mainloop_test; do
  $CXX ${CPPFLAGS[*]} $TEST_FLAGS -c "src/$t.cpp" -o "$B/test/$t.o"
  $CXX $TEST_FLAGS "$B/test/$t.o" "$B/test/libmavlink-router.a" -lgtest_main -lgtest \
    "${LIBS[@]}" -o "$B/test/$t"
done
# The daemon itself, normal flags (used by test.sh for a config-parsing known-answer check).
$CXX $TEST_FLAGS -c src/main.cpp ${CPPFLAGS[*]} -o "$B/test/main.o"
$CXX $TEST_FLAGS "$B/test/main.o" "$B/test/libmavlink-router.a" "${LIBS[@]}" -o "$B/test/mavlink-routerd"

echo "build.sh: done"
