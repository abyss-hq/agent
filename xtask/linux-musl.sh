#!/usr/bin/env bash
# Called by cargo xtask package --target. Keep the C++ archive in the build
# tree so the toolchain's shared libraries cannot leak into the agent.
set -euo pipefail
target=$1
out=$2/$target
shift 2
case "$target" in
    x86_64-unknown-linux-musl) machine=X86-64 ;;
    aarch64-unknown-linux-musl) machine=AArch64 ;;
    *) echo "Unsupported musl target" >&2; exit 2 ;;
esac

export LC_ALL=C
# Toolchains name their programs after the whole target or without the vendor.
prefix=$target
command -v "$prefix-gcc" >/dev/null || prefix=${target%%-*}-linux-musl
name=${target//-/_}
for tool in gcc g++ ar ranlib; do
    command -v "$prefix-$tool" >/dev/null || { echo "Missing $prefix-$tool in PATH" >&2; exit 1; }
done
cc=$(command -v "$prefix-gcc")
cxx=$(command -v "$prefix-g++")
export "CC_$name=$cc" "CXX_$name=$cxx" "AR_$name=$prefix-ar" "RANLIB_$name=$prefix-ranlib"
export "CARGO_TARGET_${name^^}_LINKER=$cc"
sysroot=$("$cc" -print-sysroot)
test -n "$sysroot" && test -d "$sysroot" || { echo "Missing musl sysroot" >&2; exit 1; }
export BORING_BSSL_SYSROOT="$(realpath "$sysroot")"
export "BINDGEN_EXTRA_CLANG_ARGS_$name=--sysroot=$BORING_BSSL_SYSROOT"

archive=$("$cxx" -print-file-name=libstdc++.a)
test -f "$archive" || { echo "Missing musl libstdc++.a" >&2; exit 1; }
mkdir -p "$out/native-libs"
ln -sfn "$(realpath "$archive")" "$out/native-libs/libstdc++.a"
# --target limits these flags to target crates. Preserve any explicit
# sysroot supplied by a caller using a separate Rust std installation.
flags="CARGO_TARGET_${name^^}_RUSTFLAGS"
extra=${RUSTFLAGS:-${!flags:-}}
sep=$'\x1f'
encoded=${CARGO_ENCODED_RUSTFLAGS:-${extra// /$sep}}
export CARGO_ENCODED_RUSTFLAGS="${encoded:+$encoded$sep}-Ctarget-feature=+crt-static${sep}-Clink-arg=-static-libstdc++${sep}-Lnative=$out/native-libs"
"$@" --target-dir "${out%/*}"

binary="$out/release/abyssd"
header=$(readelf -h "$binary")
programs=$(readelf -l "$binary")
dynamic=$(readelf -d "$binary")
if [[ $header != *"$machine"* || $programs == *INTERP* || $dynamic == *NEEDED* ]]; then
    echo "Expected a static $machine executable at $binary" >&2
    exit 1
fi
