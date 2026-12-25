#!/usr/bin/env bash
# Sets up the packers that run on Linux: PEzor and the four UPX versions with an ultra-brute mode.
# For a Linux machine (Ubuntu 26.04) and for the WSL distribution of a Windows packing host.
#
#   sudo ops/setup_linux_packer.sh                 install or repair everything, then check it
#   sudo ops/setup_linux_packer.sh --only pezor    only PEzor (this is what WSL needs)
#   sudo ops/setup_linux_packer.sh --only upx      only UPX and the Python tools of the runner
#   sudo ops/setup_linux_packer.sh --check         change nothing, only check
#
# Can be run again at any time: a finished step is skipped, an unfinished one is done again. Every source is pinned to a
# commit or a SHA-256, so two machines get the same tools.
set -Eeuo pipefail

PEZOR_DIR=/opt/PEzor
SGN_DIR=/root/sgn
STAMPS=/var/lib/linux-packer
REPO="$(cd "$(dirname "${BASH_SOURCE[0]}")/.." && pwd)"

PEZOR_COMMIT=b4e5927775de49735e22dc4b352b7e45d750cb15
SYSCALL_COMMIT=24238544b510d8f85ca38de3a43bc41fa8cfe380
DONUT_COMMIT=47758d787209dd1744f58c140102ac91b649df16
KEYSTONE_COMMIT=0d9567f08c0c23e8f604b2cad3d49450c93cfb40
WCLANG_COMMIT=8bbb475cde107e316142c0d2039886167c54b540
SGN_COMMIT=98d40a9d3113616e48b77f0dae2112994c0e534b   # tag 2.0; later versions have other options than PEzor.sh passes
BEACON_URL=https://hstechdocs.helpsystems.com/manuals/cobaltstrike/current/userguide/content/beacon.h
BEACON_SHA=7f758c1c287c42d190cbae7abeae2dc3d5a802ecaf252474c8d02d418dacbfba
XORTOOL_VERSION=1.1.0
UV_VERSION=0.14.0
CLANG_VERSION=21.1    # the compilers that built the published PEzor files; others give other code
MINGW_VERSION=13.2

# version | SHA-256 of the release archive | SHA-256 of the program
UPX_RELEASES="
3.95 b5d6856b89dd696138ad8c7245a8f0dae4b76f41b5a31c7c43a21bc72c479c4e 53948ce6b2365f572bf64f69aa004463719772545e2320f8f8050257a104c143
3.96 ac75f5172c1c530d1b5ce7215ca9e94586c07b675a26af3b97f8421b8b8d413d b97d182d9718fd7fd608fa2ce3375a15f479c73415b51999dcb5fea72646f53c
4.2.4 75cab4e57ab72fb4585ee45ff36388d280c7afd72aa03e8d4b9c3cbddb474193 746af4b1b8c230641d772d6a1ba645f606ac1e7a43951247477f239f29346fad
5.1.0 946b7269d0f7fcc1c5da0f771ea7fe9c0fed3534cf41d285980830019b4bc95e f6ca3fd8882f097d61d13b7ff194958145c95320c2fe7e5e0a0292e70d044fd2
"

say()  { printf '\n== %s\n' "$*"; }
die()  { printf 'ERROR: %s\n' "$*" >&2; exit 1; }
trap 'printf "ERROR: line %s failed: %s\nRun the script again after fixing the cause; finished steps are skipped.\n" "$LINENO" "$BASH_COMMAND" >&2' ERR

usage() { sed -n '2,11s/^# \{0,1\}//p' "$0"; }

ONLY=all CHECK=no
while [ $# -gt 0 ]; do
    case "$1" in
        --only) [ $# -ge 2 ] || die "--only needs pezor or upx"; ONLY=$2; shift ;;
        --check) CHECK=yes ;;
        -h|--help) usage; exit 0 ;;
        *) usage; die "unknown option $1" ;;
    esac
    shift
done
case "$ONLY" in all|pezor|upx) ;; *) die "--only takes pezor or upx, not $ONLY" ;; esac
wants() { [ "$ONLY" = all ] || [ "$ONLY" = "$1" ]; }

[ "$(id -u)" = 0 ] || die "run it as root: sudo $0"
[ "$(uname -m)" = x86_64 ] || die "needs an x86-64 machine"
export HOME=/root GOPATH=/root/go DEBIAN_FRONTEND=noninteractive PIP_BREAK_SYSTEM_PACKAGES=1 PIP_ROOT_USER_ACTION=ignore
export CMAKE_POLICY_VERSION_MINIMUM=3.5   # newer CMake refuses the old project files of keystone and wclang
export PATH="/usr/local/bin:$PATH:$GOPATH/bin:$PEZOR_DIR:$PEZOR_DIR/deps/donut:$PEZOR_DIR/deps/wclang/_prefix_PEzor_/bin"

sha_is() { [ -f "$2" ] && [ "$(sha256sum "$2" | cut -d' ' -f1)" = "$1" ]; }

fetch() {   # sha256 url file: only a complete file with the right content gets its name
    sha_is "$1" "$3" && return
    curl -fsSL --retry 5 --retry-delay 5 -o "$3.part" "$2"
    sha_is "$1" "$3.part" || die "$2 has other content than expected ($(sha256sum "$3.part" | cut -d' ' -f1))"
    mv "$3.part" "$3"
}

at_commit() { [ "$(git -C "$1" rev-parse HEAD 2>/dev/null)" = "$2" ]; }

checkout() {   # folder url commit
    [ -d "$1/.git" ] || git init -q "$1"
    at_commit "$1" "$3" && return
    git -C "$1" fetch -q --depth 1 "$2" "$3"
    git -C "$1" checkout -q -f FETCH_HEAD
    at_commit "$1" "$3" || die "$1 is not at commit $3"
}

step() {   # name version file function: runs the function unless this version is finished and its file is there
    if [ "$(cat "$STAMPS/$1" 2>/dev/null)" = "$2" ] && [ -e "$3" ]; then echo "$1: already there"; return; fi
    say "$1"
    rm -f "$STAMPS/$1"
    "$4"
    [ -e "$3" ] || die "$1 did not produce $3"
    echo "$2" > "$STAMPS/$1"
}

install_packages() {
    local want=(ca-certificates curl git xz-utils file python3 python3-pip) miss=() p
    if wants pezor; then
        want+=(build-essential cmake autotools-dev wget unzip clang golang mingw-w64 libcapstone-dev libssl-dev cowsay
               mono-devel wine64-tools)
    fi
    for p in "${want[@]}"; do
        [ "$(dpkg-query -W -f '${db:Status-Status}' "$p" 2>/dev/null)" = installed ] || miss+=("$p")
    done
    if [ ${#miss[@]} = 0 ]; then echo "packages: already there"; return; fi
    say "packages: ${miss[*]}"
    apt-get -o DPkg::Lock::Timeout=600 update -q
    apt-get -o DPkg::Lock::Timeout=600 install -y -q "${miss[@]}"
}

hold_compilers() {   # an automatic update in the middle of a run would change what PEzor produces
    local names
    names="$(dpkg-query -W -f '${Package} ${db:Status-Status}\n' 'clang*' 'llvm*' '*mingw-w64*' 2>/dev/null | awk '$2 == "installed" {print $1}')"
    # shellcheck disable=SC2086
    apt-mark hold $names > /dev/null
}

build_syscall() {
    checkout "$PEZOR_DIR/deps/inline_syscall" https://github.com/JustasMasiulis/inline_syscall.git "$SYSCALL_COMMIT"
    sed -i '/#include <intrin.h>/d' "$PEZOR_DIR/deps/inline_syscall/include/in_memory_init.hpp"   # as in PEzor's install.sh
}
build_donut() {
    checkout "$PEZOR_DIR/deps/donut" https://github.com/TheWover/donut.git "$DONUT_COMMIT"
    make -C "$PEZOR_DIR/deps/donut"
}
build_keystone() {
    local d="$PEZOR_DIR/deps/keystone"
    checkout "$d" https://github.com/keystone-engine/keystone.git "$KEYSTONE_COMMIT"
    cmake -S "$d" -B "$d/build" -DCMAKE_BUILD_TYPE=Release -DBUILD_SHARED_LIBS=OFF -DLLVM_TARGETS_TO_BUILD=X86 -G "Unix Makefiles"
    make -C "$d/build" -j "$(nproc)"
    make -C "$d/build" install
}
build_sgn() {
    checkout "$SGN_DIR" https://github.com/EgeBalci/sgn.git "$SGN_COMMIT"
    (cd "$SGN_DIR" && go build -o "$GOPATH/bin/sgn" .)
}
build_wclang() {
    local d="$PEZOR_DIR/deps/wclang"
    checkout "$d" https://github.com/tpoechtrager/wclang.git "$WCLANG_COMMIT"
    (cd "$d" && cmake -DCMAKE_INSTALL_PREFIX=_prefix_PEzor_ . && make && make install)
}
install_xortool() { pip3 install --quiet "xortool==$XORTOOL_VERSION"; }
install_uv() { pip3 install --quiet "uv==$UV_VERSION"; }

install_pezor() {
    checkout "$PEZOR_DIR" https://github.com/phra/PEzor.git "$PEZOR_COMMIT"
    mkdir -p "$PEZOR_DIR/deps" "$GOPATH/bin"
    step xortool "$XORTOOL_VERSION" /usr/local/bin/xortool-xor install_xortool
    step inline_syscall "$SYSCALL_COMMIT" "$PEZOR_DIR/deps/inline_syscall/include/in_memory_init.hpp" build_syscall
    step donut "$DONUT_COMMIT" "$PEZOR_DIR/deps/donut/donut" build_donut
    step keystone "$KEYSTONE_COMMIT" /usr/local/lib/libkeystone.a build_keystone
    step sgn "$SGN_COMMIT" "$GOPATH/bin/sgn" build_sgn
    step wclang "$WCLANG_COMMIT" "$PEZOR_DIR/deps/wclang/_prefix_PEzor_/bin/i686-w64-mingw32-clang++" build_wclang
    fetch "$BEACON_SHA" "$BEACON_URL" "$PEZOR_DIR/beacon.h"
    chmod +x "$PEZOR_DIR/PEzor.sh"
    ln -fs PEzor.sh "$PEZOR_DIR/PEzor"
}

install_upx() {
    local version archive program dir tmp
    while read -r version archive program; do
        [ -n "$version" ] || continue
        dir="$REPO/packers/upx/linux/v$version"
        if sha_is "$program" "$dir/upx"; then echo "upx $version: already there"; continue; fi
        say "upx $version"
        mkdir -p "$dir"
        tmp="$(mktemp -d)"
        fetch "$archive" "https://github.com/upx/upx/releases/download/v$version/upx-$version-amd64_linux.tar.xz" "$tmp/upx.tar.xz"
        tar -xJf "$tmp/upx.tar.xz" -C "$tmp"
        # The program must be called "upx": it starts its messages with its own name, and the manifest looks for "upx: ".
        install -m 755 "$tmp/upx-$version-amd64_linux/upx" "$dir/upx"
        rm -rf "$tmp"
    done <<< "$UPX_RELEASES"
    step uv "$UV_VERSION" /usr/local/bin/uv install_uv
}

BAD=0
ok()  { printf 'ok       %s\n' "$*"; }
bad() { printf 'MISSING  %s\n' "$*"; BAD=$((BAD + 1)); }
expect() { local what=$1; shift; if "$@" >/dev/null 2>&1; then ok "$what"; else bad "$what"; fi; }

check_pezor() {
    local d=$PEZOR_DIR/deps v t name flags mode
    expect "PEzor ${PEZOR_COMMIT:0:8}" at_commit "$PEZOR_DIR" "$PEZOR_COMMIT"
    expect "inline_syscall ${SYSCALL_COMMIT:0:8}" at_commit "$d/inline_syscall" "$SYSCALL_COMMIT"
    expect "donut ${DONUT_COMMIT:0:8}" at_commit "$d/donut" "$DONUT_COMMIT"
    expect "keystone ${KEYSTONE_COMMIT:0:8}" at_commit "$d/keystone" "$KEYSTONE_COMMIT"
    expect "wclang ${WCLANG_COMMIT:0:8}" at_commit "$d/wclang" "$WCLANG_COMMIT"
    expect "sgn ${SGN_COMMIT:0:8}" at_commit "$SGN_DIR" "$SGN_COMMIT"
    expect "beacon.h" sha_is "$BEACON_SHA" "$PEZOR_DIR/beacon.h"
    for t in donut sgn mcs xortool-xor i686-w64-mingw32-clang++ i686-w64-mingw32-g++; do expect "$t" command -v "$t"; done
    v="$(clang -dumpversion 2>/dev/null || true)"
    case "$v" in "$CLANG_VERSION"*) ok "clang $v" ;; *) bad "clang $CLANG_VERSION (found '${v:-none}')" ;; esac
    v="$(i686-w64-mingw32-gcc -dumpfullversion 2>/dev/null | cut -d- -f1 || true)"
    case "$v" in "$MINGW_VERSION"*|13-*|13) ok "mingw gcc $v" ;; *) bad "mingw gcc $MINGW_VERSION (found '${v:-none}')" ;; esac
    [ "$BAD" = 0 ] || return 0

    # One small program through every mode of the manifest.
    t="$(mktemp -d)"
    echo 'int main(void){return 7;}' > "$t/small.c"
    i686-w64-mingw32-gcc -s -o "$t/small.exe" "$t/small.c"
    while read -r name flags; do
        read -ra mode <<< "$flags"
        if bash "$REPO/wrapper/pezor_wrap.sh" "${mode[@]}" "$t/small.exe" "$t/$name.exe" > "$t/$name.log" 2>&1 \
                && [[ "$(file "$t/$name.exe")" == *"PE32 executable"*386* ]]; then
            ok "PEzor $name"
        else
            bad "PEzor $name: $(tail -n 3 "$t/$name.log" | tr '\n' ' ')"
        fi
    done <<'MODES'
default -32
self_inject -32 -self -text
unhook -32 -unhook
sgn -32 -sgn
antidebug -32 -antidebug
full_evasion -32 -sgn -unhook -antidebug -text
sleep -32 -sleep=10
MODES
    rm -rf "$t"
}

check_upx() {
    local version archive program
    while read -r version archive program; do
        [ -n "$version" ] && expect "upx $version" sha_is "$program" "$REPO/packers/upx/linux/v$version/upx"
    done <<< "$UPX_RELEASES"
    expect "uv" uv --version
}

if [ "$CHECK" = no ]; then
    mkdir -p "$STAMPS"
    exec 9> "$STAMPS/lock"
    flock -n 9 || die "the script is already running"
    install_packages
    if wants pezor; then hold_compilers; install_pezor; fi
    if wants upx; then install_upx; fi
fi

say "check"
if wants pezor; then check_pezor; fi
if wants upx; then check_upx; fi
if [ "$BAD" != 0 ]; then trap - ERR; echo; echo "$BAD problem(s)."; exit 1; fi
echo; echo "Everything is in place."
