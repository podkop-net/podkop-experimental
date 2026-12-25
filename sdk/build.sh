#!/bin/sh
# Builds the packages podkop-exp and podkop-exp-full (the two build variants of podkop/Makefile)
# for one architecture inside an image openwrt/sdk (the CI job "podkop" runs it for each
# architecture of the matrix, sdk/gen-matrix.py):
#
#   docker run --rm --user root -e PODKOP_VERSION=0.8.0 -v <repo>:/src:ro -v <out>:/out \
#     [-v <cache>:/builder/dl] openwrt/sdk:<target>-<subtarget>-v<release> sh /src/sdk/build.sh
#
# Output: /out/podkop-exp-<version>-r<N>-<pkgarch>.<ipk|apk> and
# /out/podkop-exp-full-<version>-r<N>-<pkgarch>.<ipk|apk>, "_" of the architecture written as "-"
# (the names of the release, which install.sh looks for), and /out/build.log.
# NaiveProxy in podkop-exp-full is linked with lld (podkop/Makefile): for the architectures of
# podkop/naive.pkgarchs this script fetches the lld of Chromium's clang package, the toolchain
# cronet is built with, into the download cache (/builder/dl).
set -eu
SRC=${SRC:-/src}
OUT=${OUT:-/out}
# the architectures of NaiveProxy are part of the source: without the list every podkop-exp-full
# would be built without NaiveProxy, and nothing below would notice
[ -s "$SRC/podkop/naive.pkgarchs" ] || {
	echo "$SRC/podkop/naive.pkgarchs is missing or empty: podkop-exp-full would have no NaiveProxy on any architecture" >&2
	exit 1
}
# The lld for the link of NaiveProxy: the values of podkop-engine's versions.env for the
# podkop-engine go.mod pins (Chromium's clang package of the cronet version of its cronet-go,
# from Google Storage). A new cronet-go in the engine may need a new one.
LLD_URL=https://commondatastorage.googleapis.com/chromium-browser-clang/Linux_x64/clang-llvmorg-23-init-10931-g20b6ec66-11.tar.xz
LLD_SHA256=de584381536aa5ba2403033c4f8b70f3c39c2e5d7fa87c953b7fd8bfbba0ee2a

if [ "$(id -u)" = 0 ]; then
	# the download cache CI restores belongs to the runner: Go must add modules to it
	[ -d /builder/dl ] && chown -R buildbot:buildbot /builder/dl
	chown buildbot:buildbot "$OUT"
	exec runuser -u buildbot -- env HOME=/builder SRC="$SRC" OUT="$OUT" PODKOP_VERSION="${PODKOP_VERSION:-}" sh "$0" "$@"
fi

# fetch_lld: Chromium's lld, checked against its digest, into PODKOP_EXP_LLD (podkop/Makefile)
fetch_lld() {
	[ -n "${PODKOP_EXP_LLD:-}" ] && return 0
	mkdir -p /builder/dl
	f=/builder/dl/$(basename "$LLD_URL")
	if ! echo "$LLD_SHA256  $f" | sha256sum -c - > /dev/null 2>&1; then
		curl -fsSL --retry 6 --retry-all-errors --retry-delay 10 -o "$f" "$LLD_URL"
		echo "$LLD_SHA256  $f" | sha256sum -c - > /dev/null
	fi
	rm -rf /builder/podkop-exp-lld && mkdir -p /builder/podkop-exp-lld
	tar -xJf "$f" -C /builder/podkop-exp-lld bin/lld bin/ld.lld
	PODKOP_EXP_LLD=/builder/podkop-exp-lld/bin/ld.lld
	export PODKOP_EXP_LLD
	echo "$("$PODKOP_EXP_LLD" --version | cut -d'(' -f1)for NaiveProxy"
}

cd /builder
# the feeds base (ca-bundle) and packages (Go) only, at the commits of this SDK
grep -E '^src-git(-full)? (base|packages) ' feeds.conf.default | sed 's/^src-git-full /src-git /' > feeds.conf
n=0
until ./scripts/feeds update base packages > /dev/null; do
	n=$((n + 1))
	[ $n -lt 5 ] || { echo "feeds update failed $n times" >&2; exit 1; }
	echo "feeds update failed, once more in 20 s" >&2
	sleep 20
done
sh "$SRC/sdk/golang-feed.sh"
./scripts/feeds install -p base ca-certificates > /dev/null

mkdir -p package/feeds/utilities
rm -rf package/feeds/utilities/podkop
cp -a "$SRC/podkop" package/feeds/utilities/podkop
mkdir -p package/feeds/utilities/podkop/src
cp -a "$SRC/src/backend" package/feeds/utilities/podkop/src/backend

rm -f .config
make defconfig > /dev/null 2>&1
printf '%s\n' 'CONFIG_PACKAGE_podkop-exp=m' 'CONFIG_PACKAGE_podkop-exp-full=m' >> .config
make defconfig > /dev/null 2>&1
for package in podkop-exp podkop-exp-full; do
	grep -q "^CONFIG_PACKAGE_$package=m" .config || { echo "$package is not selected: a dependency is missing in the feeds" >&2; exit 1; }
done
pkgarch=$(sed -n 's/^CONFIG_TARGET_ARCH_PACKAGES="\(.*\)"$/\1/p' .config)
dashed=$(echo "$pkgarch" | tr '_' '-')
naive=
grep -qx "$pkgarch" "$SRC/podkop/naive.pkgarchs" && naive=1
[ -z "$naive" ] || fetch_lld

# opkg takes the version with the letter the releases of the project carry, apk digits only
version=${PODKOP_VERSION:-}
if [ -n "$version" ] && ! grep -q '^CONFIG_USE_APK=y' .config; then
	version=v$version
fi
rm -rf bin/packages
if ! PODKOP_VERSION=$version make package/podkop/compile -j"$(nproc)" V=s > "$OUT/build.log" 2>&1; then
	echo "BUILD FAILED ($pkgarch)"
	tail -40 "$OUT/build.log"
	# a patch that does not apply is not in the tail: the other jobs of make go on for a while
	grep 'Patch failed!' "$OUT/build.log" || :
	exit 1
fi
found=0
find bin/packages \( -name 'podkop-exp[-_]*.ipk' -o -name 'podkop-exp[-_]*.apk' \) > /tmp/podkop-packages
while read -r f; do
	name=$(basename "$f")
	ext=${name##*.}
	case "$name" in
	*"_$pkgarch.ipk") name=$(echo "$name" | tr '_' '-') ;;
	*) name="${name%.*}-$dashed.$ext" ;;
	esac
	cp "$f" "$OUT/$name"
	ls -l "$OUT/$name"
	found=$((found + 1))
done < /tmp/podkop-packages
# one of each: podkop-exp-<version>... and podkop-exp-full-<version>...
if [ $found -ne 2 ] || ! ls "$OUT"/podkop-exp-full-* > /dev/null 2>&1; then
	echo "expected the packages podkop-exp and podkop-exp-full, found $found" >&2
	exit 1
fi
# NaiveProxy must be in podkop-exp-full wherever naive.pkgarchs lists the architecture (the tags
# of the Go build are in the binary's build information, which strip keeps)
if [ -n "$naive" ]; then
	bin=$(find build_dir -path '*/podkop-exp-full/usr/bin/podkop' -type f | head -n 1)
	if [ -n "$bin" ] && grep -ao -- '-tags=[a-z0-9_,]*' "$bin" | grep -q with_naive_outbound; then
		echo "NaiveProxy: in podkop-exp-full ($pkgarch)"
	else
		echo "NaiveProxy MISSING in podkop-exp-full ($pkgarch)" >&2
		exit 1
	fi
fi
# podkop_naive_arch (podkop/Makefile) is in the tags of both binaries exactly where naive.pkgarchs
# lists the architecture: the backend of podkop-exp names podkop-exp-full for a naive link by it
listed=no
[ -z "$naive" ] || listed=yes
for package in podkop-exp podkop-exp-full; do
	bin=$(find build_dir -path "*/$package/usr/bin/podkop" -type f | head -n 1)
	tagged=no
	if [ -n "$bin" ] && grep -ao -- '-tags=[a-z0-9_,]*' "$bin" | head -n 1 | grep -Eq '[=,]podkop_naive_arch(,|$)'; then
		tagged=yes
	fi
	if [ "$tagged" != "$listed" ]; then
		echo "podkop_naive_arch in the tags of $package: $tagged; $pkgarch in naive.pkgarchs: $listed" >&2
		exit 1
	fi
done
