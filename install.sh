#!/bin/sh
# shellcheck shell=dash

# install.sh: podkop-exp from a release of podkop-net/podkop-experimental, the latest one unless
# --release names another; or podkop-exp-full, the same with the other outbounds of sing-box in its
# engine (--full). An upgrade keeps the one installed, and podkop-exp-full is taken without an
# option when the settings of podkop name a server that only it can use (VMess, SSH, ...), those of
# podkop 0.7 too: podkop-exp cannot run such a server. --full and --slim decide it by hand.
#   0. the router is checked, apk's own files too, and the release is asked of GitHub (or the files
#      of --from are taken)
#   1. what will be done is shown, and the questions are asked before anything is changed: an
#      older release, the packages podkop-exp cannot work beside, the Russian translation
#   2. the packages are downloaded to /tmp and checked against the digests of the release
#   3. kmod-nft-tproxy and kmod-nf-conntrack-netlink are installed from the feeds of OpenWrt
#   4. what podkop-exp cannot work beside is removed
#   5. the flash must hold podkop-exp, compression counted; if it does not, the sing-box packages
#      nothing needs are offered for removal. It is measured before 3, with what the removals of 4
#      free counted at the least, so that a flash too small, and that question too, come before
#      any change; and again after 4.
#   6. podkop-exp and its page are installed only when they fit, and what podkop's first start
#      came to is told: it runs, it waits for a server, or why it refused the settings
# A change between podkop-exp and podkop-exp-full removes the one installed, with its page and
# translation, at 4 (the settings stay, and the lists of the subscriptions, kept aside meanwhile)
# and installs the other one with its page at 6: neither opkg nor apk replaces a package of the
# same files by another name in one step.
# Every command shows what it prints, as it prints it; one that stays silent is told about every
# 30 s, with what to check when a server does not answer. A failure says what was done to the
# router already, or that nothing was changed. All of it is kept in LOG until the next run or a
# reboot, and the last line names that file.
# The exit status: 0 when the package is installed (or nothing was to be done), also when podkop
# refuses its settings, which is told in the last lines and is not mended by another install; 1
# when it is not installed or its program does not run; 2 for an option that cannot be taken.
# The options: install.sh -h.

REPO=podkop-net/podkop-experimental
D=/tmp/podkop-exp
# what this run printed, without colours and progress lines: in RAM, so that a run costs the flash
# nothing, and outside $D, which every run empties
LOGFILE=/tmp/podkop-install.log
# the list of the packages offered in the place of an /etc/apk/world that was cut (apk_whole)
WHOLE=/tmp/podkop-apk-world
RAM_MIN_MB=80
# the page, the translation and a margin, KB
RESERVE_KB=1024
# the first release that reads the settings in their format of today (settings.config_version 2)
OLDEST=0.8.8
# the architectures whose podkop-exp-full has NaiveProxy: podkop/naive.pkgarchs (compared by
# .github/ci/shellcheck.sh)
NAIVE_ARCHS="x86_64 i386_pentium4 aarch64_cortex-a53 aarch64_cortex-a72 aarch64_cortex-a76 aarch64_generic arm_cortex-a5_vfpv4 arm_cortex-a7_neon-vfpv4 arm_cortex-a7_vfpv4 arm_cortex-a8_vfpv3 arm_cortex-a9_neon arm_cortex-a9_vfpv3-d16 arm_cortex-a15_neon-vfpv4 mipsel_24kc mipsel_74kc riscv64_generic loongarch64_generic"
# How long podkop's first result is waited for, s. It is asked for every 2 s, so only a podkop that
# gives none costs this time. The longest seen after an install on a router is 5.8 s (Filogic 820);
# a slower one (MT7621) was not measured, hence ten times that.
FIRST_MAX=60
# The lists of the subscriptions, as the backend keeps them. The script of the removal of
# podkop-exp deletes them (they hold the credentials of their servers), and a change between
# podkop-exp and podkop-exp-full is a removal and an install: they are moved aside on the same
# flash before the removal and put back before the install, so that the package installed starts
# with them. A provider that answers only through the servers of its list (an address blocked
# here, the white list of a mobile operator) could not be asked for them again. A failure puts
# them back at once; a run that was stopped in between leaves them aside, and the next run puts
# them back.
SUBS=/usr/share/podkop/subscriptions
SUBS_ASIDE=$SUBS.aside

# the log is written once log_start has made it
LOG=
keep() { [ -z "$LOG" ] || printf '%s\n' "$*" >>"$LOG"; }
msg() { printf '\033[32;1m%s\033[0m\n' "$*"; keep "$*"; }
note() { printf '\033[33;1m%s\033[0m\n' "$*"; keep "$*"; }
red() { printf '\033[31;1m%s\033[0m\n' "$*"; keep "$*"; }
# log_start ARGS: a new log, readable by root only; without one (a full /tmp) the run goes on
log_start() {
    rm -f "$LOGFILE"
    (umask 077 && echo "install.sh $* ($(date '+%Y-%m-%d %H:%M:%S'))" >"$LOGFILE") 2>/dev/null && LOG=$LOGFILE
}
# keep_output: the output of a command (its input here) into the log: without the lines of a
# progress bar, without what an address may hide (a login of a feed, the signature in the query of
# a download), and no more than its last 100 lines
keep_output() {
    [ -n "$LOG" ] || return 0
    tr '\r' '\n' | sed -e '/^[[:space:]]*$/d' -e '/[0-9]% |[* ]*|/d' -e '/^[- 0-9.:kMG]*$/d' -e '/% Total .*% Received/d' -e '/ Dload  *Upload /d' \
        -e 's#://[^/@ ]*@#://***@#g' -e 's#\([^ ?]\)?[A-Za-z0-9_-]*=[^ ]*#\1?***#g' -e 's/^/    /' | tail -n 100 | cut -c 1-400 >>"$LOG"
}
# log_line: the last line of a run
log_line() { [ -z "$LOG" ] || msg "The log of this run (журнал установки): $LOG"; }
# what was done to the router so far, for the message of a failure
CHANGED=
changed() { CHANGED="${CHANGED:+$CHANGED; }$*"; }
die() {
    red "$*"
    if [ -n "$CHANGED" ]; then red "Already done: $CHANGED."; else red "Nothing was changed."; fi
    subs_back
    end 1
}
# end STATUS: the work directory goes, the log is named, and the run ends
end() {
    rm -rf "$D"
    log_line
    exit "$1"
}
# subs_aside: the lists of the subscriptions moved aside (added to those an earlier run left there)
subs_aside() {
    [ -d "$SUBS" ] || return 0
    if [ -d "$SUBS_ASIDE" ]; then
        for f in "$SUBS"/*.json; do
            [ -f "$f" ] && mv -f "$f" "$SUBS_ASIDE/"
        done
        rm -rf "$SUBS"
    else
        mv "$SUBS" "$SUBS_ASIDE"
    fi
}
# subs_back: the lists of the subscriptions back in their place; a list the backend saved there
# since is newer and stays
subs_back() {
    [ -d "$SUBS_ASIDE" ] || return 0
    if [ ! -d "$SUBS" ]; then
        mv "$SUBS_ASIDE" "$SUBS"
        return
    fi
    for f in "$SUBS_ASIDE"/*.json; do
        [ -f "$f" ] && [ ! -e "$SUBS/${f##*/}" ] && mv "$f" "$SUBS/"
    done
    rm -rf "$SUBS_ASIDE"
}
# bad TEXT: an option that cannot be taken
bad() {
    red "$* (install.sh -h lists the options)"
    exit 2
}
usage() {
    arch="<arch>"
    # shellcheck source=/dev/null
    [ -f /etc/openwrt_release ] && arch=$(. /etc/openwrt_release && echo "$DISTRIB_ARCH" | tr '_' '-')
    cat <<EOF
install.sh [options]: install or upgrade podkop-exp from the releases of $REPO
  -y, --yes          answer yes to the questions: remove the packages podkop-exp cannot work
                     beside, remove the sing-box packages nothing needs when the flash is short,
                     install an older release named by --release. The Russian translation stays
                     as it is: installed if it was, else not (--ru installs it)
  --ru               install the Russian translation of the page, without the question
  --no-ru            do not install it, and do not ask
  --release X.Y.Z    install that release instead of the latest one, an older one too
                     ($OLDEST or newer)
  --full             install podkop-exp-full: podkop-exp whose sing-box also has the outbounds
                     VMess, ShadowTLS, AnyTLS, Snell, SSH, Tor and Hysteria (1), for links and
                     outbound JSON that name them, and NaiveProxy on the architectures sing-box
                     builds it for: then about 7 MB more to download and 14-21 MB more of the
                     flash, without NaiveProxy about 1 MB and 2-2.6 MB. It takes the place of an
                     installed podkop-exp (0.8.28 or newer)
  --slim             install podkop-exp, in the place of an installed podkop-exp-full.
                     Without --full or --slim: podkop-exp-full when it is installed, or when the
                     settings of podkop (those of podkop 0.7 too) have a server of a protocol only
                     it has; else podkop-exp
  --from DIR         install the package files in DIR instead of downloading them: from the
                     release page, podkop-exp-<version>-$arch.ipk (.apk on OpenWrt 25.12) or
                     podkop-exp-full-<version>-$arch.ipk with --full, luci-app-podkop-exp-<version>...,
                     for Russian luci-i18n-podkop-exp-ru-<version>...
  -h, --help         this help
The answers are read from the input when it is not a terminal (echo y | sh install.sh), else from
the terminal. What the run printed is kept in $LOGFILE until the next run or a reboot.
EOF
}

# bare VERSION: the numbers of the version of a package or of a tag: v0.8.20-r1, 0.8.20-1 and
# v0.8.20 give 0.8.20
bare() {
    v=${1#v}
    case "$v" in
    *-r[0-9]*) v=${v%-r*} ;;
    *-[0-9]*) v=${v%-*} ;;
    esac
    echo "$v"
}
# vcmp A B: -1, 0 or 1 as the version A is older than B, the same or newer, number by number
vcmp() {
    awk -v a="$1" -v b="$2" 'BEGIN {
        n = split(a, x, "."); m = split(b, y, "."); if (m > n) n = m
        for (i = 1; i <= n; i++) {
            if (x[i] + 0 < y[i] + 0) { print -1; exit }
            if (x[i] + 0 > y[i] + 0) { print 1; exit }
        }
        print 0
    }'
}

# /dev/null must be the null device, before anything else. When something has replaced it with a
# regular file, what is written there fills OpenWrt's /dev (a tmpfs of 512 KB), and once that is
# full busybox sh fails every builtin whose output goes there: `command -v apk >/dev/null` then
# finds no apk, and a run on an apk router took the opkg branch. OpenWrt's own scripts test the
# same way (rc.common: `type reload_service >/dev/null`), the package scripts and the init scripts
# that an install runs included, so this script cannot do without it. A reboot makes it again.
if ! [ -c /dev/null ] || ! printf x >/dev/null 2>&1; then
    log_start "$*"
    red "/dev/null is broken on this router: $(ls -l /dev/null 2>&1)"
    red "It must be the device crw-rw-rw- ... 1, 3. Without it the checks of this script, and the scripts of the packages, give wrong answers."
    die "Reboot the router, which makes /dev/null again, and run install.sh again. If it breaks again, a program on the router replaces it."
fi

ARGS=$*
YES=0 RU_CHOICE=ask REL='' FROM='' CHOSEN=''
while [ $# -gt 0 ]; do
    case "$1" in
    -y | --yes) YES=1 ;;
    --full) CHOSEN=podkop-exp-full ;;
    --slim) CHOSEN=podkop-exp ;;
    --no-ru | --no-translation) RU_CHOICE=no ;;
    --ru | --translation) RU_CHOICE=yes ;;
    --release=*) REL=${1#*=} ;;
    --release)
        [ $# -ge 2 ] || bad "--release needs a version: --release 0.8.19"
        REL=$2
        shift
        ;;
    --from=*) FROM=${1#*=} ;;
    --from)
        [ $# -ge 2 ] || bad "--from needs a directory: --from /tmp/pkgs"
        FROM=$2
        shift
        ;;
    -h | --help)
        usage
        exit 0
        ;;
    *) bad "Unknown option: $1" ;;
    esac
    shift
done
if [ -n "$REL" ]; then
    REL=${REL#v}
    echo "$REL" | grep -Eqx '[0-9]+(\.[0-9]+)+' || bad "--release takes a version such as 0.8.19, not $REL"
    [ "$(vcmp "$REL" "$OLDEST")" = -1 ] &&
        bad "podkop-exp before $OLDEST reads another format of the settings: --release takes $OLDEST or newer"
fi
[ -n "$FROM" ] && [ -n "$REL" ] && bad "--from and --release do not go together: the release is that of the files"
[ -z "$FROM" ] || [ -d "$FROM" ] || bad "--from: there is no directory $FROM"
# the work directory is emptied before the files of --from are looked at
if [ -n "$FROM" ]; then
    case "$(cd "$FROM" && pwd -P)/" in "$D"/*) bad "--from cannot take $FROM: install.sh empties its work directory $D first. Put the files in another directory, such as /tmp/pkgs" ;; esac
fi

log_start "$ARGS"

if command -v apk >/dev/null 2>&1; then
    EXT=apk PM=apk
    installed() { sed -n 's/^P://p' /lib/apk/db/installed; }
    # the version of an installed package: V: in its block of the database
    version_of() { sed -n "/^P:$1\$/,/^\$/s/^V://p" /lib/apk/db/installed; }
    # the installed size of an installed package, bytes: I: in its block
    size_of() { sed -n "/^P:$1\$/,/^\$/s/^I://p" /lib/apk/db/installed | head -n 1; }
    # "<pkg>-<version> is required by:", then the packages
    needed_by() { apk info -r "$1" 2>/dev/null | sed '1d' | grep -v '^$'; }
    in_firmware() { grep -qx "P:$1" /rom/lib/apk/db/installed 2>/dev/null; }
    update() { apk update; }
    add() { apk add --allow-untrusted "$@"; }
    del() { apk del "$@"; }
else
    EXT=ipk PM=opkg
    installed() { opkg list-installed | awk '{ print $1 }'; }
    # "<pkg> - <version>"
    version_of() { opkg list-installed | awk -v p="$1" '$1 == p { print $3; exit }'; }
    # the installed size of an installed package, bytes: Installed-Size of the control file opkg keeps
    size_of() { sed -n 's/^Installed-Size: *//p' "/usr/lib/opkg/info/$1.control" 2>/dev/null | head -n 1; }
    # "What depends on root set", then "<tab><pkg> <version><tab>depends on <name>"
    needed_by() { opkg whatdepends "$1" 2>/dev/null | awk '/depends on/ && $1 != "What" { print $1 }'; }
    in_firmware() { [ -e "/rom/usr/lib/opkg/info/$1.control" ]; }
    update() { opkg update; }
    # shellcheck disable=SC2086
    add() { opkg install $FORCE_SPACE "$@"; }
    del() { opkg remove --force-depends "$@"; }
fi
has() { installed | grep -qx "$1"; }
# feeds: how many feeds the package manager reads: those of the firmware and the ones added by
# hand or by another installer (apk: /etc/apk/repositories and every list of repositories.d, a
# repository a line; opkg: the src lines of opkg.conf and of every file of /etc/opkg)
feeds() {
    if [ "$PM" = apk ]; then
        cat /etc/apk/repositories /etc/apk/repositories.d/*.list 2>/dev/null | grep -c -v -e '^[[:space:]]*#' -e '^[[:space:]]*$'
    else
        cat /etc/opkg.conf /etc/opkg/*.conf 2>/dev/null | grep -c -e '^[[:space:]]*src'
    fi
}

# ubifs and jffs2 compress: the Go binary of a package takes 40-58% of its size there
# (measured by the install mirror); elsewhere a package takes a little more than its size.
# SHARE is what a package is taken to need, of its unpacked size, %; FREED what the removal of
# one frees at least (the low end). On one flash all these programs take about the same share:
# within 1 point where it was measured, and 4 at the most (SPREAD), a full one against a slim one,
# computed for r34 and 0.8.28 in blocks of 4 KB. So what goes and what comes in its place are
# counted by the same share, but for SPREAD (gives, measured): counting the one at its least and
# the other at its most refused an upgrade that fits.
# opkg compares the unpacked size with the free space: on a compressing flash it is told not to,
# elsewhere when the package takes the place of itself (in_place).
FS=$(awk '$2 == "/overlay" { o = $3 } $2 == "/" { r = $3 } END { print (o != "" ? o : r) }' /proc/mounts)
case "$FS" in
ubifs | jffs2) SHARE=60 FREED=40 SPREAD=4 FORCE_SPACE=--force-space ;;
*) SHARE=115 FREED=100 SPREAD=15 FORCE_SPACE= ;;
esac
# free KB of the flash; ubifs counts its journal as taken until it is written out
free_kb() {
    sync
    df -kP /overlay / 2>/dev/null | awk 'NR == 2 { print $4 }'
}
# the unpacked size of a package file, KB
unpacked_kb() {
    case "$1" in
    *.ipk) bytes=$(tar -xzOf "$1" ./control.tar.gz | tar -xzO ./control | sed -n 's/^Installed-Size: *//p') ;;
    *) bytes=$(apk adbdump "$1" 2>/dev/null | sed -n 's/^ *installed-size: *//p' | head -n 1) ;;
    esac
    [ -n "$bytes" ] || bytes=$(($(wc -c < "$1") * 27 / 10))
    echo $((bytes / 1024))
}
# size_kb PACKAGES...: the installed size of the installed packages, KB. For podkop-exp and
# podkop-exp-full, which are little more than their program, the size of that program when the
# package has no size, or when a full flash cut the program short. Nothing for a package of the
# firmware (/rom), whose files a removal does not take off the flash.
size_kb() {
    kb=0
    for x in "$@"; do
        in_firmware "$x" && continue
        bytes=$(size_of "$x")
        case "$x" in
        podkop-exp | podkop-exp-full)
            program=$(wc -c 2>/dev/null </usr/bin/podkop)
            [ "${program:-0}" -ge $((${bytes:-0} / 2)) ] && [ -n "$bytes" ] || bytes=${program:-0}
            ;;
        esac
        kb=$((kb + ${bytes:-0} / 1024))
    done
    echo "$kb"
}
# gives PACKAGES...: what their removal frees at the least for WANT (UNPACKED KB,
# counted by SHARE), KB: as much of them as WANT is large by the share of WANT, the rest by FREED
gives() {
    out=$(size_kb "$@")
    both=$out
    [ "$both" -le "$UNPACKED" ] || both=$UNPACKED
    echo $((both * (SHARE - SPREAD) / 100 + (out - both) * FREED / 100))
}
# measured OUT FREE: what WANT needs by the share this flash has, KB, now that OUT KB of packages
# are gone and that freed FREE KB; within the bounds counted with before, and with half of the
# reserve: the other half was for the kernel modules installed since
measured() {
    least=$(($1 * FREED / 100)) most=$(($1 * (SHARE - SPREAD) / 100)) got=$2
    [ "$got" -ge "$least" ] || got=$least
    [ "$got" -le "$most" ] || got=$most
    echo $((UNPACKED * got / $1 + UNPACKED * SPREAD / 100 + RESERVE_KB / 2))
}
# run COMMAND...: its output is shown as it comes and kept in a log. A command that prints nothing
# for 30 s is told about every 30 s (opkg says "Downloading ..." and then waits for a server that
# may not answer: busybox has no timeout to cut it short, so the user sees what it waits for and
# can stop it with Ctrl+C). The command runs in the background, so it never reads the input.
run() {
    # the package manager runs by functions (add, del, update)
    case "$1" in wget | curl) keep "\$ $*" ;; *) keep "\$ ($PM) $*" ;; esac
    rm -f "$D/rc"
    : >"$D/log"
    { "$@" 2>&1; echo $? >"$D/rc"; } | tee "$D/log" &
    pid=$!
    size=0
    quiet=0
    while kill -0 "$pid" 2>/dev/null; do
        sleep 2
        now=$(wc -c <"$D/log" 2>/dev/null || echo 0)
        if [ "$now" = "$size" ]; then quiet=$((quiet + 2)); else size=$now quiet=0; fi
        if [ "$quiet" -gt 0 ] && [ $((quiet % 30)) = 0 ]; then
            note "... still waiting: $quiet s with no output from \"$*\""
            [ "$quiet" = 60 ] && note "    a server does not answer? Check the router's internet and DNS (nslookup downloads.openwrt.org), or press Ctrl+C and try later"
        fi
    done
    wait "$pid" 2>/dev/null
    keep_output <"$D/log"
    rc=$(cat "$D/rc" 2>/dev/null || echo 1)
    [ "$rc" = 0 ] || keep "    exit status $rc"
    return "$rc"
}
# remove PACKAGES: the settings of podkop stay
remove() {
    msg "Removing: $1"
    cp /etc/config/podkop "$D/podkop.config" 2>/dev/null
    # shellcheck disable=SC2086
    run del $1 || die "$1 could not be removed (the output above shows which were)"
    [ -f /etc/config/podkop ] || cp "$D/podkop.config" /etc/config/podkop 2>/dev/null
}

# full_only: the servers in the settings of podkop that only podkop-exp-full can use, "TYPE NAME"
# each: the type of an outbound JSON, the scheme of a link. Both formats are read: the sources of
# podkop-exp (NAME is the label of the source, or its section), and the sections of podkop 0.7 and
# of podkop-exp up to 0.8.7, of which only what the chosen way of the section uses counts, as the
# conversion takes it. The types are those podkop-engine's include/podkop_full_stub.go leaves out
# of podkop-exp, and hysteria (1); no other "type" within an outbound (a transport, an obfuscation)
# has one of these names. (busybox's tr on OpenWrt knows no classes: [:space:] would be letters.)
full_only() {
    uci -q -X show podkop | sed -n 's/^podkop\.\([A-Za-z0-9_]*\)=\(section\|source\)$/\1 \2/p' | while read -r s kind; do
        opt() { uci -q get "podkop.$s.$1"; }
        links='' json='' name=$s
        if [ "$kind" = source ]; then
            case "$(opt type)" in
            links) links=$(opt link) ;;
            json) json=$(opt outbound_json) ;;
            esac
            label=$(opt label | tr -s '\t\r\n' ' ')
            [ -z "${label% }" ] || name=${label% }
        else
            case "$(opt connection_type):$(opt proxy_config_type)" in
            proxy: | : | proxy:url | :url) links=$(opt proxy_string) ;;
            proxy:selector | :selector) links=$(opt selector_proxy_links) ;;
            proxy:urltest | :urltest) links="$(opt urltest_proxy_links) $(opt urltest_fallback_links)" ;;
            proxy:outbound | :outbound) json=$(opt outbound_json) ;;
            esac
        fi
        {
            echo "$links" | tr -s ' \t\r' '\n' | sed -n 's#://.*##p' | tr 'A-Z' 'a-z' | sed -e 's/^naive+\(https\|quic\)$/naive/' -e '/^\(vmess\|anytls\|hysteria\|naive\)$/!d'
            echo "$json" | tr -d ' \t\r\n' | grep -oE '"type":"(vmess|shadowtls|anytls|snell|ssh|tor|hysteria|naive)"' | cut -d '"' -f 4
        } | sort -u | sed "s/\$/ $(echo "$name" | sed 's#[\\/&]#\\&#g')/"
    done
}
# in_words: the lines of full_only (its input) as a text: VMess (work), SSH (My VPS)
in_words() {
    awk 'BEGIN { split("vmess VMess shadowtls ShadowTLS anytls AnyTLS snell Snell ssh SSH tor Tor hysteria Hysteria_1 naive NaiveProxy", w, " "); for (i = 1; i in w; i += 2) t[w[i]] = w[i + 1] }
        { k = $1; sub(/^[^ ]* /, ""); n = t[k]; sub(/_/, " ", n); printf "%s%s (%s)", (NR > 1 ? ", " : ""), n, $0 }'
}
# world_bad: the lines of /etc/apk/world apk cannot read, "NUMBER LINE" each: a version it does not
# take, or a sign without a version. A package installed from a file is there as
# "name><its digest>", which is no version.
world_bad() {
    n=0
    while read -r line || [ -n "$line" ]; do
        n=$((n + 1))
        name=${line%%[<>=~]*}
        [ "$name" = "$line" ] && continue
        version=${line#"$name"}
        sign=${version%%[!<>=~]*}
        version=${version#"$sign"}
        if [ -n "$version" ]; then
            [ "$sign" = "><" ] && continue
            apk version --check "$version" >/dev/null 2>&1 && continue
        fi
        echo "$n $line"
    done </etc/apk/world
}
# purged: the packages apk says it removes (its output here)
purged() { sed -n 's/^([ 0-9/]*) Purging \([^ ]*\) .*/\1/p'; }
# apk_loses LIST: the packages apk would remove by itself at its next change, whatever it installs,
# with LIST as /etc/apk/world: those the list does not name and no package it names needs. apk is
# asked on a copy of its files and changes nothing. None on a router as it should be: apk removes
# such packages with every change it makes.
apk_loses() {
    rm -rf "$D/root"
    mkdir -p "$D/root/etc/apk" "$D/root/lib/apk/db"
    cp /etc/apk/arch "$D/root/etc/apk/" 2>/dev/null
    cp /lib/apk/db/installed "$D/root/lib/apk/db/"
    cp "$1" "$D/root/etc/apk/world"
    apk add -s --no-network --root "$D/root" 2>/dev/null | purged
}
# apk_whole LIST LOST: ends the run over a list of the packages asked for that is not whole. LIST
# is what can be read of it, LOST are the packages apk would remove with it. The list made here
# names every package installed besides; apk is asked about it before it is offered.
apk_whole() {
    awk 1 "$1" >"$D/whole"
    # (busybox's grep takes a file without a pattern for one that matches every line)
    { echo '#'; sed 's/[!<>=~@].*//' "$D/whole"; } >"$D/named"
    installed | grep -v -x -F -f "$D/named" >>"$D/whole"
    red "/etc/apk/world is not whole, as a loss of power can leave it: it does not name packages this router has, and apk removes those at its next change, whatever it installs: $(echo "$2" | tr '\n' ' ')"
    if [ -n "$(apk_loses "$D/whole")" ] || ! cp "$D/whole" "$WHOLE"; then
        die "Install, update and remove no packages before that file is whole again"
    fi
    note "This command puts a whole list in its place, of what apk can read of it and the packages installed now. Install, update and remove no packages before it:"
    note "    cp $WHOLE /etc/apk/world"
    die "Then run install.sh again"
}
# apk_reads: ends the run when apk cannot read its own files. It then refuses every command, and an
# install.sh that went on blamed the connection to the feeds. "Unable to read database: package
# version is invalid" never comes of an installed package: of apk's files only /etc/apk/world, the
# list of the packages asked for, has its versions checked when it is read (apk-tools 3.0.5,
# apk_db_read_layer), so the line of it is looked for, and the command that mends it is named.
# A list cut within a version gives the same error, and one cut after a whole line gives none. The
# names after the cut are gone then, and with a list apk can read it would remove LuCI, uci or ppp
# along with the first package installed: apk_whole tells it instead (of a list that was readable
# only when a package of the firmware would go).
apk_reads() {
    [ "$PM" = apk ] || return 0
    why=
    apk info >/dev/null 2>"$D/apk" || why=$(sed -n 's/^ERROR: *//p' "$D/apk" | grep -m 1 -i database)
    if [ -z "$why" ]; then
        lost=$(for p in $(apk_loses /etc/apk/world); do in_firmware "$p" && echo "$p"; done)
        [ -z "$lost" ] || apk_whole /etc/apk/world "$lost"
        return 0
    fi
    keep_output <"$D/apk"
    lines=$(world_bad 2>/dev/null)
    if [ -z "$lines" ]; then
        die "apk cannot read its own files ($why), so it installs, updates and removes nothing on this router. This is not the connection, and not podkop-exp: they are /etc/apk/world and those of /lib/apk/db, and \"apk info\" gives the same error until they are repaired"
    fi
    red "apk cannot read its own files ($why), so it installs, updates and removes nothing on this router. This is not the connection. The cause is in /etc/apk/world, the list of the packages asked for:"
    mend='' packages=''
    while read -r number line; do
        name=${line%%[<>=~]*}
        red "    line $number: $line"
        if [ -n "$name" ] && has "${name%%@*}"; then
            mend="$mend -e '${number}s/[<>=~].*//'"
            packages="$packages ${name%%@*}"
        else
            mend="$mend -e '${number}d'"
        fi
    done <<EOF
$lines
EOF
    # (only numbers of lines and the words above are in $mend)
    eval "sed$mend /etc/apk/world" >"$D/mended"
    lost=$(apk_loses "$D/mended")
    [ -z "$lost" ] || apk_whole "$D/mended" "$lost"
    note "This command mends it${packages:+ (the package stays, without a version asked for:$packages)}:"
    note "    sed -i$mend /etc/apk/world"
    die "Then run install.sh again"
}

# Where the answers come from: the input when it is not a terminal and the script did not come by
# it (echo y | sh install.sh; with wget -O - URL | sh the input is the rest of the script, and a
# line read there would be lost to the shell); else the terminal, when there is one (sh <(wget
# ...), sh install.sh, wget ... | sh in an SSH session); else none.
ANSWERS=
case "${0##*/}" in
sh | ash | dash | bash | busybox | -sh | -ash | -bash) ;;
*) if [ ! -t 0 ] && { [ -f "$0" ] || [ -p "$0" ]; }; then ANSWERS=input; fi ;;
esac
[ -z "$ANSWERS" ] && (: </dev/tty) 2>/dev/null && ANSWERS=terminal
# read_answer: a line of the answers into $answer; 1 when there is none to read
read_answer() {
    answer=
    case "$ANSWERS" in
    input) read -r answer || [ -n "$answer" ] || return 1 ;;
    terminal) read -r answer </dev/tty || [ -n "$answer" ] || return 1 ;;
    *) return 1 ;;
    esac
    answer=$(printf '%s' "$answer" | tr -d ' \t\r')
    # an answer from the input is not seen otherwise
    [ "$ANSWERS" = input ] && echo "$answer"
    keep "answer: $answer"
    return 0
}
# ask QUESTION [RUSSIAN] [soft]: 0 for yes (y, yes, д, да). -y answers yes to a question that is
# not soft. With no answer to read, a soft question is no, and another one ends the script.
ask() {
    if [ "$YES" = 1 ] && [ "${3:-}" != soft ]; then
        msg "$1 (y/N) y (-y)"
        return 0
    fi
    msg "$1 (y/N)"
    [ -n "${2:-}" ] && msg "$2 (y/N)"
    if ! read_answer; then
        case "$ANSWERS" in
        input) why="the input has ended" todo="give a line (y or n) for each question" ;;
        terminal) why="Ctrl+D on the terminal" todo="run the command again and answer y or n" ;;
        *) why="there is no terminal here" todo="run the command in an SSH session" ;;
        esac
        [ "${3:-}" = soft ] && { note "No answer to read ($why): taken as no"; return 1; }
        die "No answer to read: $why. To install ${WANT:-podkop-exp}, $todo, or add -y to answer yes"
    fi
    case "$answer" in y | Y | yes | Yes | YES | д | Д | да | Да | ДА) return 0 ;; esac
    return 1
}

# GitHub said no: its API allows 60 requests an hour from an address. uclient-fetch, the wget of
# OpenWrt, prints "HTTP error N"; GNU wget "ERROR N".
QUOTA="GitHub refused the request (HTTP 403 or 429): its API allows 60 requests an hour from one address, and they are likely spent (the subscribers of a mobile operator often share one address). Try again in an hour, or download the packages on a computer and add --from DIR (README: \"Install without GitHub's API\")"
refused() { grep -Eq '(HTTP error|ERROR) (403|429)' "$D/log"; }
# fakeip: a hint for a download that failed while podkop answers for GitHub with an address of its
# FakeIP range: the router's own connection then goes through the rules of podkop
fakeip() {
    for h in api.github.com github.com; do
        if nslookup "$h" 2>/dev/null | awk '/^Address/ && $NF ~ /^198\.1[89]\./ { f = 1 } END { exit !f }'; then
            echo " $h resolves to an address of podkop's FakeIP range (198.18.0.0/15), so the download goes through the rules of podkop: stop podkop (service podkop stop) and run the command again."
            return
        fi
    done
}
# release URL: release.json from the API of GitHub. A failed connection is tried once more after
# 3 s; a refusal of GitHub (403, 429) and a release that is not there (404) are not.
release() {
    for try in 1 2; do
        run wget -O "$D/release.json" "$1" && return 0
        refused && die "$QUOTA"
        if grep -Eq '(HTTP error|ERROR) 404' "$D/log"; then
            [ -n "$REL" ] && die "Release v$REL is not found. The releases: https://github.com/$REPO/releases"
            die "GitHub has no release of $REPO (HTTP 404)"
        fi
        [ "$try" = 2 ] || { note "No answer from GitHub: one more try in 3 s"; sleep 3; }
    done
    die "No answer from api.github.com (the output is above): check the router's internet and DNS (nslookup api.github.com).$(fakeip)"
}
# get NAME: an asset of the release, checked against its digest. With curl, from its download
# address on github.com (curl reads the long header there, and no request of the API is spent);
# else, or when that fails, through the API of GitHub: the wget of OpenWrt (uclient-fetch) cannot
# read a header line longer than 4 KB and waits for its timeout, and github.com answers the
# download address with a header of 9 KB; the answers of api.github.com are short.
get() {
    api=$(jsonfilter -i "$D/release.json" -e "@.assets[@.name=\"$1\"].url")
    url=$(jsonfilter -i "$D/release.json" -e "@.assets[@.name=\"$1\"].browser_download_url")
    sum=$(jsonfilter -i "$D/release.json" -e "@.assets[@.name=\"$1\"].digest")
    # a connection that breaks off (through a proxy, say) is tried again, and a download is taken
    # only when its digest matches
    for try in 1 2 3; do
        of=
        [ "$try" = 1 ] || of=" (try $try of 3)"
        ok=
        if [ -n "$CURL" ]; then
            msg "Downloading $1 with curl from github.com$of..."
            if run curl -fL --connect-timeout 15 -o "$D/$1" "$url"; then ok=1; else note "curl did not get $1 (the output is above): through the API of GitHub next"; fi
        fi
        if [ -z "$ok" ]; then
            msg "Downloading $1 through the API of GitHub$of..."
            if run wget -O "$D/$1" --header='Accept: application/octet-stream' "$api"; then ok=1; else refused && die "$QUOTA"; fi
        fi
        if [ -n "$ok" ]; then
            [ -z "$sum" ] && { note "The release gives no digest of $1 to check it against"; return 0; }
            [ "$sum" = "sha256:$(sha256sum "$D/$1" | cut -d ' ' -f 1)" ] && return 0
            note "$1 does not match its digest (a broken download)"
        fi
        [ "$try" = 3 ] || sleep 3
    done
    die "$1 could not be downloaded (the output is above): check the router's connection to github.com.$(fakeip)"
}
# pick PATTERN: the one file of the directory of --from that matches, in F
pick() {
    F='' n=0
    for x in "$FROM"/$1; do
        [ -f "$x" ] || continue
        F=$x n=$((n + 1))
    done
    [ "$n" -le 1 ] || die "$FROM has $n files $1: leave one of them there"
}
# group WORDS REASON: the packages of FOUND that are among WORDS, on a line with the reason they go
group() {
    g=
    for p in $FOUND; do case " $1 " in *" $p "*) g="$g $p" ;; esac; done
    [ -z "$g" ] || msg " $g: $2"
}
# settings: what becomes of the settings of podkop. podkop-exp converts them once and keeps the
# file as it was, unless the copy of an earlier conversion is there (the format of today, 2, is
# migrate.Version of the backend); COPY is then where the file as it is now is copied first.
settings() {
    COPY=
    [ -f /etc/config/podkop ] || return 0
    if [ "$(uci -q get podkop.settings.config_version)" = 2 ]; then
        msg "Your podkop settings stay: /etc/config/podkop is in the format of podkop-exp already and is kept as it is."
    elif [ -e /etc/config/podkop.pre-0.8.8 ]; then
        COPY=/etc/config/podkop.pre-0.8.8-$(date +%Y%m%d-%H%M%S)
        msg "Your podkop settings stay: $WANT converts /etc/config/podkop to its format. /etc/config/podkop.pre-0.8.8 is there from an earlier install, so the file as it is now is copied to $COPY first."
    else
        msg "Your podkop settings stay: $WANT converts /etc/config/podkop to its format and keeps them in the old one as /etc/config/podkop.pre-0.8.8."
    fi
}

# leaves PACKAGE: whether it is one of those this run removes (GOING); PACKAGE as needed_by names
# it, with its version on apk
leaves() {
    for x in $GOING; do
        case "$1" in "$x" | "$x"-[0-9]*) return 0 ;; esac
    done
    return 1
}
# room: the flash must hold the package (WANT). When it does not, the sing-box packages nothing
# needs (but what this run removes) are offered for removal, as WANT has sing-box inside: BOXES
# are those to remove. GIVE: what the removals still to come free at the least; DONE: they are
# done, and the flash is measured as it is. Before them a flash that is short even without BOXES
# ends the run, with everything installed as it was.
room() {
    BOXES=
    FREE=$(($(free_kb) + GIVE))
    # on opkg the files of the installed package are replaced in place (one that is removed first,
    # SWAP, is counted by GIVE)
    [ "$EXT" = ipk ] && [ -z "$SWAP" ] && has "$WANT" && FREE=$((FREE + NEED - RESERVE_KB))
    if [ "$GIVE" -gt 0 ]; then
        msg "Flash: $WANT needs $((NEED / 1024)) MB, $((FREE / 1024)) MB is free with $GOING removed"
    else
        msg "Flash: $WANT needs $((NEED / 1024)) MB, $((FREE / 1024)) MB is free"
    fi
    [ "$FREE" -ge "$NEED" ] && return 0
    for p in $(installed | grep '^sing-box'); do
        case " $ALONG " in *" $p "*) continue ;; esac
        others=
        for x in $(needed_by "$p"); do leaves "$x" || others="$others $x"; done
        if [ -n "$others" ]; then msg "$p stays: needed by$others"; else BOXES="$BOXES $p"; fi
    done
    BOXES=${BOXES# }
    [ -n "$BOXES" ] || die "$(short)"
    if [ -z "$DONE" ]; then
        # shellcheck disable=SC2086
        with=$((FREE - GIVE + $(gives $GOING $ALONG $BOXES)))
        [ "$with" -ge "$NEED" ] || { FREE=$with; die "$(short " even without $BOXES")"; }
    fi
    msg "The flash is short. $WANT has sing-box inside and does not use $BOXES; nothing else installed needs it."
    ask "Remove $BOXES to make room for $WANT?" "Удалить $BOXES, чтобы освободить место для $WANT?" || die "$(short)"
}
# in_place: whether WANT takes the place of the same package, an older or a newer one, on a flash with
# room for what it is larger by. opkg puts the new files in the place of the old ones, but it asks for
# as much free space as if both stayed: podkop-exp-full of 42 MB was refused with 39 MB free beside
# the 42 MB it had.
in_place() {
    [ -z "$SWAP" ] && has "$WANT" || return 1
    more=$((UNPACKED - $(size_kb "$WANT")))
    [ "$more" -gt 0 ] || more=0
    [ "$(free_kb)" -ge $((more * SHARE / 100 + RESERVE_KB)) ]
}
# short [TEXT]: the message of a flash that does not hold WANT (FREE of NEED): before the removals
# (GIVE) what is installed stays; after them, BACK tells how the one removed is installed again
short() {
    more="Free $(((NEED - FREE) / 1024 + 1)) MB more and run the command again"
    if [ "$GIVE" -gt 0 ]; then
        echo "Not enough flash${1:-}: $WANT is not installed, not even in the place of $GOING, which stay as they are. $more$(smaller)"
    elif [ -n "$BACK" ]; then
        echo "Not enough flash${1:-}: $WANT is not installed. $more, or $BACK"
    else
        echo "Not enough flash${1:-}: $WANT is not installed. $more$(smaller)"
    fi
}
# smaller: the way out of a flash that does not hold podkop-exp-full taken for the settings
smaller() { [ -z "$BYSETTINGS" ] || echo ". podkop-exp needs less (--slim), but it cannot use $NEEDS"; }

# The first result of podkop: what its start came to with the settings it found, which the answer
# of get_status has as "last" since 0.8.22. A backend that was running before the install has a
# result too, so the one from before (FIRST_OLD) is not taken for the new one.
first_at() { jsonfilter -s "$STATUS" -e '@.last_at' 2>/dev/null; }
# first_result SECONDS: tells it, in the last lines of a run; a start that is still going on is
# waited for, SECONDS at most
first_result() {
    waited=0
    while :; do
        STATUS=$(/usr/bin/podkop get_status 2>/dev/null)
        backend=$(jsonfilter -s "$STATUS" -e '@.backend' 2>/dev/null)
        # a release before 0.8.22 does not tell it
        [ -n "$backend" ] || return 0
        at=$(first_at)
        [ -n "$at" ] && [ "$at" != "$FIRST_OLD" ] && break
        if [ "$waited" -ge "$1" ]; then
            if [ "$backend" = false ] && [ "$(jsonfilter -s "$STATUS" -e '@.enabled')" = 0 ]; then
                note "podkop is not started: its autostart is off (service podkop enable; service podkop start)"
                note "podkop не запущен: его автозапуск выключен (service podkop enable; service podkop start)"
            elif [ "$backend" = false ]; then
                red "podkop DOES NOT RUN: its service is not started, or its program ends at once (service podkop start; its log: logread -e podkop)"
                red "podkop НЕ РАБОТАЕТ: его служба не запущена или программа сразу завершается (service podkop start; журнал: logread -e podkop)"
            else
                red "podkop has not told (in $waited s) whether it runs: look at its log (logread -e podkop) and at Services → Podkop → Diagnostics"
                red "podkop (за $waited с) не сообщил, работает ли он: смотрите его журнал (logread -e podkop) и «Службы → Podkop → Диагностика»"
            fi
            return 0
        fi
        [ "$waited" = 0 ] && msg "Waiting for the first result of podkop (at most $1 s)..."
        sleep 2
        waited=$((waited + 2))
    done
    ok=$(jsonfilter -s "$STATUS" -e '@.last.ok')
    running=$(jsonfilter -s "$STATUS" -e '@.running')
    text=$(jsonfilter -s "$STATUS" -e '@.last.message')
    if [ "$(jsonfilter -s "$STATUS" -e '@.last.code' 2>/dev/null)" = incomplete ]; then
        # the settings run, what is around sing-box is not all set up (0.8.29); podkop tries it again
        note "podkop runs, but not all around it is set up yet: $text"
        note "podkop работает, но ещё не всё вокруг него настроено: $text"
    elif [ "$ok" != true ]; then
        red "But podkop DOES NOT RUN your settings: $text"
        red "Но podkop НЕ РАБОТАЕТ с вашими настройками: $text"
        [ "$running" = true ] || note "Until that is mended the router works as without podkop: the sites of your rules go directly."
        [ "$running" = true ] || note "Пока это не исправлено, роутер работает как без podkop: сайты ваших правил идут напрямую."
    elif [ "$running" = true ]; then
        msg "podkop runs ($text)."
        msg "podkop работает."
    else
        msg "podkop waits for its first server ($text). Add one in Services → Podkop."
        msg "podkop ждёт первый сервер: добавьте его в «Службы → Podkop»."
    fi
    if [ "$WANT" = podkop-exp ] && [ -n "$NEEDS" ]; then
        note "podkop-exp cannot use $NEEDS: install.sh --full installs podkop-exp-full, which can"
        note "podkop-exp не работает с $NEEDS: install.sh --full ставит podkop-exp-full, который умеет"
    fi
}

# a dropped SSH session does not stop it between the removal and the install
trap '' HUP
rm -rf "$D"
mkdir -p "$D"
[ -f /etc/openwrt_release ] || die "This is not OpenWrt: there is no /etc/openwrt_release"
# shellcheck source=/dev/null
. /etc/openwrt_release
RAM=$(awk '/^MemTotal:/ { print int($2 / 1024) }' /proc/meminfo)
MODEL=$(cat /tmp/sysinfo/model 2>/dev/null)
msg "${MODEL:+$MODEL, }OpenWrt $DISTRIB_RELEASE, $DISTRIB_ARCH, $RAM MB of memory, $FS"
case "$DISTRIB_RELEASE" in 1[0-9].* | 2[0-3].*) die "podkop-exp needs OpenWrt 24.10 or newer (this router: $DISTRIB_RELEASE)" ;; esac
[ "$RAM" -ge "$RAM_MIN_MB" ] || die "podkop-exp needs $RAM_MIN_MB MB of memory or more (this router: $RAM MB)"
[ -n "$DISTRIB_ARCH" ] || die "/etc/openwrt_release names no package architecture"
DASHED=$(echo "$DISTRIB_ARCH" | tr '_' '-')
# the Software page of LuCI or an update holds the lock of the package manager
n=0
while pidof opkg apk >/dev/null && [ $n -lt 60 ]; do
    [ $n = 0 ] && msg "Waiting for another opkg or apk to finish..."
    sleep 2
    n=$((n + 1))
done
apk_reads
# the lists of the subscriptions a run that was stopped between the removal and the install left aside
if [ -d "$SUBS_ASIDE" ]; then
    subs_back && msg "The lists of the subscriptions an earlier run of install.sh kept aside are back in $SUBS: podkop reads them when it starts"
fi

# 0. the release: the files of --from, or the answer of GitHub. The package: the one --full or
# --slim names, else podkop-exp-full when it is installed (INSTPKG) or when the settings need it
# (BYSETTINGS; NEEDS names the servers), else podkop-exp; OTHER is the other one, with the option
# that names it.
INSTPKG=
if has podkop-exp-full; then INSTPKG=podkop-exp-full; elif has podkop-exp; then INSTPKG=podkop-exp; fi
WANT=${CHOSEN:-${INSTPKG:-podkop-exp}}
BYSETTINGS=
NEEDS=$(full_only)
# NaiveProxy is in neither package where there is no library of it for the architecture
case " $NAIVE_ARCHS " in
*" $DISTRIB_ARCH "*) ;;
*)
    NAIVE=$(echo "$NEEDS" | grep '^naive ')
    [ -z "$NAIVE" ] || note "Your settings have a server no podkop-exp package can use on this router ($DISTRIB_ARCH): $(echo "$NAIVE" | in_words)"
    NEEDS=$(echo "$NEEDS" | grep -v '^naive ')
    ;;
esac
[ -z "$NEEDS" ] || NEEDS=$(echo "$NEEDS" | in_words)
if [ -n "$NEEDS" ]; then
    if [ "$WANT" = podkop-exp-full ]; then
        msg "Your settings have a server that needs podkop-exp-full: $NEEDS"
    elif [ -z "$CHOSEN" ]; then
        WANT=podkop-exp-full BYSETTINGS=1
        msg "podkop-exp-full is taken, because your settings have a server that podkop-exp cannot use: $NEEDS. (--slim installs podkop-exp all the same.)"
        msg "Ставим podkop-exp-full: в ваших настройках есть сервер, с которым podkop-exp не работает: $NEEDS."
    else
        note "podkop-exp cannot use a server of your settings: $NEEDS. With --slim its rules go through their other servers or their fallback, and are refused where they have none (a release before 0.8.29 may refuse the settings as a whole). Without --slim podkop-exp-full is installed, which has it."
        note "podkop-exp не работает с сервером из ваших настроек: $NEEDS. С --slim его правила пойдут через другие свои серверы или через запасные, а если ни тех ни других нет, соединения отклоняются (выпуски до 0.8.29 могут не принять настройки целиком). Без --slim ставится podkop-exp-full, где он есть."
    fi
fi
if [ "$WANT" = podkop-exp-full ]; then OTHER=podkop-exp OTHEROPT=--slim; else OTHER=podkop-exp-full OTHEROPT=--full; fi
INST=
[ -n "$INSTPKG" ] && INST=$(bare "$(version_of "$INSTPKG")")
if [ -n "$INST" ]; then
    NOWTEXT="Installed now: $INSTPKG v$INST."
elif has podkop; then
    NOWTEXT="Installed now: podkop v$(bare "$(version_of podkop)")."
else
    NOWTEXT="podkop-exp is not installed now."
fi
if [ -n "$FROM" ]; then
    # [v0-9]: podkop-exp-v0.8.28-... (opkg) and podkop-exp-0.8.28-... (apk), not podkop-exp-full-...
    pick "$WANT-[v0-9]*-$DASHED.$EXT"
    PKGF=$F
    if [ -z "$PKGF" ]; then
        pick "$OTHER-[v0-9]*-$DASHED.$EXT"
        [ -n "$F" ] && die "$FROM has ${F##*/}, not $WANT-<version>-$DASHED.$EXT: add $OTHEROPT to install $OTHER${BYSETTINGS:+, which cannot use $NEEDS}"
        die "$FROM has no $WANT-<version>-$DASHED.$EXT, the package for this router: take it from https://github.com/$REPO/releases"
    fi
    pick "luci-app-podkop-exp-*.$EXT"
    PAGEF=$F
    [ -n "$PAGEF" ] || die "$FROM has no luci-app-podkop-exp-<version>...$EXT, the page: take it from https://github.com/$REPO/releases"
    pick "luci-i18n-podkop-exp-ru*.$EXT"
    RUF=$F
    v=${PKGF##*/"$WANT"-}
    TAG=v$(bare "${v%-"$DASHED".*}")
    SIZE=$(wc -c <"$PKGF")
    WHERE="the files of $FROM"
    note "The files of $FROM are not checked against GitHub's digests: take them from the release page only"
elif [ -n "$REL" ]; then
    TAG=v$REL
else
    msg "Asking GitHub for the latest release of $REPO..."
    release "https://api.github.com/repos/$REPO/releases/latest"
    TAG=$(jsonfilter -i "$D/release.json" -e '@.tag_name')
    [ -n "$TAG" ] || die "The answer of GitHub names no release (the output is above)"
fi
THIS="$WANT $TAG"
[ -n "$FROM$REL" ] || THIS="$WANT $TAG, the latest release,"
# the change between podkop-exp and podkop-exp-full: the one installed goes first, with its page
# and translation, which depend on it (apk keeps a package another one needs)
SWAP=
swap() {
    SWAP=$INSTPKG
    for p in luci-app-podkop-exp luci-i18n-podkop-exp-ru; do has "$p" && SWAP="$SWAP $p"; done
}
[ -z "$INSTPKG" ] || [ "$INSTPKG" = "$WANT" ] || swap

# what podkop-exp cannot work beside: podkop (podkop-exp takes its service, settings and
# files) and its sing-box podkop-engine; what takes the DNS of dnsmasq over
FOUND=$(installed | grep -x -E 'podkop|luci-app-podkop|luci-i18n-podkop-ru|podkop-engine(-full)?|https-dns-proxy|luci-app-https-dns-proxy|luci-i18n-https-dns-proxy-.*|nextdns|luci-app-nextdns|luci-i18n-nextdns-.*|luci-app-xray|luci-i18n-xray-.*' | tr '\n' ' ')
FOUND=${FOUND% }
KMODS=
has kmod-nft-tproxy && has kmod-nf-conntrack-netlink && KMODS=1
CMP=
[ -n "$INST" ] && CMP=$(vcmp "$INST" "${TAG#v}")
# a newer podkop-exp (a test build) is not replaced by the latest release unless it is asked for;
# --full or --slim that would change it is not done either, and says so
if [ "$CMP" = 1 ] && [ -z "$FROM$REL" ]; then
    [ -n "$SWAP" ] && [ -z "$BYSETTINGS" ] && die "$NOWTEXT It is newer than the latest release, $TAG, so $WANT $TAG is not installed in its place. To install it all the same, add --release ${TAG#v}."
    msg "$NOWTEXT It is newer than the latest release, $TAG: nothing is done${BYSETTINGS:+, and podkop-exp-full is not installed in its place}. To install $TAG instead, add --release ${TAG#v}."
    end 0
fi
# the same release: nothing to do when its page, the kernel modules and the translation asked for
# are there and nothing podkop-exp cannot work beside is
LEFT=
if [ "$CMP" = 0 ]; then
    [ "$(bare "$(version_of luci-app-podkop-exp)")" = "$INST" ] || LEFT="$LEFT, its page"
    [ -n "$KMODS" ] || LEFT="$LEFT, the kernel modules"
    [ -z "$FOUND" ] || LEFT="$LEFT, the removal of what it cannot work beside"
    [ "$RU_CHOICE" != yes ] || has luci-i18n-podkop-exp-ru || LEFT="$LEFT, the Russian translation"
    [ -z "$SWAP" ] || LEFT="$LEFT, $WANT in the place of $INSTPKG"
    # a program that does not run (cut short, say): neither opkg nor apk puts the same version
    # in the place of itself, so the package is removed first, as the other one would be
    if [ -z "$SWAP" ] && ! /usr/bin/podkop show_version >/dev/null 2>&1; then
        LEFT="$LEFT, its program /usr/bin/podkop, which does not run"
        swap
    fi
    if [ -z "$LEFT" ]; then
        msg "$THIS is installed already, with its page and the kernel modules. Nothing to do."
        has luci-i18n-podkop-exp-ru || [ "$RU_CHOICE" = no ] || msg "To add the Russian translation of the page: --ru."
        first_result 0
        end 0
    fi
fi
if [ -n "$REL" ]; then
    msg "Asking GitHub for the release v$REL of $REPO..."
    release "https://api.github.com/repos/$REPO/releases/tags/v$REL"
fi
if [ -z "$FROM" ]; then
    NAMES=$(jsonfilter -i "$D/release.json" -e '@.assets[*].name')
    # [v0-9]: podkop-exp-v0.8.28-... (opkg) and podkop-exp-0.8.28-... (apk), not podkop-exp-full-...
    PKG=$(echo "$NAMES" | grep -m 1 "^$WANT-v\{0,1\}[0-9].*-$DASHED\.$EXT\$")
    PAGE=$(echo "$NAMES" | grep -m 1 "^luci-app-podkop-exp-.*\.$EXT\$")
    RU=$(echo "$NAMES" | grep -m 1 "^luci-i18n-podkop-exp-ru.*\.$EXT\$")
    if [ -z "$PKG" ] && [ "$WANT" = podkop-exp-full ] && [ "$(vcmp "${TAG#v}" 0.8.28)" = -1 ]; then
        die "Release $TAG has no podkop-exp-full: it came with 0.8.28. Add --slim to install podkop-exp $TAG${NEEDS:+, which cannot use $NEEDS}"
    fi
    [ -n "$PKG" ] && [ -n "$PAGE" ] || die "Release $TAG has no $WANT for this router ($DISTRIB_ARCH, .$EXT packages)"
    SIZE=$(jsonfilter -i "$D/release.json" -e "@.assets[@.name=\"$PKG\"].size")
    WHERE="from GitHub"
fi

# 1. what will be done, and the questions
msg "$WANT $TAG for $DISTRIB_ARCH ($(((${SIZE:-0} + 524288) / 1048576)) MB, $WHERE) will be installed. $NOWTEXT"
[ -n "$LEFT" ] && msg "It is installed already; left to do:${LEFT#,}."
[ -n "$SWAP" ] && msg "$([ "$WANT" = "$INSTPKG" ] && echo "$WANT is installed again" || echo "$WANT takes the place of $INSTPKG"): $SWAP are removed first, then $WANT and its page are installed; your podkop settings and the lists of the subscriptions stay."
if [ "$CMP" = 1 ]; then
    msg "$TAG is older than the installed $INSTPKG v$INST. An older release does not undo the conversion of your settings, and it ignores the options added after it.$([ -f /etc/config/podkop.pre-0.8.8 ] && echo " The settings as they were before podkop-exp: /etc/config/podkop.pre-0.8.8.")"
    # the options of 0.8.21 an older release drops, with what that opens, widens or shows unmasked
    if [ "$(vcmp "${TAG#v}" 0.8.21)" = -1 ]; then
        SET=$(uci -q show podkop)
        set_has() { echo "$SET" | grep -Eq "^podkop\.[^.=]+\.($1)="; }
        set_has 'mixed_proxy_username|mixed_proxy_password' && note "A rule's mixed proxy has a login: $TAG has none, so the proxy is open to every device that reaches its port, and its global check and show_config print the login unmasked."
        # Ask as: a preset of an app (user_agent_preset: custom is asked as podkop without a
        # user_agent), another User-Agent (user_agent) or extra headers (header)
        asked_as_app() { echo "$SET" | grep -E "^podkop\.[^.=]+\.user_agent_preset=" | grep -vqE "^[^=]+='(podkop|custom)'\$"; }
        { set_has 'user_agent|header' || asked_as_app; } && note "A subscription is asked as an app (Happ, INCY, sing-box or another User-Agent) or with extra headers: $TAG asks it as podkop, without the headers, and does not read the servers of Xray JSON or sing-box JSON; its global check and show_config print the headers unmasked."
        set_has only_devices && note "A rule has Only for devices: $TAG ignores it, and the rule takes every device."
    fi
    # 0.8.29 leaves out what it cannot use of the settings, a release before it refuses them as a whole
    if [ "$(vcmp "${TAG#v}" 0.8.29)" = -1 ]; then
        LOST=$(jsonfilter -s "$(/usr/bin/podkop get_status 2>/dev/null)" -e '@.last.left_out' 2>/dev/null)
        [ "${LOST:-0}" = 0 ] || note "podkop v$INST runs, but left out or changed some of your settings ($LOST; Services → Podkop names them). $TAG may refuse such settings as a whole, and then podkop does not run: mend or delete them first."
    fi
    ask "Install the older release $TAG?" || die "$TAG is not installed: $INSTPKG v$INST stays."
fi
OLD=
COPY=
if [ -n "$FOUND" ]; then
    msg "These installed packages are removed first: $WANT cannot work beside them."
    group "podkop luci-app-podkop luci-i18n-podkop-ru" "$WANT takes the place of podkop (the same service, settings and page)"
    group "podkop-engine podkop-engine-full" "the sing-box of podkop 0.7; $WANT has sing-box inside"
    DNS=$(echo "$FOUND" | tr ' ' '\n' | grep -E 'https-dns-proxy|nextdns|xray' | tr '\n' ' ')
    case "$DNS" in
    *" "*" "*) group "$DNS" "they take over the DNS forwarding of dnsmasq, which $WANT needs" ;;
    *) group "$DNS" "it takes over the DNS forwarding of dnsmasq, which $WANT needs" ;;
    esac
    case " $FOUND " in
    *" podkop "*)
        # podkop 0.7 (a shell script) ran the service of its sing-box on this configuration
        [ "$(head -c 2 /usr/bin/podkop 2>/dev/null)" = "#!" ] && OLD=$(uci -q get podkop.settings.config_path)
        [ -n "$OLD" ] && msg "The sing-box service podkop 0.7 ran is switched off, and its configuration $OLD is removed."
        settings
        ask "Remove these packages and install $WANT?" "Удалить эти пакеты и поставить $WANT? Настройки podkop сохранятся." ||
            die "$WANT is not installed: it cannot work while these packages are installed."
        ;;
    *)
        ask "Remove these packages and install $WANT?" "Удалить эти пакеты и поставить $WANT?" ||
            die "$WANT is not installed: it cannot work while these packages are installed."
        ;;
    esac
fi
# the translation of the page: --ru and --no-ru decide; else it is kept where it was (podkop's
# or podkop-exp's), and asked for elsewhere (-y does not answer it)
if [ -n "$FROM" ]; then HAVE_RU=$RUF; else HAVE_RU=$RU; fi
WANT_RU=
if [ "$RU_CHOICE" = no ]; then
    msg "The Russian translation is not installed (--no-ru)"
elif [ -z "$HAVE_RU" ]; then
    if [ -n "$FROM" ]; then
        note "$FROM has no luci-i18n-podkop-exp-ru-<version>.$EXT: the Russian translation is not installed"
    else
        note "Release $TAG has no Russian translation of the page"
    fi
elif [ "$RU_CHOICE" = yes ]; then
    WANT_RU=1
    msg "The Russian translation of the page is installed (--ru)"
elif has luci-i18n-podkop-ru || has luci-i18n-podkop-exp-ru; then
    WANT_RU=1
    msg "The Russian translation of the page is kept: it was installed (--no-ru leaves it out)"
elif [ "$YES" = 1 ]; then
    msg "The Russian translation is not installed (-y does not install it; --ru does)"
elif ask "Русский язык интерфейса ставим? (Install the Russian translation of the page?) (--no-ru / --ru skip this question)" "" soft; then
    WANT_RU=1
fi

# 2. the packages, to /tmp
if [ -z "$FROM" ]; then
    CURL=$(command -v curl)
    get "$PKG"
    PKGF=$D/$PKG
    get "$PAGE"
    PAGEF=$D/$PAGE
    RUF=
    if [ -n "$WANT_RU" ]; then
        get "$RU"
        RUF=$D/$RU
    fi
else
    [ -n "$WANT_RU" ] || RUF=
fi
UNPACKED=$(unpacked_kb "$PKGF")
NEED=$((UNPACKED * SHARE / 100 + RESERVE_KB))
TOTAL=$(df -kP /overlay / 2>/dev/null | awk 'NR == 2 { print $2 }')
[ "$TOTAL" -ge "$NEED" ] || die "The flash ($((TOTAL / 1024)) MB) is too small for $WANT ($((NEED / 1024)) MB)$(smaller)"

# 5 before 3: the flash as it is now, with what the removals of 4 free counted at the least: a flash
# that cannot hold the package leaves everything installed as it is
GOING="$SWAP $FOUND"
GOING=${GOING# }
GOING=${GOING% }
# apk removes with them what only they needed (opkg leaves it): the sing-box podkop 0.7 brought from
# the feeds, mostly. The kernel modules are not counted: 3 asks for them by name.
ALONG=
if [ "$PM" = apk ] && [ -n "$GOING" ]; then
    # shellcheck disable=SC2086
    for p in $(apk del -s $GOING 2>/dev/null | purged); do
        case " $GOING " in *" $p "*) continue ;; esac
        case "$p" in kmod-*) ;; *) ALONG="$ALONG $p" ;; esac
    done
    ALONG=${ALONG# }
fi
[ -z "$ALONG" ] || msg "Along with $GOING apk removes what nothing else needs: $ALONG"
BACK=
DONE=
# shellcheck disable=SC2086
GIVE=$(gives $GOING $ALONG)
room
DROP=$BOXES

# 3. the kernel modules, asked for by name: a dependency of podkop 0.7 would go with it. A feed
# of the firmware that does not answer is no reason to stop yet.
msg "Updating the package lists ($PM update): the feeds of the router, $(feeds) of them..."
LISTS=
run update || {
    LISTS="; the package lists were not updated, the likely cause: check the router's connection to the feeds of OpenWrt (above)"
    note "Some package lists were not updated (the output is above): the kernel modules are looked for in the lists the router has"
}
msg "Installing the kernel modules kmod-nft-tproxy and kmod-nf-conntrack-netlink..."
WAS=
has kmod-nft-tproxy && WAS=1
run add kmod-nft-tproxy || die "kmod-nft-tproxy cannot be installed (kernel $(uname -r); the output is above)$LISTS. podkop-exp needs it for the transparent proxy"
[ -n "$WAS" ] || changed "kmod-nft-tproxy was installed"
WAS=
has kmod-nf-conntrack-netlink && WAS=1
run add kmod-nf-conntrack-netlink || die "kmod-nf-conntrack-netlink cannot be installed (kernel $(uname -r); the output is above)$LISTS. podkop-exp needs it to end the connections of BitTorrent past podkop when the mode changes"
[ -n "$WAS" ] || changed "kmod-nf-conntrack-netlink was installed"

# 4. the package installed in the place of the one asked for, what podkop-exp cannot work beside,
# then 5. the flash
GIVE=0
DONE=1
# shellcheck disable=SC2086
OUT=$(size_kb $GOING $ALONG $DROP)
BEFORE=$(free_kb)
if [ -n "$SWAP" ]; then
    subs_aside || die "$SUBS could not be moved aside to $SUBS_ASIDE"
    remove "$SWAP"
    changed "removed: $SWAP, to install $WANT in its place (your podkop settings stay in /etc/config/podkop, the lists of the subscriptions in $SUBS)"
    # the way back, should the flash measured again not hold WANT after all
    if [ "$INSTPKG" = podkop-exp-full ]; then
        BACK="run install.sh with --full to install podkop-exp-full again"
    else
        BACK="run install.sh with --slim to install podkop-exp again"
    fi
fi
if [ -n "$FOUND" ]; then
    if [ -n "$COPY" ]; then
        cp -p /etc/config/podkop "$COPY" || die "/etc/config/podkop could not be copied to $COPY"
        msg "/etc/config/podkop is copied to $COPY"
        changed "/etc/config/podkop was copied to $COPY"
    fi
    remove "$FOUND"
    case " $FOUND " in
    *" podkop "*) changed "removed: $FOUND (your podkop settings stay in /etc/config/podkop; to go back to podkop, install it as its README says)" ;;
    *) changed "removed: $FOUND" ;;
    esac
    if [ -n "$OLD" ]; then
        rm -f "$OLD"
        uci -q set sing-box.main.enabled=0 && uci -q commit sing-box
        msg "The sing-box service of podkop 0.7 is switched off, and $OLD is removed"
        changed "the sing-box service of podkop 0.7 was switched off and $OLD removed"
    fi
fi
# the sing-box packages the answer above gave up: apk has taken one along that podkop had brought
BOXES=$DROP
drop() {
    LEAVE=
    for p in $BOXES; do has "$p" && LEAVE="$LEAVE $p"; done
    [ -z "$LEAVE" ] || remove "${LEAVE# }"
    changed "removed: $BOXES"
}
[ -z "$BOXES" ] || drop
if [ -n "$GOING$BOXES" ]; then
    [ "$OUT" = 0 ] || [ "$FREED" = 100 ] || NEED=$(measured "$OUT" $(($(free_kb) - BEFORE)))
    room
    if [ -n "$BOXES" ]; then
        drop
        room
    fi
fi

# 6. podkop-exp (or podkop-exp-full) and its page; an older release given by name replaces a newer one.
# The lists of the subscriptions are in their place before it starts.
STATUS=$(/usr/bin/podkop get_status 2>/dev/null)
FIRST_OLD=$(first_at)
subs_back || note "The lists of the subscriptions stay in $SUBS_ASIDE: the next run of install.sh puts them back"
msg "Installing $WANT $TAG..."
set -- "$PAGEF"
[ -n "$RUF" ] && set -- "$@" "$RUF"
# podkop-exp-full is installed again with --full: with nothing installed, the default is podkop-exp
AGAIN="run install.sh again"
[ "$WANT" = podkop-exp-full ] && AGAIN="$AGAIN with --full"
if [ "$EXT" = ipk ]; then
    # opkg goes on with the next package when it could not install one, and the page would be of
    # another release than podkop: podkop first, and its page when that is installed
    DOWN=
    [ -n "$FROM$REL" ] && DOWN=--force-downgrade
    HAD=$(version_of "$WANT")
    in_place && FORCE_SPACE=--force-space
    # shellcheck disable=SC2086
    if ! run add $DOWN "$PKGF"; then
        grep -q 'available on filesystem' "$D/log" && AGAIN="free some of the flash and $AGAIN"
        [ "$(version_of "$WANT")" = "$HAD" ] || changed "$WANT was replaced, in part"
        die "The install failed (the output is above): $AGAIN"
    fi
else
    run add "$PKGF" "$@" || die "The install failed (the output is above): $AGAIN"
fi
GOT=$(bare "$(version_of "$WANT")")
[ -n "$GOT" ] || die "$WANT is not installed (the output of $PM is above): $AGAIN"
changed "$WANT v$GOT was installed"
# shellcheck disable=SC2086
[ "$EXT" != ipk ] || run add $DOWN "$@" || die "The page could not be installed (the output is above): $AGAIN"
if ! WHY=$(/usr/bin/podkop show_version 2>&1); then
    WHY=$(echo "$WHY" | tail -n 1)
    die "$WANT v$GOT is installed, but its program /usr/bin/podkop does not run${WHY:+ ($WHY)}: $AGAIN"
fi
[ "$GOT" = "${TAG#v}" ] || note "$PM kept $WANT v$GOT, not $TAG (the output is above)"
rm -rf /etc/config/podkop-opkg /etc/config/podkop.apk-new
# on the flash before the user is told that it is done: opkg leaves the files in the memory for up to 30 s,
# and who pulls the plug meanwhile has half a program
sync
msg "$WANT v$GOT is installed. Clear the browser's cache (or use a private window) before opening Services → Podkop."
msg "$WANT v$GOT установлен. Перед открытием «Службы → Podkop» очистите кэш браузера (или откройте приватное окно)."
first_result "$FIRST_MAX"
end 0
