include $(TOPDIR)/rules.mk

PKG_NAME:=podkop-exp

PKG_VERSION := $(if $(PODKOP_VERSION),$(PODKOP_VERSION),0.$(shell date +%d%m%Y))

PKG_RELEASE:=1

PKG_MAINTAINER:=ITDog <podkop@itdog.info>
# the backend is GPL-2.0-or-later; the binary links sing-box (podkop-engine), which is
# GPL-3.0-or-later
PKG_LICENSE:=GPL-2.0-or-later GPL-3.0-or-later

PKG_BUILD_DEPENDS:=golang/host
PKG_BUILD_PARALLEL:=1
PKG_BUILD_FLAGS:=no-mips16

# The backend, src/backend of this repository: next to this directory in a checkout, or
# copied into it (src/backend) where the package is built alone.
BACKEND_DIR:=$(firstword $(wildcard $(CURDIR)/src/backend $(CURDIR)/../src/backend))

GO_PKG:=github.com/podkop-net/podkop-experimental/src/backend
GO_PKG_BUILD_PKG:=$(GO_PKG)/cmd/podkop
# the tags podkop-engine is built with; the commands of the lab (tag lab) are not in the
# package. Two packages of this source, each built on its own (the build variants of OpenWrt, as
# dnsmasq and dnsmasq-full): podkop-exp with the slim engine, and podkop-exp-full, whose engine
# also has the outbounds podkop does not write itself but a link or an outbound JSON may name
# (podkop_full: vmess, shadowtls, anytls, snell, ssh, tor, hysteria; and naive, below).
GO_PKG_TAGS:=with_quic,with_utls,with_clash_api,podkop_slim,badlinkname,tfogo_checklinkname0
ifeq ($(BUILD_VARIANT),full)
GO_PKG_TAGS:=$(GO_PKG_TAGS),podkop_full
endif
GO_PKG_LDFLAGS:=-checklinkname=0

# NaiveProxy in podkop-exp-full, as podkop-engine-full has it (podkop-net/podkop-engine,
# openwrt/podkop-engine/Makefile): the naive outbound links the static libcronet.a of
# cronet-go, which sing-box publishes for the architectures of naive.pkgarchs (a copy of
# podkop-engine's list). Its objects carry CREL relocations: GNU ld cannot link them, lld of
# LLVM 19+ can (sdk/build.sh fetches the lld of Chromium's clang package into PODKOP_EXP_LLD).
# Elsewhere, or without lld, podkop-exp-full is built without NaiveProxy, and its naive outbound
# answers that it is not included in this build. The list is part of the source: without it every
# podkop-exp-full would lose NaiveProxy without a word.
ifeq ($(wildcard $(CURDIR)/naive.pkgarchs),)
$(error $(CURDIR)/naive.pkgarchs is missing: podkop-exp-full would be built without NaiveProxy on every architecture)
endif
NAIVE_PKGARCHS:=$(shell cat $(CURDIR)/naive.pkgarchs)
# Both packages of an architecture of the list are told so (the tag podkop_naive_arch), whether or
# not lld is at hand: the backend of podkop-exp names podkop-exp-full for a naive link only where
# podkop-exp-full has NaiveProxy (sdk/build.sh fails a build of the list's architectures without it)
ifneq ($(filter $(ARCH_PACKAGES),$(NAIVE_PKGARCHS)),)
GO_PKG_TAGS:=$(GO_PKG_TAGS),podkop_naive_arch
endif
PODKOP_EXP_LLD?=$(lastword $(sort $(wildcard /usr/lib/llvm-19/bin/ld.lld /usr/lib/llvm-[2-9][0-9]/bin/ld.lld)))
NAIVE:=$(if $(and $(filter full,$(BUILD_VARIANT)),$(filter $(ARCH_PACKAGES),$(NAIVE_PKGARCHS)),$(PODKOP_EXP_LLD)),1)
ifeq ($(NAIVE),1)
GO_PKG_TAGS:=$(GO_PKG_TAGS),with_naive_outbound,with_musl
# the last -fuse-ld wins over OpenWrt's -fuse-ld=bfd; -B lets gcc find ld.lld there. Debug
# sections are dropped on input (the package strips them anyway): on MIPS the Go linker marks
# .debug_* PROGBITS and gcc/clang SHT_MIPS_DWARF, which lld will not merge.
TARGET_LDFLAGS+=-fuse-ld=lld -B$(dir $(PODKOP_EXP_LLD)) -Wl,--strip-debug
# the notices of cronet, Chromium's network code, which a binary has to carry: the file of the release of
# podkop-engine below, by sdk/cronet-license.sh
PKG_LICENSE_FILES+=LICENSE.cronet
endif
# On 32-bit little-endian MIPS the binary has assembly of other authors for ChaCha20 (MIT) and Poly1305
# (BSD-3-Clause), whose licences ask to go with it: files/NOTICE.mipsle is the file of podkop-engine
# (sdk/check-engine.sh compares the two)
MIPSLE:=$(filter mipsel,$(ARCH))
ifneq ($(MIPSLE),)
PKG_LICENSE_FILES+=NOTICE.mipsle
endif
LICENSES_DIR:=/usr/share/licenses/podkop-exp$(if $(filter full,$(BUILD_VARIANT)),-full)
# the version of podkop the page shows, and the one of sing-box: the version of sing-box
# go.mod requires, and the commit of podkop-engine it is replaced with
ENGINE_BASE:=$(shell sed -n 's|^require github.com/sagernet/sing-box v||p;s|^[[:space:]]*github.com/sagernet/sing-box v\([^ ]*\)$$|\1|p' $(BACKEND_DIR)/go.mod | head -n 1)
ENGINE_COMMIT:=$(shell sed -n 's|^replace github.com/sagernet/sing-box => .*-\([0-9a-f]\{12\}\)$$|\1|p' $(BACKEND_DIR)/go.mod)
# the release of podkop-engine that commit is (podkop-net/podkop-engine): changed with the
# replace of go.mod (and the comment above it; a test of the backend holds the two together), and so is
# files/LICENSE.cronet (sdk/cronet-license.sh)
ENGINE_RELEASE:=r36
GO_PKG_LDFLAGS_X:=$(GO_PKG).Version=$(PKG_VERSION) \
	$(GO_PKG).EngineRelease=$(ENGINE_RELEASE) \
	github.com/sagernet/sing-box/constant.Version=$(ENGINE_BASE)-pdk-$(ENGINE_COMMIT)

include $(INCLUDE_DIR)/package.mk
include $(TOPDIR)/feeds/packages/lang/golang/golang-package.mk

define Package/podkop-exp/Default
	SECTION:=net
	CATEGORY:=Network
	TITLE:=Domain routing app, the backend in Go (experimental)
	URL:=https://podkop.net
	DEPENDS:=$(GO_ARCH_DEPENDS) +ca-bundle +kmod-nft-tproxy +kmod-nft-fib +kmod-nf-conntrack-netlink
endef

define Package/podkop-exp
	$(call Package/podkop-exp/Default)
	VARIANT:=slim
	# podkop is the package of itdoginfo/podkop: the same service, settings and files.
	# https-dns-proxy, nextdns and luci-app-xray take the forwarding of dnsmasq as soon as
	# they are installed. podkop-engine is the sing-box of podkop 0.7 and nothing else.
	# A sing-box package does not conflict: this package has no /usr/bin/sing-box and
	# touches neither the settings nor the files of one. opkg alone reads these names
	# (apk packages of OpenWrt have no conflicts): the backend tells what took dnsmasq or
	# the marks over at run time (podkop global_check).
	# podkop-exp-full is the same files with a larger engine.
	CONFLICTS:=podkop https-dns-proxy nextdns luci-app-xray podkop-engine podkop-engine-full podkop-exp-full
endef

# The same service, settings, files and page as podkop-exp: it takes its place (luci-app-podkop-exp
# depends on podkop-exp, which it provides). podkop-exp names it among its conflicts; a conflict
# with podkop-exp here would be one with the name it provides itself.
define Package/podkop-exp-full
	$(call Package/podkop-exp/Default)
	TITLE+= (every outbound)
	VARIANT:=full
	PROVIDES:=podkop-exp
	CONFLICTS:=podkop https-dns-proxy nextdns luci-app-xray podkop-engine podkop-engine-full
endef

define Package/podkop-exp/description
	Domain routing. Use of VLESS, Shadowsocks technologies.
	One program: the backend of podkop with sing-box (podkop-engine) inside it, as a
	library. It is not a sing-box for other programs: a sing-box package may be installed
	beside it.
endef

define Package/podkop-exp-full/description
	podkop-exp whose sing-box also has the outbounds podkop does not write itself but a
	link or an outbound JSON may name: VMess, ShadowTLS, AnyTLS, Snell, SSH, Tor, Hysteria
	(1) and, where sing-box publishes cronet for the architecture, NaiveProxy. The same
	service, settings and page as podkop-exp.
endef

define Package/podkop-exp/conffiles
/etc/config/podkop
endef

Package/podkop-exp-full/conffiles = $(Package/podkop-exp/conffiles)

define Build/Prepare
	$(INSTALL_DIR) $(PKG_BUILD_DIR)
	$(CP) $(BACKEND_DIR)/. $(PKG_BUILD_DIR)/
	$(if $(NAIVE),$(CP) ./files/LICENSE.cronet $(PKG_BUILD_DIR)/)
	$(if $(MIPSLE),$(CP) ./files/NOTICE.mipsle $(PKG_BUILD_DIR)/)
endef

# An upgrade made by apk does not stop the service (the script of the removal is not run,
# and a start of a service that runs changes nothing): the backend that runs would stay the
# one of the package that was replaced, so a service that runs is restarted. opkg has
# stopped it before the upgrade: it is started (a restart would first stop what procd no
# longer has, and ubus says "Command failed: Not found"). The guard of 0.8.0-0.8.11 is gone:
# procd starts a backend that ended again for good, and the backend gives the DNS back
# itself when it keeps ending. An upgrade by apk runs no script of the removal, so the guard
# that runs is deleted from procd here; the link of its init script, which the upgrade
# removed, goes too, and so do its files.
# opkg writes the files in place and never asks the kernel to put them on the flash, which it does up to
# 30 s later: a power cut within that time left half a program or an empty page behind an update that had
# ended well. One sync here is for all the packages of the call: opkg runs the scripts after the files of
# every one are written. It comes last: a restart of the service returns when podkop runs and the DNS of the
# LAN is back (service_started), so that a slow flash holds up neither. (At a first installation OpenWrt
# starts the service after this script: the DNS is still the router's own then.)
define Package/podkop-exp/postinst
#!/bin/sh
[ -n "$${IPKG_INSTROOT}" ] && exit 0
# start what is stopped, restart what runs
again() { if "$$1" running; then "$$1" restart; else "$$1" start; fi; }
if [ "$${PKG_UPGRADE}" = "1" ]; then
	# an upgrade enables no init script of the package by itself: one new in this version
	# would never run
	/etc/init.d/podkop-early enable
	ubus call service delete '{"name":"podkop-guard"}' >/dev/null 2>&1
	rm -f /etc/rc.d/S95podkop-guard /var/run/podkop-guard.fifo /var/run/podkop-guard.liveness /usr/share/podkop/guard.last
	again /etc/init.d/podkop
fi
# fw4 reads podkop's rule of its input (/usr/share/nftables.d/chain-pre/input/30-podkop.nft) at
# its next start: now, when its table is loaded (a firewall stopped, or one that is not fw4, stays so)
nft list table inet fw4 > /dev/null 2>&1 && /etc/init.d/firewall reload > /dev/null 2>&1
sync
exit 0
endef

# The services are stopped by the prerm OpenWrt gives every package (default_prerm), and
# the stop of podkop gives back the DNS of the LAN, the firewall table and the routing; a
# stop of its own here would stop them twice ("Command failed: Not found").
# The copy of the dashboard YACD that sing-box serves (src/backend/yacd) goes with the
# package; an upgrade keeps it. So do the files of the NTP hook (files/etc/hotplug.d/ntp,
# src/backend/clock), the hook itself going with the package. The lists of the
# subscriptions hold the credentials of their servers: they go with the package too, the
# identifier of the router (/etc/podkop/hwid) stays. opkg runs the old prerm at an upgrade
# too, with PKG_UPGRADE=1 ($1 is not "upgrade": default_prerm sources the script, $1 is its
# path); apk runs none.
define Package/podkop-exp/prerm
#!/bin/sh
[ -n "$${IPKG_INSTROOT}" ] && exit 0
grep -q "105 podkop" /etc/iproute2/rt_tables 2> /dev/null && sed -i "/105 podkop/d" /etc/iproute2/rt_tables
[ "$${PKG_UPGRADE}" = 1 ] || rm -rf /usr/share/podkop/ui /usr/share/podkop/ui.new /usr/share/podkop/ui.old /usr/share/podkop/ui.builtin
[ "$${PKG_UPGRADE}" = 1 ] || rm -f /var/state/podkop-ntp /var/state/podkop-ntp-synced /etc/podkop-time
[ "$${PKG_UPGRADE}" = 1 ] || rm -rf /usr/share/podkop/subscriptions
# the script include of fw4 that the uci-defaults of the package made (files/usr/share/podkop/fw4-include.sh),
# at an upgrade by opkg too: the uci-defaults of the new package makes it again, and an older release,
# which has no such script, would leave fw4 warning of a path that is not there at every start
if [ "$$(uci -q get firewall.podkop.path)" = /usr/share/podkop/fw4-include.sh ]; then
	uci -q delete firewall.podkop && uci -q commit firewall
fi
exit 0
endef

# podkop's rule leaves fw4's input with its file: a reload, when fw4's table is loaded.
define Package/podkop-exp/postrm
#!/bin/sh
[ -n "$${IPKG_INSTROOT}" ] && exit 0
[ ! -e /usr/share/nftables.d/chain-pre/input/30-podkop.nft ] && nft list table inet fw4 > /dev/null 2>&1 &&
	/etc/init.d/firewall reload > /dev/null 2>&1
exit 0
endef

define Package/podkop-exp/install
	$(INSTALL_DIR) $(1)/usr/bin
	$(INSTALL_BIN) $(GO_PKG_BUILD_BIN_DIR)/podkop $(1)/usr/bin/podkop

	$(INSTALL_DIR) $(1)/usr/share/podkop
	$(CP) ./files/usr/share/podkop/yacd $(1)/usr/share/podkop/
	$(INSTALL_DATA) ./files/usr/share/podkop/fw4-include.sh $(1)/usr/share/podkop/fw4-include.sh
	$(INSTALL_DIR) $(1)/usr/share/nftables.d/chain-pre/input
	$(INSTALL_DATA) ./files/usr/share/nftables.d/chain-pre/input/30-podkop.nft $(1)/usr/share/nftables.d/chain-pre/input/30-podkop.nft
	$(INSTALL_DIR) $(1)/etc/config
	$(INSTALL_CONF) ./files/etc/config/podkop $(1)/etc/config/podkop
	$(INSTALL_DIR) $(1)/etc/init.d
	$(INSTALL_BIN) ./files/etc/init.d/podkop $(1)/etc/init.d/podkop
	$(INSTALL_BIN) ./files/etc/init.d/podkop-early $(1)/etc/init.d/podkop-early
	$(INSTALL_DIR) $(1)/etc/uci-defaults
	$(INSTALL_BIN) ./files/etc/uci-defaults/99-podkop $(1)/etc/uci-defaults/99-podkop
	$(INSTALL_DIR) $(1)/etc/hotplug.d/iface
	$(INSTALL_DATA) ./files/etc/hotplug.d/iface/50-podkop $(1)/etc/hotplug.d/iface/50-podkop
	$(INSTALL_DIR) $(1)/etc/hotplug.d/ntp
	$(INSTALL_DATA) ./files/etc/hotplug.d/ntp/60-podkop $(1)/etc/hotplug.d/ntp/60-podkop
	$(INSTALL_DIR) $(1)/lib/upgrade
	$(INSTALL_DATA) ./files/lib/upgrade/podkop.sh $(1)/lib/upgrade/podkop.sh
	# the identifier of a router whose hardware has none, made once (x-hwid of subscriptions)
	$(INSTALL_DIR) $(1)/lib/upgrade/keep.d
	$(INSTALL_DATA) ./files/lib/upgrade/keep.d/podkop-exp $(1)/lib/upgrade/keep.d/podkop-exp
	$(if $(MIPSLE),$(INSTALL_DIR) $(1)$(LICENSES_DIR))
	$(if $(MIPSLE),$(INSTALL_DATA) ./files/NOTICE.mipsle $(1)$(LICENSES_DIR)/)
endef

# podkop-exp-full: the scripts and files of podkop-exp
Package/podkop-exp-full/postinst = $(Package/podkop-exp/postinst)
Package/podkop-exp-full/prerm = $(Package/podkop-exp/prerm)
Package/podkop-exp-full/postrm = $(Package/podkop-exp/postrm)
# PKG_LICENSE_FILES is a line of the index alone: the package itself brings the notices of cronet, as the
# licences of Chromium and its parts ask of a binary (and those of the assembly for MIPS, above)
define Package/podkop-exp-full/install
	$(call Package/podkop-exp/install,$(1))
	$(if $(NAIVE),$(INSTALL_DIR) $(1)/usr/share/licenses/podkop-exp-full)
	$(if $(NAIVE),$(INSTALL_DATA) ./files/LICENSE.cronet $(1)/usr/share/licenses/podkop-exp-full/)
endef

$(eval $(call BuildPackage,podkop-exp))
$(eval $(call BuildPackage,podkop-exp-full))
