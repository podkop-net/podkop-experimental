include $(TOPDIR)/rules.mk

# the page of podkop-exp; its translations are luci-i18n-podkop-exp-*
LUCI_NAME:=luci-app-podkop-exp
PKG_NAME:=luci-app-podkop-exp

PKG_VERSION := $(if $(PODKOP_VERSION),$(PODKOP_VERSION),0.$(shell date +%d%m%Y))

PKG_RELEASE:=1

LUCI_TITLE:=LuCI podkop app (podkop-exp)
LUCI_DEPENDS:=+luci-base +podkop-exp
LUCI_PKGARCH:=all
LUCI_LANG.ru:=Русский (Russian)
LUCI_LANG.en:=English

PKG_LICENSE:=GPL-2.0-or-later
PKG_MAINTAINER:=ITDog <podkop@itdog.info>

LUCI_LANGUAGES:=en ru

# the script luci.mk gives every page, and a sync: opkg leaves the files in the memory for up to 30 s, and a
# power cut meanwhile left an empty page. The one of podkop-exp (podkop/Makefile) is for both when they are
# installed at once, this one for the page installed alone.
define Package/$(PKG_NAME)/postinst
[ -n "$${IPKG_INSTROOT}" ] || { \
	rm -f /tmp/luci-indexcache.*
	rm -rf /tmp/luci-modulecache/
	/etc/init.d/rpcd reload 2>/dev/null
	sync
	exit 0
}
endef

include $(TOPDIR)/feeds/luci/luci.mk

define Package/$(PKG_NAME)/install
	$(INSTALL_DIR) $(1)$(HTDOCS)
	$(CP) $(PKG_BUILD_DIR)/htdocs/* $(1)$(HTDOCS)/
	$(INSTALL_DIR) $(1)/
	$(CP) $(PKG_BUILD_DIR)/root/* $(1)/
	sed -i -e 's/__COMPILED_VERSION_VARIABLE__/$(PKG_VERSION)/g' $(1)$(HTDOCS)/luci-static/resources/view/podkop/main.js || true
endef

$(eval $(call BuildPackage,$(PKG_NAME)))