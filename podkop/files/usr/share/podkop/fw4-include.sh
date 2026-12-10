# shellcheck shell=busybox
# podkop's script include of fw4: the section "podkop" of /etc/config/firewall (uci-defaults of the
# package) names this file, and fw4 sources it after each start, restart and reload of the firewall,
# with the ruleset loaded. A stop of the firewall ("fw4 flush": /etc/init.d/firewall stop, the Stop
# button of LuCI's Startup page, opkg's upgrade of firewall4) deletes every nftables table, podkop's
# too; the start after it runs this, and the backend sets its table up again now instead of at its
# regular check, every 30 s. The backend is only asked (podkop check_dataplane), and the program is
# not waited for, as the hotplug script of the package does not wait for it: fw4 reloads the firewall
# at every ifup of an interface of a zone, and would wait for the start of the program each time
# (the check itself finds nothing gone then). Nothing runs when the backend does not.
[ -S /var/run/podkop/ctl.sock ] && /usr/bin/podkop check_dataplane > /dev/null 2>&1 &
true
