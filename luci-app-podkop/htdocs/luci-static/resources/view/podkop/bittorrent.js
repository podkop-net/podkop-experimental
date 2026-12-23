"use strict";
"require baseclass";
"require form";
"require uci";
"require view.podkop.main as main";

// The tab BitTorrent: its settings, which are options of the section "settings" as those of the tab
// Settings are, and under them the statistics.
function createBitTorrentContent(section) {
  // BitTorrent: the firewall tells the traffic of clients by its first packets (DHT, uTP, the
  // trackers, the handshake, the peers of a client's socket) and does with what podkop would
  // take what this says (the backend's firewall/bittorrent_linux.go)
  let o = section.option(
    form.ListValue,
    "bittorrent",
    _("BitTorrent"),
    _(
      "What happens to the traffic of BitTorrent clients that podkop would take (fully routed IPs, the addresses of the lists). Past podkop: straight to the internet, and the router can offload it. Block: dropped. Through the servers of a rule: for example to servers without a data cap",
    ),
  );
  o.value("off", _("As the other traffic"));
  o.value("bypass", _("Past podkop"));
  o.value("block", _("Block"));
  o.value("section", _("Through the servers of a rule"));
  o.default = "off";
  o.rmempty = false;

  o = section.option(
    form.ListValue,
    "bittorrent_block_scope",
    _("Where to block BitTorrent"),
  );
  o.value("podkop", _("Only what podkop takes"));
  o.value("lan", _("On the whole LAN"));
  o.default = "podkop";
  o.depends("bittorrent", "block");

  o = section.option(
    form.ListValue,
    "bittorrent_section",
    _("The rule for BitTorrent"),
    _("Its servers carry the BitTorrent traffic podkop takes"),
  );
  // the rules are listed when the field is drawn: the settings are loaded then, not yet when the
  // form is made (the list was empty, 2026-11-15); a rule that is gone or switched off is shown
  // as such, and the one chosen has a warning under the field: with such a rule BitTorrent goes
  // as the other traffic, and only the log said so (the stand of 2026-11-18)
  const ruleDescription = _(
    "Its servers carry the BitTorrent traffic podkop takes",
  );
  const ruleWarning = _(
    "⚠️ This rule is switched off or deleted: BitTorrent goes as the other traffic until the rule is on again or another one is chosen",
  );
  o.renderWidget = function (section_id, option_index, cfgvalue) {
    this.keylist = [];
    this.vallist = [];
    let off = false;
    const rules = uci.sections("podkop", "section");
    // (with none saved the select shows the first rule: the line under it is of that one)
    const shown = cfgvalue || (rules[0] && rules[0][".name"]);
    rules.forEach((rule) => {
      const label = String(rule.label || "").trim() || rule[".name"];
      const isOff = rule.enabled === "0";
      this.value(rule[".name"], isOff ? _("%s (off)").format(label) : label);
      off = off || (isOff && rule[".name"] === shown);
    });
    const gone = cfgvalue && !this.keylist.includes(cfgvalue);
    if (gone) {
      this.value(cfgvalue, _("%s (the rule is deleted)").format(cfgvalue));
    }
    this.description = off || gone ? ruleWarning : ruleDescription;
    return form.ListValue.prototype.renderWidget.call(
      this,
      section_id,
      option_index,
      cfgvalue,
    );
  };
  // the line under the field follows the choice, before it is saved
  o.onchange = function (ev, section_id, value) {
    const rule = uci
      .sections("podkop", "section")
      .find((item) => item[".name"] === value);
    const line = document.querySelector(
      "#cbi-podkop-" +
        section_id +
        "-bittorrent_section .cbi-value-description",
    );
    if (line)
      line.textContent =
        !rule || rule.enabled === "0" ? ruleWarning : ruleDescription;
  };
  o.depends("bittorrent", "section");

  o = section.option(
    form.ListValue,
    "bittorrent_section_scope",
    _("Whose BitTorrent goes through the rule"),
  );
  o.value("podkop", _("Only what podkop takes"));
  o.value("lan", _("On the whole LAN"));
  o.default = "podkop";
  o.depends("bittorrent", "section");

  // the suspicion by the fan-out of a device's connection openings (the backend's
  // dataplane/fan.go): for the scope of the whole LAN only
  o = section.option(
    form.Flag,
    "bittorrent_lan_suspect",
    _("Find clients that hide"),
    _(
      "A client set up without DHT, uTP and peer exchange, with encryption required, shows the router no sign of BitTorrent. With this on, a device that opens connections to many new addresses on uncommon ports at once has its new connections checked through sing-box; when three of them turn out to be BitTorrent, the device is taken as running a client and the connections it opened before are closed. Not found: a download whose tracker names about 20 peers or fewer. An I2P router is taken for BitTorrent. Connections under the check are not offloaded",
    ),
  );
  o.default = "0";
  o.rmempty = false;
  o.depends({ bittorrent: "block", bittorrent_block_scope: "lan" });
  o.depends({ bittorrent: "section", bittorrent_section_scope: "lan" });

  // a torrent client on the router itself: its traffic leaves by the output hook, which the
  // detector does not look at; told by the user it runs as (the backend's bt_router)
  o = section.option(
    form.DynamicList,
    "bittorrent_router_users",
    _("Torrent clients on the router itself"),
    _(
      "The detector sees the devices of the LAN, not the programs of the router. Name the user a client on the router runs as (the packages of OpenWrt: transmission, aria2), and all the traffic of that user is treated as BitTorrent by the mode above: left alone past podkop (the addresses of the lists too), blocked, or sent through the rule. A client that runs as root cannot be told apart",
    ),
  );
  o.placeholder = "transmission";
  o.rmempty = true;
  // (kept in the settings while BitTorrent goes as the other traffic: the backend does not read
  // it then)
  o.retain = true;
  o.depends("bittorrent", "bypass");
  o.depends("bittorrent", "block");
  o.depends("bittorrent", "section");
  o.validate = function (section_id, value) {
    if (!value) return true;
    if (!/^[a-z0-9_][a-z0-9_.-]*\$?$/i.test(value))
      return _("A user name: letters, digits, ., - and _");
    if (value === "root")
      return _(
        "Nearly every program of the router runs as root: it cannot be told apart",
      );
    return true;
  };

  // the statistics (fe-app-podkop/src/podkop/tabs/bittorrent). (The bundle of an older version the
  // browser may still hold has none.)
  if (!main.BitTorrentTab) return;
  o = section.option(form.DummyValue, "_mount_node");
  o.rawhtml = true;
  o.cfgvalue = () => {
    main.BitTorrentTab.initController();
    return main.BitTorrentTab.render();
  };
}

const EntryPoint = {
  createBitTorrentContent,
};

return baseclass.extend(EntryPoint);
