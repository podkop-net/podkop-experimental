"use strict";
"require form";
"require uci";
"require ui";
"require baseclass";
"require tools.widgets as widgets";
"require network";
"require view.podkop.main as main";
"require view.podkop.devices as devices";

// the public lists of masks of the backend (model.DefaultMaskLists)
const MASK_LISTS = [
  "https://raw.githubusercontent.com/Runnin4ik/dpi-detector/main/whitelist_sni.txt",
  "https://cheburcheck.ru/whitelist/domains.csv",
];

// The provider's DNS servers netifd knows now, for the note under the list: those of the
// interfaces with a default route, as the backend takes them.
function providerDNS() {
  return network
    .getWANNetworks()
    .then((networks) => {
      const servers = [];
      networks.forEach((wan) => {
        (wan.getDNSAddrs() || []).forEach((server) => {
          if (!servers.includes(server)) servers.push(server);
        });
      });
      return servers;
    })
    .catch(() => []);
}

// A field of the DNS table keeps its value in a row the page has not drawn yet: LuCI removes
// the value of a field it cannot see when it parses the form (a hidden one, as the address of
// the provider's row, is still removed), and a row Add has just made is not drawn when the
// save that stages it parses the form.
function keepUndrawn(column) {
  column.remove = function (section_id) {
    const root = this.map.root;
    if (root && !root.querySelector('[data-sid="' + section_id + '"]')) {
      return;
    }
    return form.AbstractValue.prototype.remove.apply(this, arguments);
  };
}

// The DNS servers in their order, a row each, dragged by the handle to another place, as the
// rows of a rule are. A file without the list has the one server of its options as the first row:
// it is made in the page and written with the next save, so opening the page changes nothing.
function dnsServersTable(section) {
  const o = section.option(
    form.SectionValue,
    "_dns_servers",
    form.TableSection,
    "dns_server",
    _("DNS servers"),
    _(
      "Asked in the order of the list or the fastest first, as chosen below. Drag a row by its handle to move it.",
    ),
  );
  const table = o.subsection;
  table.anonymous = true;
  table.addremove = true;
  table.sortable = true;
  table.nodescriptions = true;
  table.load = function () {
    if (!uci.sections("podkop", "dns_server").length) {
      const row = uci.add("podkop", "dns_server");
      uci.set(
        "podkop",
        row,
        "type",
        uci.get("podkop", "settings", "dns_type") || "doh",
      );
      uci.set(
        "podkop",
        row,
        "server",
        uci.get("podkop", "settings", "dns_server") || "1.1.1.1",
      );
    }
    return Promise.all([
      form.TableSection.prototype.load.apply(this, arguments),
      providerDNS().then((servers) => {
        table.description =
          _(
            "Asked in the order of the list or the fastest first, as chosen below. Drag a row by its handle to move it.",
          ) +
          " " +
          (servers.length
            ? _("The provider's DNS now: %s.").format(servers.join(", "))
            : _("The router knows no DNS server of the provider now."));
      }),
    ]);
  };
  // the order is the order the servers are asked in: dragging only
  table.handleSort = function () {};
  // A new row is a server at once. LuCI stages the section of a new row before its fields
  // are filled in; left so and applied later from the pending changes (another page's Save &
  // Apply), an empty row was a list the backend refused. The save that stages it parses the
  // form, where the row is not drawn yet: its fields keep what Add gave them (keepUndrawn).
  table.handleAdd = function (ev, name) {
    const config = this.uciconfig || this.map.config;
    const row = this.map.data.add(config, this.sectiontype, name);
    this.map.data.set(config, row, "type", "doh");
    this.map.data.set(
      config,
      row,
      "server",
      Object.keys(main.DNS_SERVER_OPTIONS)[0] || "1.1.1.1",
    );
    return this.map.save(null, true);
  };
  // one server is left at least: without the list the server of the options would come back
  table.handleRemove = function () {
    if (this.cfgsections().length > 1) {
      return form.TableSection.prototype.handleRemove.apply(this, arguments);
    }
    ui.addTimeLimitedNotification(
      null,
      E("p", {}, [
        _(
          "One DNS server is needed at least: change this one, or add another first.",
        ),
      ]),
      5000,
      "warning",
    );
    return Promise.resolve();
  };
  table.renderSectionPlaceholder = function () {
    return E("em", {}, [_("No DNS server: add one.")]);
  };

  let column = table.option(form.ListValue, "type", _("Type"));
  column.value("doh", _("DNS over HTTPS (DoH)"));
  column.value("dot", _("DNS over TLS (DoT)"));
  column.value("udp", _("UDP (Unprotected DNS)"));
  column.value("provider", _("The provider's DNS"));
  column.default = "doh";
  column.rmempty = false;
  keepUndrawn(column);

  column = table.option(form.Value, "server", _("Address"));
  Object.entries(main.DNS_SERVER_OPTIONS).forEach(([key, label]) => {
    column.value(key, _(label));
  });
  // the provider's row has no address of its own
  ["doh", "dot", "udp"].forEach((type) => column.depends("type", type));
  column.rmempty = false;
  keepUndrawn(column);
  column.validate = function (section_id, value) {
    const validation = main.validateDNS(value);

    if (validation.valid) {
      return true;
    }

    return validation.message;
  };
}

function createSettingsContent(section, singBoxFeatures = []) {
  dnsServersTable(section);

  let o = section.option(
    form.ListValue,
    "dns_mode",
    _("How the DNS servers are asked"),
    _(
      "In their order: a server is asked only when the ones above it do not answer. The fastest first: the server that answered fastest lately is asked, the next fastest when it does not answer.",
    ),
  );
  o.value("order", _("In their order"));
  o.value("fastest", _("The fastest first"));
  o.default = "order";
  o.rmempty = false;

  // The names of the lists get a FakeIP IPv4 address in every mode, and never an IPv6 one:
  // the servers resolve them, in either family
  o = section.option(
    form.ListValue,
    "dns_addresses",
    _("Addresses in DNS answers"),
    _(
      "Which addresses the devices and the router get for names outside the lists. The names of the lists always get an IPv4 address of podkop (FakeIP), never an IPv6 one",
    ),
  );
  o.value(
    "prefer_ipv4",
    _("Prefer IPv4: IPv6 only for a name without IPv4 (default)"),
  );
  o.value("ipv4_only", _("IPv4 only"));
  o.value("both", _("IPv4 and IPv6: the device chooses"));
  o.default = "prefer_ipv4";
  o.rmempty = false;

  // A name of the lists has a FakeIP address; what a question of another type gets is a choice:
  // nothing (it stays on the router), what the DNS servers above say, or what one DNS server
  // says when asked through the servers of the rule the name belongs to
  o = section.option(
    form.ListValue,
    "dns_other_types",
    _("Other DNS records of the names of the lists"),
    _(
      "What a question for a record other than an address (MX, TXT, SRV, NS, CNAME and so on) gets for a name of the lists. The address of such a name is always an address of podkop (FakeIP), and HTTPS and SVCB records are refused for every name",
    ),
  );
  o.value("empty", _("No record: the question stays on the router (default)"));
  o.value(
    "servers",
    _("From the DNS servers above, as for names outside the lists"),
  );
  o.value(
    "rule",
    _("From a DNS server asked through the servers of the name's rule"),
  );
  o.default = "empty";
  o.rmempty = false;

  o = section.option(
    form.ListValue,
    "rule_dns_type",
    _("DNS server through the rules: type"),
  );
  o.value("doh", _("DNS over HTTPS (DoH)"));
  o.value("dot", _("DNS over TLS (DoT)"));
  o.value("udp", _("UDP (Unprotected DNS)"));
  o.default = "doh";
  o.rmempty = false;
  o.depends("dns_other_types", "rule");

  o = section.option(
    form.Value,
    "rule_dns_server",
    _("DNS server through the rules: address"),
    _(
      "One public DNS server for all the rules: each rule asks it through the server it uses now, so the question goes the way the traffic of the name does. A rule that only goes directly (the one row Directly, no fallbacks) asks the DNS servers above; one whose row Directly has fallbacks asks this server straight from the router while it goes directly. A rule that blocks answers with no record. UDP works only through servers that carry UDP",
    ),
  );
  Object.entries(main.DNS_SERVER_OPTIONS).forEach(([key, label]) => {
    o.value(key, _(label));
  });
  o.default = Object.keys(main.DNS_SERVER_OPTIONS)[0] || "1.1.1.1";
  o.rmempty = false;
  o.depends("dns_other_types", "rule");
  o.validate = function (section_id, value) {
    const validation = main.validateDNS(value);

    if (validation.valid) {
      return true;
    }

    return validation.message;
  };

  o = section.option(
    form.Value,
    "bootstrap_dns_server",
    _("Bootstrap DNS server"),
    _(
      "The DNS server used to look up the IP address of an upstream DNS server",
    ),
  );
  Object.entries(main.BOOTSTRAP_DNS_SERVER_OPTIONS).forEach(([key, label]) => {
    o.value(key, _(label));
  });
  o.default = "77.88.8.8";
  o.rmempty = false;
  o.validate = function (section_id, value) {
    const validation = main.validateDNS(value);

    if (validation.valid) {
      return true;
    }

    return validation.message;
  };

  o = section.option(
    form.Value,
    "dns_rewrite_ttl",
    _("DNS Rewrite TTL"),
    _("Time in seconds for DNS record caching (default: 60)"),
  );
  o.default = "60";
  o.rmempty = false;
  o.validate = function (section_id, value) {
    if (!value) {
      return _("TTL value cannot be empty");
    }

    // a whole number of seconds, as sing-box takes it: "60s" or "1.5" would have it refuse the
    // whole configuration (the backend uses 60 for them, with a warning)
    if (!/^\s*\+?\d+\s*$/.test(value) || Number(value) > 4294967295) {
      return _("TTL must be a whole number of seconds");
    }

    return true;
  };

  o = section.option(
    widgets.DeviceSelect,
    "source_network_interfaces",
    _("Source Network Interface"),
    _("Select the network interface from which the traffic will originate"),
  );
  o.default = "br-lan";
  o.multiple = true;
  devices.forRole(o, "lan");

  o = section.option(
    form.Flag,
    "enable_output_network_interface",
    _("Enable Output Network Interface"),
    _(
      "Without it, podkop's own connections go where the routing of the router sends them (mwan3 included)",
    ),
  );
  o.default = "0";
  o.rmempty = false;

  o = section.option(
    widgets.DeviceSelect,
    "output_network_interface",
    _("Output Network Interface"),
    _(
      "Every connection of podkop goes out through this WAN or tunnel, whatever the routing of the router says",
    ),
  );
  o.multiple = false;
  o.depends("enable_output_network_interface", "1");
  devices.forRole(o, "out");

  o = section.option(
    form.ListValue,
    "ipv6_routing",
    _("IPv6 traffic"),
    _(
      "Through podkop: IPv6 to the IPv6 subnets of the lists goes by their rules, as IPv4 does (the servers of a rule need IPv6 for it). The names of the lists are not affected: their traffic goes as IPv4. Devices routed whole are routed by IPv4 only",
    ),
  );
  o.value("bypass", _("Past podkop (default)"));
  o.value("podkop", _("Through podkop"));
  o.default = "bypass";
  o.rmempty = false;

  o = section.option(
    form.Flag,
    "enable_yacd",
    _("Enable YACD"),
    _(
      "The web panel of sing-box, opened from the devices chosen below; without it the panel's API is reached from the router only",
    ),
  );
  o.default = "0";
  o.rmempty = false;

  // The API of YACD listens on every address, and the firewall of the backend lets in only
  // these devices (and the router itself); none chosen: the devices of the sources
  o = section.option(
    widgets.DeviceSelect,
    "yacd_interfaces",
    _("YACD Network Interfaces"),
    _(
      "The devices YACD is opened from; with none chosen, those of Source Network Interface. A device of the WAN also needs its port 9090 opened in the firewall of the router",
    ),
  );
  o.depends("enable_yacd", "1");
  o.multiple = true;
  // none is a value: the backend takes the devices of the sources then. Settings of podkop
  // 0.7 have no such option, and a field that asked for one refused every save of the page,
  // of any tab (issue #6)
  o.optional = true;
  o.rmempty = true;
  // only the devices with an address of their own: the firewall lets in the device a
  // connection comes in through, which is the one with the address (a bridge, not its
  // ports)
  devices.forRole(o, "yacd");

  o = section.option(
    form.Value,
    "yacd_secret_key",
    _("YACD Secret Key"),
    _("The key YACD asks for; the links below carry it"),
  );
  o.depends("enable_yacd", "1");
  o.rmempty = false;
  // the backend keeps a key in it with YACD off too, and makes one when there is none:
  // hidden, the option must not be deleted by a save
  o.retain = true;

  // The links that open YACD logged in: an address of each device of YACD, from the
  // settings as they were saved
  o = section.option(form.DummyValue, "_yacd_links", _("YACD Links"));
  o.depends("enable_yacd", "1");
  o.load = function (section_id) {
    const enabled = uci.get("podkop", section_id, "enable_yacd") === "1";
    const secret = uci.get("podkop", section_id, "yacd_secret_key") || "";
    let names = L.toArray(uci.get("podkop", section_id, "yacd_interfaces"));
    if (!names.length) {
      names = L.toArray(
        uci.get("podkop", section_id, "source_network_interfaces"),
      );
    }
    if (!names.length) {
      names = ["br-lan"];
    }
    // a name of a network of netifd stands for its device of layer 3, as in the backend
    return Promise.all([network.getDevices(), network.getNetworks()]).then(
      ([all, networks]) => {
        const addresses = names.flatMap((name) => {
          const net = networks.find(
            (candidate) => candidate.getName() === name.replace(/^@/, ""),
          );
          const device =
            (net && net.getL3Device()) ||
            all.find((candidate) => candidate.getName() === name);
          return device ? device.getIPAddrs() : [];
        });
        this.links =
          enabled && secret ? main.getYacdLinks(addresses, secret) : [];
      },
    );
  };
  o.renderWidget = function () {
    if (!this.links.length) {
      return E("em", {}, [_("The links appear here after Save & Apply")]);
    }
    return E(
      "div",
      {},
      this.links.map((link) =>
        E("div", {}, [
          E("a", { href: link, target: "_blank", rel: "noopener" }, [link]),
        ]),
      ),
    );
  };

  if (singBoxFeatures.includes("tls.utls-fallback")) {
    // the default writes nothing: the backend takes no option as enabled
    o = section.option(
      form.ListValue,
      "utls_fallback",
      _("uTLS-fallback"),
      _(
        "Before a connection with the uTLS fingerprint of a link, that fingerprint without the X25519MLKEM768 key share is tried, then firefox; the first one the server and the network take is kept and checked again once a day. Disabled: the fingerprint of the link is sent as it is",
      ),
    );
    o.value("", _("Default (enabled)"));
    o.value("enabled", _("Enabled"));
    o.value("disabled", _("Disabled"));
    o.rmempty = true;
  }

  if (singBoxFeatures.includes("tls.cipher-order")) {
    // the backend names the feature on a CPU without the AES instructions, where the order
    // changes something; the default writes nothing: the engine goes by the CPU
    o = section.option(
      form.ListValue,
      "tls_cipher_order",
      _("Cipher order of the Chrome fingerprints"),
      _(
        "The processor of this router has no AES instructions, so the uTLS fingerprints chrome and edge offer ChaCha20 first to TLS servers, as the browser does on such a device: the connections are faster (1.7 times on an MT7621). With REALITY the usual order stays, because servers of Xray older than 25.5 refuse the other one; choose “with REALITY too” when your servers are newer. AES first: the order of a desktop browser everywhere, a more common fingerprint and a slower connection",
      ),
    );
    o.value("", _("ChaCha20 first for TLS (default)"));
    o.value("chacha20_first", _("ChaCha20 first, with REALITY too"));
    o.value("aes_first", _("AES first"));
    o.rmempty = true;
  }

  o = section.option(
    form.Flag,
    "disable_quic",
    _("Disable QUIC"),
    _(
      "Disable the QUIC protocol to improve compatibility or fix issues with video streaming",
    ),
  );
  o.default = "0";
  o.rmempty = false;

  // BitTorrent: the firewall tells the traffic of clients by its first packets (DHT, uTP, the
  // trackers, the handshake, the peers of a client's socket) and does with what podkop would
  // take what this says (the backend's firewall/bittorrent_linux.go)
  o = section.option(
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
      "#cbi-podkop-" + section_id + "-bittorrent_section .cbi-value-description",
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

  // "Find a mask" on the dashboard tries its built-in names and, in turn with them, the names of a
  // public whitelists; the backend downloads them for each search and keeps the last copies in RAM
  o = section.option(
    form.Flag,
    "mask_list",
    _("Public lists of masks"),
    _(
      "“Find a mask” on the dashboard also tries the names of public whitelists, downloaded for each search directly or through your servers. Off: only the built-in names",
    ),
  );
  o.default = "1";
  o.rmempty = false;

  // the defaults are those of the backend (model.DefaultMaskLists): an empty list is them
  o = section.option(
    form.DynamicList,
    "mask_list_url",
    _("Addresses of the lists of masks"),
    _(
      "One host name per line in each list; their names are tried in turn with the built-in ones. Empty: the lists of Runnin4ik/dpi-detector and cheburcheck.ru",
    ),
  );
  o.default = MASK_LISTS;
  o.placeholder = "https://example.com/whitelist.txt";
  o.rmempty = true;
  o.depends("mask_list", "1");
  o.validate = function (section_id, value) {
    if (!value || value.length === 0) {
      return true;
    }

    const validation = main.validateUrl(value);

    if (validation.valid) {
      return true;
    }

    return validation.message;
  };

  // The check of the servers: one for the servers of every rule (urltest of sing-box). The
  // rounds take the URLs in turn; the delay of a server is the median of a cycle of them.
  o = section.option(
    form.DynamicList,
    "urltest_testing_url",
    _("Server check URLs"),
    _(
      "One check for the servers of every rule. Each round tests every server with the next URL of the list; the delay of a server is the median of a full cycle, so one slow URL or one stray test does not change the server in use. A server is unavailable when two URLs do not answer through it. URLs of different companies are best. “Test latency” on the dashboard runs a round of this check; a server tested alone, there and in the global check, gets the first https:// URL of the list, and the next one when it does not answer. Without a proxy, Diagnostics and the global check ask all the https:// URLs at once and show their median",
    ),
  );
  o.value(
    "https://www.gstatic.com/generate_204",
    "https://www.gstatic.com/generate_204 (Google)",
  );
  o.value(
    "https://cp.cloudflare.com/generate_204",
    "https://cp.cloudflare.com/generate_204 (Cloudflare)",
  );
  o.value(
    "https://captive.apple.com/hotspot-detect.html",
    "https://captive.apple.com/hotspot-detect.html (Apple)",
  );
  o.value(
    "https://detectportal.firefox.com/success.txt",
    "https://detectportal.firefox.com/success.txt (Fastly)",
  );
  o.value(
    "https://www.apple.com/library/test/success.html",
    "https://www.apple.com/library/test/success.html (Akamai)",
  );
  o.default = [
    "https://www.gstatic.com/generate_204",
    "https://cp.cloudflare.com/generate_204",
    "https://captive.apple.com/hotspot-detect.html",
    "https://detectportal.firefox.com/success.txt",
    "https://www.apple.com/library/test/success.html",
  ];
  o.rmempty = false;
  o.validate = function (section_id, value) {
    if (!value || value.length === 0) {
      return true;
    }

    const validation = main.validateUrl(value);

    if (validation.valid) {
      return true;
    }

    return validation.message;
  };

  o = section.option(
    form.ListValue,
    "urltest_check_interval",
    _("Server check interval"),
    _("The interval between connectivity tests"),
  );
  o.renderWidget = function (section_id, option_index, cfgvalue) {
    this.keylist = [];
    this.vallist = [];
    this.value("30s", _("Every 30 seconds"));
    this.value("1m", _("Every 1 minute"));
    this.value("3m", _("Every 3 minutes"));
    this.value("5m", _("Every 5 minutes"));
    // an interval set by hand stays shown
    if (cfgvalue && !this.keylist.includes(cfgvalue)) {
      this.value(cfgvalue, cfgvalue);
    }
    return form.ListValue.prototype.renderWidget.call(
      this,
      section_id,
      option_index,
      cfgvalue,
    );
  };
  o.default = "1m";
  o.rmempty = false;

  o = section.option(
    form.Value,
    "urltest_tolerance",
    _("Server check tolerance, ms"),
    _("The server in use changes only for one faster by this much"),
  );
  o.default = "50";
  o.rmempty = false;
  o.validate = function (section_id, value) {
    if (!value || value.length === 0) {
      return true;
    }

    const parsed = parseFloat(value);

    if (
      /^[0-9]+$/.test(value) &&
      !isNaN(parsed) &&
      isFinite(parsed) &&
      parsed >= 50 &&
      parsed <= 1000
    ) {
      return true;
    }

    return _("Must be a number in the range of 50 - 1000");
  };

  if (singBoxFeatures.includes("urltest.download_url")) {
    o = section.option(
      form.ListValue,
      "urltest_download_check",
      _("Download Check"),
      _(
        "Before switching to a server, 64 KiB is downloaded through it, so a server that freezes connections after about 16 KB is skipped",
      ),
    );
    o.value("default", _("Default"));
    o.value("off", _("Disabled"));
    o.value("custom", _("Custom URL"));
    o.default = "default";

    o = section.option(
      form.Value,
      "urltest_download_url",
      _("Download Check URL"),
      _("The URL must serve at least 64 KiB or announce a shorter length"),
    );
    Object.entries(main.URLTEST_DOWNLOAD_URL_OPTIONS).forEach(
      ([key, label]) => {
        o.value(key, _(label));
      },
    );
    o.default = "https://speed.cloudflare.com/__down?bytes=65536";
    o.rmempty = false;
    o.depends("urltest_download_check", "custom");

    o.validate = function (section_id, value) {
      if (!value || value.length === 0) {
        return true;
      }

      const validation = main.validateUrl(value);

      if (validation.valid) {
        return true;
      }

      return validation.message;
    };
  }

  o = section.option(
    form.ListValue,
    "update_interval",
    _("List Update Frequency"),
    _(
      "Select how often the domain or subnet lists are updated automatically. A list is downloaded directly first, then through the servers of the rules, those that brought it before first; a source marked “Do not use for downloading lists and subscriptions” never carries it",
    ),
  );
  Object.entries(main.UPDATE_INTERVAL_OPTIONS).forEach(([key, label]) => {
    o.value(key, _(label));
  });
  o.default = "1d";
  o.rmempty = false;

  o = section.option(
    form.Flag,
    "dont_touch_dhcp",
    _("Dont Touch My DHCP!"),
    _("Podkop will not modify your DHCP configuration"),
  );
  o.default = "0";
  o.rmempty = false;

  // a path in RAM loses what the cache keeps at every reboot, and podkop 0.8.8–0.8.24 wrote one
  // when they converted podkop 0.7's settings (its default config named one), so many routers
  // have it without anyone choosing it: the line under the field says what it costs, and follows
  // the field before it is saved. The path is judged here; the global check and the dashboard ask
  // the filesystem (the backend's dataplane.OnRAM).
  const cacheDescription = _(
    "Select or enter path for the cache file: FakeIP addresses and downloaded lists. Change this ONLY if you know what you are doing",
  );
  const cacheWarning = _(
    "⚠️ /tmp and /var are in RAM: after a reboot or a power cut the names of the lists get their real addresses until the lists are downloaded again, and the FakeIP addresses and the choices made in the dashboard are lost. Flash keeps them. Podkop 0.8.8–0.8.24 set this path when they converted the settings of podkop 0.7",
  );
  const cacheInRAM = (value) =>
    /^\/(tmp|var|dev\/shm)(\/|$)/.test(String(value || ""));
  o = section.option(
    form.Value,
    "cache_path",
    _("Cache File Path"),
    cacheDescription,
  );
  o.value("/var/run/podkop/cache.db", "RAM (/var/run/podkop/cache.db)");
  o.value("/usr/share/podkop/cache.db", "Flash (/usr/share/podkop/cache.db)");
  o.default = "/usr/share/podkop/cache.db";
  o.rmempty = false;
  o.renderWidget = function (section_id, option_index, cfgvalue) {
    this.description = cacheInRAM(cfgvalue != null ? cfgvalue : this.default)
      ? cacheWarning
      : cacheDescription;
    return form.Value.prototype.renderWidget.call(
      this,
      section_id,
      option_index,
      cfgvalue,
    );
  };
  o.onchange = function (ev, section_id, value) {
    const line = document.querySelector(
      "#cbi-podkop-" + section_id + "-cache_path .cbi-value-description",
    );
    if (line)
      line.textContent = cacheInRAM(value) ? cacheWarning : cacheDescription;
  };
  o.validate = function (section_id, value) {
    if (!value) {
      return _("Cache file path cannot be empty");
    }

    if (!value.startsWith("/")) {
      return _("Path must be absolute (start with /)");
    }

    if (!value.endsWith("cache.db")) {
      return _("Path must end with cache.db");
    }

    const parts = value.split("/").filter(Boolean);
    if (parts.length < 2) {
      return _("Path must contain at least one directory (like /tmp/cache.db)");
    }

    return true;
  };

  o = section.option(
    form.ListValue,
    "log_level",
    _("Log Level"),
    _("Select the log level for sing-box"),
  );
  o.value("trace", "Trace");
  o.value("debug", "Debug");
  o.value("info", "Info");
  o.value("warn", "Warn");
  o.value("error", "Error");
  o.value("fatal", "Fatal");
  o.value("panic", "Panic");
  o.default = "warn";
  o.rmempty = false;

  o = section.option(
    form.Flag,
    "exclude_ntp",
    _("Exclude NTP"),
    _(
      "Exclude NTP protocol traffic from the tunnel to prevent it from being routed through the proxy or VPN",
    ),
  );
  o.default = "0";
  o.rmempty = false;

  o = section.option(
    form.DynamicList,
    "routing_excluded_ips",
    _("Routing Excluded IPs"),
    _("Specify a local IP address to be excluded from routing"),
  );
  o.placeholder = "IP";
  o.rmempty = true;
  o.validate = function (section_id, value) {
    // Optional
    if (!value || value.length === 0) {
      return true;
    }

    const validation = main.validateIP(value);

    if (validation.valid) {
      return true;
    }

    return validation.message;
  };
}

const EntryPoint = {
  createSettingsContent,
};

return baseclass.extend(EntryPoint);
