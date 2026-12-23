"use strict";
"require form";
"require baseclass";
"require ui";
"require uci";
"require view.podkop.main as main";

// The tab Rules: which sites go through which servers. A rule ("config section") is a row of
// the list, edited in a window: Main (the name and the lists), Servers (the rows and how one of them
// is chosen), Fallback, Devices (whom the rule is for) and Extra. Its servers
// and fallbacks are rows of their own ("config member", anonymous, in the order of the file),
// each naming a source of the tab Servers (or direct, or block), the words and the protocols its
// servers are chosen by, and the source its connections go through.

// the lists Russia inside holds already: podkop does not let them be chosen with it
const IN_RUSSIA_INSIDE = main.IN_RUSSIA_INSIDE;

// the protocols the field of a row offers: those of the engine of the package (podkop-exp-full has
// more), set by createRulesContent from the features of the backend
let offered = main.OFFERED_PROTOCOLS;

function sourceOf(name) {
  const found = name ? uci.get("podkop", name) : null;
  return found && found[".type"] === "source" ? found : null;
}

function ruleLabel(name) {
  const rule = uci.get("podkop", name);
  return (rule && String(rule.label || "").trim()) || name;
}

function listLabel(key) {
  return main.communityListLabel(key);
}

// A field of the login of a mixed proxy: browsers and password managers are asked to leave
// it alone, phones not to capitalise or correct it. The input, or null.
function plainSecret(node) {
  const input = node && node.querySelector ? node.querySelector("input") : null;
  if (input) {
    input.setAttribute("autocomplete", "off");
    input.setAttribute("autocapitalize", "off");
    input.setAttribute("autocorrect", "off");
    input.setAttribute("spellcheck", "false");
    input.setAttribute("data-lpignore", "true");
    input.setAttribute("data-1p-ignore", "true");
    input.setAttribute("data-bwignore", "true");
    input.setAttribute("data-form-type", "other");
  }
  return input;
}

// the rows of a rule in the order of the file, the servers or the fallbacks
function rowsOf(rule, role) {
  return uci
    .sections("podkop", "member")
    .filter(
      (row) =>
        row.section === rule &&
        (row.role === "fallback") === (role === "fallback"),
    );
}

// A row as a line of the list: its source, its words and protocols, the source it goes through
function rowText(row) {
  if (row.source === main.ROW_DIRECT) {
    return _("Directly");
  }
  if (row.source === main.ROW_BLOCK) {
    return _("Block");
  }
  const item = sourceOf(row.source);
  let text;
  if (!item) {
    text = _("%s (deleted)").format(row.source || "?");
  } else {
    text = main.sourceLabel(item);
    if (!main.sourceFilled(item)) {
      text += " (" + _("not filled") + ")";
    } else {
      const words = [];
      if (main.isMultiServer(item)) {
        const include = main.filterWords(row.include);
        const exclude = main.filterWords(row.exclude);
        if (include.length) {
          words.push(include.join(", "));
        }
        if (exclude.length) {
          words.push(_("without %s").format(exclude.join(", ")));
        }
      }
      const protocols = main.protocolNames(row.protocols);
      if (main.choosesProtocols(item) && protocols.length) {
        words.push(
          _("only %s").format(protocols.map(main.protocolLabel).join(", ")),
        );
      }
      if (words.length) {
        text += ": " + words.join(", ");
      }
    }
  }
  if (row.via) {
    const via = sourceOf(row.via);
    text +=
      " " +
      _("via %s").format(
        via ? main.sourceLabel(via) : _("%s (deleted)").format(row.via),
      );
  }
  return text;
}

// whether the route rules of a rule go before the devices left out and those routed whole: the rules
// of direct and block at the top (plan.LeadingRules)
function isLeading(order, section_id) {
  const sources = uci.sections("podkop", "source");
  const members = uci.sections("podkop", "member");
  for (const name of order) {
    const rule = uci.get("podkop", name) || {};
    const exit = main.ruleExit(rule, sources, members);
    if (rule.enabled !== "0" && exit !== "direct" && exit !== "block") {
      return false;
    }
    if (name === section_id) {
      return true;
    }
  }
  return false;
}

// The community lists of a rule that a rule above it takes first, wholly (whole) or for its own devices
// only: the upper one of two rules works, and Russia inside holds other lists
function takenAbove(order, section_id, lists, own) {
  const taken = [];
  for (const above of order.slice(0, order.indexOf(section_id))) {
    const upper = uci.get("podkop", above) || {};
    if (upper.enabled === "0") {
      continue;
    }
    const shadowed = main.devicesShadowed(main.ruleDevices(upper), own);
    if (shadowed === "none") {
      continue;
    }
    const whole = shadowed === "all";
    const upperLists = L.toArray(upper.community_lists);
    lists.forEach((key) => {
      let text = null;
      if (upperLists.includes(key)) {
        text = whole
          ? _("%s is in the rule %s above already")
          : _("%s is in the rule %s above, for its devices only");
      } else if (
        upperLists.includes("russia_inside") &&
        IN_RUSSIA_INSIDE.includes(key)
      ) {
        text = whole
          ? _("%s is in Russia inside of the rule %s above")
          : _(
              "%s is in Russia inside of the rule %s above, for its devices only",
            );
      }
      if (text) {
        taken.push({
          above,
          whole,
          text: text.format(listLabel(key), ruleLabel(above)),
        });
      }
    });
  }
  return taken;
}

// The lists of a rule, short, and the lists a rule above takes first; for a rule only for some
// devices, what keeps it from taking them
function listsLines(grid, section_id) {
  const rule = uci.get("podkop", section_id) || {};
  const lists = L.toArray(rule.community_lists);
  const parts = lists.map(listLabel);
  const count = (option) => L.toArray(rule[option]).length;
  if (
    (rule.user_domain_list_type === "dynamic" && count("user_domains")) ||
    (rule.user_domain_list_type === "text" &&
      String(rule.user_domains_text || "").trim())
  ) {
    parts.push(_("own domains"));
  }
  if (
    (rule.user_subnet_list_type === "dynamic" && count("user_subnets")) ||
    (rule.user_subnet_list_type === "text" &&
      String(rule.user_subnets_text || "").trim())
  ) {
    parts.push(_("own subnets"));
  }
  const byLink =
    count("remote_domain_lists") +
    count("local_domain_lists") +
    count("remote_subnet_lists") +
    count("local_subnet_lists");
  if (byLink) {
    parts.push(_("lists by link: %d").format(byLink));
  }
  if (count("fully_routed_ips")) {
    parts.push(_("fully routed IPs: %d").format(count("fully_routed_ips")));
  }
  // the devices are no list: a rule of devices alone still has "no lists"
  let first = parts.join(", ") || _("no lists");
  const own = main.ruleDevices(rule);
  if (own.limited) {
    first += ", " + _("only for devices: %d").format(own.devices.length);
  }
  const lines = [first];
  if (rule.enabled === "0") {
    return lines;
  }
  const order = grid.cfgsections();
  if (own.limited && !own.devices.length) {
    lines.push(
      _("No item of “Only for devices” is an address: the rule takes nothing"),
    );
    return lines;
  }
  if (own.limited) {
    own.devices.filter(main.isUniqueLocal).forEach((device) => {
      lines.push(
        _(
          "%s is a unique local IPv6 address: a device sends from it to the internet only when it has no global IPv6 address and the router translates its IPv6 (NAT66)",
        ).format(device),
      );
    });
    main.routedOutside(own.devices, rule.fully_routed_ips).forEach((ip) => {
      lines.push(
        _("The fully routed IP %s is not among the devices: left out").format(
          ip,
        ),
      );
    });
    // the devices left out and those routed whole go before every rule of lists but the
    // leading ones of direct and block
    if (!isLeading(order, section_id)) {
      const sources = uci.sections("podkop", "source");
      const members = uci.sections("podkop", "member");
      const excluded = main.deviceItems(
        uci.get("podkop", "settings", "routing_excluded_ips"),
      );
      own.devices.forEach((device) => {
        const left = excluded
          .map((item) => main.narrower(item, device))
          .find((item) => item !== null);
        if (left) {
          lines.push(
            _(
              "%s is in Routing Excluded IPs: this rule does not take it",
            ).format(left),
          );
        }
        for (const other of order) {
          const whole = uci.get("podkop", other) || {};
          if (
            other === section_id ||
            whole.enabled === "0" ||
            !main.ruleExit(whole, sources, members)
          ) {
            continue;
          }
          const routed = main
            .routedWhole(whole)
            .map((ip) => main.narrower(ip, device))
            .find((item) => item !== null);
          if (routed) {
            lines.push(
              _(
                "%s is routed whole by the rule %s: this rule does not take it",
              ).format(routed, ruleLabel(other)),
            );
          }
        }
      });
    }
  }
  takenAbove(order, section_id, lists, own).forEach(({ text }) =>
    lines.push(text),
  );
  return lines;
}

// The value a field of the window has: what it holds, or (stored) what the window opened with, before
// its fields are drawn
function windowValue(section, section_id, stored) {
  return (option) =>
    stored
      ? section.cfgvalue(section_id, option)
      : section.formvalue(section_id, option);
}

// What the fully routed IPs of the window have against its devices: those that are not among them.
// LuCI checks a list by the entry being typed only, so the items already there are checked here,
// where both lists are seen.
function devicesProblem(section, section_id, stored) {
  const value = windowValue(section, section_id, stored);
  const { devices } = main.ruleDevices({ only_devices: value("only_devices") });
  const outside = main.routedOutside(devices, value("fully_routed_ips"));
  if (!outside.length) {
    return null;
  }
  return _(
    "Fully Routed IPs %s are not among the devices of “Only for devices”: the rule would never take them. Add their devices here or take them off Fully Routed IPs",
  ).format(outside.join(", "));
}

// The devices of a rule are no list: without a list, and without another way that brings it traffic (a
// device taken whole, the mixed proxy, BitTorrent), it takes nothing (the planner: onlyByLists)
function nothingTaken(section, section_id, stored) {
  const value = windowValue(section, section_id, stored);
  const filled = (option) => L.toArray(value(option)).length > 0;
  const own = (kind) => {
    const type = value("user_" + kind + "_list_type");
    return type === "text"
      ? main.parseValueList(String(value("user_" + kind + "s_text") || ""))
          .length > 0
      : type === "dynamic" && filled("user_" + kind + "s");
  };
  if (
    !filled("only_devices") ||
    filled("fully_routed_ips") ||
    value("mixed_proxy_enabled") === "1" ||
    filled("community_lists") ||
    own("domain") ||
    own("subnet") ||
    filled("_domain_links") ||
    filled("_subnet_links") ||
    (uci.get("podkop", "settings", "bittorrent") === "section" &&
      uci.get("podkop", "settings", "bittorrent_section") === section_id)
  ) {
    return null;
  }
  return _(
    "This rule takes nothing: it has no list. Choose lists on the tab Main, or put the devices in Fully Routed IPs",
  );
}

// The field of an option of the window, as LuCI draws it: its frame, and the part the input is in
function fieldOf(option, section_id) {
  const frame = option.map.findElement(
    "id",
    "cbi-podkop-" + section_id + "-" + option.option,
  );
  return frame ? frame.querySelector(".cbi-value-field") : null;
}

// Something drawn beside a field that hangs on the fields of other tabs too: drawn after every change
// of the window, once for a window (LuCI draws the fields again, not the root they are in)
function followFields(option, draw) {
  const map = option.map;
  map.pdkFollowed = map.pdkFollowed || {};
  if (map.root && !map.pdkFollowed[option.option]) {
    map.pdkFollowed[option.option] = true;
    map.root.addEventListener("widget-change", draw);
  }
}

// The notes of a field drawn as the window opens and after every change of it: draw(option, section_id,
// field, stored)
function renderWithNotes(option, draw) {
  option.render = function (option_index, section_id, in_table) {
    return Promise.resolve(
      form.DynamicList.prototype.render.call(
        this,
        option_index,
        section_id,
        in_table,
      ),
    ).then((frame) => {
      draw(
        this,
        section_id,
        frame && frame.querySelector
          ? frame.querySelector(".cbi-value-field")
          : null,
        true,
      );
      followFields(this, () =>
        draw(this, section_id, fieldOf(this, section_id)),
      );
      return frame;
    });
  };
}

// The notes under the field "Only for devices", as the window is now (stored: as it opens)
function drawDevicesNotes(option, section_id, field, stored) {
  if (!field) {
    return;
  }
  field.querySelectorAll(".pdk-devices-note").forEach((node) => node.remove());
  [
    devicesProblem(option.section, section_id, stored),
    nothingTaken(option.section, section_id, stored),
  ]
    .filter(Boolean)
    .forEach((note) =>
      field.appendChild(
        E("div", { class: "pdk-devices-note cbi-value-description" }, [
          E("strong", {}, [note]),
        ]),
      ),
    );
}

// Under Community Lists: what a rule above takes first, and the offer to put this rule above it. A new
// rule is the last one, so one for YouTube below a rule with Russia inside never got anything. The new
// place is of the window: Save keeps it, Dismiss does not.
function drawTakenAbove(option, section_id, field, stored) {
  if (!field) {
    return;
  }
  field.querySelectorAll(".pdk-above-note").forEach((node) => node.remove());
  const value = windowValue(option.section, section_id, stored);
  const taken = takenAbove(
    uci.sections("podkop", "section").map((rule) => rule[".name"]),
    section_id,
    L.toArray(value("community_lists")),
    main.ruleDevices({ only_devices: value("only_devices") }),
  );
  const moved = (option.map.pdkMovedAbove || {})[section_id];
  const lines = taken.map(({ text }) => E("div", {}, [text]));
  // the topmost rule that leaves nothing for this one: above it, nothing is above any more
  const topmost = taken.find(({ whole }) => whole);
  if (topmost) {
    lines.push(
      E(
        "button",
        {
          class: "btn cbi-button cbi-button-action",
          type: "button",
          click: (ev) => {
            ev.preventDefault();
            uci.move("podkop", section_id, topmost.above, false);
            option.map.pdkMovedAbove = { [section_id]: topmost.above };
            drawTakenAbove(option, section_id, field);
          },
        },
        [_("Put this rule above “%s”").format(ruleLabel(topmost.above))],
      ),
    );
  } else if (moved) {
    lines.push(
      E("div", {}, [
        _("After Save this rule is above “%s”").format(ruleLabel(moved)),
      ]),
    );
  }
  if (lines.length) {
    field.appendChild(
      E("div", { class: "pdk-above-note cbi-value-description" }, lines),
    );
  }
}

// The domains of a list as podkop takes them (main.cleanDomain), put right where the user sees them: an
// item that was just added, and the text being typed when the field is left
function cleanItems(widget) {
  const seen = [];
  widget.querySelectorAll(".item").forEach((item) => {
    const input = item.querySelector("input");
    const domain = main.cleanDomain(input.value);
    if (seen.includes(domain)) {
      item.remove();
      return;
    }
    seen.push(domain);
    if (domain !== input.value) {
      input.value = domain;
      item.querySelector("span").textContent = domain;
    }
  });
}

// A rule added on the page gets a row of the servers: the first source that is filled, else the
// first one
function ruleAdded(name) {
  const sources = uci.sections("podkop", "source");
  const first = sources.find((item) => main.sourceFilled(item)) || sources[0];
  if (!first) {
    return;
  }
  const row = uci.add("podkop", "member");
  uci.set("podkop", row, "section", name);
  uci.set("podkop", row, "role", "server");
  uci.set("podkop", row, "source", first[".name"]);
}

// A rule deleted takes its rows with it: a rule given its name later would get them
function ruleRemoved(name) {
  uci
    .sections("podkop", "member")
    .filter((row) => row.section === name)
    .forEach((row) => uci.remove("podkop", row[".name"]));
}

// The value an option of a row has in the window now: what is being edited, else what is
// staged
function rowValue(table, section_id, option) {
  const value = table.formvalue(section_id, option);
  return value != null ? value : uci.get("podkop", section_id, option);
}

// What the servers of a row are: how many of the servers of its source its words and protocols
// take. A subscription is asked of the router (its list is there); links are counted here.
function refreshMatched(table, section_id) {
  const node = table.pdkMatched && table.pdkMatched[section_id];
  if (!node) {
    return;
  }
  table.pdkTokens = table.pdkTokens || {};
  const token = (table.pdkTokens[section_id] || 0) + 1;
  table.pdkTokens[section_id] = token;
  const show = (text, title) => {
    if (table.pdkTokens[section_id] === token) {
      node.textContent = text;
      node.title = title || "";
    }
  };
  const name = rowValue(table, section_id, "source");
  if (!name || name === main.ROW_DIRECT || name === main.ROW_BLOCK) {
    return show("");
  }
  const item = sourceOf(name);
  if (!item) {
    return show(_("source deleted"));
  }
  if (!main.sourceFilled(item)) {
    return show(_("not filled"));
  }
  const include = main.filterWords(rowValue(table, section_id, "include"));
  const exclude = main.filterWords(rowValue(table, section_id, "exclude"));
  const protocols = main.protocolNames(
    rowValue(table, section_id, "protocols"),
  );
  const counted = (chosen, total) =>
    show(
      chosen.length
        ? _("%d of %d").format(chosen.length, total)
        : protocols.length
          ? _("0 of %d, check the words and the protocols").format(total)
          : _("0 of %d, check the words").format(total),
      chosen.join(", "),
    );
  const kinds = main.sourceServerProtocols(item);
  if (!main.isMultiServer(item)) {
    // an interface has no protocol
    return kinds.every((kind) => main.takesProtocol(kind, protocols))
      ? show("1")
      : counted([], 1);
  }
  if (main.sourceKind(item) === "links") {
    const names = main.sourceServerNames(item);
    return counted(
      names.filter(
        (server, index) =>
          main.rowTakes(server, include, exclude) &&
          main.takesProtocol(kinds[index], protocols),
      ),
      names.length,
    );
  }
  show(_("asking…"));
  clearTimeout(table.pdkTimers && table.pdkTimers[section_id]);
  table.pdkTimers = table.pdkTimers || {};
  table.pdkTimers[section_id] = setTimeout(() => {
    main.PodkopShellMethods.groupCheck({
      subscriptions: [name],
      include,
      exclude,
      protocols,
      addresses: { [name]: String(item.url || "").trim() },
      // the preset, the User-Agent and the headers as staged: the router reads them as it reads
      // the settings, and takes the list in use when they are those it runs with
      requests: {
        [name]: main.listRequest(
          item.user_agent,
          item.header,
          item.user_agent_preset,
        ),
      },
    }).then((response) => {
      if (!response.success || !response.data) {
        return show(_("The router did not answer"));
      }
      const preview = response.data;
      if (!preview.total && preview.missing && preview.missing.length) {
        return show(_("no list yet"), preview.missing.join("; "));
      }
      counted(preview.chosen || [], preview.total || 0);
    });
  }, 300);
}

// a source with several servers is connected through the best of them (a URL test)
function viaLabel(item) {
  return main.isMultiServer(item)
    ? _("best of %s").format(main.sourceLabel(item))
    : main.sourceLabel(item);
}

// What a row can be connected through: every source that is filled, without the row's own (own). One
// chosen already (chosen) stays in the list whatever it is, and validate tells why it cannot be
// used: taken out, the choice would become "directly" without a word.
function viaChoices(own, chosen) {
  const choices = [["", _("directly")]];
  uci.sections("podkop", "source").forEach((item) => {
    const name = item[".name"];
    if (
      main.sourceFilled(item) &&
      main.sourceKind(item) &&
      (name !== own || name === chosen)
    ) {
      choices.push([name, viaLabel(item)]);
    }
  });
  if (chosen && !choices.some(([name]) => name === chosen)) {
    const item = sourceOf(chosen);
    choices.push([
      chosen,
      item
        ? viaLabel(item) + " (" + _("not filled") + ")"
        : _("%s (deleted)").format(chosen),
    ]);
  }
  return choices;
}

// The list of "Through" made anew when the source of the row or the choice itself changes. The
// entries are replaced, never disabled: a theme that draws the lists itself takes only the value and
// the text of an entry.
function refreshVia(table, section_id) {
  const list = table.map.findElement(
    "id",
    "widget.cbid.podkop." + section_id + ".via",
  );
  if (!list || !list.options) {
    return;
  }
  const chosen = list.value;
  const choices = viaChoices(rowValue(table, section_id, "source"), chosen);
  const shown = Array.from(list.options).map((entry) => entry.value);
  if (
    shown.length === choices.length &&
    choices.every(([name], index) => name === shown[index])
  ) {
    return;
  }
  list.replaceChildren(
    ...choices.map(([name, label]) => E("option", { value: name }, [label])),
  );
  list.value = chosen;
}

// Changes the rows and draws the window again. (The bundle of an older version the browser may still
// hold cannot: then as LuCI does it, which wants every field of the window to pass its check.)
function redrawWith(map, change) {
  if (main.redrawWindow) {
    return main.redrawWindow(map, change);
  }
  change();
  return map.save(null, true);
}

// The table of the rows of one role in the window of a rule: the rows whose section is the
// rule. The table is told the rule by the option that holds it (load, parse, render).
function rowsTable(section, tab, option, role, description, placeholder) {
  const o = section.taboption(
    tab,
    form.SectionValue,
    option,
    form.TableSection,
    "member",
    null,
    description,
  );
  o.modalonly = true;
  const table = o.subsection;
  table.anonymous = true;
  table.addremove = true;
  table.sortable = true;
  table.nodescriptions = true;
  table.role = role;
  ["load", "parse", "render", "checkDepends"].forEach((method) => {
    const base = form.TableSection.prototype[method];
    table[method] = function (rule, ...rest) {
      if (typeof rule === "string") {
        this.rule = rule;
      }
      return base.call(this, rule, ...rest);
    };
  });
  table.filter = function (section_id) {
    return (
      this.rule != null &&
      uci.get("podkop", section_id, "section") === this.rule &&
      (uci.get("podkop", section_id, "role") === "fallback") ===
        (this.role === "fallback")
    );
  };
  // the order is the order of the servers and of the fallbacks: dragging only
  table.handleSort = function () {};
  table.renderSectionPlaceholder = function () {
    return E("em", {}, [placeholder]);
  };
  table.handleAdd = function () {
    return redrawWith(this.map, () => {
      const first = uci.sections("podkop", "source")[0];
      const row = uci.add("podkop", "member");
      uci.set("podkop", row, "section", this.rule);
      uci.set("podkop", row, "role", this.role);
      uci.set(
        "podkop",
        row,
        "source",
        first ? first[".name"] : main.ROW_DIRECT,
      );
    });
  };
  // (the bundle of an older version the browser may still hold has no guard)
  const guardRemoval = main.guardRemoval || ((remove) => remove);
  table.handleRemove = guardRemoval(function (section_id) {
    return redrawWith(this.map, () => uci.remove("podkop", section_id));
  });

  let column = table.option(form.ListValue, "source", _("Source"));
  column.rmempty = false;
  column.renderWidget = function (section_id, option_index, cfgvalue) {
    this.keylist = [];
    this.vallist = [];
    uci.sections("podkop", "source").forEach((item) => {
      this.value(
        item[".name"],
        main.sourceLabel(item) +
          (main.sourceFilled(item) ? "" : " (" + _("not filled") + ")"),
      );
    });
    this.value(main.ROW_DIRECT, _("Directly"));
    this.value(main.ROW_BLOCK, _("Block"));
    // a source that is no longer there stays shown, and validate tells why
    if (cfgvalue && !this.keylist.includes(cfgvalue)) {
      this.value(cfgvalue, _("%s (deleted)").format(cfgvalue));
    }
    return form.ListValue.prototype.renderWidget.call(
      this,
      section_id,
      option_index,
      cfgvalue,
    );
  };
  column.validate = function (section_id, value) {
    if (value && !main.RESERVED_NAMES.includes(value) && !sourceOf(value)) {
      return _("The source %s is deleted: choose another one").format(value);
    }
    return true;
  };
  column.onchange = function (ev, section_id) {
    refreshMatched(this.section, section_id);
    refreshVia(this.section, section_id);
  };

  // the words of a filter, by commas; a list of the settings
  const words = (name, title, placeholderText) => {
    const field = table.option(form.Value, name, title);
    field.placeholder = placeholderText;
    field.load = function (section_id) {
      return main.filterWords(uci.get("podkop", section_id, name)).join(", ");
    };
    field.write = function (section_id, value) {
      const list = main.filterWords(value);
      return list.length
        ? uci.set("podkop", section_id, name, list)
        : uci.unset("podkop", section_id, name);
    };
    field.remove = function (section_id) {
      return uci.unset("podkop", section_id, name);
    };
    // only the servers of a subscription or of several links are chosen by their names
    field.checkDepends = function (section_id) {
      return main.isMultiServer(
        sourceOf(rowValue(this.section, section_id, "source")),
      );
    };
    field.onchange = function (ev, section_id) {
      refreshMatched(this.section, section_id);
    };
    return field;
  };
  words("include", _("Name contains"), _("all"));
  words("exclude", _("Name does not contain"), "");

  column = table.option(form.MultiValue, "protocols", _("Protocols"));
  column.placeholder = _("all");
  column.display_size = 2;
  column.load = function (section_id) {
    return main.protocolNames(uci.get("podkop", section_id, "protocols"));
  };
  column.renderWidget = function (section_id, option_index, cfgvalue) {
    this.keylist = [];
    this.vallist = [];
    offered.forEach((name) => {
      this.value(name, main.protocolLabel(name));
    });
    // a name written by hand stays shown: no server is of one that is no protocol, but an outbound
    // JSON may be of any type of sing-box, and the servers of a protocol the engine of the packages
    // does not have are there (they are told as ones it cannot use)
    const item = sourceOf(uci.get("podkop", section_id, "source"));
    const own = item ? main.sourceServerProtocols(item) : [];
    main.protocolNames(cfgvalue).forEach((name) => {
      if (offered.includes(name)) {
        return;
      }
      const label = main.protocolLabel(name);
      if (own.includes(name)) {
        this.value(name, label);
      } else if (main.knownProtocol(name)) {
        this.value(name, _("%s (not in this build)").format(label));
      } else {
        this.value(name, _("%s (unknown protocol)").format(label));
      }
    });
    const node = form.MultiValue.prototype.renderWidget.call(
      this,
      section_id,
      option_index,
      cfgvalue,
    );
    // LuCI asks 210 px for a dropdown, which the source of the row would lack; the longest name
    // takes 103
    node.style.minWidth = "110px";
    return node;
  };
  // the servers of an interface have no protocol
  column.checkDepends = function (section_id) {
    return main.choosesProtocols(
      sourceOf(rowValue(this.section, section_id, "source")),
    );
  };
  column.onchange = function (ev, section_id) {
    refreshMatched(this.section, section_id);
  };

  column = table.option(form.ListValue, "via", _("Through"));
  column.renderWidget = function (section_id, option_index, cfgvalue) {
    this.keylist = [];
    this.vallist = [];
    viaChoices(uci.get("podkop", section_id, "source"), cfgvalue).forEach(
      ([name, label]) => this.value(name, label),
    );
    return form.ListValue.prototype.renderWidget.call(
      this,
      section_id,
      option_index,
      cfgvalue,
    );
  };
  column.onchange = function (ev, section_id) {
    refreshVia(this.section, section_id);
  };
  // the servers of an interface go out through it, never through another source
  column.checkDepends = function (section_id) {
    const name = rowValue(this.section, section_id, "source");
    if (!name || main.RESERVED_NAMES.includes(name)) {
      return false;
    }
    return main.sourceKind(sourceOf(name)) !== "interface";
  };
  column.validate = function (section_id, value) {
    if (!value) {
      return true;
    }
    if (value === rowValue(this.section, section_id, "source")) {
      return _("A row cannot connect through its own source");
    }
    const item = sourceOf(value);
    if (!item) {
      return _("The source %s is deleted: choose another one").format(value);
    }
    if (!main.sourceFilled(item)) {
      return _("The source %s is not filled yet").format(
        main.sourceLabel(item),
      );
    }
    return true;
  };

  column = table.option(form.DummyValue, "_matched", _("Matched"));
  column.rawhtml = true;
  column.cfgvalue = function (section_id) {
    // a load sets the value (two arguments): only a row drawn is counted
    if (arguments.length > 1) {
      return null;
    }
    const node = E("span", {}, [""]);
    this.section.pdkMatched = this.section.pdkMatched || {};
    this.section.pdkMatched[section_id] = node;
    refreshMatched(this.section, section_id);
    return node;
  };
  // nothing to save, and a parse must not count again
  column.parse = function () {
    return Promise.resolve();
  };
  return o;
}

// A field of lists by link: a link https:// is downloaded (remote), a path /… is read from a
// file on the router (local). One field of the window, two lists of the settings.
function linksField(section, option, title, remote, local, placeholder) {
  const o = section.taboption(
    "main",
    form.DynamicList,
    option,
    title,
    _(
      "A link https:// is downloaded, a path /… is read from a file on the router",
    ),
  );
  o.modalonly = true;
  o.placeholder = placeholder;
  o.load = function (section_id) {
    return [
      ...L.toArray(uci.get("podkop", section_id, remote)),
      ...L.toArray(uci.get("podkop", section_id, local)),
    ];
  };
  o.validate = function (section_id, value) {
    if (!value || value.length === 0) {
      return true;
    }
    const validation = value.startsWith("/")
      ? main.validatePath(value)
      : main.validateUrl(value);
    return validation.valid ? true : validation.message;
  };
  const put = (section_id, name, list) =>
    list.length
      ? uci.set("podkop", section_id, name, list)
      : uci.unset("podkop", section_id, name);
  o.write = function (section_id, value) {
    const list = L.toArray(value);
    put(
      section_id,
      remote,
      list.filter((item) => !item.startsWith("/")),
    );
    put(
      section_id,
      local,
      list.filter((item) => item.startsWith("/")),
    );
  };
  o.remove = function (section_id) {
    uci.unset("podkop", section_id, remote);
    uci.unset("podkop", section_id, local);
  };
  return o;
}

function createRulesContent(
  section,
  singBoxFeatures = [],
  hostHints = null,
  routerMacs = [],
  communityLists = null,
) {
  offered = main.offeredProtocols(singBoxFeatures);
  // escaped twice, as LuCI reads a title twice (source.js)
  section.modaltitle = function (section_id) {
    return _("Rules") + " » " + "%h".format("%h".format(ruleLabel(section_id)));
  };
  // the order of the rules is the order of their route rules: dragging only
  section.handleSort = function () {};
  section.renderSectionPlaceholder = function () {
    return E("em", {}, [_("No rule yet: press Add")]);
  };

  section.tab("main", _("Main"));
  section.tab("servers", _("Servers"));
  if (singBoxFeatures.includes("urltest.fallbacks")) {
    section.tab("fallback", _("Fallback"));
  }
  section.tab("devices", _("Devices"));
  section.tab("extra", _("Extra"));

  // the columns of the list
  let o = section.option(form.Flag, "enabled", _("On"));
  o.modalonly = false;
  o.editable = true;
  o.default = "1";
  o.rmempty = false;

  o = section.option(form.DummyValue, "_label", _("Name"));
  o.modalonly = false;
  o.textvalue = function (section_id) {
    return E("strong", {}, [ruleLabel(section_id)]);
  };

  o = section.option(form.DummyValue, "_lists", _("Lists"));
  o.modalonly = false;
  o.textvalue = function (section_id) {
    const [first, ...notes] = listsLines(this.section, section_id);
    return E("div", {}, [
      E("div", {}, [first]),
      ...notes.map((note) => E("div", {}, [E("em", {}, [note])])),
    ]);
  };

  o = section.option(form.DummyValue, "_rows", _("Servers"));
  o.modalonly = false;
  o.textvalue = function (section_id) {
    const servers = rowsOf(section_id, "server").map(rowText);
    const fallbacks = rowsOf(section_id, "fallback").map(rowText);
    const choices = {
      fastest: _("Fallback, the fastest: %s"),
      loss: _("Fallback, avoiding loss: %s"),
      balance: _("Fallback, balance: %s"),
    };
    const choice = uci.get("podkop", section_id, "fallback_choice");
    const lines = [
      E("div", {}, [
        servers.join("; ") || _("No servers: the rule does nothing"),
      ]),
    ];
    if (fallbacks.length) {
      lines.push(
        E("div", {}, [
          E("em", {}, [
            (choices[choice] || _("Fallback: %s")).format(fallbacks.join("; ")),
          ]),
        ]),
      );
    }
    return E("div", {}, lines);
  };

  // the tab Main: the name and the lists
  o = section.taboption(
    "main",
    form.Value,
    "label",
    _("Name"),
    _("Empty: the name in the settings"),
  );
  o.modalonly = true;
  o.renderWidget = function (section_id, option_index, cfgvalue) {
    this.placeholder = section_id;
    return form.Value.prototype.renderWidget.call(
      this,
      section_id,
      option_index,
      cfgvalue,
    );
  };
  o.validate = function (section_id, value) {
    return String(value || "").length > 64 ? _("At most 64 characters") : true;
  };

  o = section.taboption(
    "main",
    form.DynamicList,
    "community_lists",
    _("Community Lists"),
    _("Select a predefined list for routing") +
      ' <a href="https://github.com/itdoginfo/allow-domains" target="_blank" rel="noopener noreferrer">github.com/itdoginfo/allow-domains</a>',
  );
  o.modalonly = true;
  o.placeholder = _("Service list");
  // the names of the community lists, as the lists call themselves, in every language (as
  // upstream's page shows them): through _() the list "Block" took the translation of the
  // action Block ("Блокировать"), the only name that met a msgid of its own. Those of the
  // latest release of allow-domains the backend asked for (community_lists); a new one by its name
  const listOptions = main.communityListOptions(communityLists);
  listOptions.forEach(([key, label]) => {
    o.value(key, label);
  });
  o.rmempty = true;
  let isProcessing = false;
  o.onchange = function (ev, section_id, value) {
    if (isProcessing) return;
    isProcessing = true;

    try {
      const values = Array.isArray(value) ? value : [value];
      let newValues = [...values];
      const notifications = [];

      const selectedRegionalOptions = main.REGIONAL_OPTIONS.filter((opt) =>
        newValues.includes(opt),
      );

      if (selectedRegionalOptions.length > 1) {
        const lastSelected =
          selectedRegionalOptions[selectedRegionalOptions.length - 1];
        const removedRegions = selectedRegionalOptions.slice(0, -1);
        newValues = newValues.filter(
          (v) => v === lastSelected || !main.REGIONAL_OPTIONS.includes(v),
        );
        notifications.push(
          E("p", {}, [
            E("strong", {}, _("Regional options cannot be used together")),
            E("br"),
            _(
              "Warning: %s cannot be used together with %s. Previous selections have been removed.",
            ).format(removedRegions.join(", "), lastSelected),
          ]),
        );
      }

      if (newValues.includes("russia_inside")) {
        // a list the page does not know goes with Russia inside (main.russiaInsideOverlap)
        const overlap = main.russiaInsideOverlap(newValues);
        const removedServices = overlap.removed;
        if (removedServices.length > 0) {
          newValues = overlap.kept;
          notifications.push(
            E("p", {}, [
              E("strong", {}, _("Russia inside restrictions")),
              E("br"),
              _(
                "Warning: Russia inside can only be used with %s. %s already in Russia inside and have been removed from selection.",
              ).format(
                main.withRussiaInsideLabels(listOptions).join(", "),
                removedServices.join(", "),
              ),
            ]),
          );
        }
      }

      if (
        JSON.stringify([...newValues].sort()) !==
        JSON.stringify([...values].sort())
      ) {
        this.getUIElement(section_id).setValue(newValues);
      }

      // the window covers the page: what was taken off is told in the window, under the field
      const field = fieldOf(this, section_id);
      if (field) {
        field
          .querySelectorAll(".pdk-lists-note")
          .forEach((node) => node.remove());
        notifications.forEach((notification) => {
          notification.classList.add("pdk-lists-note", "cbi-value-description");
          field.appendChild(notification);
        });
      } else {
        notifications.forEach((notification) =>
          ui.addNotification(null, notification),
        );
      }
    } catch (e) {
      console.error("Error in onchange handler:", e);
    } finally {
      isProcessing = false;
    }
  };
  renderWithNotes(o, drawTakenAbove);

  o = section.taboption(
    "main",
    form.ListValue,
    "user_domain_list_type",
    _("User Domain List Type"),
  );
  o.modalonly = true;
  o.value("disabled", _("Disabled"));
  o.value("dynamic", _("Dynamic List"));
  o.value("text", _("Text List"));
  o.default = "disabled";
  o.rmempty = false;

  // The two forms of a list, here and of the subnets below: the one that is not chosen keeps what it
  // has (retain), so that another type does not delete it. An empty list may be saved for that: there
  // is no other way to be rid of one.
  o = section.taboption(
    "main",
    form.DynamicList,
    "user_domains",
    _("User Domains"),
    _(
      "Enter domain names without protocols, e.g. example.com or sub.example.com",
    ),
  );
  o.modalonly = true;
  o.placeholder = _("Domains list");
  o.depends("user_domain_list_type", "dynamic");
  o.rmempty = true;
  o.retain = true;
  o.validate = function (section_id, value) {
    if (!value || value.length === 0) {
      return true;
    }
    const validation = main.validateDomain(main.cleanDomain(value), true);
    return validation.valid ? true : validation.message;
  };
  o.renderWidget = function (section_id, option_index, cfgvalue) {
    const node = form.DynamicList.prototype.renderWidget.call(
      this,
      section_id,
      option_index,
      cfgvalue,
    );
    node.addEventListener("change", (ev) => {
      ev.target.value = main.cleanDomain(ev.target.value);
    });
    return node;
  };
  o.onchange = function (ev, section_id) {
    const field = fieldOf(this, section_id);
    if (field) {
      cleanItems(field);
    }
  };
  // a text typed and saved without "+" is an item too
  o.write = function (section_id, value) {
    return uci.set(
      "podkop",
      section_id,
      "user_domains",
      Array.from(new Set(L.toArray(value).map(main.cleanDomain))),
    );
  };

  o = section.taboption(
    "main",
    form.TextValue,
    "user_domains_text",
    _("User Domains List"),
    _("Domain names separated by commas, spaces or new lines"),
  );
  o.modalonly = true;
  o.placeholder =
    "example.com, sub.example.com\n// Social networks\ndomain.com test.com // personal domains";
  o.depends("user_domain_list_type", "text");
  o.rows = 8;
  o.rmempty = true;
  o.retain = true;
  o.validate = function (section_id, value) {
    if (!value || value.length === 0) {
      return true;
    }
    const domains = main.parseValueList(value);
    if (!domains.length) {
      return _(
        "At least one valid domain must be specified. Comments-only content is not allowed.",
      );
    }
    const { valid, results } = main.bulkValidate(domains, (row) =>
      main.validateDomain(main.cleanDomain(row), true),
    );
    if (!valid) {
      const errors = results
        .filter((validation) => !validation.valid)
        .map((validation) => `${validation.value}: ${validation.message}`);
      return [_("Validation errors:"), ...errors].join("\n");
    }
    return true;
  };

  o.renderWidget = function (section_id, option_index, cfgvalue) {
    const node = form.TextValue.prototype.renderWidget.call(
      this,
      section_id,
      option_index,
      cfgvalue,
    );
    node.addEventListener("change", (ev) => {
      ev.target.value = main.cleanDomainText(ev.target.value);
    });
    return node;
  };

  linksField(
    section,
    "_domain_links",
    _("Domains by link"),
    "remote_domain_lists",
    "local_domain_lists",
    "https://example.com/domains.srs",
  );

  o = section.taboption(
    "main",
    form.ListValue,
    "user_subnet_list_type",
    _("User Subnet List Type"),
  );
  o.modalonly = true;
  o.value("disabled", _("Disabled"));
  o.value("dynamic", _("Dynamic List"));
  o.value("text", _("Text List"));
  o.default = "disabled";
  o.rmempty = false;

  o = section.taboption(
    "main",
    form.DynamicList,
    "user_subnets",
    _("User Subnets"),
    _(
      "Enter subnets in CIDR notation (e.g. 103.21.244.0/22 or 2001:67c:4e8::/48) or single IP addresses",
    ),
  );
  o.modalonly = true;
  o.placeholder = _("IP or subnet");
  o.depends("user_subnet_list_type", "dynamic");
  o.rmempty = true;
  o.retain = true;
  o.validate = function (section_id, value) {
    if (!value || value.length === 0) {
      return true;
    }
    const validation = main.validateSubnet(value);
    return validation.valid ? true : validation.message;
  };

  o = section.taboption(
    "main",
    form.TextValue,
    "user_subnets_text",
    _("User Subnets List"),
    _(
      "Subnets in CIDR notation or single IP addresses, separated by commas, spaces or new lines",
    ),
  );
  o.modalonly = true;
  o.placeholder =
    "103.21.244.0/22\n// Google DNS\n8.8.8.8\n1.1.1.1/32, 9.9.9.9 // Cloudflare and Quad9";
  o.depends("user_subnet_list_type", "text");
  o.rows = 10;
  o.rmempty = true;
  o.retain = true;
  o.validate = function (section_id, value) {
    if (!value || value.length === 0) {
      return true;
    }
    const subnets = main.parseValueList(value);
    if (!subnets.length) {
      return _(
        "At least one valid subnet or IP must be specified. Comments-only content is not allowed.",
      );
    }
    const { valid, results } = main.bulkValidate(subnets, main.validateSubnet);
    if (!valid) {
      const errors = results
        .filter((validation) => !validation.valid)
        .map((validation) => `${validation.value}: ${validation.message}`);
      return [_("Validation errors:"), ...errors].join("\n");
    }
    return true;
  };

  linksField(
    section,
    "_subnet_links",
    _("Subnets by link"),
    "remote_subnet_lists",
    "local_subnet_lists",
    "https://example.com/subnets.srs",
  );

  // the tabs Servers and Fallback: rows of their own
  rowsTable(
    section,
    "servers",
    "_servers",
    "server",
    _(
      "The rule uses the servers of these rows; how one is chosen is set below. Filter words go by commas and match the start of a word: “AI” finds “USA AI-1”, but not “Spain”. Directly and Block work only as the one row, Block also only without fallbacks. For Directly with fallbacks, set a page of one of the rule's sites as the check URL below",
    ),
    _("No servers: the rule does nothing"),
  );
  if (singBoxFeatures.includes("urltest.modes")) {
    // how the rule chooses among its servers (podkop-engine urltest modes)
    o = section.taboption(
      "servers",
      form.ListValue,
      "server_choice",
      _("Server choice"),
      _(
        "Fastest: the lowest delay. Avoiding loss: delay and packet loss together. Balance: the devices are spread over the best servers, and each keeps its own. Loss checks download 50–65 MB a day per rule (every 30 minutes): mind a data cap",
      ),
    );
    o.modalonly = true;
    o.value("fastest", _("Fastest"));
    o.value("loss", _("Fastest, avoiding loss"));
    o.value("balance", _("Balance between the best"));
    o.default = "fastest";
    o.rmempty = true;

    o = section.taboption(
      "servers",
      form.Value,
      "loss_check_interval",
      _("Loss check interval, minutes"),
      _(
        "How often the servers the rule may use are checked for loss: four or five servers, 256 KB each. More often means more traffic: 300–380 MB a day at 5 minutes",
      ),
    );
    o.modalonly = true;
    o.placeholder = "30";
    o.datatype = "and(uinteger,range(5,1440))";
    o.rmempty = true;
    o.retain = true;
    o.depends("server_choice", "loss");
    o.depends("server_choice", "balance");
    o.depends("fallback_choice", "loss");
    o.depends("fallback_choice", "balance");

    o = section.taboption(
      "servers",
      form.Value,
      "loss_threshold",
      _("Leave out servers with loss above, %"),
      _(
        "A server losing more than this, beyond the loss every server shows, gets no devices",
      ),
    );
    o.modalonly = true;
    o.placeholder = "1";
    o.datatype = "and(ufloat,range(0.1,50))";
    o.rmempty = true;
    o.retain = true;
    o.depends("server_choice", "balance");
    o.depends("fallback_choice", "balance");

    // check URLs of the rule's own (the backend makes the servers of such a rule outbounds of
    // their own, checked apart from the same servers in other rules)
    o = section.taboption(
      "servers",
      form.DynamicList,
      "check_url",
      _("Server check URLs of this rule"),
      _(
        "Empty: the pages of the settings. For a rule whose sites a server may fail to reach while it answers the common check: its servers are then checked with these pages, apart from the other rules. Best is a page of one of the rule's sites that answers quickly",
      ),
    );
    o.modalonly = true;
    o.placeholder = "https://example.com/generate_204";
    o.rmempty = true;
    o.validate = function (section_id, value) {
      if (!value || value.length === 0) {
        return true;
      }

      // a page of a site of the rule: its host may be an address, or a name under any top-level
      // domain (the backend takes any http or https URL with a host)
      let url = null;
      try {
        url = new URL(value);
      } catch (e) {
        url = null;
      }
      if (
        !url ||
        (url.protocol !== "http:" && url.protocol !== "https:") ||
        !url.hostname ||
        /\s/.test(value)
      ) {
        return _("Invalid URL format");
      }
      // the check asks the name as it is written: a name in another script (a site under .рф)
      // is written in its ASCII form, which the browser tells
      if (/[^\x00-\x7f]/.test(value)) {
        return _("Write the name in its ASCII form: %s").format(url.href);
      }

      return true;
    };
  }

  if (singBoxFeatures.includes("urltest.fallbacks")) {
    rowsTable(
      section,
      "fallback",
      "_fallbacks",
      "fallback",
      _(
        "Used while no server of the rule answers, as the choice below says. Directly here: blocked sites do not open, and the provider sees the addresses.",
      ),
      _("No fallbacks"),
    );

    // how the rule chooses among its fallbacks: each row in its turn, or the servers of all the
    // rows as one, by the modes of the engine (the planner: fallbackTiers)
    o = section.taboption(
      "fallback",
      form.ListValue,
      "fallback_choice",
      _("Fallback choice"),
      _(
        "In order: a row is used only while nothing before it answers. The others choose among the servers of all the rows together, and Directly or Block comes last. Loss is checked only while the rule goes through its fallbacks, as often as the tab Servers says",
      ),
    );
    o.modalonly = true;
    // "in order" is the absence of the option: LuCI writes a default that is not empty at the first
    // Save of the window, and every rule would have a change nobody made
    o.value("", _("In order"));
    o.value("fastest", _("Fastest"));
    if (singBoxFeatures.includes("urltest.modes")) {
      o.value("loss", _("Fastest, avoiding loss"));
      o.value("balance", _("Balance between the best"));
    }
    o.default = "";
    o.rmempty = true;
    o.load = function (section_id) {
      const choice = uci.get("podkop", section_id, "fallback_choice");
      return choice === "order" ? "" : choice;
    };
    // written in the settings by its name, it stays: a Save changes only what the user does
    o.remove = function (section_id) {
      return uci.get("podkop", section_id, "fallback_choice") === "order"
        ? null
        : uci.unset("podkop", section_id, "fallback_choice");
    };
  }

  // the tab Devices: whom the rule is for (the source of its route rule, the backend's
  // plan/devices.go), and the devices it takes whole
  o = section.taboption(
    "devices",
    form.DynamicList,
    "only_devices",
    _("Only for devices"),
    _(
      "The rule takes the traffic of these devices only: IPv4 or IPv6 addresses and subnets. The other devices go on to the rules below, and directly when none takes them. The DNS answers stay the same for all. Give a device a fixed address (a static DHCP lease). IPv6 addresses matter only with IPv6 traffic: Through podkop. Does not limit the mixed proxy.",
    ),
  );
  o.modalonly = true;
  o.rmempty = true;
  o.placeholder = _("192.168.1.50 or 192.168.1.0/24");
  const hosts = main.hostChoices(hostHints, routerMacs);
  hosts.forEach(([address, label]) => o.value(address, label));
  o.validate = function (section_id, value) {
    if (!value || value.length === 0) {
      return true;
    }
    const validation = main.validateDevice(value);
    return validation.valid ? true : validation.message;
  };
  // the fully routed IPs already in the list against the devices: the window is not saved while
  // one of them is not among them (devicesProblem)
  o.isValid = function (section_id) {
    return (
      form.DynamicList.prototype.isValid.call(this, section_id) &&
      !devicesProblem(this.section, section_id)
    );
  };
  o.getValidationError = function (section_id) {
    const base = form.DynamicList.prototype.getValidationError;
    return (
      devicesProblem(this.section, section_id) ||
      (base ? base.call(this, section_id) : "")
    );
  };
  // the notes are there when the window opens too: the lists may disagree already (a hand edit), and
  // the window is not saved then
  renderWithNotes(o, drawDevicesNotes);

  o = section.taboption(
    "devices",
    form.DynamicList,
    "fully_routed_ips",
    _("Fully Routed IPs"),
    _(
      "All IPv4 traffic of these devices goes by this rule, not only the sites of its lists; their IPv6 goes past podkop. For a program on the router itself (ZeroTier), give a separate address it is bound to, not the WAN's: see the guide",
    ),
  );
  o.modalonly = true;
  o.placeholder = _("192.168.1.2 or 192.168.1.0/24");
  hosts.forEach(([address, label]) => o.value(address, label));
  o.rmempty = true;
  o.validate = function (section_id, value) {
    if (!value || value.length === 0) {
      return true;
    }
    const validation = main.validateSubnet4(value);
    if (!validation.valid) {
      return validation.message;
    }
    const { devices } = main.ruleDevices({
      only_devices: this.section.formvalue(section_id, "only_devices"),
    });
    if (
      devices.length &&
      !devices.some((device) => main.subnetContains(device, value))
    ) {
      return _(
        "%s is not among the devices of “Only for devices”: the rule would never take it",
      ).format(value);
    }
    return true;
  };
  // the tab Extra
  o = section.taboption(
    "extra",
    form.Flag,
    "mixed_proxy_enabled",
    _("Enable Mixed Proxy"),
    _(
      "HTTP and SOCKS on this port of the router go through the servers of this rule",
    ),
  );
  o.modalonly = true;
  o.default = "0";
  o.rmempty = false;

  o = section.taboption(
    "extra",
    form.Value,
    "mixed_proxy_port",
    _("Mixed Proxy Port"),
    _("Make sure the port is not used by another service"),
  );
  o.modalonly = true;
  o.datatype = "port";
  o.placeholder = "2080";
  o.rmempty = false;
  o.depends("mixed_proxy_enabled", "1");
  // kept while the proxy is off, as its login is: the apps keep the port they were given
  o.retain = true;

  // The login of the proxy: plain text fields, never of the type password. A browser takes a
  // window with a password field for a login form and fills in the router's own login, the
  // user name into the field before it (the subscription address of 0.8.9): here the root
  // password of the router would become the proxy's, in every app. podkop masks both where
  // it shows the settings, as the key of YACD. Kept while the proxy is off: the apps have it.
  o = section.taboption(
    "extra",
    form.Value,
    "mixed_proxy_username",
    _("Mixed Proxy User Name"),
    _(
      "With a user name and a password, apps sign in to the proxy (SOCKS5 or HTTP; SOCKS4 no longer works). Both empty: any device that reaches the port can use it",
    ),
  );
  o.modalonly = true;
  o.optional = true;
  o.retain = true;
  o.depends("mixed_proxy_enabled", "1");
  o.renderWidget = function (section_id, option_index, cfgvalue) {
    const node = form.Value.prototype.renderWidget.call(
      this,
      section_id,
      option_index,
      cfgvalue,
    );
    plainSecret(node);
    return node;
  };
  o.validate = function (section_id, value) {
    const validation = main.validateMixedProxyUser(value || "");
    return validation.valid ? true : validation.message;
  };

  o = section.taboption(
    "extra",
    form.Value,
    "mixed_proxy_password",
    _("Mixed Proxy Password"),
    _(
      "Sent unencrypted: never the router's password. Generate fills in 16 random letters and digits",
    ),
  );
  o.modalonly = true;
  o.optional = true;
  o.retain = true;
  o.depends("mixed_proxy_enabled", "1");
  o.renderWidget = function (section_id, option_index, cfgvalue) {
    const node = form.Value.prototype.renderWidget.call(
      this,
      section_id,
      option_index,
      cfgvalue,
    );
    const input = plainSecret(node);
    if (input && input.parentNode) {
      const generate = E(
        "button",
        {
          class: "cbi-button cbi-button-neutral",
          type: "button",
          disabled: input.disabled ? "" : null,
          click: (ev) => {
            ev.preventDefault();
            this.generate(section_id);
          },
        },
        [_("Generate")],
      );
      const group = E("div", { class: "control-group" });
      input.parentNode.insertBefore(group, input);
      group.appendChild(input);
      group.appendChild(generate);
    }
    return node;
  };
  // a random password, and the user name "podkop" when there is none
  o.generate = function (section_id) {
    const located = this.map.lookupOption("mixed_proxy_username", section_id);
    const user = located ? located[0].getUIElement(located[1]) : null;
    if (user && !user.getValue()) {
      user.setValue("podkop");
    }
    const password = this.getUIElement(section_id);
    if (password) {
      password.setValue(main.generateProxyPassword());
    }
    if (located) {
      located[0].triggerValidation(located[1]);
    }
    this.triggerValidation(section_id);
  };
  // the pair is checked here, on the password; LuCI checks every field again when another
  // one changes, so an error left by the user name goes when it is set. A password the
  // settings have already is not asked to be 8 characters long: the backend takes it.
  o.validate = function (section_id, value) {
    const user = this.section.formvalue(section_id, "mixed_proxy_username");
    const kept = !!value && value === this.cfgvalue(section_id);
    const validation = main.validateMixedProxyPassword(
      value || "",
      user || "",
      kept,
    );
    return validation.valid ? true : validation.message;
  };

  o = section.taboption(
    "extra",
    form.Flag,
    "resolve_real_ip_for_routing",
    _("Resolve real IP for routing"),
    _(
      "The router looks up the address of a site of the lists itself (at the DNS servers of the settings), and the server connects to that address. Without it, the server looks the name up. Lists of subnets are matched the same either way",
    ),
  );
  o.modalonly = true;
  o.default = "0";
  o.rmempty = false;
}

const EntryPoint = {
  createRulesContent,
  ruleAdded,
  ruleRemoved,
};

return baseclass.extend(EntryPoint);
