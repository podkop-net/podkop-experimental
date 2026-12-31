"use strict";
"require view";
"require form";
"require baseclass";
"require network";
"require uci";
"require ui";
"require view.podkop.main as main";

// Settings content
"require view.podkop.settings as settings";

// Servers (sources) and rules content
"require view.podkop.source as source";
"require view.podkop.rules as rules";

// BitTorrent content
"require view.podkop.bittorrent as bittorrent";

// Dashboard content
"require view.podkop.dashboard as dashboard";

// Diagnostic content
"require view.podkop.diagnostic as diagnostic";

// The sources, the rules and their rows are sections of one file, and its names are one
// namespace: a source named as a rule would merge into it. A new source or rule gets the first
// name of its kind that no section has (src1, src2…, rule1, rule2…); direct and block name
// where a row goes without a server and are never given. Nor is a name rows or the settings
// still name (a source deleted keeps the rows that show it as deleted): the new section would
// take them over silently.
// The detour an outbound JSON names: another source by its name, as the "Through" of a row
function jsonDetour(text) {
  try {
    const value = JSON.parse(String(text || "").replace(/^\ufeff/, ""));
    return value && typeof value.detour === "string" ? value.detour.trim() : "";
  } catch (e) {
    return "";
  }
}

function freeName(prefix, onRouter) {
  const deleted =
    (uci.state && uci.state.deletes && uci.state.deletes.podkop) || {};
  // a name still named somewhere is not given to a new section: the rows of the rules and the
  // detours of outbound JSONs would take the new one for the old one
  const named = new Set(
    [].concat(
      ...[...uci.sections("podkop"), ...Object.values(onRouter)].map((item) =>
        item[".type"] === "member"
          ? [item.section, item.source, item.via]
          : [jsonDetour(item.outbound_json)],
      ),
    ),
  );
  for (let index = 1; ; index++) {
    const name = prefix + index;
    if (
      !main.RESERVED_NAMES.includes(name) &&
      !uci.get("podkop", name) &&
      !onRouter[name] &&
      !deleted[name] &&
      !named.has(name)
    ) {
      return name;
    }
  }
}

// The settings as the router has them now. The page has those it was opened with, and since then
// another page may have added a rule: a new one under the same name would merge into it at Save.
// A router that does not answer keeps nobody from adding: the names of the page are all there is.
function settingsOnRouter() {
  return Promise.resolve()
    .then(() => uci.callLoad("podkop"))
    .then(
      (values) => values || {},
      () => ({}),
    );
}

// two values of a field alike: a list or one value
function sameValue(a, b) {
  const list = (value) =>
    Array.isArray(value)
      ? value.map(String)
      : value == null || value === ""
        ? []
        : [String(value)];
  return JSON.stringify(list(a)) === JSON.stringify(list(b));
}

// showsAnother tells a list of choices that shows another value than the file has, though nobody has
// touched it: one written by hand that is none of the choices. podkop leaves it out and uses the default,
// which the list shows. That is no change of the user's: staged by an opened window, it hid the notice
// that tells of the value behind "Changes saved but not applied".
// A list of interfaces (DeviceSelect) is a ListValue too, but its choices are the devices of the router
// and it has no keylist (issue 14). It shows several interfaces in the order of its choices, the absent
// ones last, not in that of the file. The order is never the user's, not even when LuCI takes the field
// for changed because the list was opened and closed.
function showsAnother(option, section_id, saved, shown) {
  if (!(option instanceof form.ListValue) || saved == null) {
    return false;
  }
  if (!option.keylist) {
    const anyOrder = (value) => [...L.toArray(value)].sort();
    if (sameValue(anyOrder(shown), anyOrder(saved))) {
      return true;
    }
  } else if (option.keylist.includes(String(saved))) {
    return false;
  }
  const element = option.getUIElement(section_id);
  return !element || !element.isChanged();
}

// The form is staged as LuCI stages a section added or removed (the change is saved to the
// router's staging area, and the form drawn again when asked), but only the fields the user
// changed: a field that shows its default, or a field hidden now, is left to Save, so that
// opening a window changes nothing. A field that does not pass its check does not stop it: it
// is told at Save. A list of rows has only the fields edited in its rows (the switch of a
// rule), a table inside a section (the DNS servers) every field of its rows; the dashboard and the
// diagnostics hold no settings.
function stage(map, render) {
  map.checkDepends();
  const tasks = [];
  const stageSection = (section) => {
    const grid = section instanceof form.GridSection;
    // (a DummyValue holds no setting; to ask the value of one that shows a page starts that page)
    const options = section.children.filter((option) =>
      grid
        ? option.editable && !option.modalonly
        : !(option instanceof form.DummyValue),
    );
    section.cfgsections().forEach((section_id) => {
      options.forEach((option) => {
        if (!option.isActive(section_id)) {
          return;
        }
        if (option instanceof form.SectionValue) {
          stageSection(option.subsection);
          return;
        }
        const saved = option.cfgvalue(section_id);
        const shown = option.formvalue(section_id);
        if (
          !sameValue(shown, saved != null ? saved : option.default) &&
          !showsAnother(option, section_id, saved, shown)
        ) {
          // The form holds what is staged now, as after a load. LuCI writes a field at a save only
          // when it differs from what the form holds: typed back to the value of the file after a
          // dismissed window, a field stayed as it was staged, not as the page showed it.
          tasks.push(
            Promise.resolve(option.parse(section_id))
              .then(() => option.cfgvalue(section_id, shown))
              .catch(() => {}),
          );
        }
      });
    });
  };
  map.children
    .filter(
      (section) =>
        section.sectiontype !== "diagnostic" &&
        section.sectiontype !== "dashboard",
    )
    .forEach(stageSection);
  return Promise.all(tasks)
    .then(() => map.data.save())
    .then(() => (render ? map.load().then(() => map.renderContents()) : null));
}

// A list of sources or of rules, each edited in a window of LuCI. The form is staged before a
// window opens: a window that saves draws the form again from the staged settings, so what
// was changed on the other tabs stays. What the page alone holds while a window is open is the
// window's, then: rows added and deleted, or a Save the router did not take.
function gridSection(grid, prefix, hooks) {
  const map = grid.map;
  // the settings when the window opens, for a Dismiss (unsaved.ts)
  let before = null;
  const opening = () =>
    stage(map).then(() => {
      before = main.heldSettings ? main.heldSettings(uci) : null;
    });
  grid.handleAdd = function () {
    return Promise.all([settingsOnRouter(), opening()]).then(([onRouter]) => {
      // a section waiting to be filled (the empty source of a fresh install, which the rule
      // main names) opens instead of a new one: filled in a new one, it would go nowhere
      const waiting = hooks.waiting ? hooks.waiting() : null;
      if (waiting) {
        return form.GridSection.prototype.renderMoreOptionsModal.call(
          this,
          waiting,
        );
      }
      const name = freeName(prefix, onRouter);
      map.data.add("podkop", this.sectiontype, name);
      if (hooks.added) {
        hooks.added(name);
      }
      map.addedSection = name;
      return form.GridSection.prototype.renderMoreOptionsModal.call(this, name);
    });
  };
  // a second press on Delete meets another row (removeGuard.ts). (The bundle of an older version the
  // browser may still hold has no guard.)
  const guardRemoval = main.guardRemoval || ((remove) => remove);
  grid.handleRemove = guardRemoval(function (section_id) {
    if (hooks.removed) {
      hooks.removed(section_id);
    }
    map.data.remove("podkop", section_id);
    return stage(map, true);
  });
  grid.renderMoreOptionsModal = function (section_id, ev) {
    if (this.getActiveModalMap()) {
      return form.GridSection.prototype.renderMoreOptionsModal.call(
        this,
        section_id,
        ev,
      );
    }
    return opening().then(() =>
      form.GridSection.prototype.renderMoreOptionsModal.call(
        this,
        section_id,
        ev,
      ),
    );
  };
  // what the router left out of this source or rule is told in its window. (The bundle of an older
  // version the browser may still hold cannot.)
  grid.addModalOptions = function (section) {
    if (main.followNotices) {
      main.followNotices(section.map, true);
    }
  };
  // LuCI drops the reason a window is not saved: the window tells it (windowSave.ts).
  grid.handleModalSave = function (modalMap, ev) {
    const save = () =>
      form.GridSection.prototype.handleModalSave.call(this, modalMap, ev);
    return main.saveWindow
      ? main.saveWindow(L.dom.findClassInstance(this.getActiveModalMap()), save)
      : save();
  };
  grid.handleModalCancel = function (modalMap, ev, isSaving) {
    const stacked = !!this.getPreviousModalMap();
    const added = !isSaving && !stacked ? map.addedSection : null;
    return Promise.resolve(
      form.GridSection.prototype.handleModalCancel.call(
        this,
        modalMap,
        ev,
        isSaving,
      ),
    ).then(() => {
      if (added != null && hooks.removed) {
        hooks.removed(added);
      }
      // a Dismiss dismisses: nothing of the window goes with the next save of the page
      if (!isSaving && !stacked && before) {
        return main
          .dropUnsaved(uci, before)
          .then((anew) => (anew ? map.load() : null));
      }
    });
  };
}

// The values of the file as the page staged them
function configModel() {
  const of = (type) => uci.sections("podkop", type);
  return {
    rules: of("section"),
    sources: of("source"),
    members: of("member"),
  };
}

function ruleTitle(name) {
  const rule = uci.get("podkop", name);
  return (rule && String(rule.label || "").trim()) || name;
}

const EntryPoint = {
  async render() {
    main.injectGlobalStyles();
    if (main.keepOrder) {
      main.keepOrder(uci);
    }

    // Options of features the installed sing-box does not have are not created. The devices the
    // router knows are offered in "Only for devices" of a rule, none when it does not tell them,
    // and not the router itself (the MACs of its own interfaces); the community lists of the
    // latest release of allow-domains the backend keeps; all are asked at once.
    const [singBoxFeatures, hostHints, routerDevices, communityLists] =
      await Promise.all([
        main.CustomPodkopMethods.getSingBoxFeatures(),
        L.resolveDefault(network.getHostHints(), null),
        L.resolveDefault(network.getDevices(), []),
        L.resolveDefault(main.CustomPodkopMethods.getCommunityLists(), null),
      ]);
    const routerMacs = (routerDevices || [])
      .map((device) => (device && device.getMAC ? device.getMAC() : null))
      .filter(Boolean);

    const podkopMap = new form.Map(
      "podkop",
      _("Podkop Settings"),
      _("Configuration for Podkop service"),
    );
    // Enable tab views
    podkopMap.tabbed = true;

    // Servers tab: subscriptions, links of servers, outbound JSON, interfaces
    const sourcesSection = podkopMap.section(
      form.GridSection,
      "source",
      _("Servers"),
      _(
        "Subscriptions, links of servers and interfaces. The rules take their servers from here. Drag ☰ to put them in the order you like: it changes nothing else.",
      ),
    );
    sourcesSection.hidetitle = true;
    sourcesSection.anonymous = true;
    sourcesSection.addremove = true;
    // the order of the sources is the user's own: the rules name them
    sourcesSection.sortable = true;
    source.createSourceContent(sourcesSection, singBoxFeatures);
    gridSection(sourcesSection, "src", {
      removed: (name) => source.sourceRemoved(name),
      waiting: () => source.sourceWaiting(),
    });

    // Rules tab: which sites go through which servers
    const rulesSection = podkopMap.section(
      form.GridSection,
      "section",
      _("Rules"),
      _(
        "Which sites go through which servers. When a site is in several rules, the upper one works. Drag ☰ to change the order. The server in use is shown on the dashboard.",
      ),
    );
    rulesSection.hidetitle = true;
    rulesSection.anonymous = true;
    rulesSection.addremove = true;
    rulesSection.sortable = true;
    rules.createRulesContent(
      rulesSection,
      singBoxFeatures,
      hostHints,
      routerMacs,
      communityLists,
    );
    gridSection(rulesSection, "rule", {
      added: (name) => rules.ruleAdded(name),
      removed: (name) => rules.ruleRemoved(name),
    });

    // Settings tab
    const settingsSection = podkopMap.section(
      form.TypedSection,
      "settings",
      _("Settings"),
    );
    settingsSection.hidetitle = true;
    settingsSection.anonymous = true;
    settingsSection.addremove = false;
    // Make it named [ config settings 'settings' ]
    settingsSection.cfgsections = function () {
      return ["settings"];
    };

    // Render settings content
    settings.createSettingsContent(settingsSection, singBoxFeatures);

    // BitTorrent tab: its options are of the section "settings" too, but LuCI names a tab by the
    // type of its section, so that has a name of its own
    const bitTorrentSection = podkopMap.section(
      form.TypedSection,
      "bittorrent",
      _("BitTorrent"),
    );
    bitTorrentSection.hidetitle = true;
    bitTorrentSection.anonymous = true;
    bitTorrentSection.addremove = false;
    bitTorrentSection.cfgsections = function () {
      return ["settings"];
    };

    // Render BitTorrent content
    bittorrent.createBitTorrentContent(bitTorrentSection);

    // Diagnostic tab
    const diagnosticSection = podkopMap.section(
      form.TypedSection,
      "diagnostic",
      _("Diagnostics"),
    );
    diagnosticSection.hidetitle = true;
    diagnosticSection.anonymous = true;
    diagnosticSection.addremove = false;
    diagnosticSection.cfgsections = function () {
      return ["diagnostic"];
    };

    // Render diagnostic content
    diagnostic.createDiagnosticContent(diagnosticSection);

    // Dashboard tab
    const dashboardSection = podkopMap.section(
      form.TypedSection,
      "dashboard",
      _("Dashboard"),
    );
    dashboardSection.hidetitle = true;
    dashboardSection.anonymous = true;
    dashboardSection.addremove = false;
    dashboardSection.cfgsections = function () {
      return ["dashboard"];
    };

    // Render dashboard content
    dashboard.createDashboardContent(dashboardSection);

    const openTab = (tab) => {
      const link = document.querySelector(
        'ul.cbi-tabmenu li[data-tab="' + tab + '"] a',
      );
      if (link) {
        link.click();
      }
    };

    // The window of a source or a rule, from its tab
    const openWindow = (tab, grid, name) => {
      openTab(tab);
      return grid.renderMoreOptionsModal(name);
    };

    // What the buttons of the dashboard do on the other tabs. (The bundle of an older version the
    // browser may still hold has no such buttons.)
    if (main.DashboardTab.setPageActions) {
      main.DashboardTab.setPageActions({
        openTab,
        openSetting: (option) => noticePlace("settings", option).show(),
        addServer: () => {
          openTab("source");
          return sourcesSection.handleAdd();
        },
        downloadFailure: (state) =>
          source.failureText(
            state.error_code,
            state.error_args,
            state.error,
            state.attempts,
          ),
      });
    }

    // Where in the page something is that the router left out of the settings, for the list behind the
    // apply bar: of a source or a rule its window with the field in front, of the settings its tab
    // (and the tab inside Settings the field is on)
    const noticePlace = (section, field) => {
      const item = uci.get("podkop", section);
      const type = item && item[".type"];
      const optionIn = (grid) =>
        grid.children.find(
          (child) => child.option === field && child.modalonly !== false,
        );
      const titleIn = (grid) => {
        const option = optionIn(grid);
        return option ? option.stripTags(String(option.title || "")) : "";
      };
      if (type === "source" || type === "section") {
        const grid = type === "source" ? sourcesSection : rulesSection;
        return {
          heading:
            type === "source"
              ? _("Servers") + " · " + main.sourceLabel(item)
              : _("Rules") + " · " + ruleTitle(section),
          field: titleIn(grid),
          show: () =>
            openWindow(type, grid, section).then(() =>
              main.showField(
                L.dom.findClassInstance(grid.getActiveModalMap()),
                field,
              ),
            ),
        };
      }
      if (section !== "settings") {
        return { heading: section };
      }
      const [tab, grid] = [
        ["bittorrent", bitTorrentSection],
        ["settings", settingsSection],
      ].find(([, one]) => titleIn(one)) || ["settings", settingsSection];
      const inner = optionIn(grid)?.tab;
      return {
        heading:
          tab === "bittorrent"
            ? _("BitTorrent")
            : _("Settings") + (inner ? " → " + grid.tabs[inner].title : ""),
        field: titleIn(grid),
        show: () => {
          openTab(tab);
          main.showField(podkopMap, field);
        },
      };
    };

    // A save by the user first checks the rows of the rules: one that connects through a source that
    // cannot be used keeps the settings from being saved, with the window to fix it. The silent saves
    // of LuCI (a section added or removed, a window saved) are left alone. A link the router does not
    // take keeps nothing from being saved: it is left out, and told.
    const save = podkopMap.save;
    podkopMap.save = function (cb, silent) {
      if (silent) {
        return save.call(this, cb, silent);
      }
      // what the form holds now, the switches of the rules in the list included
      return Promise.resolve(this.parse())
        .catch(() => {})
        .then(() => {
          const model = configModel();
          const rows = main.ruleRowProblems(
            model.rules,
            model.sources,
            model.members,
          );
          if (rows.length) {
            main.showSaveProblems(
              _("Some rows of the rules cannot be used"),
              _(
                "The settings are not saved. These rows connect through a source that cannot be used:",
              ),
              rows.map((row) => ({
                heading:
                  ruleTitle(row.rule) +
                  " · " +
                  (row.role === "fallback" ? _("Fallback") : _("Servers")) +
                  " · " +
                  row.index,
                lines: [row.error],
                show: () => openWindow("section", rulesSection, row.rule),
              })),
            );
            return Promise.reject(new Error("rows of the rules refused"));
          }
          return save.call(this, cb, silent);
        });
    };

    // Inject core service
    main.coreService();

    // The apply bar above the map, on every tab: the changes saved and not applied, and what
    // an apply came to (applyBar.ts). Its Save & Apply is the footer's.
    const applyBar = main.createApplyBar({
      saveApply: (ev) => this.handleSaveApply(ev, "0"),
      place: noticePlace,
    });
    if (main.followNotices) {
      main.followNotices(podkopMap);
    }

    // The version bar under it: the page and the backend are of different versions
    // (versionBar.ts). The bundle of 0.8.22 the browser may still hold has none, and must not
    // stop the page for that.
    const bars = [applyBar];
    if (main.createVersionBar) {
      bars.push(main.createVersionBar());
    }

    return podkopMap.render().then((node) => [...bars, node]);
  },
};

return view.extend(EntryPoint);
