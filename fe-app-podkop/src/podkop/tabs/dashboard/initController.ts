import { onMount, preserveScrollForPage } from '../../../helpers';
import { CustomPodkopMethods, PodkopShellMethods } from '../../methods';
import { latencyMembers } from '../../methods/custom/ruleTiles';
import { logger, store, StoreType } from '../../services';
import {
  renderBitTorrent,
  renderRates,
  renderRule,
  renderSections,
  renderStatus,
} from './partials';
import { bitTorrentTable } from './helpers/bitTorrentTable';
import { ratesOf } from './helpers/rates';
import { createRulesWatch, type RulesAnswer } from './helpers/rulesWatch';
import {
  downloading,
  statusLine,
  type StatusButton,
  type StatusView,
} from './helpers/statusLine';
import { pageActions } from './pageActions';
import { showLog } from '../diagnostic/showLog';
import { getConfigModel } from '../../methods/custom/getConfigModel';
import {
  canCheck,
  CHECK_QUEUE_LIMIT,
  detectIsBusy,
  isChecking,
  mayHang,
  oncePerControl,
  problemServers,
  problemTiles,
  widgetOfReport,
} from './helpers/detectWidget';
import { createKeyedDrawing } from './helpers/drawKeyed';
import { keepFocus } from './helpers/keepFocus';
import { keepOpenRules, readOpenRules } from './helpers/openRules';
import { ruleBlocks, shownNumbers } from './helpers/ruleBlock';
import {
  checkedAgo,
  cureBadge,
  cureChoice,
  throughName,
  cureHint,
  cureLabel,
  forceDetectProblem,
  setCureProblem,
  stopsChecks,
  suggestMaskProblem,
  relayNotice,
  validMaskName,
  verdictLines,
  type CureOptionKind,
} from './helpers/verdictText';
import { showToast } from '../../../helpers/showToast';
import { APPLY_DEADLINE_MS } from '../../applyBar';
import type { Podkop } from '../../types';

// Fetchers

// The servers of the rules, from the Clash API, read while the servers of a rule are unfolded: a read
// that fails leaves the last ones on the page, and the next answer of the rules asks again.
let sectionsFailed = false;

async function fetchDashboardSections() {
  if (!store.get().openRules.length) return;
  const { data, success } = await CustomPodkopMethods.getDashboardSections();

  if (!success) {
    logger.error('[DASHBOARD]', 'fetchDashboardSections: failed to fetch');
  }
  if (!mounted) return;
  sectionsFailed = !success;

  const last = store.get().sectionsWidget;
  store.set({
    sectionsWidget: {
      latencyFetching: false,
      loading: false,
      failed: !success && !last.data.length,
      data: success ? data : last.data,
    },
  });
}

// The traffic now comes from the running backend: the method stats of its object on ubus, asked
// every 2 s while the tab is open and the page visible (the first two a second apart, for the
// first rate). The page used to read two websockets of the Clash API, one of which sent the whole
// list of the connections every second (141 KB/s at 300 connections), and which a page of LuCI
// served over https cannot open.
const STATS_MS = 2000;
let statsTimers: ReturnType<typeof setTimeout>[] = [];
let lastStats: Podkop.Stats | undefined;

async function fetchStats() {
  if (document.hidden) {
    // the rates after a pause are of the next two answers
    lastStats = undefined;
    return;
  }
  const current = await CustomPodkopMethods.getStats();
  if (!mounted) return;
  store.set({ ratesWidget: { rates: ratesOf(current, lastStats) } });
  lastStats = current;
  const status = store.get().rulesWidget.answer?.report.status;
  // the backend came up or went away since the rules were read (an update, a restart)
  if (status && Boolean(status.running) !== Boolean(current?.running))
    rulesWatch.refresh();
}

function startStats() {
  stopStats();
  fetchStats();
  fetchBitTorrent();
  statsTimers = [
    setTimeout(fetchStats, 1000),
    setInterval(fetchStats, STATS_MS),
    setInterval(fetchBitTorrent, BITTORRENT_MS),
  ];
}

function stopStats() {
  statsTimers.forEach((timer) => clearTimeout(timer));
  statsTimers = [];
  lastStats = undefined;
}

// The state of the rules (helpers/rulesWatch.ts). The states of the subscriptions are asked with it
// while a rule has no server: they tell whether its list is on its way.
async function readRules(): Promise<RulesAnswer | undefined> {
  const report = await CustomPodkopMethods.getRules();
  if (!report) return undefined;
  if (!report.rules?.some((rule) => rule.state === 'no_servers'))
    return { report };
  const states = await PodkopShellMethods.subscriptionStatus();
  return {
    report,
    subscriptions:
      states.success && Array.isArray(states.data) ? states.data : [],
  };
}

// after a press of Start the state comes in a moment: asked every 2 s for as long as the bar of an
// apply waits for one (applyBar.ts), and no longer than podkop needs
let startAsked = 0;

function awaitsRules(answer: RulesAnswer): boolean {
  const { status, rules } = answer.report;
  if (status.running || status.last) startAsked = 0;
  if (Date.now() - startAsked < APPLY_DEADLINE_MS) return true;
  return (
    // podkop starts
    (status.backend !== false && !status.running && !status.last) ||
    // the first round of the servers of a rule runs (one without a URL test waits for the page's
    // own test, after which the rules are read anyway)
    !!rules?.some((rule) => rule.state === 'untested' && rule.mode) ||
    downloading(answer)
  );
}

const rulesWatch = createRulesWatch({
  read: readRules,
  testServer: async (tag) => {
    const reply = await PodkopShellMethods.getClashApiProxyLatency(tag);
    // (an account that may only read is not let to test: that is no answer of the server)
    return reply.success && reply.data && typeof reply.data === 'object'
      ? Number(reply.data.delay) || 0
      : undefined;
  },
  testRound: (selector) => PodkopShellMethods.getClashApiGroupLatency(selector),
  busy: awaitsRules,
  show: (shown) => store.set({ rulesWidget: shown }),
});

// The table of BitTorrent comes from the method bittorrent of the backend, which reads the
// router's counters of the connections every 5 s (btstats.PollEvery): asked as often.
const BITTORRENT_MS = 5000;
let backendBitTorrent:
  | (() => Promise<Podkop.BitTorrentReport | number>)
  | undefined;

async function fetchBitTorrent() {
  if (document.hidden) return;
  backendBitTorrent ??= rpc.declare<Podkop.BitTorrentReport | number>({
    object: 'podkop',
    method: 'bittorrent',
    nobatch: true,
  });
  let report: Podkop.BitTorrentReport | undefined;
  try {
    const reply = await backendBitTorrent();
    report = typeof reply === 'object' && reply !== null ? reply : undefined;
  } catch {
    // no object podkop, or a backend before the method: no card
  }
  if (!mounted) return;
  store.set({
    bitTorrentWidget: { loading: false, failed: !report, data: report },
  });
}

// resetBitTorrent starts the statistics of BitTorrent again (the method bittorrent_reset, which
// answers them) and shows them.
let backendBitTorrentReset:
  | (() => Promise<Podkop.BitTorrentReport | number>)
  | undefined;

async function resetBitTorrent() {
  backendBitTorrentReset ??= rpc.declare<Podkop.BitTorrentReport | number>({
    object: 'podkop',
    method: 'bittorrent_reset',
    nobatch: true,
  });
  try {
    const reply = await backendBitTorrentReset();
    if (typeof reply === 'object' && reply !== null) {
      store.set({
        bitTorrentWidget: { loading: false, failed: false, data: reply },
      });
    }
  } catch {
    // a backend before the method: the button does nothing
  }
}

function renderBitTorrentWidget() {
  const container = document.getElementById('dashboard-bittorrent');
  if (!container) return;
  const widget = store.get().bitTorrentWidget;
  container.replaceChildren(
    renderBitTorrent(
      widget.failed ? undefined : bitTorrentTable(widget.data),
      resetBitTorrent,
    ),
  );
}

// The verdicts of the block detector come from the method detect of the backend, on a timer of
// their own and not with the sections: those ask the Clash API and the configuration, and a hiccup
// there fails the whole grid. A change of a verdict rebuilds the grid, so the age of a verdict,
// which changes with every answer, stays out of the store and is only read by its window.
const DETECT_IDLE_MS = 15000;
const DETECT_BUSY_MS = 2000;
let detectTimer: ReturnType<typeof setTimeout> | undefined;
let detectAsking = false;
let verdictAges: Record<string, { age: number; at: number }> = {};
// what a check still sends is left off when this changes: the queue was cancelled, the tab left
let checksRun = 0;

function scheduleDetect(wait: number) {
  clearTimeout(detectTimer);
  detectTimer = setTimeout(fetchDetect, wait);
}

function nextDetectWait() {
  return detectIsBusy(store.get().detectWidget)
    ? DETECT_BUSY_MS
    : DETECT_IDLE_MS;
}

async function fetchDetect() {
  // the answer on its way asks for the next one
  if (detectAsking) return;
  if (document.hidden) {
    scheduleDetect(nextDetectWait());
    return;
  }
  detectAsking = true;
  const run = checksRun;
  const report = await CustomPodkopMethods.getVerdicts();
  detectAsking = false;
  if (!mounted) return;
  // asked before a cancel, the answer still holds the old queue: the next one comes soon
  if (run !== checksRun) {
    scheduleDetect(DETECT_BUSY_MS);
    return;
  }
  if (report) {
    const now = Date.now();
    verdictAges = Object.fromEntries(
      Object.entries(report.verdicts).map(([tag, verdict]) => [
        tag,
        { age: verdict.age ?? 0, at: now },
      ]),
    );
    store.set({
      detectWidget: widgetOfReport(store.get().detectWidget, report, now),
    });
  }
  scheduleDetect(nextDetectWait());
}

function stopDetect() {
  clearTimeout(detectTimer);
  detectTimer = undefined;
  verdictAges = {};
  checksRun++;
}

function setDetect(change: Partial<StoreType['detectWidget']>) {
  store.set({ detectWidget: { ...store.get().detectWidget, ...change } });
}

// Handlers

// sendChecks asks the backend for the checks of servers, one call each: its queue keeps the order
// and runs them one at a time. The tiles show them as waiting from the first moment; one the
// backend does not take goes back at once.
async function sendChecks(tags: string[], section?: string, found?: number) {
  const run = checksRun;
  const requested = { ...store.get().detectWidget.requested };
  tags.forEach((tag) => (requested[tag] = Date.now()));
  setDetect(
    section ? { requested, batch: { section, tags, found } } : { requested },
  );
  scheduleDetect(DETECT_BUSY_MS);

  let skipped = 0;
  for (const tag of tags) {
    const reply = await CustomPodkopMethods.forceDetect(tag);
    if (run !== checksRun) return;

    const problem = forceDetectProblem(reply);
    if (!problem) continue;

    const { requested: current, batch } = store.get().detectWidget;
    const { [tag]: _sent, ...others } = current;
    const left = batch?.tags.filter((other) => other !== tag);
    setDetect({
      requested: others,
      batch: batch && left?.length ? { ...batch, tags: left } : null,
    });
    if (!section) {
      showToast(problem, 'error', 5000);
    } else if (stopsChecks(reply)) {
      showToast(problem, 'error', 5000);
      setDetect({ requested: {}, batch: null });
      return;
    } else {
      skipped++;
    }
  }
  if (skipped) {
    showToast(
      _(
        'Not queued: %d of %d. Their addresses were checked recently or are already in the queue, or they are gone.',
      ).format(skipped, tags.length),
      'error',
      5000,
    );
  }
  fetchDetect();
}

// askToCheck warns before a check of what the connections go through: its burst may freeze the
// destination for the real ones too.
function askToCheck(
  warning: string,
  check: () => void,
  opts: { note?: string | null; confirm?: string } = {},
) {
  const note = opts.note === undefined ? relayNotice() : opts.note;
  ui.showModal(_('Server check'), [
    E('p', {}, [warning]),
    ...(note ? [E('p', {}, [note])] : []),
    E('div', { class: 'right' }, [
      E(
        'button',
        {
          class: 'cbi-button pdk-detect-modal__close',
          click: () => ui.hideModal(),
        },
        [_('Cancel')],
      ),
      ' ',
      E(
        'button',
        {
          class: 'cbi-button cbi-button-action pdk-detect-modal__confirm',
          click: () => {
            ui.hideModal();
            check();
          },
        },
        [opts.confirm ?? _('Check server')],
      ),
    ]),
  ]);
}

const readForPress = oncePerControl();

// checkAfterRead reads what the connections go through at the press: a URL test may have switched
// since the grid was drawn. The check waits for that read, up to its bound; without an answer in
// time it goes by what the grid knows. A press of the same control meanwhile is ignored.
function checkAfterRead(
  control: string,
  servers: Podkop.Outbound[],
  warning: string,
  check: () => void,
) {
  return readForPress(
    control,
    () =>
      CustomPodkopMethods.getUsedTags(
        store.get().sectionsWidget.data.map(({ code }) => code),
      ),
    (used) => {
      if (!mounted) return;
      if (!servers.some((server) => mayHang(server, used))) return check();
      askToCheck(warning, check);
    },
  );
}

function handleCheckServer(outbound: Podkop.Outbound) {
  return checkAfterRead(
    `server:${outbound.code}`,
    [outbound],
    _(
      'New connections through this server may hang for a couple of minutes after the check starts.',
    ),
    () => sendChecks([outbound.code]),
  );
}

// the warning shown before a cure is applied: what it changes on the wire
function cureWarning(kind: Podkop.CureKind, through = ''): string {
  switch (kind) {
    case 'detour':
      return _(
        'Connections to this server will go through %s, whose operator will see the address of this server.',
      ).format(through);
    case 'spoof':
      return _('This server will be masked as a whitelisted site on the wire.');
    case 'record_fragment':
      return _("This server's TLS hello will be split into two records.");
    case 'hello_cut':
      return _(
        "This server's TLS hello will be cut into small records, sent in two pieces.",
      );
  }
}

async function doApplyCure(
  outbound: Podkop.Outbound,
  kind: Podkop.CureKind,
  sni: string,
  through: string,
) {
  const reply = await CustomPodkopMethods.setCure(
    outbound.code,
    kind,
    sni,
    outbound.hash ?? '',
    through,
  );
  if (!mounted) return;
  if (reply?.state === 'ok') {
    showToast(_('Treatment applied.'), 'success');
    fetchDetect();
  } else {
    showToast(
      setCureProblem(reply, kind) ?? _('Failed to execute!'),
      'error',
      5000,
    );
  }
}

// handleApplyCure confirms (the on-wire change) then writes the cure and refreshes
function handleApplyCure(
  outbound: Podkop.Outbound,
  kind: Podkop.CureKind,
  sni: string,
  through = '',
) {
  ui.hideModal();
  askToCheck(
    cureWarning(kind, through),
    () => doApplyCure(outbound, kind, sni, through),
    {
      note: null,
      confirm: _('Apply'),
    },
  );
}

async function handleClearCure(outbound: Podkop.Outbound) {
  ui.hideModal();
  const reply = await CustomPodkopMethods.clearCure(outbound.code);
  if (!mounted) return;
  if (reply?.state === 'ok') {
    showToast(_('Treatment removed.'), 'success');
    fetchDetect();
  } else {
    showToast(setCureProblem(reply) ?? _('Failed to execute!'), 'error', 5000);
  }
}

// handleSuggestMask runs the in-engine white-SNI search from inside the open verdict window (so the
// found name can fill the SNI field that is still there). The button click is the consent for the
// search; it is disabled with a pending label while it runs. Each call answers within 15 s
// (running while the search goes on), so the page asks again until the backend's budget (35 s) is
// surely over.
const SUGGEST_POLL_MS = 2000;
const SUGGEST_GIVE_UP_MS = 60000;

async function handleSuggestMask(
  outbound: Podkop.Outbound,
  button: HTMLButtonElement,
  setSni: (sni: string) => void,
) {
  if (button.disabled) return;
  const label = button.textContent;
  button.disabled = true;
  button.textContent = _('Searching…');
  const giveUp = Date.now() + SUGGEST_GIVE_UP_MS;
  let reply = await CustomPodkopMethods.suggestMask(outbound.code);
  while (mounted && reply?.state === 'running' && Date.now() < giveUp) {
    await new Promise((resolve) => setTimeout(resolve, SUGGEST_POLL_MS));
    reply = await CustomPodkopMethods.suggestMask(outbound.code);
  }
  if (!mounted) return;
  button.disabled = false;
  button.textContent = label;
  if (reply?.state === 'found' && reply.sni) {
    setSni(reply.sni);
    showToast(_('Found a mask: %s').format(reply.sni), 'success');
  } else {
    showToast(
      suggestMaskProblem(reply) ?? _('Failed to execute!'),
      'error',
      5000,
    );
  }
}

// handleDropStaleCures removes the stored treatments of servers no longer in use
async function handleDropStaleCures() {
  const reply = await CustomPodkopMethods.dropStaleCures();
  if (!mounted) return;
  if (reply?.state === 'ok') {
    showToast(_('Treatments removed.'), 'success');
    fetchDetect();
  } else {
    showToast(setCureProblem(reply) ?? _('Failed to execute!'), 'error', 5000);
  }
}

// renderStaleCures is the line at the end of the page when treatments are stored for servers that are
// not in use now: they apply again if the server comes back, so they are removed only on request
function renderStaleCures(count: number) {
  return E('div', { class: 'pdk-cure-stale' }, [
    E('span', {}, [
      _(
        'Saved treatments for servers not in use now: %d. A server changed, was removed, or its subscription is not loaded yet.',
      ).format(count),
    ]),
    ' ',
    E('button', { class: 'cbi-button', click: () => handleDropStaleCures() }, [
      _('Remove them'),
    ]),
  ]);
}

// the uTLS fallback is a global setting (all servers), not a per-server cure; the dashboard cannot
// write the config, so point the user to Settings rather than silently flip a global switch
function handleTurnOnFallback() {
  ui.hideModal();
  showToast(
    _(
      'Turn on the uTLS fallback in Settings; it switches the fingerprint for every server, not just this one.',
    ),
    'success',
    6000,
  );
}

function handleCheckProblems(section: Podkop.OutboundGroup) {
  const detect = store.get().detectWidget;
  const servers = problemServers(section, detect);
  const found = problemTiles(section, detect).length;
  return checkAfterRead(
    `section:${section.code}`,
    servers,
    _(
      'One of these servers is in use. New connections through it may hang for a couple of minutes after its check starts.',
    ),
    () =>
      sendChecks(
        servers.map((server) => server.code),
        section.code,
        found > CHECK_QUEUE_LIMIT ? found : undefined,
      ),
  );
}

// the queue goes, the probe that runs goes on: its burst is out already
async function handleCancelChecks() {
  checksRun++;
  setDetect({ requested: {}, batch: null, queued: [] });
  const problem = forceDetectProblem(
    await CustomPodkopMethods.forceDetect('', true),
  );
  if (problem) showToast(problem, 'error');
  if (mounted) fetchDetect();
}

// renderTreatment builds the "Treatment for this server" fieldset of the verdict window from the
// gate (cureChoice). Reading is at Apply time from the DOM (no framework), as the rest of the modal.
function renderTreatment(
  outbound: Podkop.Outbound,
  verdict: Podkop.Verdict | undefined,
) {
  const info: Podkop.ServerCure = store.get().detectWidget.servers[
    outbound.code
  ] ?? {
    hash: outbound.hash ?? '',
    via: outbound.via ?? '',
    via_interface: outbound.via_interface,
    cure: outbound.cure,
  };
  const choice = cureChoice(
    verdict,
    info.via ?? '',
    info.via_interface ?? false,
  );
  if (!choice.show) {
    // no treatment fits the verdict now (a working cure leaves none to fix): a stored one is shown
    // with its removal, so a cure never stays out of reach of the page
    if (!info.cure) return { body: [] as unknown[], apply: undefined };
    return {
      body: [
        E('fieldset', { class: 'pdk-cure' }, [
          E('b', {}, [_('Treatment for this server')]),
          E('p', {}, [
            cureBadge(
              info.cure,
              throughName(info.cure.through, store.get().detectWidget.servers),
            ),
          ]),
          E(
            'button',
            { class: 'cbi-button', click: () => handleClearCure(outbound) },
            [_('Remove treatment')],
          ),
        ]),
      ] as unknown[],
      apply: undefined,
    };
  }

  const enabledKinds = choice.options
    .filter((o) => o.enabled)
    .map((o) => o.kind);
  const current = info.cure?.kind as CureOptionKind | undefined;
  const preset: CureOptionKind =
    current && enabledKinds.includes(current)
      ? current
      : (choice.default ?? 'none');

  const option = (kind: CureOptionKind, label: string, enabled: boolean) => {
    const hint = (() => {
      const opt = choice.options.find((o) => o.kind === kind);
      return opt ? cureHint(opt) : undefined;
    })();
    return E(
      'label',
      {
        class: `pdk-cure__option${enabled ? '' : ' pdk-cure__option--disabled'}`,
      },
      [
        E('input', {
          type: 'radio',
          name: 'pdk-cure',
          value: kind,
          disabled: enabled ? null : 'disabled',
          checked: kind === preset ? 'checked' : null,
        }),
        ' ',
        label,
        ...(hint
          ? [' ', E('span', { class: 'pdk-cure__hint' }, [`(${hint})`])]
          : []),
      ],
    );
  };

  const rows: unknown[] = [
    option('none', _('No treatment'), true),
    ...choice.options.map((o) =>
      option(o.kind, cureLabel(o.kind, verdict?.via), o.enabled),
    ),
  ];

  if (choice.mask) {
    const sniInput = E('input', {
      id: 'pdk-cure-sni',
      type: 'text',
      value: info.cure?.sni ?? '',
      placeholder: 'packagist.org',
    }) as HTMLInputElement;
    rows.push(
      E('div', { class: 'pdk-cure__sni' }, [
        sniInput,
        E(
          'button',
          {
            class: 'cbi-button',
            click: (event: Event) =>
              handleSuggestMask(
                outbound,
                event.currentTarget as HTMLButtonElement,
                (sni) => {
                  sniInput.value = sni;
                },
              ),
          },
          [_('Find a mask')],
        ),
      ]),
    );
  }

  const body = [
    E('fieldset', { class: 'pdk-cure' }, [
      E('b', {}, [_('Treatment for this server')]),
      ...rows,
    ]),
  ];

  const apply = () => {
    const picked = document.querySelector<HTMLInputElement>(
      'input[name="pdk-cure"]:checked',
    )?.value as CureOptionKind | undefined;
    const sni = (
      document.querySelector<HTMLInputElement>('#pdk-cure-sni')?.value ?? ''
    )
      .trim()
      .toLowerCase();
    if (!picked || picked === 'none') {
      // nothing stored, nothing to clear: no call and no rebuild
      if (!info.cure) return ui.hideModal();
      return handleClearCure(outbound);
    }
    if (picked === 'fallback') return handleTurnOnFallback();
    if (picked === 'spoof' && !sni) {
      showToast(
        _('Enter a whitelisted name, or press “Find a mask”.'),
        'error',
        5000,
      );
      return;
    }
    if (picked === 'spoof' && !validMaskName(sni)) {
      showToast(
        _('“%s” is not a host name, such as packagist.org.').format(sni),
        'error',
        5000,
      );
      return;
    }
    if (picked === 'detour') {
      return handleApplyCure(outbound, picked, '', verdict?.via ?? '');
    }
    return handleApplyCure(outbound, picked, picked === 'spoof' ? sni : '');
  };
  return { body, apply };
}

function handleShowVerdict(outbound: Podkop.Outbound) {
  const detect = store.get().detectWidget;
  const verdict = detect.verdicts[outbound.code];
  const known = verdictAges[outbound.code];
  const checking = isChecking(outbound.code, detect);
  const lines = [
    ...(detect.probing === outbound.code ? [_('Checking now…')] : []),
    ...(checking && detect.probing !== outbound.code
      ? [_('Waiting for its turn.')]
      : []),
    ...(verdict ? verdictLines(verdict) : []),
    ...(verdict?.source === 'active' && known
      ? [checkedAgo(known.age + (Date.now() - known.at) / 1000)]
      : []),
  ];
  const treatment = renderTreatment(outbound, verdict);
  // a title that is not in an array goes in as HTML, and the name may come from a subscription
  ui.showModal(
    [outbound.displayName],
    [
      ...lines.map((line) => E('p', {}, [line])),
      ...treatment.body,
      E('div', { class: 'right' }, [
        E(
          'button',
          {
            class: 'cbi-button pdk-detect-modal__close',
            click: () => ui.hideModal(),
          },
          [_('Close')],
        ),
        ...(treatment.apply
          ? [
              ' ',
              E(
                'button',
                {
                  class: 'cbi-button cbi-button-action pdk-cure__apply',
                  click: () => treatment.apply!(),
                },
                [_('Apply')],
              ),
            ]
          : []),
        ...(!checking && canCheck(outbound, detect.noprobe)
          ? [
              ' ',
              E(
                'button',
                {
                  class: 'cbi-button cbi-button-action pdk-detect-modal__check',
                  click: () => {
                    ui.hideModal();
                    handleCheckServer(outbound);
                  },
                },
                [_('Check server')],
              ),
            ]
          : []),
      ]),
    ],
  );
}

async function handleChooseOutbound(selector: string, tag: string) {
  await PodkopShellMethods.setClashApiGroupProxy(selector, tag);
  rulesWatch.refresh();
  await fetchDashboardSections();
}

// handleAutomatic gives a rule back to its URL test, whatever server was chosen by hand. The tag of the
// URL test is with the servers: a tag is not made of the name of the rule.
async function handleAutomatic(rule: Podkop.RuleState) {
  const reply = await PodkopShellMethods.getClashApiProxies();
  const test = reply.success
    ? reply.data.podkop_tags?.rules?.[rule.rule]?.test
    : undefined;
  if (!test || !rule.selector) {
    showToast(_('Failed to execute!'), 'error', 5000);
    return;
  }
  await handleChooseOutbound(rule.selector, test);
}

async function handleAutomaticButton(name: string, button: HTMLButtonElement) {
  const rule = store
    .get()
    .rulesWidget.answer?.report.rules?.find((item) => item.rule === name);
  if (!rule) return;
  button.disabled = true;
  try {
    await handleAutomatic(rule);
  } finally {
    button.disabled = false;
  }
}

// handleFold unfolds the servers of a rule, or folds them again
function handleFold(rule: string) {
  const open = store.get().openRules;
  const openRules = open.includes(rule)
    ? open.filter((item) => item !== rule)
    : [...open, rule];
  keepOpenRules(openRules);
  store.set({ openRules });
  if (openRules.includes(rule)) fetchDashboardSections();
}

async function handleStart() {
  startAsked = Date.now();
  await PodkopShellMethods.start();
  await rulesWatch.refresh();
}

// handleUpdate starts the downloads of these subscriptions; how they go is in the line and on the
// tab Servers
async function handleUpdate(sources: string[]) {
  const replies = await Promise.all(
    sources.map((name) => PodkopShellMethods.subscriptionUpdateStart(name)),
  );
  if (replies.some((reply) => !reply.success)) {
    showToast(_('Failed to execute!'), 'error', 5000);
  } else {
    showToast(_('The subscriptions are being updated'), 'success');
  }
  await rulesWatch.refresh();
}

// pressStatus does what a button of the line says; the button is off while it runs
async function pressStatus(
  name: StatusButton,
  button: HTMLButtonElement,
  view: StatusView,
) {
  const action = (): unknown => {
    switch (name) {
      case 'again':
        return rulesWatch.refresh();
      case 'start':
        return handleStart();
      case 'log':
        return showLog();
      case 'settings':
        return pageActions().openTab('settings');
      case 'servers':
        return pageActions().addServer();
      case 'rules':
        return pageActions().openTab('section');
      case 'diagnostics':
        return pageActions().openTab('diagnostic');
      case 'network':
        window.location.href = L.url('admin/network/network');
        return;
      case 'update':
        return handleUpdate(view.update ?? []);
      case 'automatic':
        return view.rule && handleAutomatic(view.rule);
    }
  };
  button.disabled = true;
  try {
    await action();
  } finally {
    button.disabled = false;
  }
}

// proxyLatency is the delay of one server a test of the Clash API found, 0 when it got no answer
async function proxyLatency(tag: string): Promise<number> {
  const reply = await PodkopShellMethods.getClashApiProxyLatency(tag);
  const delay = reply.success ? Number(reply.data?.delay) : 0;
  return Number.isFinite(delay) && delay > 0 ? delay : 0;
}

// how many servers are tested at a time when a group answers nothing to a test of the group: as
// many as a round of the URL test of the engine tests (urlTestConcurrency of its group)
const LATENCY_TESTS_AT_ONCE = 10;

// latencyEach tests the servers each alone, in their order, LATENCY_TESTS_AT_ONCE at a time
async function latencyEach(members: string[]): Promise<Record<string, number>> {
  const results: Record<string, number> = {};
  let next = 0;
  const worker = async () => {
    while (next < members.length) {
      const member = members[next++];
      results[member] = await proxyLatency(member);
    }
  };
  await Promise.all(
    Array.from(
      { length: Math.min(LATENCY_TESTS_AT_ONCE, members.length) },
      worker,
    ),
  );
  return results;
}

// keepLatencyNow keeps the results of a test of these servers, replacing what an older test found
function keepLatencyNow(results: Record<string, number>) {
  store.set({ latencyNow: { ...store.get().latencyNow, ...results } });
}

// handleTestGroupLatency tests the servers of a rule by its selector: the backend runs a round of
// the rule's URL test, whose answer is the median of each server's last rounds, this one among
// them; a selector without one has its server tested alone (0: no answer)
async function handleTestGroupLatency(tag: string, members: string[] = []) {
  store.set({
    sectionsWidget: {
      ...store.get().sectionsWidget,
      latencyFetching: true,
    },
  });

  const reply = await PodkopShellMethods.getClashApiGroupLatency(tag);
  const found =
    reply.success && reply.data && typeof reply.data === 'object'
      ? reply.data
      : {};
  const results: Record<string, number> = {};
  if (Object.keys(found).length) {
    for (const member of members) results[member] = Number(found[member]) || 0;
  } else {
    // a group in its own round answers nothing to a test of the group: each server alone (the
    // first check URL, then the second), as many at a time as a round of the group tests
    Object.assign(results, await latencyEach(members));
  }
  keepLatencyNow(results);
  rulesWatch.refresh();
  await fetchDashboardSections();

  store.set({
    sectionsWidget: {
      ...store.get().sectionsWidget,
      latencyFetching: false,
    },
  });
}

async function handleTestProxyLatency(tag: string) {
  store.set({
    sectionsWidget: {
      ...store.get().sectionsWidget,
      latencyFetching: true,
    },
  });

  keepLatencyNow({ [tag]: await proxyLatency(tag) });
  rulesWatch.refresh();
  await fetchDashboardSections();

  store.set({
    sectionsWidget: {
      ...store.get().sectionsWidget,
      latencyFetching: false,
    },
  });
}

// Renderer

// drawServers draws the servers of an unfolded rule: the tiles, the test of their latency and the check
// of those with a problem
function drawServers(rule: string): Node {
  const { sectionsWidget, detectWidget, latencyNow } = store.get();
  const section = sectionsWidget.data.find((item) => item.rule === rule);
  const { latencyFetching } = sectionsWidget;
  if (!section) {
    return renderSections({
      loading: sectionsWidget.loading,
      failed: !sectionsWidget.loading,
      section: {
        withTagSelect: false,
        code: '',
        displayName: '',
        outbounds: [],
      },
      onTestLatency: () => {},
      onChooseOutbound: () => {},
      latencyFetching,
    });
  }
  // the cures (and the via/hash) come from the detect report; merge them onto each tile so the
  // badge renders and the click-captured outbound carries its identity. A shallow spread keeps the
  // tile's own identity for keepFocus.
  const servers = detectWidget.servers ?? {};
  return renderSections({
    loading: false,
    failed: false,
    section: {
      ...section,
      outbounds: section.outbounds.map((o) => ({ ...o, ...servers[o.code] })),
    },
    latencyFetching,
    checks: {
      detect: detectWidget,
      onShowVerdict: handleShowVerdict,
      onCheckServer: handleCheckServer,
      onCheckProblems: handleCheckProblems,
      onCancelChecks: handleCancelChecks,
    },
    latencyNow,
    onTestLatency: (tag) => {
      if (section.withTagSelect) {
        return handleTestGroupLatency(tag, latencyMembers(section.outbounds));
      }

      return handleTestProxyLatency(tag);
    },
    onChooseOutbound: (selector, tag) => {
      handleChooseOutbound(selector, tag);
    },
  });
}

// The blocks of the rules, each drawn again only when what it shows changed; what the servers of an
// unfolded one are drawn from is in its key. The answer of a router that is silent now stays.
let drawRules = createKeyedDrawing();

function renderRulesWidget() {
  const container = document.getElementById('dashboard-rules');
  const { rulesWidget, openRules, sectionsWidget, detectWidget, latencyNow } =
    store.get();
  if (!container || (!rulesWidget.answer && !rulesWidget.failed)) return;
  const blocks = rulesWidget.answer
    ? ruleBlocks({
        report: rulesWidget.answer.report,
        at: rulesWidget.at,
        now: Date.now(),
        model: pageModel,
      })
    : [];
  const parts = blocks.map((block) => {
    const open = block.servers && openRules.includes(block.rule);
    const shown = open
      ? [
          sectionsWidget.data.find((item) => item.rule === block.rule),
          sectionsWidget.loading,
          sectionsWidget.latencyFetching,
          detectWidget,
          latencyNow,
        ]
      : [];
    return {
      id: block.rule,
      key: JSON.stringify([block, open, ...shown]),
      draw: () =>
        renderRule({
          block,
          open,
          servers: open ? drawServers(block.rule) : undefined,
          onFold: handleFold,
          onAutomatic: handleAutomaticButton,
        }),
    };
  });
  preserveScrollForPage(() =>
    keepFocus(container, () => drawRules(container, parts)),
  );
}

function renderStaleCuresWidget() {
  const count = store.get().detectWidget.staleCures;
  document
    .getElementById('dashboard-stale-cures')
    ?.replaceChildren(...(count > 0 ? [renderStaleCures(count)] : []));
}

// The line of the state. It is drawn again only when it says something else: the ages of the
// answer change every time, and a rebuild takes the focus and the pointer from its buttons.
let drawnStatus = '';

function readStatusView(): StatusView | undefined {
  const { rulesWidget } = store.get();
  if (!rulesWidget.answer && !rulesWidget.failed) return undefined;
  return statusLine({
    ...rulesWidget,
    now: Date.now(),
    model: pageModel,
    settings: (uci.get('podkop', 'settings') ?? {}) as Podkop.ConfigSettings,
    downloadFailure: pageActions().downloadFailure,
  });
}

function renderStatusWidget() {
  const container = document.getElementById('dashboard-status-line');
  if (!container) return;
  const view = readStatusView();
  const drawn = JSON.stringify(view) ?? '';
  if (drawn === drawnStatus && container.firstChild) return;
  drawnStatus = drawn;
  keepFocus(container, () =>
    container.replaceChildren(
      renderStatus(
        view,
        (name, button) => pressStatus(name, button, view!),
        store.get().ratesWidget.rates,
      ),
    ),
  );
  // the last known blocks stay when the router does not answer: greyed, with the time of the answer
  document
    .getElementById('dashboard-status')
    ?.classList.toggle(
      'pdk_dashboard-page--stale',
      view?.kind === 'silent-router',
    );
}

function renderRatesWidget() {
  document
    .getElementById('podkop-status-rates')
    ?.replaceChildren(...renderRates(store.get().ratesWidget.rates));
}

// the rules, the sources and the rows of the settings as the page has them
let pageModel: Podkop.ConfigModel = { rules: [], sources: [], members: [] };

async function onStoreUpdate(
  next: StoreType,
  prev: StoreType,
  diff: Partial<StoreType>,
) {
  if (
    diff.rulesWidget ||
    diff.openRules ||
    diff.sectionsWidget ||
    diff.latencyNow ||
    diff.detectWidget
  ) {
    renderRulesWidget();
  }

  if (diff.detectWidget) {
    renderStaleCuresWidget();
  }

  if (diff.rulesWidget) {
    renderStatusWidget();
    // the servers of the unfolded rules are read again when the numbers of one of them changed
    const numbers = (state: StoreType) =>
      shownNumbers(state.rulesWidget.answer?.report, next.openRules);
    if (
      prev.rulesWidget.answer &&
      next.rulesWidget.answer &&
      !next.rulesWidget.failed &&
      (sectionsFailed || numbers(next) !== numbers(prev))
    )
      fetchDashboardSections();
  }

  if (diff.ratesWidget) {
    renderRatesWidget();
  }

  if (diff.bitTorrentWidget) {
    renderBitTorrentWidget();
  }
}

// The controller starts once a page: LuCI asks the value of the dummy field that starts it
// at every render and after every save, and each start used to add a listener of the tabs that
// was never taken away (each opening of the tab did its work as many times). It mounts at
// every opening of the tab and unmounts when another tab opens; a render of LuCI while the tab
// is open (after a save) mounts it again once, on the new elements.
let started = false;
let mounted = false;
let remounting = false;

async function onPageMount() {
  // Cleanup before mount
  onPageUnmount();
  mounted = true;

  // Add new listener
  store.subscribe(onStoreUpdate);

  // The chips may come before the grid, the grid then draws them
  fetchDetect();

  pageModel = await getConfigModel();
  // the tab may have been left while the answers came
  if (!mounted) return;
  drawnStatus = '';
  drawRules = createKeyedDrawing();
  sectionsFailed = false;
  store.set({ openRules: readOpenRules() });
  rulesWatch.start();
  startStats();
  await fetchDashboardSections();
}

function onPageUnmount() {
  mounted = false;
  // Remove old listener
  store.unsubscribe(onStoreUpdate);
  // Clear store
  store.reset([
    'rulesWidget',
    'openRules',
    'ratesWidget',
    'sectionsWidget',
    'latencyNow',
    'detectWidget',
    'bitTorrentWidget',
  ]);
  rulesWatch.stop();
  startAsked = 0;
  stopStats();
  stopDetect();
}

function isCurrent() {
  return store.get().tabService.current === 'dashboard';
}

export async function initController(): Promise<void> {
  if (started) {
    if (mounted && !remounting) {
      remounting = true;
      onMount(
        'dashboard-status',
        document.getElementById('dashboard-status'),
      ).then(() => {
        remounting = false;
        if (mounted) onPageMount();
      });
    }
    return;
  }
  started = true;

  store.subscribe((next, prev, diff) => {
    if (
      !diff.tabService ||
      next.tabService.current === prev.tabService.current
    ) {
      return;
    }
    logger.debug('[DASHBOARD]', 'active tab:', next.tabService.current);
    if (isCurrent()) {
      onMount('dashboard-status').then(() => {
        if (isCurrent() && !mounted) onPageMount();
      });
    } else if (mounted) {
      onPageUnmount();
    }
  });

  onMount('dashboard-status').then(() => {
    if (isCurrent() && !mounted) onPageMount();
  });
}
