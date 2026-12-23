import type { Podkop } from '../../../types';
import { backendReason } from '../../../backendReason';
import {
  ruleExit,
  serverDisplayName,
  sourceFilled,
  sourceLabel,
} from '../../../sources';
import type { RulesAnswer } from './rulesWatch';
import { clockAt } from './clock';

// The line on top of the dashboard: whether podkop does its work, in a sentence, and the buttons that
// help when it does not. It speaks of failures. It never says that all the rules work: a rule nobody
// uses is not checked.

export type StatusKind =
  | 'silent-router'
  | 'stopped'
  | 'refused'
  | 'retrying'
  | 'starting'
  | 'empty'
  | 'no-internet'
  | 'no-lan'
  | 'all-silent'
  | 'pinned-silent'
  | 'some-silent'
  | 'no-servers'
  | 'fallback'
  | 'untested'
  | 'fine';

export type StatusTone = 'success' | 'notice' | 'warning' | 'error';

export type StatusButton =
  | 'again'
  | 'start'
  | 'log'
  | 'settings'
  | 'servers'
  | 'rules'
  | 'network'
  | 'update'
  | 'automatic'
  | 'bittorrent'
  | 'diagnostics';

export interface StatusNote {
  text: string;
  // something is wrong: "podkop works" beside it is not green
  warning?: boolean;
  // what the pointer resting on it tells besides
  title?: string;
}

export interface StatusView {
  kind: StatusKind;
  tone: StatusTone;
  title: string;
  // the sentence under it: the reason, or what may be the cause
  text?: string;
  buttons: StatusButton[];
  // the option of the settings the button Open the settings leads to
  setting?: string;
  // what is true besides, each a line of its own
  notes: StatusNote[];
  // the rule of the button Back to automatic choice
  rule?: Podkop.RuleState;
  // the subscriptions of the button Update
  update?: string[];
}

export interface StatusInput {
  // the last answer; none before the first
  answer?: RulesAnswer;
  // the last read got no answer
  failed: boolean;
  // the page is about to test a rule that has old results only
  checking?: boolean;
  // when the answer came, and the time now, by the clock of the browser
  at: number;
  now: number;
  // the settings as the page has them
  model: Podkop.ConfigModel;
  settings: { dont_touch_dhcp?: string };
  // why the download of a subscription failed, in the words of the tab Servers
  downloadFailure?: (state: Podkop.SubscriptionState) => string;
}

type State = Omit<StatusView, 'notes'>;

const names = (rules: Podkop.RuleState[]) =>
  rules.map((rule) => rule.name).join(', ');

// the sources of subscriptions of a rule, by their sections
function subscriptionsOf(rule: string, model: Podkop.ConfigModel): string[] {
  const rows = model.members.filter((row) => row.section === rule);
  return model.sources
    .filter(
      (source) =>
        source.type === 'subscription' &&
        sourceFilled(source) &&
        rows.some((row) => row.source === source['.name']),
    )
    .map((source) => source['.name']);
}

// downloading tells whether the list of a rule without servers is on its way: a download runs, or the
// first one has not begun (it comes some seconds after the start)
export function downloading(answer: RulesAnswer): boolean {
  if (!(answer.report.rules ?? []).some((rule) => rule.state === 'no_servers'))
    return false;
  return (answer.subscriptions ?? []).some(
    (state) => state.busy || (!state.attempted && !state.changed),
  );
}

function notRunning(input: StatusInput, report: Podkop.RulesReport): State {
  const last = report.status.last;
  switch (last?.code) {
    case 'refused':
      return {
        kind: 'refused',
        tone: 'error',
        title: _('podkop does not route anything: the settings cannot be used'),
        text: backendReason(last.message),
        buttons: ['settings', 'log'],
      };
    case 'retrying':
      return {
        kind: 'retrying',
        tone: 'error',
        title: _('podkop could not start, the next try is at %s').format(
          clockAt(input.at + (report.retry_in_s ?? 0) * 1000, input.now),
        ),
        text: last.message,
        buttons: ['log'],
      };
    case 'stuck':
      return {
        kind: 'retrying',
        tone: 'error',
        title: _('podkop could not start'),
        text: last.message,
        buttons: ['log'],
      };
    case 'empty':
      return empty(input.model);
  }
  return {
    kind: 'starting',
    tone: 'notice',
    title: _('podkop is starting'),
    buttons: [],
  };
}

// empty: no rule that is on names a source with servers, so nothing runs. What is missing is told by
// the settings the page has.
function empty({ rules, sources, members }: Podkop.ConfigModel): State {
  const state = (title: string, button: StatusButton): State => ({
    kind: 'empty',
    tone: 'notice',
    title,
    buttons: [button],
  });
  if (!sources.some(sourceFilled)) {
    return state(
      _('No server yet. Paste a subscription address or a server link'),
      'servers',
    );
  }
  if (!rules.some((rule) => rule.enabled !== '0'))
    return state(_('No rule is on'), 'rules');
  // (the settings of the page have one: it is saved and not applied, which the bar above tells)
  return state(
    rules.some(
      (rule) => rule.enabled !== '0' && ruleExit(rule, sources, members),
    )
      ? _('The rules that run have no server yet')
      : _('The rules that are on name no server yet'),
    'rules',
  );
}

function stopped(input: StatusInput): State {
  return {
    kind: 'stopped',
    tone: 'error',
    title:
      input.settings.dont_touch_dhcp === '1'
        ? _(
            'podkop is stopped: a network whose DNS is sent to 127.0.0.42 resolves no names',
          )
        : _('podkop is stopped: the sites of the lists open directly'),
    buttons: ['start', 'log'],
  };
}

// othersAnswer tells that the rule has something to go through besides the server chosen by hand
function othersAnswer({ servers, fallbacks }: Podkop.RuleState): boolean {
  return (
    !!servers?.answer ||
    !!fallbacks?.some(
      (item) => item.result === 'answer' || !!item.servers?.answer,
    )
  );
}

function pinnedSilent(
  input: StatusInput,
  report: Podkop.RulesReport,
  rules: Podkop.RuleState[],
): State {
  if (rules.length > 1) {
    return {
      kind: 'pinned-silent',
      tone: 'error',
      title: _(
        '%d rules go only through a server chosen by hand that does not answer: %s',
      ).format(rules.length, names(rules)),
      buttons: ['diagnostics'],
    };
  }
  const [rule] = rules;
  const others = rule.servers?.answer ?? 0;
  return {
    kind: 'pinned-silent',
    tone: 'error',
    title: _(
      '%s goes only through %s, chosen by hand, and it does not answer',
    ).format(rule.name, serverName(rule.now?.tag ?? '', input.model, report)),
    // (of the answers of now only: old ones say nothing)
    text: others
      ? _('Other servers of the rule that answer: %d').format(others)
      : undefined,
    buttons: ['automatic', 'diagnostics'],
    rule,
  };
}

// noServers: the list of a rule was not downloaded yet, or could not be
function noServers(input: StatusInput, rules: Podkop.RuleState[]): State {
  const states = input.answer?.subscriptions ?? [];
  const wanted = rules.flatMap((rule) =>
    subscriptionsOf(rule.rule, input.model),
  );
  const own = states.filter((state) => wanted.includes(state.name));
  const failed = own.filter((state) => state.error && !state.busy);
  if (failed.length) {
    const [state] = failed;
    const source = input.model.sources.find(
      (item) => item['.name'] === state.name,
    );
    return {
      kind: 'no-servers',
      tone: 'error',
      title: _('The subscription %s was not downloaded').format(
        source ? sourceLabel(source) : state.name,
      ),
      text: input.downloadFailure?.(state) || state.error,
      buttons: ['update', 'diagnostics'],
      update: failed.map((item) => item.name),
    };
  }
  if (own.some((state) => state.busy || (!state.attempted && !state.changed)))
    return {
      kind: 'no-servers',
      tone: 'notice',
      title: _('The list of servers is being downloaded'),
      buttons: [],
    };
  return {
    kind: 'no-servers',
    tone: 'error',
    title: _('No servers now: %s').format(names(rules)),
    text: _('The connections of such a rule are refused'),
    buttons: wanted.length ? ['update', 'diagnostics'] : ['diagnostics'],
    update: wanted,
  };
}

// serverName is the name of an outbound told in the answer
export function serverName(
  tag: string,
  model: Podkop.ConfigModel,
  report: Podkop.RulesReport,
): string {
  if (tag === 'direct-out') return _('Directly');
  if (tag === 'block') return _('Block');
  return serverDisplayName(tag, model.sources, {
    outbounds: report.tags ?? {},
  });
}

function throughFallback(
  input: StatusInput,
  report: Podkop.RulesReport,
  rules: Podkop.RuleState[],
): State {
  const state = (title: string): State => ({
    kind: 'fallback',
    tone: 'warning',
    title,
    buttons: ['diagnostics'],
  });
  if (rules.length > 1)
    return state(
      _('%d rules go through a fallback: %s').format(
        rules.length,
        names(rules),
      ),
    );
  const [rule] = rules;
  const now = rule.now;
  const none = !rule.servers?.all;
  if (now?.kind === 'direct') {
    return state(
      (none
        ? _('%s goes directly, as its fallback says: it has no servers now')
        : _(
            '%s goes directly, as its fallback says: its own servers do not answer',
          )
      ).format(rule.name),
    );
  }
  return state(
    (none
      ? _('%s goes through its fallback (%s): it has no servers now')
      : _('%s goes through its fallback (%s): its own servers do not answer')
    ).format(rule.name, serverName(now?.tag ?? '', input.model, report)),
  );
}

function running(input: StatusInput, report: Podkop.RulesReport): State {
  // a rule nothing goes through tells nothing of the way out
  const rules = (report.rules ?? []).filter(
    (rule) => rule.exit === 'servers' && !rule.takes_nothing,
  );
  const of = (state: Podkop.RuleState['state']) =>
    rules.filter((rule) => rule.state === state);
  const silent = of('silent');
  const pinned = of('pinned_silent');
  const none = of('no_servers');
  const fallback = of('fallback');

  // the backend looked: the default route may be there and nothing gets out. The rules nobody uses keep
  // their old results then, which are no news, and the line would say "podkop works"
  if (report.line_out && report.uplink !== false) {
    return {
      kind: 'no-internet',
      tone: 'error',
      title: _(
        "The provider's line is out: the router has no internet connection",
      ),
      text: _(
        '1.1.1.1, 8.8.8.8 and the servers podkop asked take no connection',
      ),
      buttons: ['network'],
    };
  }
  // both halves are needed: where the routes live in another table there is no default route
  // although everything works, and without a route old good results stay
  if (
    report.uplink === false &&
    !rules.some((rule) => rule.now?.result === 'answer')
  ) {
    return {
      kind: 'no-internet',
      tone: 'error',
      title: _('The router has no internet connection (no default route)'),
      buttons: ['network'],
    };
  }
  // the servers answer, and nothing of the LAN goes through them
  const sources = report.sources_without_address ?? [];
  if (sources.length) {
    return {
      kind: 'no-lan',
      tone: 'error',
      title: (sources.length > 1
        ? _(
            'podkop gets no traffic of the LAN: the interfaces %s have no address',
          )
        : _(
            'podkop gets no traffic of the LAN: the interface %s has no address',
          )
      ).format(sources.join(', ')),
      text: _(
        'The sites of the rules open directly. Choose the interface the LAN is on now: Settings → Network → Source Network Interface',
      ),
      buttons: ['settings'],
      setting: 'source_network_interfaces',
    };
  }
  if (rules.length && silent.length === rules.length) {
    const subscriptions = input.model.sources.filter(
      (source) => source.type === 'subscription' && sourceFilled(source),
    );
    return {
      kind: 'all-silent',
      tone: 'error',
      title:
        rules.length > 1
          ? _('No server answers in any of the %d rules').format(rules.length)
          : _('No server of the rule %s answers').format(rules[0].name),
      text: _(
        'podkop itself runs. Either the internet connection is down, or the servers are blocked or out of date',
      ),
      buttons: subscriptions.length
        ? ['update', 'diagnostics']
        : ['diagnostics'],
      update: subscriptions.map((source) => source['.name']),
    };
  }
  // the choice by hand is the trouble where something else of the rule answers. With other rules silent
  // and nothing known to answer in this one, the way back would lead to the next dead server
  if (pinned.length && (!silent.length || pinned.some(othersAnswer)))
    return pinnedSilent(input, report, pinned);
  if (silent.length) {
    return {
      kind: 'some-silent',
      tone: 'error',
      title:
        silent.length > 1
          ? _('No server answers in %d of %d rules: %s').format(
              silent.length,
              rules.length,
              names(silent),
            )
          : _('No server of the rule %s answers').format(silent[0].name),
      buttons: ['diagnostics'],
    };
  }
  if (none.length) return noServers(input, none);
  if (fallback.length) return throughFallback(input, report, fallback);
  // (old results are no news: without this the line said "podkop works" over dead servers from the
  // moment the page was opened until its own first test was back)
  // (a rule on a dead server while others of its own answer: a round is about to move it)
  const moves = of('answers').some((rule) => rule.now?.result === 'silent');
  if (input.checking || moves || of('untested').length) {
    return {
      kind: 'untested',
      tone: 'notice',
      title: _('Checking the servers'),
      buttons: [],
    };
  }
  return {
    kind: 'fine',
    tone: 'success',
    title: _('podkop works, no rule reports a failure'),
    buttons: [],
  };
}

// what is true besides the state, each a line of its own
function notesOf(input: StatusInput, report: Podkop.RulesReport): StatusNote[] {
  const notes: StatusNote[] = [];
  const { status } = report;
  if (status.running && status.last && !status.last.ok) {
    const text =
      status.last.code === 'incomplete'
        ? _(
            'The settings run in part: some traffic may go as before the change. podkop tries again by itself. %s',
          )
        : _(
            'podkop runs with the previous settings: the last changes were refused. %s',
          );
    notes.push({
      text: text.format(backendReason(status.last.message)),
      warning: true,
    });
  }
  // the fallback Directly stays in use when its own check fails too, and nobody would know: the line
  // and the block of the rule tell of its servers
  const direct = (report.rules ?? []).filter(
    (rule) =>
      rule.state === 'silent' &&
      rule.now?.kind === 'direct' &&
      !rule.takes_nothing,
  );
  if (direct.length && report.uplink !== false && !report.line_out) {
    notes.push({
      text: _(
        'Connections go directly, as the fallback says, though the check without a proxy fails too: %s',
      ).format(names(direct)),
      warning: true,
    });
  }
  if (status.running && input.answer?.bitTorrentRuleOff) {
    notes.push({
      text: _(
        'The rule chosen for BitTorrent is off, deleted or has no servers: BitTorrent goes as the other traffic',
      ),
      warning: true,
    });
  }
  const old = (report.rules ?? []).filter(
    (rule) => rule.state === 'old' && !rule.takes_nothing,
  );
  if (old.length) {
    notes.push({
      text: _('Not checked lately: %s').format(
        old
          .map((rule) =>
            rule.now?.age_s === undefined
              ? rule.name
              : _('%s (since %s)').format(
                  rule.name,
                  clockAt(input.at - rule.now.age_s * 1000, input.now),
                ),
          )
          .join(', '),
      ),
    });
  }
  notes.push(...autostartNote(status));
  const cache = cacheNote(status.cache);
  if (cache) notes.push(cache);
  return notes;
}

function autostartNote(status: Podkop.GetStatus): StatusNote[] {
  if (status.enabled !== 0) return [];
  return [
    {
      text: _('podkop will not start after a reboot (autostart is off)'),
      warning: true,
    },
  ];
}

// cacheNote is the line for a cache file that is not where the settings put it (engine r31 moves
// it to RAM when the file cannot be opened or refuses a write, and runs without one when that fails
// too), or that the settings put in RAM (podkop 0.8.8–0.8.24 wrote such a path when they converted
// podkop 0.7's settings): what it costs, the path and the cause when the pointer rests on it. None
// while the cache is on flash where it should be.
export function cacheNote(
  cache: Podkop.GetStatusCache | undefined,
): StatusNote | undefined {
  if (cache?.unopened) {
    return {
      text: _(
        'There is no cache file: the lists, FakeIP addresses and choices are lost at every start',
      ),
      title: cache.unopened,
      warning: true,
    };
  }
  if (cache?.moved) {
    return {
      text: _(
        'The cache file is in RAM: FakeIP addresses and choices are kept until a reboot',
      ),
      title: cache.reason ? `${cache.moved}: ${cache.reason}` : cache.moved,
      warning: true,
    };
  }
  if (cache?.ram) {
    return {
      text: _(
        'The settings put the cache file in RAM: it is lost at every reboot',
      ),
      title: `${cache.ram}: ${_(
        'after a reboot the names of the lists get their real addresses until the lists are downloaded again, and FakeIP addresses and choices are lost. A path on flash keeps them (Settings → Advanced → Cache File Path)',
      )}`,
      warning: true,
    };
  }
  return undefined;
}

// statusLine is the line of the state; undefined before the first answer
export function statusLine(input: StatusInput): StatusView | undefined {
  if (input.failed) {
    return {
      kind: 'silent-router',
      tone: 'error',
      title: _('The router did not answer: this page shows nothing current'),
      text: input.answer
        ? _('What is below is of %s').format(clockAt(input.at, input.now))
        : undefined,
      buttons: ['again'],
      notes: [],
    };
  }
  const report = input.answer?.report;
  if (!report) return undefined;
  if (report.status.backend === false)
    return { ...stopped(input), notes: autostartNote(report.status) };
  const state = report.status.running
    ? running(input, report)
    : notRunning(input, report);
  const notes = notesOf(input, report);
  const warned = notes.some((note) => note.warning);
  const tone = warned && state.tone === 'success' ? 'warning' : state.tone;
  const buttons = [...state.buttons];
  if (report.status.running && input.answer?.bitTorrentRuleOff)
    buttons.push('bittorrent');
  return { ...state, buttons, tone, notes };
}
