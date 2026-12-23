import type { Podkop } from '../../../types';
import { deviceItems } from '../../../devices';
import { ruleExit } from '../../../sources';
import { clockAt } from './clock';
import { serverName } from './statusLine';

// The closed block of a rule: its name, how many of its servers answer, where its connections go
// now and how that was chosen when it is not the ordinary case, and what else has to be said of it.
// Nothing here chooses a server.

export interface RuleNote {
  title?: string;
  text: string;
  tone: 'note' | 'warning';
}

export interface RuleBlock {
  // the section of the rule
  rule: string;
  name: string;
  // the devices it is only for, as the settings name them
  devices: string[];
  // how many of its servers answer; '' for a rule without servers
  count: string;
  // where its connections go, and how that was chosen
  way: string[];
  // error: they go nowhere; warning: elsewhere than the user would have them
  tone: '' | 'warning' | 'error';
  notes: RuleNote[];
  // it has servers to unfold
  servers: boolean;
  // a server is chosen by hand: the way back to the URL test is offered
  pinned: boolean;
}

export interface RuleBlocksInput {
  report: Podkop.RulesReport;
  // when the report came, and the time now, by the clock of the browser
  at: number;
  now: number;
  model: Podkop.ConfigModel;
}

function countText(servers?: Podkop.RuleServers): string {
  if (!servers?.all) return '';
  const { all, answer, silent, old, untested } = servers;
  if (!answer && !silent) {
    return (
      old
        ? _('servers: %d, not checked lately')
        : _('servers: %d, not checked yet')
    ).format(all);
  }
  const known = _('%d of %d answer').format(answer, all);
  // the engine passes over servers in the rounds of a long list: they are not down for that
  return old + untested
    ? `${known}, ${_('not checked lately: %d').format(old + untested)}`
    : known;
}

// pinnedWay is the way of a rule whose server was chosen by hand: the choice is part of the sentence, as
// the rule stays on the server whatever becomes of it
function pinnedWay(
  rule: Podkop.RuleState,
  name: string,
  checked: string,
): Pick<RuleBlock, 'way' | 'tone'> {
  const { now, state } = rule;
  if (now?.kind === 'direct')
    return { way: [_('Only directly, chosen by hand')], tone: '' };
  if (
    state === 'pinned_silent' ||
    state === 'silent' ||
    now?.result === 'silent'
  ) {
    return {
      way: [
        _(
          '%s does not answer. The rule stays on it because it was chosen by hand.',
        ).format(name),
      ],
      tone: 'error',
    };
  }
  if (now?.result === 'answer' && now.delay)
    return {
      way: [_('Only %s, %d ms, chosen by hand').format(name, now.delay)],
      tone: '',
    };
  return {
    way: [_('Only %s, chosen by hand').format(name), checked],
    tone: '',
  };
}

function wayOf(
  rule: Podkop.RuleState,
  input: RuleBlocksInput,
): Pick<RuleBlock, 'way' | 'tone'> {
  switch (rule.exit) {
    case 'direct':
      return { way: [_('directly')], tone: '' };
    case 'block':
      return { way: [_('blocked')], tone: '' };
    case 'none':
      return {
        way: [_('does nothing yet: no row of it names a source with servers')],
        tone: '',
      };
  }
  const now = rule.now;
  const name = serverName(now?.tag ?? '', input.model, input.report);
  const how: string[] = [];
  if (now?.tier) how.push(_('fallback %d').format(now.tier));
  if (rule.balance && rule.balance.length > 1)
    how.push(_('balance, servers: %d').format(rule.balance.length));
  const checked = (when?: number) =>
    when === undefined
      ? _('not checked yet')
      : _('not checked since %s').format(
          clockAt(input.at - when * 1000, input.now),
        );

  if (rule.state === 'no_servers')
    return {
      way: [_('no servers now: its connections are refused')],
      tone: 'error',
    };
  if (rule.pinned)
    return pinnedWay(
      rule,
      name,
      checked(now?.result === 'untested' ? undefined : now?.age_s),
    );
  // (the server named is only where the failures ended; but directly is where the connections do go)
  if (rule.state === 'silent')
    return {
      way: [
        _('no server answers'),
        ...(now?.kind === 'direct' ? [_('its connections go directly')] : []),
      ],
      tone: 'error',
    };
  const goes =
    now?.kind === 'direct'
      ? _('directly')
      : now?.kind === 'block'
        ? _('blocked')
        : name;
  if (rule.state === 'answers' || rule.state === 'fallback') {
    // (others answer, and the next round of the rule takes one of them)
    if (now?.kind === 'server' && now.result === 'silent') {
      return {
        way: [_('%s does not answer').format(name), ...how],
        tone: 'warning',
      };
    }
    const tone = rule.state === 'fallback' ? 'warning' : '';
    // others answer; what this one had says nothing of now
    if (now?.result === 'old')
      return { way: [goes, ...how, checked(now.age_s)], tone };
    return {
      way: [now?.delay ? _('%s, %d ms').format(goes, now.delay) : goes, ...how],
      tone,
    };
  }
  // old or untested: the delay it had says nothing of now
  return {
    way: [
      ...(now ? [goes] : []),
      ...how,
      checked(rule.state === 'old' ? now?.age_s : undefined),
    ],
    tone: '',
  };
}

// causeText is why the servers of a rule do not carry its UDP
function causeText(cause: Podkop.RuleUDP['cause']): string {
  switch (cause) {
    case 'answering_tcp_only':
      return _('The servers of this rule that answer now carry only TCP.');
    case 'failed':
      return _('UDP does not get through the servers of this rule.');
  }
  return _('The servers of this rule carry only TCP.');
}

// overTCP is how the UDP of a server is put into its TCP connection: a switch of a source of links, an
// option of an outbound JSON. A subscription has neither.
function overTCP(tag: string, { report, model }: RuleBlocksInput): string[] {
  const of = report.tags?.[tag]?.source;
  switch (model.sources.find((source) => source['.name'] === of)?.type) {
    case 'links':
      return [
        _('Turn on UDP over TCP in the source, if the server supports it.'),
      ];
    case 'json':
      return [
        _(
          'Add "udp_over_tcp": true to its outbound JSON, if the server supports it.',
        ),
      ];
  }
  return [];
}

function udpNote(
  rule: Podkop.RuleState,
  input: RuleBlocksInput,
): RuleNote | undefined {
  const { udp } = rule;
  if (!udp) return undefined;
  const tone = udp.warning ? 'warning' : 'note';
  const name = (tag?: string) =>
    serverName(tag ?? '', input.model, input.report);
  switch (udp.code) {
    case 'direct':
      return {
        title: _('UDP goes directly, past the proxy'),
        text: [
          causeText(udp.cause),
          ...(udp.quic_refused
            ? [
                _(
                  'Calls and games leave from your own address. HTTP/3 is refused already (Disable QUIC).',
                ),
              ]
            : [
                _(
                  'Calls, games and HTTP/3 leave from your own address. Remove the fallback Directly or add a server that carries UDP.',
                ),
                _(
                  'For HTTP/3 alone: Disable QUIC in the settings (for all rules).',
                ),
              ]),
        ].join(' '),
        tone,
      };
    case 'fallback':
      return {
        text: `${_('UDP goes through the fallback %s.').format(name(udp.server))} ${causeText(udp.cause)}`,
        tone,
      };
    case 'refused':
      return {
        text: udp.server
          ? _('UDP is refused: the chosen server %s carries only TCP').format(
              name(udp.server),
            )
          : `${_('UDP is refused.')} ${causeText(udp.cause)}`,
        tone,
      };
    case 'lost':
      return {
        text: [
          _(
            'The UDP of %s is lost: it goes through %s, which carries only TCP.',
          ).format(name(udp.lost?.server), name(udp.lost?.through)),
          ...overTCP(udp.lost?.server ?? '', input),
        ].join(' '),
        tone,
      };
    case 'failed':
      return {
        text: _('UDP does not get through %s').format(name(udp.server)),
        tone,
      };
  }
}

function notesOf(rule: Podkop.RuleState, input: RuleBlocksInput): RuleNote[] {
  const notes: RuleNote[] = [];
  if (rule.takes_nothing) {
    notes.push({
      text:
        rule.takes_nothing === 'no_device'
          ? _(
              'takes nothing: “Only for devices” has no address or subnet podkop can read',
            )
          : _('takes nothing: it has no list'),
      tone: 'note',
    });
  }
  const config = input.model.rules.find((item) => item['.name'] === rule.rule);
  if (!config || config.enabled === '0') {
    notes.push({
      text: _(
        'not applied yet: the settings switch this rule off or delete it',
      ),
      tone: 'note',
    });
  }
  const udp = rule.takes_nothing ? undefined : udpNote(rule, input);
  if (udp) notes.push(udp);
  // the notices are of sources: a rule tells those of its rows
  const sources = new Set(
    input.model.members
      .filter((row) => row.section === rule.rule)
      .flatMap((row) => [row.source, row.via]),
  );
  for (const notice of input.report.notices ?? []) {
    if (notice.code !== 'ssh_no_host_key' || !sources.has(notice.source))
      continue;
    const name = serverName(notice.source, input.model, {
      ...input.report,
      tags: { [notice.source]: { source: notice.source } },
    });
    notes.push({
      title: name,
      text: _(
        "The server's key is not checked: anyone on the path can pose as this server. Add host_key to the JSON.",
      ),
      tone: 'warning',
    });
  }
  return notes;
}

// shownNumbers is what the answer says of these rules, without the ages, which change every time: the
// servers of an unfolded rule are read again when it changes.
export function shownNumbers(
  report: Podkop.RulesReport | undefined,
  rules: string[],
): string {
  return JSON.stringify(
    [
      report?.status.running,
      (report?.rules ?? []).filter((rule) => rules.includes(rule.rule)),
    ],
    (name, value) => (name === 'age_s' ? undefined : value),
  );
}

// ruleBlocks are the blocks of the dashboard: every rule that runs, in the order of the settings, then
// those the settings have and the running configuration does not yet.
export function ruleBlocks(input: RuleBlocksInput): RuleBlock[] {
  const { report, model } = input;
  if (!report.status.running) return [];
  const running = report.rules ?? [];
  const ruleOf = (name: string) =>
    model.rules.find((rule) => rule['.name'] === name);
  const devicesOf = (name: string) => deviceItems(ruleOf(name)?.only_devices);
  // the list of the servers is laid out by the rows of the settings: a rule they do not have so any
  // more has none to unfold
  const unfolds = (name: string) => {
    const rule = ruleOf(name);
    return (
      !!rule &&
      rule.enabled !== '0' &&
      ruleExit(rule, model.sources, model.members) === 'servers'
    );
  };
  const blocks = running.map((rule) => ({
    rule: rule.rule,
    name: rule.name,
    devices: devicesOf(rule.rule),
    count: countText(rule.servers),
    ...wayOf(rule, input),
    notes: notesOf(rule, input),
    servers: rule.exit === 'servers' && unfolds(rule.rule),
    pinned: rule.exit === 'servers' && !!rule.pinned,
  }));
  const waiting = model.rules
    .filter(
      (rule) =>
        rule.enabled !== '0' &&
        !running.some((item) => item.rule === rule['.name']),
    )
    .map(
      (rule): RuleBlock => ({
        rule: rule['.name'],
        name: String(rule.label ?? '').trim() || rule['.name'],
        devices: devicesOf(rule['.name']),
        count: '',
        way: [_('not applied yet')],
        tone: '',
        notes: [],
        servers: false,
        pinned: false,
      }),
    );
  return [...blocks, ...waiting];
}
