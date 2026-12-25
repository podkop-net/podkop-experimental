import type { Podkop } from '../../../types';
import type { StoreType } from '../../../services';
import { ruleNotRunning, serverGone } from './choice';
import { canCheck, isChecking } from './detectWidget';
import { oldTest, testAfterCheck } from './testAge';
import {
  checkedAgo,
  otherWay,
  takesWholeHello,
  verdictLines,
  type OtherServers,
} from './verdictText';

// What the window of a server shows, of what the page knows now. A server can stand in several rules,
// and a choice by hand is of one: the window is of a server of a rule.

export interface ServerView {
  // the rule: its section, its name, and the selector a choice is made on
  rule: string;
  ruleName: string;
  selector: string;
  // the server, with what the report of the detector tells of it (its identity, its way, its treatment)
  server: Podkop.Outbound;
  // what is known of it, a line each
  lines: string[];
  // a check can be asked for now
  checkable: boolean;
  verdict?: Podkop.Verdict;
  others: OtherServers;
  // the rule stays on it because it was chosen by hand; it can be chosen; or a choice of it would choose
  // nothing: the only server of a rule, and what is not offered (Directly or Block as a fallback)
  choice: 'chosen' | 'offered' | 'none';
  // the rule has fallbacks, which a choice by hand passes by
  fallbacks: boolean;
  // it is the row Directly of the rule
  directly: boolean;
  // it does not answer now, as far as is known
  silent: boolean;
}

export interface ServerViewInput {
  sections: Podkop.OutboundGroup[];
  // when the sections were read, and the time now
  at: number;
  now: number;
  detect: StoreType['detectWidget'];
  // the seconds since the check of the verdict of a server; undefined when it is not known
  verdictAge: (tag: string) => number | undefined;
}

// what a check found of a server that does not carry connections
const FAILED: Podkop.Block[] = [
  'dead',
  'unreachable',
  'hellodrop',
  'pathblock',
  'rejected',
  'wrongparams',
];

// isSilent tells that a server does not answer now: by its last test, and by its check when that test
// tells nothing of now
function isSilent({ test }: Podkop.Outbound, verdict?: Podkop.Verdict) {
  if (test && test.result !== 'old') return test.result === 'silent';
  return !!verdict && FAILED.includes(verdict.block);
}

// chosenByHand tells that the connections of a rule stay on this server of it
export function chosenByHand(
  section: Podkop.OutboundGroup,
  outbound: Podkop.Outbound,
): boolean {
  return section.route?.mode === 'manual' && outbound.selected;
}

// opensWindow tells the tiles that are servers: there is nothing to know of Directly and Block, the
// fallbacks of a rule, and nothing to do with them
export function opensWindow(outbound: Podkop.Outbound): boolean {
  return (
    outbound.code !== 'direct-out' &&
    outbound.type !== 'Block' &&
    outbound.type !== 'Reject'
  );
}

// carriesRule tells that connections of the rule go through this server of it. In a balance that is each
// server with a device, not only the one the engine names as its choice; until a device is counted it is
// that one.
export function carriesRule(
  section: Podkop.OutboundGroup,
  outbound: Podkop.Outbound,
): boolean {
  const { route } = section;
  const hasDevice = ({ tier, balanced, devices }: Podkop.Outbound) =>
    !!balanced && !!devices && (tier ?? 0) === route?.tier;
  if (
    route?.mode === 'auto' &&
    route.balance &&
    section.outbounds.some(hasDevice)
  ) {
    return hasDevice(outbound);
  }
  return outbound.active ?? outbound.selected;
}

export function inUseText(
  section: Podkop.OutboundGroup,
  outbound: Podkop.Outbound,
): string {
  if (chosenByHand(section, outbound)) return _('in use, chosen by hand');
  return carriesRule(section, outbound) ? _('in use') : '';
}

// serverView is what the window of a server of a rule shows; a text when the rule does not have it any
// more
export function serverView(
  input: ServerViewInput,
  rule: string,
  tag: string,
): ServerView | string {
  const { sections, detect } = input;
  const section = sections.find((item) => item.rule === rule);
  if (!section?.outbounds.length) return ruleNotRunning();
  const tile = section.outbounds.find((item) => item.code === tag);
  if (!tile) return serverGone();

  const server = { ...tile, ...detect.servers[tag] };
  const verdict = detect.verdicts[tag];
  const others: OtherServers = server.via
    ? { count: 0 }
    : {
        count: Object.keys(detect.servers).filter((other) => other !== tag)
          .length,
        way: otherWay(
          tag,
          detect.servers,
          sections.flatMap(({ outbounds }) => outbounds),
        ),
      };
  const checking = isChecking(tag, detect);
  const age = input.verdictAge(tag);
  const old = oldTest(tile, input.at, input.now);
  const disagrees = verdict && testAfterCheck(verdict);
  // (a verdict without a check advises one, which is under way then)
  const told = verdict && (verdict.source === 'active' || !checking);
  const chosen = chosenByHand(section, tile);
  const offered =
    section.withTagSelect &&
    tile.selectable !== false &&
    section.outbounds.length > 1;

  return {
    rule,
    ruleName: section.displayName,
    selector: section.code,
    server,
    lines: [
      [
        server.type,
        server.latency ? _('%d ms').format(server.latency) : 'N/A',
        inUseText(section, tile),
      ]
        .filter(Boolean)
        .join(' · '),
      ...(old ? [old.text] : []),
      ...(server.balanced
        ? [_('In the balance: %d devices').format(server.devices ?? 0)]
        : []),
      ...(server.lossTitle ? [server.lossTitle] : []),
      ...(detect.probing === tag ? [_('Checking now…')] : []),
      ...(checking && detect.probing !== tag
        ? [_('Waiting for its turn.')]
        : []),
      ...(told ? verdictLines(verdict, others, takesWholeHello(tile)) : []),
      ...(disagrees ? [disagrees] : []),
      ...(verdict?.source === 'active' && age !== undefined
        ? [checkedAgo(age)]
        : []),
    ],
    checkable: !checking && canCheck(server, detect.noprobe),
    verdict,
    others,
    choice: chosen ? 'chosen' : offered ? 'offered' : 'none',
    fallbacks: (section.tiers?.length ?? 0) > 1,
    directly: !!tile.directly,
    silent: isSilent(tile, verdict),
  };
}
