import { describe, expect, it } from 'vitest';
import { ruleBlocks, shownNumbers, type RuleBlock } from '../helpers/ruleBlock';
import type { Podkop } from '../../../types';
import { model, recorded } from './recorded';

const NOW = new Date(2026, 11, 22, 14, 0, 0).getTime();

const blocks = (report: Podkop.RulesReport, change = {}) =>
  ruleBlocks({ report, at: NOW, now: NOW, model: model(change) });

// the block of a rule of a recorded answer, with the answer changed
function block(
  name: string,
  rule = 'a',
  change: (rule: Podkop.RuleState) => void = () => {},
): RuleBlock {
  const report = recorded(name);
  change(report.rules!.find((item) => item.rule === rule)!);
  return blocks(report).find((item) => item.rule === rule)!;
}

const says = ({ count, way, tone }: RuleBlock) => [
  count,
  way.join(' · '),
  tone,
];

describe('the block of a rule, of the answers recorded from the backend', () => {
  // the engine keeps the fallback Directly in use when its own check fails too
  it('tells that a rule goes directly though nothing answers', () => {
    const silent = (rule: Podkop.RuleState) => {
      rule.state = 'silent';
      rule.now!.result = 'silent';
      delete rule.now!.delay;
    };
    expect(says(block('directly', 'a', silent))).toEqual([
      '0 of 2 answer',
      'no server answers · its connections go directly',
      'error',
    ]);
    // the fallback Block, and a server
    expect(block('block').way).toEqual(['no server answers']);
    expect(block('fallback', 'a', silent).way).toEqual(['no server answers']);
  });

  it.each([
    ['fine', 'a', '2 of 2 answer', 'Own: vless1, 1 ms', ''],
    [
      'pinned',
      'a',
      '2 of 2 answer',
      'Only Own: vless2, 1 ms, chosen by hand',
      '',
    ],
    [
      'pinned silent',
      'a',
      '1 of 2 answer',
      'Own: vless2 does not answer. The rule stays on it because it was chosen by hand.',
      'error',
    ],
    ['some silent', 'a', '1 of 1 answer', 'Own, 1 ms', ''],
    ['some silent', 'b', '0 of 2 answer', 'no server answers', 'error'],
    [
      'fallback',
      'a',
      '0 of 2 answer',
      'Spare: socks1, 2 ms · fallback 1',
      'warning',
    ],
    [
      'directly',
      'a',
      '0 of 2 answer',
      'directly, 1 ms · fallback 2',
      'warning',
    ],
    // the fallback Block refuses the connections: that is a rule whose servers are silent
    ['block', 'a', '0 of 1 answer', 'no server answers', 'error'],
    [
      'no servers',
      'b',
      '',
      'no servers now: its connections are refused',
      'error',
    ],
    [
      'old',
      'a',
      'servers: 2, not checked lately',
      'Own: vless1 · not checked since 13:59',
      '',
    ],
    [
      'untested',
      'a',
      'servers: 1, not checked yet',
      'Own · not checked yet',
      '',
    ],
    ['other exits', 'd', '', 'directly', ''],
    ['other exits', 'x', '', 'blocked', ''],
  ])('%s, rule %s', (name, rule, count, way, tone) => {
    expect(says(block(name, rule))).toEqual([count, way, tone]);
  });

  it('says so while the server in use is the one that does not answer', () => {
    const found = block('fine', 'a', (rule) => {
      rule.now!.result = 'silent';
      delete rule.now!.delay;
    });
    expect(says(found)).toEqual([
      '2 of 2 answer',
      'Own: vless1 does not answer',
      'warning',
    ]);
  });

  // the stand of 2026-12-23: a rule at rest stood on a server cut off two and a half minutes before,
  // others of its servers answered by the tests of another rule, and the block said "102 ms"
  it('gives no delay of a server in use that was not checked lately', () => {
    const found = block('fine', 'a', (rule) => {
      Object.assign(rule.now!, { result: 'old', age_s: 150 });
    });
    expect(says(found)).toEqual([
      '2 of 2 answer',
      'Own: vless1 · not checked since 13:57',
      '',
    ]);
  });

  it('names the choice by hand as the reason whatever the server of it does', () => {
    const pinned = (change: Partial<Podkop.RuleNow>, state?: string) =>
      says(
        block('pinned', 'a', (rule) => {
          Object.assign(rule.now!, change);
          if (state) rule.state = state as Podkop.RuleState['state'];
        }),
      ).slice(1);
    const dead =
      'Own: vless2 does not answer. The rule stays on it because it was chosen by hand.';
    expect(pinned({}, 'pinned_silent')).toEqual([dead, 'error']);
    // (no other server answers either)
    expect(pinned({}, 'silent')).toEqual([dead, 'error']);
    expect(pinned({ result: 'silent', delay: undefined })).toEqual([
      dead,
      'error',
    ]);
    expect(pinned({ result: 'old', age_s: 150 })).toEqual([
      'Only Own: vless2, chosen by hand · not checked since 13:57',
      '',
    ]);
    expect(pinned({ result: 'untested' }, 'untested')).toEqual([
      'Only Own: vless2, chosen by hand · not checked yet',
      '',
    ]);
    expect(pinned({ tag: 'direct-out', kind: 'direct' })).toEqual([
      'Only directly, chosen by hand',
      '',
    ]);
  });

  it('names the rule and the devices it is only for', () => {
    const report = recorded('fine');
    report.rules![0].name = 'YouTube';
    const [first, second, third] = blocks(report, {
      rules: [
        { '.name': 'a', only_devices: ['192.168.1.20'] },
        { '.name': 'b' },
        // (a list UCI keeps as one value)
        { '.name': 'new', only_devices: '192.168.1.60 192.168.1.61' },
      ],
    });
    expect([first.name, first.devices]).toEqual(['YouTube', ['192.168.1.20']]);
    expect(second.devices).toEqual([]);
    expect(third.devices).toEqual(['192.168.1.60', '192.168.1.61']);
  });

  it('tells how many devices share a balance only when several servers do', () => {
    const balance = (...tags: string[]) =>
      block('fine', 'a', (rule) => {
        rule.balance = tags.map((tag) => ({ tag, devices: 1 }));
      }).way;
    expect(balance('own: vless1')).toEqual(['Own: vless1, 1 ms']);
    expect(balance('own: vless1', 'own: vless2')).toEqual([
      'Own: vless1, 1 ms',
      'balance, servers: 2',
    ]);
  });

  // a round of the engine leaves servers of a long list out: they are not down for that
  it('does not count a server without a fresh result as one that does not answer', () => {
    const { count } = block('fine', 'a', (rule) => {
      rule.servers = { all: 48, answer: 20, silent: 3, old: 20, untested: 5 };
    });
    expect(count).toBe('20 of 48 answer, not checked lately: 25');
  });

  it('offers the way back only for a server chosen by hand', () => {
    expect(block('pinned silent').pinned).toBe(true);
    expect(block('some silent', 'b').pinned).toBe(false);
  });

  it('has no servers to unfold where the settings have none', () => {
    expect(block('fine').servers).toBe(true);
    expect(block('other exits', 'd').servers).toBe(false);
    const [off] = blocks(recorded('fine'), {
      rules: [{ '.name': 'a', enabled: '0' }],
    });
    expect(off.servers).toBe(false);
    expect(off.notes[0].text).toBe(
      'not applied yet: the settings switch this rule off or delete it',
    );
  });

  it('has a block for a rule that waits for the apply', () => {
    const all = blocks(recorded('fine'), {
      rules: [
        { '.name': 'a' },
        { '.name': 'b' },
        { '.name': 'new', label: 'New one' },
        { '.name': 'off', enabled: '0' },
      ],
    });
    expect(all.map(({ rule }) => rule)).toEqual(['a', 'b', 'new']);
    expect(all[2]).toMatchObject({
      name: 'New one',
      way: ['not applied yet'],
      servers: false,
    });
  });

  it('is there only while podkop runs', () => {
    for (const name of ['stopped', 'refused', 'starting', 'retrying', 'empty'])
      expect(blocks(recorded(name))).toEqual([]);
  });

  describe('what else it says', () => {
    const notes = (name: string, rule = 'a') =>
      block(name, rule).notes.map(({ title, text, tone }) => [
        title,
        text,
        tone,
      ]);

    it('takes nothing', () => {
      expect(notes('other exits', 'nolist')).toEqual([
        [undefined, 'takes nothing: it has no list', 'note'],
      ]);
      const { notes: without } = block('other exits', 'dev', (rule) => {
        rule.takes_nothing = 'no_device';
      });
      expect(without[0].text).toContain('Only for devices');
    });

    it('warns of UDP only where it goes past the servers', () => {
      const [[title, text, tone]] = notes('udp direct');
      expect([title, tone]).toEqual([
        'UDP goes directly, past the proxy',
        'warning',
      ]);
      expect(text).toContain('Remove the fallback Directly');
      expect(notes('udp direct, no quic')[0][1]).toContain(
        'HTTP/3 is refused already',
      );
      expect(notes('udp fallback')).toEqual([
        [
          undefined,
          'UDP goes through the fallback Spare. The servers of this rule carry only TCP.',
          'note',
        ],
      ]);
      expect(notes('udp refused')).toEqual([
        [
          undefined,
          'UDP is refused. The servers of this rule carry only TCP.',
          'note',
        ],
      ]);
      expect(notes('udp lost')).toEqual([
        [
          undefined,
          'The UDP of Shadow via Tls is lost: it goes through Tls, which carries only TCP. Add "udp_over_tcp": true to its outbound JSON, if the server supports it.',
          'warning',
        ],
      ]);
      // the switch is one of a source of links, and a subscription has nothing to set
      const ofType = (type: string) =>
        blocks(recorded('udp lost'), {
          sources: model().sources.map((source) => ({ ...source, type })),
        }).flatMap((item) => item.notes.map((note) => note.text));
      expect(ofType('links')).toEqual([
        expect.stringMatching(
          /only TCP\. Turn on UDP over TCP in the source, if the server supports it\.$/,
        ),
      ]);
      expect(ofType('subscription')).toEqual([
        expect.stringMatching(/which carries only TCP\.$/),
      ]);
      expect(notes('fine')).toEqual([]);
    });

    it('tells of an SSH server whose key is not checked at the rule that has it', () => {
      expect(notes('ssh')).toEqual([
        ['Box', expect.stringContaining('Add host_key to the JSON'), 'warning'],
      ]);
    });
  });
});

describe('shownNumbers', () => {
  it('changes with the numbers of the unfolded rules, not with the ages', () => {
    const report = recorded('fine');
    const before = shownNumbers(report, ['a']);
    report.rules![0].now!.age_s = 77;
    report.rules![0].servers!.age_s = 78;
    report.rules![1].now!.delay = 999;
    expect(shownNumbers(report, ['a'])).toBe(before);
    report.rules![0].servers!.answer = 1;
    expect(shownNumbers(report, ['a'])).not.toBe(before);
  });
});
