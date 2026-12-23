import { describe, expect, it } from 'vitest';
import {
  cacheNote,
  downloading,
  statusLine,
  type StatusInput,
} from '../helpers/statusLine';
import type { Podkop } from '../../../types';
import { model, recorded } from './recorded';

const NOW = new Date(2026, 11, 22, 14, 0, 0).getTime();

function line(report: Podkop.RulesReport | undefined, change = {}) {
  const input: StatusInput = {
    answer: report && { report },
    failed: false,
    at: NOW,
    now: NOW,
    model: model(),
    settings: {},
    ...change,
  };
  return statusLine(input);
}

const noServers = (subscription: Partial<Podkop.SubscriptionState>) => ({
  answer: {
    report: recorded('no servers'),
    subscriptions: [{ name: 'many', servers: 0, usable: 0, ...subscription }],
  },
});

describe('statusLine, of the answers recorded from the backend', () => {
  it('tells of a rule whose servers are silent that it goes directly', () => {
    const report = recorded('directly');
    const rule = report.rules!.find((item) => item.rule === 'a')!;
    rule.state = 'silent';
    rule.now!.result = 'silent';
    const note = {
      text: 'Connections go directly, as the fallback says, though the check without a proxy fails too: a',
      warning: true,
    };
    expect(line(report)).toMatchObject({
      tone: 'error',
      title: 'No server of the rule a answers',
      notes: [note],
    });
    // nothing leaves the router, or the rule takes nothing
    expect(line({ ...report, uplink: false })?.notes).toEqual([]);
    rule.takes_nothing = 'no_list';
    expect(line(report)?.notes).toEqual([]);
    expect(line(recorded('block'))?.notes).toEqual([]);
  });

  it('says nothing before the first answer', () => {
    expect(line(undefined)).toBeUndefined();
  });

  it.each([
    ['fine', 'fine', 'success', 'podkop works, no rule reports a failure'],
    [
      'other exits',
      'fine',
      'success',
      'podkop works, no rule reports a failure',
    ],
    ['pinned', 'fine', 'success', 'podkop works, no rule reports a failure'],
    ['some silent', 'some-silent', 'error', 'No server of the rule b answers'],
    [
      'all silent',
      'all-silent',
      'error',
      'No server answers in any of the 2 rules',
    ],
    ['block', 'all-silent', 'error', 'No server of the rule a answers'],
    [
      'fallback',
      'fallback',
      'warning',
      'a goes through its fallback (Spare: socks1): its own servers do not answer',
    ],
    [
      'directly',
      'fallback',
      'warning',
      'a goes directly, as its fallback says: its own servers do not answer',
    ],
    [
      'pinned silent',
      'pinned-silent',
      'error',
      'a goes only through Own: vless2, chosen by hand, and it does not answer',
    ],
    // (b is silent, a goes through its fallback: the worse of the two is told)
    ['100 servers', 'some-silent', 'error', 'No server of the rule b answers'],
    ['untested', 'untested', 'notice', 'Checking the servers'],
    ['starting', 'starting', 'notice', 'podkop is starting'],
    [
      'stopped',
      'stopped',
      'error',
      'podkop is stopped: the sites of the lists open directly',
    ],
    [
      'refused',
      'refused',
      'error',
      'podkop does not route anything: the settings cannot be used',
    ],
    [
      'retrying',
      'retrying',
      'error',
      // 58 s after 14:00
      'podkop could not start, the next try is at 14:00',
    ],
    [
      'no internet',
      'no-internet',
      'error',
      'The router has no internet connection (no default route)',
    ],
  ])('%s: %s', (answer, kind, tone, title) => {
    const view = line(recorded(answer));
    expect(view?.title).toBe(title);
    expect(view?.kind).toBe(kind);
    expect(view?.tone).toBe(tone);
  });

  it('names the reason of the backend for settings it refused, and offers no Start', () => {
    const view = line(recorded('refused'));
    expect(view?.text).toContain('the mixed proxies have the same port');
    // the title has said it
    expect(view?.text).not.toContain('cannot be used');
    expect(view?.buttons).toEqual(['settings', 'log']);
    expect(line(recorded('stopped'))?.buttons).toEqual(['start', 'log']);
  });

  it('keeps the state of the rules when the last changes were refused, and is not green', () => {
    const view = line(recorded('changes refused'));
    expect(view?.kind).toBe('fine');
    expect(view?.tone).toBe('warning');
    expect(view?.notes[0].text).toContain(
      'podkop runs with the previous settings',
    );
    expect(view?.notes[0].text).toContain('the same port');
    expect(view?.notes[0].text).not.toContain('cannot be used');
  });

  it('does not say that the previous settings run when the new ones do in part', () => {
    const report = recorded('changes refused');
    report.status.last = {
      ok: false,
      code: 'incomplete',
      message:
        'sing-box runs the settings, but podkop could not set up the firewall: x; it is tried again by itself',
    };
    const view = line(report);
    expect(view?.tone).toBe('warning');
    expect(view?.notes[0].text).toBe(
      'The settings run in part: some traffic may go as before the change. podkop tries again by itself. The firewall is not set up: x',
    );
  });

  it('names a rule nothing goes through as not checked, and stays green', () => {
    const view = line(recorded('old'));
    expect(view?.kind).toBe('fine');
    expect(view?.tone).toBe('success');
    // 25 s before 14:00
    expect(view?.notes.map((note) => note.text)).toEqual([
      'Not checked lately: a (since 13:59)',
    ]);
  });

  // the stand of 2026-12-23: the one server of a rule was cut off, and the line was green for the
  // first 10 s of the page
  it('does not say that podkop works before the page has tested a rule with old results', () => {
    const view = line(recorded('old'), { checking: true });
    expect(view?.title).toBe('Checking the servers');
    expect(view?.tone).toBe('notice');
    expect(view?.notes).toHaveLength(1);
    // a failure that is known already is told at once
    expect(line(recorded('some silent'), { checking: true })?.kind).toBe(
      'some-silent',
    );
    expect(line(recorded('fallback'), { checking: true })?.kind).toBe(
      'fallback',
    );
  });

  it('is not green while a rule stands on a dead server and is about to leave it', () => {
    const report = recorded('fine');
    report.rules![0].now!.result = 'silent';
    expect(line(report)?.title).toBe('Checking the servers');
  });

  it('gives the way back for a pinned server that does not answer, with the others that do', () => {
    const view = line(recorded('pinned silent'));
    expect(view?.buttons).toEqual(['automatic', 'diagnostics']);
    expect(view?.rule?.selector).toBe('a-out');
    expect(view?.text).toBe('Other servers of the rule that answer: 1');
    // results that are old count for nothing
    const old = recorded('pinned silent');
    old.rules![0].servers = {
      all: 2,
      answer: 0,
      silent: 1,
      old: 1,
      untested: 0,
    };
    expect(line(old)?.text).toBeUndefined();
  });

  it('tells a stopped podkop with Dont Touch My DHCP! that names are not resolved', () => {
    const view = line(recorded('stopped'), {
      settings: { dont_touch_dhcp: '1' },
    });
    expect(view?.title).toContain('resolves no names');
    expect(view?.title).not.toContain('open directly');
  });

  it('keeps the time of the last answer when the router does not answer', () => {
    const view = line(recorded('fine'), {
      failed: true,
      at: NOW - 60000,
    });
    expect(view?.kind).toBe('silent-router');
    expect(view?.text).toBe('What is below is of 13:59');
    expect(view?.buttons).toEqual(['again']);
    expect(line(undefined, { failed: true })?.text).toBeUndefined();
  });
});

describe('no internet connection', () => {
  it('needs both: no default route, and no answer of now', () => {
    const works = recorded('fine');
    works.uplink = false;
    expect(line(works)?.kind).toBe('fine');
    const old = recorded('old');
    old.uplink = false;
    expect(line(old)?.kind).toBe('no-internet');
  });

  // the default route is there, and nothing gets out: the rules nobody uses keep their old results
  it('is told when the backend found the line of the provider out', () => {
    const report = recorded('old');
    expect(line(report)?.kind).toBe('fine');
    report.line_out = true;
    const out = {
      kind: 'no-internet',
      tone: 'error',
      title:
        "The provider's line is out: the router has no internet connection",
      text: '1.1.1.1, 8.8.8.8 and the servers podkop asked take no connection',
      buttons: ['network'],
    };
    expect(line(report)).toMatchObject(out);
    expect(line(report, { checking: true })).toMatchObject(out);
    // a rule in use tests its servers in the outage, and Directly fails like them
    const direct = recorded('directly');
    const rule = direct.rules!.find((item) => item.rule === 'a')!;
    rule.state = 'silent';
    rule.now!.result = 'silent';
    direct.line_out = true;
    expect(line(direct)).toMatchObject({ ...out, notes: [] });
    // no default route says more
    report.uplink = false;
    expect(line(report)?.title).toBe(
      'The router has no internet connection (no default route)',
    );
  });

  it('is not told when netifd did not answer', () => {
    const report = recorded('no internet');
    delete report.uplink;
    expect(line(report)?.kind).toBe('all-silent');
  });
});

describe('the LAN is behind none of the source interfaces', () => {
  const moved = (name: string, ...sources: string[]) => ({
    ...recorded(name),
    sources_without_address: sources,
  });

  it('is told in place of "podkop works", with the way to the setting', () => {
    expect(line(moved('fine', 'br-lan'))).toMatchObject({
      kind: 'no-lan',
      tone: 'error',
      title:
        'podkop gets no traffic of the LAN: the interface br-lan has no address',
      buttons: ['settings'],
      setting: 'source_network_interfaces',
    });
    expect(line(moved('fine', 'lan1', 'br-guest'))?.title).toBe(
      'podkop gets no traffic of the LAN: the interfaces lan1, br-guest have no address',
    );
  });

  it('comes before what is wrong with the servers, and after a line that is down', () => {
    expect(line(moved('all silent', 'br-lan'))?.kind).toBe('no-lan');
    expect(line(moved('fallback', 'br-lan'))?.kind).toBe('no-lan');
    expect(line(moved('untested', 'br-lan'))?.kind).toBe('no-lan');
    expect(line(moved('no internet', 'br-lan'))?.kind).toBe('no-internet');
  });

  it('is not told by a backend that does not say so, nor of one that does not run', () => {
    expect(line(recorded('fine'))?.kind).toBe('fine');
    expect(line(moved('fine'))?.kind).toBe('fine');
    expect(line(moved('stopped', 'br-lan'))?.kind).toBe('stopped');
    expect(line(moved('starting', 'br-lan'))?.kind).toBe('starting');
  });
});

describe('a rule that takes nothing', () => {
  it('does not count among the rules whose servers are silent', () => {
    const report = recorded('some silent');
    report.rules![0].takes_nothing = 'no_list';
    // the one rule left is silent: all of them are
    expect(line(report)?.kind).toBe('all-silent');
  });
});

describe('no server yet', () => {
  it('asks for one while no source is filled', () => {
    const view = line(recorded('empty'), { model: model({ sources: [] }) });
    expect(view?.title).toBe(
      'No server yet. Paste a subscription address or a server link',
    );
    expect(view?.tone).toBe('notice');
    expect(view?.buttons).toEqual(['servers']);
  });

  it('names the rules when the servers are there and the rules are off', () => {
    const view = line(recorded('empty'), {
      model: model({ rules: [{ '.name': 'a', enabled: '0' }] }),
    });
    expect(view?.title).toBe('No rule is on');
    expect(view?.buttons).toEqual(['rules']);
  });

  it('names the rules that are on and have no server', () => {
    const view = line(recorded('empty'), { model: model({ members: [] }) });
    expect(view?.title).toBe('The rules that are on name no server yet');
    expect(line(recorded('empty'))?.title).toBe(
      'The rules that run have no server yet',
    );
  });
});

describe('a rule without servers', () => {
  it('waits without a colour while the first download has not come', () => {
    for (const state of [{}, { busy: true }, { busy: true, error: 'x' }]) {
      const view = line(undefined, noServers(state));
      expect(view?.title).toBe('The list of servers is being downloaded');
      expect(view?.tone).toBe('notice');
      expect(downloading(noServers(state).answer)).toBe(true);
    }
  });

  it('names the subscription that was not downloaded, why, and the way to try again', () => {
    const failed = noServers({ attempted: 'x', error: 'HTTP 404' });
    const view = line(undefined, {
      ...failed,
      downloadFailure: () => 'The provider has no subscription here',
    });
    expect(view?.title).toBe('The subscription Many was not downloaded');
    expect(view?.text).toBe('The provider has no subscription here');
    expect(view?.tone).toBe('error');
    expect(view?.update).toEqual(['many']);
    expect(downloading(failed.answer)).toBe(false);
  });

  it('says so of a list that came and names none', () => {
    const view = line(undefined, noServers({ attempted: 'x', changed: 'x' }));
    expect(view?.title).toBe('No servers now: b');
  });
});

describe('several rules', () => {
  it('lists the rules on a dead server chosen by hand', () => {
    const report = recorded('pinned silent');
    report.rules!.push({ ...report.rules![0], rule: 'b', name: 'b' });
    const view = line(report);
    expect(view?.title).toContain('2 rules go only through a server chosen');
    expect(view?.title).toContain('a, b');
    // the way back is on each block: one button cannot tell which rule it is for
    expect(view?.buttons).toEqual(['diagnostics']);
  });

  // the stand of 2026-12-23: every server dead, one of them chosen by hand; the line named that rule
  // alone and offered the way back, to other dead servers
  it('blames the choice by hand only where something else of the rule answers', () => {
    const report = recorded('some silent');
    const [pinned] = recorded('pinned silent').rules!;
    report.rules![0] = pinned;
    expect(line(report)?.kind).toBe('pinned-silent');
    Object.assign(pinned.servers!, { answer: 0, old: 1 });
    expect(line(report)?.title).toBe('No server of the rule b answers');
    pinned.fallbacks = [{ kind: 'direct', result: 'answer' }];
    expect(line(report)?.kind).toBe('pinned-silent');
    // alone, it is what is known
    report.rules = [{ ...pinned, fallbacks: undefined }];
    expect(line(report)?.kind).toBe('pinned-silent');
  });

  it('counts the silent ones among all of them', () => {
    const report = recorded('some silent');
    report.rules!.push({ ...report.rules![1], rule: 'c', name: 'c' });
    expect(line(report)?.title).toBe('No server answers in 2 of 3 rules: b, c');
  });
});

describe('what is told besides the state', () => {
  it('tells that podkop will not start after a reboot', () => {
    const report = recorded('fine');
    report.status.enabled = 0;
    const view = line(report);
    expect(view?.tone).toBe('warning');
    expect(view?.notes[0].text).toContain('will not start after a reboot');
    // an error stays an error
    const silent = recorded('all silent');
    silent.status.enabled = 0;
    expect(line(silent)?.tone).toBe('error');
  });

  it('tells that BitTorrent does not go through the rule chosen for it', () => {
    const view = line(undefined, {
      answer: { report: recorded('fine'), bitTorrentRuleOff: true },
    });
    expect(view?.tone).toBe('warning');
    expect(view?.notes[0].text).toContain('The rule chosen for BitTorrent');
    expect(view?.buttons).toEqual(['bittorrent']);
    const stopped = line(undefined, {
      answer: { report: recorded('stopped'), bitTorrentRuleOff: true },
    });
    expect(stopped?.notes).toEqual([]);
    expect(stopped?.buttons).not.toContain('bittorrent');
  });

  it('tells a cache file that is not on flash', () => {
    expect(cacheNote(undefined)).toBeUndefined();
    expect(cacheNote({})).toBeUndefined();
    const moved = cacheNote({
      moved: '/tmp/sing-box-0/cache-1a2b.db',
      reason: 'read-only file system',
      ram: '/var/run/podkop/cache.db',
    });
    expect(moved?.text).toContain('The cache file is in RAM');
    expect(moved?.title).toBe(
      '/tmp/sing-box-0/cache-1a2b.db: read-only file system',
    );
    const none = cacheNote({ unopened: 'no space left on device' });
    expect(none?.text).toContain('There is no cache file');
    expect(none?.title).toBe('no space left on device');
    const ram = cacheNote({ ram: '/var/run/podkop/cache.db' });
    expect(ram?.title).toMatch(/^\/var\/run\/podkop\/cache\.db: /);
    expect(ram?.title).toContain('Cache File Path');
  });
});
