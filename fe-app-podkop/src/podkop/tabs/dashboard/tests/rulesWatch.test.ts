import { afterEach, beforeEach, describe, expect, it, vi } from 'vitest';
import {
  createRulesView,
  createRulesWatch,
  dueTest,
  RULES_BUSY_MS,
  RULES_IDLE_MS,
  type RulesShown,
} from '../helpers/rulesWatch';
import type { Podkop } from '../../../types';
import { recorded } from './recorded';

const seen = new Set<() => void>();
const page = {
  hidden: false,
  addEventListener: (_: string, listener: () => void) => seen.add(listener),
  removeEventListener: (_: string, listener: () => void) =>
    seen.delete(listener),
};
// the tab of the browser goes to the background and comes back
const hide = (hidden: boolean) => {
  page.hidden = hidden;
  seen.forEach((listener) => listener());
};

const none = () => ({ tests: new Map(), settled: new Map() });

function due(report: Podkop.RulesReport, now = 0) {
  const { tests, settled } = none();
  return dueTest(report, tests, settled, now);
}

describe('dueTest: what only the page tests', () => {
  it('leaves a rule the engine checks alone', () => {
    expect(due(recorded('all silent'))).toBeUndefined();
    expect(due(recorded('pinned'))).toBeUndefined();
    // the first round of its URL test runs
    const untested = recorded('untested');
    untested.rules![0].mode = 'fastest';
    expect(due(untested)).toBeUndefined();
    expect(due(recorded('stopped'))).toBeUndefined();
  });

  it('tests the one server of a rule without a URL test, before its result goes old', () => {
    const report = recorded('udp refused');
    expect(due(report)).toMatchObject({
      rule: 'a',
      kind: 'server',
      tag: 'own',
    });
    const now = report.rules![0].now!;
    now.result = 'answer';
    now.age_s = 9;
    expect(due(report)).toBeUndefined();
    // interval_s is 10 on that stand
    now.age_s = 10;
    expect(due(report)).toMatchObject({ kind: 'server', group: false });
  });

  it('runs a round of a rule at rest, by its selector', () => {
    expect(due(recorded('old'))).toMatchObject({
      kind: 'round',
      selector: 'a-out',
    });
  });

  it('runs a round of a rule at rest that ended at Block: no server to test', () => {
    const report = recorded('block');
    report.rules![0].state = 'old';
    expect(due(report)?.kind).toBe('round');
  });

  // the stand of 2026-12-22: a test of another rule found the server dead, the rule at rest stayed
  // on it for minutes though eleven of its servers answered
  it('runs a round of a rule left on a server that failed a test of another rule', () => {
    const report = recorded('fine');
    expect(due(report)).toBeUndefined();
    const rule = report.rules![0];
    rule.now!.result = 'silent';
    expect(due(report)).toMatchObject({ kind: 'round', selector: 'a-out' });
    const tests = new Map([['a', { at: 0, round: true }]]);
    expect(dueTest(report, tests, new Map(), 9999)).toBeUndefined();
    // one chosen by hand stays, whatever a round finds
    rule.pinned = true;
    rule.state = 'pinned_silent';
    expect(due(report)).toBeUndefined();
  });

  it('tests the server in use alone when others of the rule answer and its own result is old', () => {
    const report = recorded('fine');
    report.rules![0].now!.result = 'old';
    expect(due(report)).toMatchObject({
      rule: 'a',
      kind: 'server',
      tag: 'own: vless1',
      // a round when it does not answer: the rule leaves it so
      group: true,
    });
  });

  it('tests a rule at most once a check interval', () => {
    const report = recorded('old');
    const { settled } = none();
    const tests = new Map([['a', { at: 1000, round: true }]]);
    expect(dueTest(report, tests, settled, 10999)).toBeUndefined();
    expect(dueTest(report, tests, settled, 11000)).toBeDefined();
  });

  // ten rules at rest with dead servers: a round of each is 12 s, five of them fill the minute, and
  // the last two of the settings had no test in ten minutes
  it('lets the rule that waits longest go first', () => {
    const report = recorded('old');
    const [rule] = report.rules!;
    report.rules = ['a', 'b', 'c'].map((name) => ({
      ...rule,
      rule: name,
      selector: `${name}-out`,
    }));
    const { settled } = none();
    const tests = new Map([
      ['a', { at: 1000, round: true }],
      ['b', { at: 500, round: true }],
    ]);
    const next = () => dueTest(report, tests, settled, 60000)?.rule;
    expect(next()).toBe('c');
    tests.set('c', { at: 60000, round: true });
    expect(next()).toBe('b');
    tests.set('b', { at: 60000, round: true });
    expect(next()).toBe('a');
  });

  it('asks of the server a round told nothing of before it goes on to another rule', () => {
    const report = recorded('old');
    const [rule] = report.rules!;
    report.rules = [{ ...rule, rule: 'other' }, rule];
    const tests = new Map([
      ['a', { at: 59000, round: true, last: 'round' as const }],
    ]);
    expect(dueTest(report, tests, new Map(), 60000)).toMatchObject({
      rule: 'a',
      kind: 'server',
    });
  });

  it('after a round tests the server in use alone while it answers', () => {
    const report = recorded('old');
    const tests = new Map([['a', { at: 0, round: true }]]);
    const settled = new Map([
      ['a', { ...report.rules![0], state: 'answers' as const }],
    ]);
    expect(dueTest(report, tests, settled, 60000)).toMatchObject({
      kind: 'server',
      tag: 'own: vless1',
    });
    settled.get('a')!.state = 'silent' as never;
    expect(dueTest(report, tests, settled, 60000)?.kind).toBe('round');
  });

  it('tests nothing for a rule that takes nothing', () => {
    const report = recorded('old');
    report.rules![0].takes_nothing = 'no_list';
    expect(due(report)).toBeUndefined();
  });
});

describe('createRulesView: what is shown', () => {
  it('keeps the last state of a rule whose results have just gone old until it is tested', () => {
    const view = createRulesView();
    const dead = recorded('pinned silent');
    view.show(dead, 0);
    const old = recorded('pinned silent');
    old.rules![0].state = 'old';
    old.rules![0].now!.result = 'old';
    expect(view.show(old, 1000).rules![0].state).toBe('pinned_silent');
    // tested, and nothing newer came of it: it is not known any more
    view.tests.set('a', { at: 2000, round: true });
    expect(view.show(old, 3000).rules![0].state).toBe('old');
  });

  it('does not keep it for another server in use', () => {
    const view = createRulesView();
    view.show(recorded('pinned silent'), 0);
    const old = recorded('old');
    expect(view.show(old, 1000).rules![0].state).toBe('old');
  });

  it('counts the answer the page got itself, for as long as one of the engine', () => {
    const view = createRulesView();
    const old = recorded('old');
    view.tests.set('a', { at: 0, round: true, tag: 'own: vless1', delay: 42 });
    const [rule] = view.show(old, 5000).rules!;
    expect(rule.state).toBe('answers');
    expect(rule.now).toMatchObject({ result: 'answer', delay: 42, age_s: 5 });
    // fresh_s is 25 there; the last state stays until the next test is made
    view.begin();
    expect(view.show(old, 26000).rules![0].state).toBe('old');
    view.tests.set('a', { at: 0, round: true, tag: 'another', delay: 42 });
    expect(view.show(old, 5000).rules![0].state).toBe('old');
  });

  // others of the rule answer by the tests of another rule; that of the server in use is old
  const standsOnOld = () => {
    const report = recorded('fine');
    Object.assign(report.rules![0].now!, { result: 'old', age_s: 150 });
    return report;
  };

  it('counts what it found of the server in use of a rule whose others answer', () => {
    const view = createRulesView();
    const own = { at: 0, round: false, tag: 'own: vless1' };
    view.tests.set('a', { ...own, delay: 42 });
    let [rule] = view.show(standsOnOld(), 5000).rules!;
    expect(rule.state).toBe('answers');
    expect(rule.now).toMatchObject({ result: 'answer', delay: 42, age_s: 5 });
    view.tests.set('a', { ...own, delay: 0 });
    [rule] = view.show(standsOnOld(), 5000).rules!;
    expect(rule.state).toBe('answers');
    expect(rule.now).toMatchObject({ result: 'silent', age_s: 5 });
    expect(rule.now!.delay).toBeUndefined();
  });

  it('keeps what was known of that server until it is tested, and waits for the first test', () => {
    const view = createRulesView();
    const first = view.show(standsOnOld(), 0);
    expect(first.rules![0].now!.result).toBe('old');
    expect(view.checking(first, 0)).toBe(true);
    view.show(recorded('fine'), 1000);
    const later = view.show(standsOnOld(), 2000);
    expect(later.rules![0].now).toMatchObject({ result: 'answer', delay: 1 });
    expect(view.checking(later, 2000)).toBe(false);
  });

  it('tells of a server chosen by hand that the page found dead, others answering', () => {
    const view = createRulesView();
    const old = recorded('old');
    Object.assign(old.rules![0], { pinned: true });
    old.rules![0].servers!.answer = 1;
    view.tests.set('a', { at: 0, round: true, tag: 'own: vless1', delay: 0 });
    expect(view.show(old, 5000).rules![0].state).toBe('pinned_silent');
  });
});

describe('createRulesView: whether a test of the page is still to come', () => {
  const opened = (report: Podkop.RulesReport) => {
    const view = createRulesView();
    return { view, checking: view.checking(view.show(report, 1000), 1000) };
  };

  it('waits for the first test of a rule with old results', () => {
    expect(opened(recorded('old')).checking).toBe(true);
    expect(opened(recorded('fine')).checking).toBe(false);
    expect(opened(recorded('stopped')).checking).toBe(false);
  });

  it('does not wait where the page tests nothing', () => {
    const nothing = recorded('old');
    nothing.rules![0].takes_nothing = 'no_list';
    expect(opened(nothing).checking).toBe(false);
    const blocked = recorded('old');
    delete blocked.rules![0].mode;
    blocked.rules![0].now!.kind = 'block';
    expect(opened(blocked).checking).toBe(false);
  });

  it('waits once: a test that told nothing is not awaited at every interval', () => {
    const { view } = opened(recorded('old'));
    view.tests.set('a', { at: 2000, round: true, last: 'round' });
    for (const now of [2000, 12000, 60000])
      expect(view.checking(view.show(recorded('old'), now), now)).toBe(false);
    // the tab opened again within the interval: nothing is about to be tested
    view.begin();
    expect(view.checking(view.show(recorded('old'), 11999), 11999)).toBe(false);
    view.begin();
    expect(view.checking(view.show(recorded('old'), 12000), 12000)).toBe(true);
  });

  it('does not wait for a rule that was good a moment ago', () => {
    const { view } = opened(recorded('fine'));
    expect(view.checking(view.show(recorded('old'), 9000), 9000)).toBe(false);
  });
});

describe('createRulesWatch', () => {
  let shown: RulesShown[];
  let answer: Podkop.RulesReport | undefined;
  const read = vi.fn(async () => answer && { report: answer });
  const testServer = vi.fn(async (): Promise<number | undefined> => 7);
  const testRound = vi.fn(async (): Promise<unknown> => undefined);
  const make = (busy = false) =>
    createRulesWatch({
      read,
      testServer,
      testRound,
      busy: () => busy,
      show: (value) => shown.push(value),
    });

  beforeEach(() => {
    vi.useFakeTimers();
    vi.stubGlobal('document', page);
    page.hidden = false;
    shown = [];
    answer = recorded('fine');
    [read, testServer, testRound].forEach((mock) => mock.mockClear());
  });

  afterEach(() => {
    vi.useRealTimers();
    vi.unstubAllGlobals();
  });

  it('asks every 15 s, and every 2 s while something is awaited', async () => {
    const watch = make();
    watch.start();
    await vi.advanceTimersByTimeAsync(0);
    expect(read).toHaveBeenCalledTimes(1);
    await vi.advanceTimersByTimeAsync(RULES_IDLE_MS - 1);
    expect(read).toHaveBeenCalledTimes(1);
    await vi.advanceTimersByTimeAsync(1);
    expect(read).toHaveBeenCalledTimes(2);
    watch.stop();

    read.mockClear();
    const soon = make(true);
    soon.start();
    await vi.advanceTimersByTimeAsync(3 * RULES_BUSY_MS);
    expect(read).toHaveBeenCalledTimes(4);
    soon.stop();
  });

  it('shows the last answer as it was when a read fails', async () => {
    const watch = make();
    watch.start();
    await vi.advanceTimersByTimeAsync(0);
    const first = shown[0];
    expect(first.failed).toBe(false);
    answer = undefined;
    await vi.advanceTimersByTimeAsync(RULES_IDLE_MS);
    expect(shown[1]).toEqual({ ...first, failed: true });
    answer = recorded('all silent');
    // a router that is back is seen at once, not at the ordinary pace
    await vi.advanceTimersByTimeAsync(RULES_BUSY_MS);
    expect(shown[2].failed).toBe(false);
    expect(shown[2].at).toBeGreaterThan(first.at);
    watch.stop();
  });

  it('asks nothing while the page is hidden or the tab is left', async () => {
    const watch = make();
    page.hidden = true;
    watch.start();
    await vi.advanceTimersByTimeAsync(5 * RULES_IDLE_MS);
    expect(read).not.toHaveBeenCalled();
    page.hidden = false;
    await vi.advanceTimersByTimeAsync(RULES_IDLE_MS);
    expect(read).toHaveBeenCalledTimes(1);
    watch.stop();
    await vi.advanceTimersByTimeAsync(5 * RULES_IDLE_MS);
    expect(read).toHaveBeenCalledTimes(1);
  });

  it('asks at once when the page comes back from the background, and only while the tab is open', async () => {
    const watch = make();
    watch.start();
    await vi.advanceTimersByTimeAsync(0);
    hide(true);
    await vi.advanceTimersByTimeAsync(4 * RULES_IDLE_MS + 1000);
    expect(read).toHaveBeenCalledTimes(1);
    hide(false);
    await vi.advanceTimersByTimeAsync(0);
    expect(read).toHaveBeenCalledTimes(2);
    // and then at the ordinary pace: one timer runs, not two
    await vi.advanceTimersByTimeAsync(RULES_IDLE_MS);
    expect(read).toHaveBeenCalledTimes(3);
    watch.stop();
    hide(false);
    await vi.advanceTimersByTimeAsync(RULES_IDLE_MS);
    expect(read).toHaveBeenCalledTimes(3);
    expect(seen.size).toBe(0);
  });

  it('does not hold what it knew before a long time in the background', async () => {
    const watch = make();
    watch.start();
    await vi.advanceTimersByTimeAsync(0);
    expect(shown[0].answer?.report.rules![0].state).toBe('answers');
    hide(true);
    // longer than a result counts (25 s there); the rule rests meanwhile
    answer = recorded('old');
    await vi.advanceTimersByTimeAsync(60000);
    testRound.mockImplementationOnce(() => new Promise(() => undefined));
    hide(false);
    await vi.advanceTimersByTimeAsync(0);
    expect(shown).toHaveLength(2);
    expect(shown[1].answer?.report.rules![0].state).toBe('old');
    expect(shown[1].checking).toBe(true);
    watch.stop();
  });

  it('asks once more when a press comes while an answer is on its way', async () => {
    let send: (value: undefined) => void = () => undefined;
    read.mockImplementationOnce(
      () => new Promise((resolve) => (send = resolve)),
    );
    const watch = make();
    watch.start();
    await vi.advanceTimersByTimeAsync(0);
    watch.refresh();
    expect(read).toHaveBeenCalledTimes(1);
    send(undefined);
    await vi.advanceTimersByTimeAsync(0);
    expect(read).toHaveBeenCalledTimes(2);
    watch.stop();
  });

  it('runs one round of a rule at rest and reads what it found', async () => {
    answer = recorded('old');
    testRound.mockImplementationOnce(async () => {
      answer = recorded('all silent');
    });
    const watch = make();
    watch.start();
    await vi.advanceTimersByTimeAsync(0);
    expect(testRound).toHaveBeenCalledExactlyOnceWith('a-out');
    expect(testServer).not.toHaveBeenCalled();
    expect(read).toHaveBeenCalledTimes(2);
    expect(shown[1].answer?.report.rules![0].state).toBe('silent');
    watch.stop();
  });

  it('tells that it checks until its first test is back', async () => {
    answer = recorded('old');
    let end: (value?: unknown) => void = () => undefined;
    testRound.mockImplementationOnce(
      () => new Promise((resolve) => (end = resolve)),
    );
    const watch = make();
    watch.start();
    await vi.advanceTimersByTimeAsync(9000);
    expect(shown.map((item) => item.checking)).toEqual([true]);
    answer = recorded('fine');
    end();
    await vi.advanceTimersByTimeAsync(0);
    expect(shown.map((item) => item.checking)).toEqual([true, false]);
    watch.stop();
  });

  it('runs a round when the server it tested alone does not answer', async () => {
    const watch = make();
    answer = recorded('pinned');
    watch.start();
    // the first round of the visit
    answer = recorded('old');
    await vi.advanceTimersByTimeAsync(0);
    answer = recorded('pinned');
    answer.rules![0].now!.tag = 'own: vless1';
    await vi.advanceTimersByTimeAsync(RULES_IDLE_MS);
    testRound.mockClear();
    testServer.mockClear();
    answer = recorded('old');
    testServer.mockResolvedValueOnce(0);
    await vi.advanceTimersByTimeAsync(RULES_IDLE_MS);
    expect(testServer).toHaveBeenCalledExactlyOnceWith('own: vless1');
    expect(testRound).toHaveBeenCalledOnce();
    watch.stop();
  });

  // a dead server over QUIC gives up later than a round ends: eleven of twelve were silent, and the
  // line said "not checked lately" of the rule for as long as one looked (the stand of 2026-12-23)
  it('tests the server in use alone when a round told nothing of it', async () => {
    answer = recorded('old');
    testServer.mockResolvedValue(0);
    const watch = make();
    watch.start();
    await vi.advanceTimersByTimeAsync(9000);
    expect(testRound).toHaveBeenCalledExactlyOnceWith('a-out');
    expect(testServer).toHaveBeenCalledExactlyOnceWith('own: vless1');
    const [rule] = shown[shown.length - 1].answer!.report.rules!;
    expect(rule.state).toBe('silent');
    expect(rule.now).toMatchObject({ tag: 'own: vless1', result: 'silent' });
    // and it stays so while the next round of the interval runs
    await vi.advanceTimersByTimeAsync(2 * RULES_IDLE_MS);
    const last = shown.slice(-3).map((item) => item.answer!.report.rules![0]);
    expect(last.map(({ state }) => state)).toEqual([
      'silent',
      'silent',
      'silent',
    ]);
    testServer.mockResolvedValue(7);
    watch.stop();
  });

  it('does not repeat a test the account may not make', async () => {
    answer = recorded('udp refused');
    testServer.mockResolvedValue(undefined);
    const watch = make();
    watch.start();
    await vi.advanceTimersByTimeAsync(9000);
    expect(testServer).toHaveBeenCalledOnce();
    expect(shown[shown.length - 1].answer?.report.rules![0].state).toBe(
      'untested',
    );
    testServer.mockResolvedValue(7);
    watch.stop();
  });
});
