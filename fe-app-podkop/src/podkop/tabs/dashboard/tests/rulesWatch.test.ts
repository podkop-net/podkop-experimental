import { afterEach, beforeEach, describe, expect, it, vi } from 'vitest';
import {
  createRulesWatch,
  dueRule,
  ROUND_WAIT_MS,
  RULES_BUSY_MS,
  RULES_IDLE_MS,
  RULES_ROUND_MS,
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

// an answer in which these rules wait for a test the page has to ask for
function waiting(...names: string[]): Podkop.RulesReport {
  const report = recorded('old');
  const [rule] = report.rules!;
  report.rules = names.map((name) => ({
    ...rule,
    rule: name,
    selector: `${name}-out`,
    at_rest: true,
    test_due: true,
  }));
  return report;
}

const due = (
  report: Podkop.RulesReport,
  asked: Record<string, number> = {},
  now = 0,
) => dueRule(report, new Map(Object.entries(asked)), now)?.rule;

describe('dueRule: what the page has tested', () => {
  it('is only what the backend says is due', () => {
    expect(due(waiting('a'))).toBe('a');
    // old results alone are not: the network of the router may be gone
    for (const name of ['old', 'fine', 'pinned silent', 'stopped'])
      expect(due(recorded(name))).toBeUndefined();
  });

  it('is asked for once a check interval at most', () => {
    // interval_s is 10 on that stand
    expect(due(waiting('a'), { a: 1000 }, 10999)).toBeUndefined();
    expect(due(waiting('a'), { a: 1000 }, 11000)).toBe('a');
  });

  // ten rules with dead servers: the tests of five of them filled the minute, and the last two of the
  // settings had none in ten minutes
  it('is the one asked for longest ago', () => {
    const report = waiting('a', 'b', 'c');
    expect(due(report, { a: 3000, b: 1000, c: 2000 }, 60000)).toBe('b');
    expect(due(report, { a: 3000, b: 1000 }, 60000)).toBe('c');
  });
});

describe('createRulesWatch', () => {
  let shown: RulesShown[];
  let answer: Podkop.RulesReport | undefined;
  const read = vi.fn(async () => answer && { report: answer });
  const test = vi.fn(async (): Promise<boolean> => false);
  const make = (busy = false) =>
    createRulesWatch({
      read,
      test,
      busy: () => busy,
      show: (value) => shown.push(value),
    });

  beforeEach(() => {
    vi.useFakeTimers();
    vi.stubGlobal('document', page);
    page.hidden = false;
    shown = [];
    answer = recorded('fine');
    [read, test].forEach((mock) => mock.mockClear());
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

  it('has the server of a rule at rest tested by the selector, and reads what came of it', async () => {
    answer = waiting('a');
    test.mockImplementationOnce(async () => {
      answer = recorded('fine');
      return false;
    });
    const watch = make();
    watch.start();
    await vi.advanceTimersByTimeAsync(0);
    expect(test).toHaveBeenCalledExactlyOnceWith('a-out');
    expect(read).toHaveBeenCalledTimes(2);
    expect(shown[1].answer?.report.rules![0].state).toBe('answers');
    // and goes on at the ordinary pace
    await vi.advanceTimersByTimeAsync(RULES_IDLE_MS);
    expect(read).toHaveBeenCalledTimes(3);
    watch.stop();
  });

  it('shows the answer of the backend as it is: it keeps no result of its own', async () => {
    answer = waiting('a');
    const watch = make();
    watch.start();
    await vi.advanceTimersByTimeAsync(9000);
    shown.forEach((item) => expect(item.answer!.report).toEqual(answer));
    watch.stop();
  });

  it('makes one test at a time, and goes on to the next rule at once', async () => {
    answer = waiting('a', 'b');
    let end: (round: boolean) => void = () => undefined;
    test.mockImplementationOnce(() => new Promise((done) => (end = done)));
    const watch = make();
    watch.start();
    await vi.advanceTimersByTimeAsync(0);
    watch.refresh();
    await vi.advanceTimersByTimeAsync(9000);
    expect(test.mock.calls).toEqual([['a-out']]);
    end(false);
    await vi.advanceTimersByTimeAsync(0);
    expect(test.mock.calls).toEqual([['a-out'], ['b-out']]);
    watch.stop();
  });

  it('reads every 5 s for half a minute when the backend began a round', async () => {
    answer = waiting('a');
    test.mockResolvedValueOnce(true);
    const watch = make();
    watch.start();
    await vi.advanceTimersByTimeAsync(0);
    answer = recorded('fine');
    read.mockClear();
    await vi.advanceTimersByTimeAsync(ROUND_WAIT_MS);
    expect(read).toHaveBeenCalledTimes(ROUND_WAIT_MS / RULES_ROUND_MS);
    read.mockClear();
    await vi.advanceTimersByTimeAsync(RULES_IDLE_MS);
    expect(read).toHaveBeenCalledTimes(1);
    watch.stop();
  });

  it('tells that it checks until its first test is back', async () => {
    answer = waiting('a');
    let end: (round: boolean) => void = () => undefined;
    test.mockImplementationOnce(() => new Promise((done) => (end = done)));
    const watch = make();
    watch.start();
    await vi.advanceTimersByTimeAsync(9000);
    watch.refresh();
    await vi.advanceTimersByTimeAsync(0);
    expect(shown.map((item) => item.checking)).toEqual([true, true]);
    answer = recorded('fine');
    end(false);
    await vi.advanceTimersByTimeAsync(0);
    expect(shown.map((item) => item.checking)).toEqual([true, true, false]);
    watch.stop();
  });

  it('does not repeat a test the account may not make, nor wait for it', async () => {
    answer = waiting('a');
    test.mockRejectedValueOnce(new Error('Access denied'));
    const watch = make();
    watch.start();
    await vi.advanceTimersByTimeAsync(9000);
    expect(test).toHaveBeenCalledOnce();
    expect(shown[shown.length - 1].checking).toBe(false);
    watch.stop();
  });

  // a working server chosen by hand is tested by nobody else: its result is due after one interval and
  // old 15 s later, and the page looks every 15 s
  it('has a server tested before its result is old', async () => {
    let tested = Date.now();
    const interval = 60;
    read.mockImplementation(async () => {
      const report = waiting('a');
      const [rule] = report.rules!;
      const age = Math.floor((Date.now() - tested) / 1000);
      Object.assign(report, { interval_s: interval });
      Object.assign(rule, {
        state: age > interval + 15 ? 'old' : 'answers',
        test_due: age >= interval,
        now: { ...rule.now, result: age > interval + 15 ? 'old' : 'answer' },
      });
      return { report };
    });
    test.mockImplementation(async () => {
      await new Promise((done) => setTimeout(done, 300));
      tested = Date.now();
      return false;
    });
    // whatever the moment the page was opened at after the last test
    for (const opened of [1000, 14900, 31000, 59000]) {
      const watch = make();
      tested = Date.now() - opened;
      shown = [];
      watch.start();
      await vi.advanceTimersByTimeAsync(10 * 60000);
      watch.stop();
      expect(shown.length).toBeGreaterThan(40);
      expect(
        shown.filter((item) => item.answer!.report.rules![0].state === 'old'),
      ).toHaveLength(0);
    }
    read.mockImplementation(async () => answer && { report: answer });
    test.mockImplementation(async () => false);
  });
});
