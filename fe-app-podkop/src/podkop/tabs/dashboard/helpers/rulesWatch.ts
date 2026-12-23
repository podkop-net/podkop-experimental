import type { Podkop } from '../../../types';

// What the dashboard knows of the rules. The backend tells the state of each rule from the results of
// the engine, and which rules nobody tests now: one that nothing went through for 30 minutes, one that
// stays on a server chosen by hand, and one of a single server. While the tab is open and seen, the page
// asks for a test of the server such a rule goes to, when the backend says it is due (test_due). It
// never asks for more: whether the other servers of the rule are worth a round is decided there. The
// result is the engine's, as every other, and the page keeps none of its own.

// dueRule is the rule whose test the page has to ask for, if any: of those that wait, the one it asked
// for longest ago, and none of them more than once a check interval. In the order of the settings the
// last ones had no turn where the tests of those before them fill the interval, as dead servers do.
export function dueRule(
  report: Podkop.RulesReport,
  // when the test of a rule was asked for, by its section
  asked: Map<string, number>,
  now: number,
): Podkop.RuleState | undefined {
  const interval = (report.interval_s ?? 0) * 1000;
  const last = (rule: Podkop.RuleState) =>
    asked.get(rule.rule) ?? Number.NEGATIVE_INFINITY;
  return (report.rules ?? [])
    .filter(
      (rule) => rule.test_due && rule.selector && now - last(rule) >= interval,
    )
    .sort((a, b) => last(a) - last(b))[0];
}

// checking tells whether a test the page asks for is still to tell of a rule that is shown with an old
// result. One that was asked for and came to nothing is not waited for: the account may not be let to.
function checking(
  report: Podkop.RulesReport,
  asked: Map<string, number>,
  testing: string | undefined,
  now: number,
): boolean {
  return (report.rules ?? []).some(
    (rule) =>
      rule.test_due &&
      (rule.state === 'old' || rule.now?.result === 'old') &&
      (rule.rule === testing ||
        dueRule({ ...report, rules: [rule] }, asked, now) !== undefined),
  );
}

// The pace: with the verdicts of the servers every 15 s, and every 2 s while the page waits for
// something that comes soon (podkop starts, a list is being downloaded, the first checks run, a router
// that did not answer), as it does while a check of a server runs. While a round of the backend runs its
// results come one by one within half a minute: every 5 s.
export const RULES_IDLE_MS = 15000;
export const RULES_BUSY_MS = 2000;
export const RULES_ROUND_MS = 5000;
export const ROUND_WAIT_MS = 30000;

// what the page read at once: the state of the rules, and what goes with it
export interface RulesAnswer {
  report: Podkop.RulesReport;
  // the states of the subscriptions, asked while a rule has no server
  subscriptions?: Podkop.SubscriptionState[];
  // BitTorrent is to go through a rule that cannot take it now: it goes as the other traffic
  bitTorrentRuleOff?: boolean;
}

export interface RulesShown {
  // the last read got no answer: what is shown is of the one before, if any
  failed: boolean;
  // when the answer came
  at: number;
  answer?: RulesAnswer;
  // a rule has old results only, and the test the page asks for has not told yet
  checking?: boolean;
}

export interface RulesWatchOptions {
  read: () => Promise<RulesAnswer | undefined>;
  // asks for a test of the server a rule goes to now, by its selector; tells whether the backend began a
  // round of all its servers
  test: (selector: string) => Promise<boolean>;
  // something is awaited: ask again soon
  busy: (answer: RulesAnswer) => boolean;
  show: (shown: RulesShown) => void;
}

// createRulesWatch asks for the state of the rules while the tab is open, has tested what only the page
// has tested, and shows what the backend says. A read that fails shows the last answer as it was.
export function createRulesWatch(options: RulesWatchOptions) {
  const asked = new Map<string, number>();
  let running = false;
  let timer: ReturnType<typeof setTimeout> | undefined;
  let asking = false;
  let askAgain = false;
  // the rule whose test runs, and until when the results of a round may come
  let testing: string | undefined;
  let roundUntil = 0;
  // counts the visits of the tab: an answer of an earlier one is dropped
  let visit = 0;
  let shown: RulesShown = { failed: false, at: 0 };

  function schedule(wait: number) {
    clearTimeout(timer);
    timer = setTimeout(ask, wait);
  }

  async function ask(): Promise<void> {
    if (!running) return;
    // the answer on its way may be of before what this call is for: once more after it
    if (asking) {
      askAgain = true;
      return;
    }
    if (document.hidden) {
      schedule(RULES_IDLE_MS);
      return;
    }
    asking = true;
    const current = visit;
    const answer = await options.read().catch(() => undefined);
    asking = false;
    if (!running || current !== visit) {
      askAgain = false;
      if (running) schedule(0);
      return;
    }
    const now = Date.now();
    shown = answer
      ? {
          failed: false,
          at: now,
          answer,
          checking: checking(answer.report, asked, testing, now),
        }
      : { ...shown, failed: true };
    options.show(shown);
    if (askAgain) {
      askAgain = false;
      schedule(0);
      return;
    }
    if (!answer || options.busy(answer)) schedule(RULES_BUSY_MS);
    else schedule(now < roundUntil ? RULES_ROUND_MS : RULES_IDLE_MS);
    if (answer) test(answer.report);
  }

  // one test at a time
  async function test(report: Podkop.RulesReport) {
    if (testing) return;
    const due = dueRule(report, asked, Date.now());
    if (!due) return;
    testing = due.rule;
    asked.set(due.rule, Date.now());
    const round = await options.test(due.selector!).catch(() => false);
    testing = undefined;
    if (round) roundUntil = Date.now() + ROUND_WAIT_MS;
    // what it found, and then the next test
    ask();
  }

  // a page that comes back from the background asks at once: its line may be of an hour ago
  function onVisibility() {
    if (!document.hidden) ask();
  }

  return {
    start() {
      if (!running) document.addEventListener('visibilitychange', onVisibility);
      running = true;
      visit++;
      askAgain = false;
      shown = { failed: false, at: 0 };
      schedule(0);
    },
    stop() {
      if (running)
        document.removeEventListener('visibilitychange', onVisibility);
      running = false;
      visit++;
      clearTimeout(timer);
      timer = undefined;
    },
    // after a press, or when something else tells that the state changed
    refresh: ask,
  };
}
