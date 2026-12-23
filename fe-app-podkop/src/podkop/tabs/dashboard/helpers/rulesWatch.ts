import type { Podkop } from '../../../types';

// What the dashboard knows of the rules, and what it tests itself. The backend tells the state of
// each rule from its memory (the method rules) and tests nothing for it; two kinds of rules are
// tested by nobody but the page (lab record of the backend, 2026-12-23):
//
//   - a rule of one server without a fallback has no URL test: there is nothing to choose;
//   - a rule nothing went through for 30 minutes rests: the engine checks its servers no more, and a
//     server chosen by hand lets the URL test rest too, as its connections pass it by. Its servers
//     may be those of a rule in use, whose tests tell of them, but it stays on the one it had.
//
// So while the tab is open and seen, the page tests such a rule itself, at most once a rule and check
// interval, one test at a time. First a round of the rule (a request through every server of it):
// what it found is then in rules. After that, as long as its server in use answers, that server
// alone: a round of 48 servers once a minute is what the engine lets the rule rest for. When the one
// server does not answer, a round again, as others may. A round is over in 12 s, and a dead server over
// QUIC takes longer to give up: the engine keeps its old result then. When that is the one in use, it
// is tested alone after the round, and what the page found is what it shows.

// the last test of a rule by the page. The engine keeps no result of a single test for a server of a
// URL test, so the page keeps it: tag, and delay (0 for no answer)
export interface OwnTest {
  at: number;
  // a round of the rule was made since the tab opened
  round: boolean;
  // the last test was a round
  last?: 'round' | 'server';
  tag?: string;
  delay?: number;
}

export type OwnTests = Map<string, OwnTest>;

export interface DueTest {
  rule: string;
  kind: 'server' | 'round';
  // the server to test, and the selector of the rule a round is asked for by
  tag: string;
  selector: string;
  // the rule has a URL test: a server that does not answer calls for a round
  group: boolean;
}

// pageTests tells whether the page tests a rule itself when nobody else does: one that takes nothing
// has nothing to test for, and without a URL test there has to be a server to ask
function pageTests(rule: Podkop.RuleState): boolean {
  return (
    rule.exit === 'servers' &&
    !!rule.selector &&
    !rule.takes_nothing &&
    (!!rule.mode || rule.now?.kind === 'server')
  );
}

// isOld tells that nothing recent is known of where a rule goes: its results are old, or it answers by
// another server of its own, which a rule that shares it had tested, and that of the one in use is old
function isOld(rule: Podkop.RuleState): boolean {
  return rule.state === 'old' || rule.now?.result === 'old';
}

// dueKind is how a rule whose turn it is has to be tested, if at all. settled is the last state it had
// with a result of its time.
function dueKind(
  rule: Podkop.RuleState,
  own: OwnTest | undefined,
  settled: Podkop.RuleState | undefined,
  interval: number,
): DueTest['kind'] | undefined {
  const at = rule.now;
  if (!rule.mode) {
    return at?.result === 'untested' ||
      at?.result === 'old' ||
      (at?.age_s ?? 0) >= interval
      ? 'server'
      : undefined;
  }
  // others of its servers answer, by the tests of another rule, and its server in use failed one or
  // was not tested lately: a rule at rest leaves a dead server only after a round of its own
  if (
    (rule.state === 'answers' || rule.state === 'fallback') &&
    !rule.pinned &&
    at?.kind === 'server'
  ) {
    if (at.result === 'silent') return 'round';
    if (at.result === 'old') return 'server';
  }
  // (an untested one is in the first round of its URL test)
  if (rule.state !== 'old') return undefined;
  const passes =
    own?.round &&
    settled?.state === 'answers' &&
    at?.kind === 'server' &&
    at.tier === 0;
  return passes ? 'server' : 'round';
}

// dueTest is the next test the page has to make itself, if any: of the rule that waits for it longest.
// In the order of the settings the last rules had no turn at all where the tests of those before them
// fill the interval, as rounds of dead servers do (12 s each).
export function dueTest(
  report: Podkop.RulesReport,
  tests: OwnTests,
  settled: Map<string, Podkop.RuleState>,
  now: number,
): DueTest | undefined {
  const interval = report.interval_s ?? 0;
  if (!interval) return undefined;
  const last = (rule: Podkop.RuleState) => tests.get(rule.rule)?.at ?? 0;
  const rules = (report.rules ?? [])
    .filter(pageTests)
    .sort((a, b) => last(a) - last(b));
  let due: DueTest | undefined;
  for (const rule of rules) {
    const own = tests.get(rule.rule);
    const at = rule.now;
    const test = (kind: DueTest['kind'], group = !!rule.mode): DueTest => ({
      rule: rule.rule,
      kind,
      tag: at?.tag ?? '',
      selector: rule.selector!,
      group,
    });
    if (own && now - own.at < interval * 1000) {
      // the round just made told nothing of the server in use: that is asked before anything else
      if (
        own.last === 'round' &&
        own.tag !== at?.tag &&
        rule.state === 'old' &&
        at?.kind === 'server' &&
        at.result === 'old'
      )
        return test('server', false);
      continue;
    }
    if (due) continue;
    const kind = dueKind(rule, own, settled.get(rule.rule), interval);
    if (kind) due = test(kind);
  }
  return due;
}

// ownResult is what the page found itself of the server in use of a rule whose result in the engine
// is old: as good as a result of its URL test, for as long.
function ownResult(
  rule: Podkop.RuleState,
  own: OwnTest | undefined,
  freshFor: number,
  now: number,
): Podkop.RuleState | undefined {
  if (own?.delay === undefined || !rule.now || own.tag !== rule.now.tag)
    return undefined;
  const age = Math.floor((now - own.at) / 1000);
  if (age > freshFor) return undefined;
  // (others of its servers answer: its state stands)
  if (rule.state !== 'old') {
    return {
      ...rule,
      now: {
        ...rule.now,
        result: own.delay ? 'answer' : 'silent',
        delay: own.delay || undefined,
        age_s: age,
      },
    };
  }
  if (!own.delay) {
    return {
      ...rule,
      state: rule.pinned && rule.servers?.answer ? 'pinned_silent' : 'silent',
      now: { ...rule.now, result: 'silent', delay: undefined, age_s: age },
    };
  }
  if (rule.now.tier !== 0) return undefined;
  return {
    ...rule,
    state: 'answers',
    now: { ...rule.now, result: 'answer', delay: own.delay, age_s: age },
  };
}

// createRulesView keeps what the page shows of the rules. show() makes it of an answer of the
// backend: a rule whose results have just gone old keeps its last state until the page has tested
// it, as "does not answer" would else turn into "works" for the time of every test.
export function createRulesView() {
  const tests: OwnTests = new Map();
  const settled = new Map<string, Podkop.RuleState>();
  // when a rule was first seen with old results
  const oldSince = new Map<string, number>();

  return {
    tests,
    // a visit of the tab begins: its first test of a rule at rest is a round again
    begin() {
      tests.forEach((test) => (test.round = false));
      settled.clear();
      oldSince.clear();
    },
    due(report: Podkop.RulesReport, now: number) {
      return dueTest(report, tests, settled, now);
    },
    show(report: Podkop.RulesReport, now: number): Podkop.RulesReport {
      if (!report.rules) return report;
      const rules = report.rules.map((rule) => {
        if (!isOld(rule)) {
          oldSince.delete(rule.rule);
          if (rule.state && rule.state !== 'untested')
            settled.set(rule.rule, rule);
          return rule;
        }
        const own = tests.get(rule.rule);
        const found = ownResult(rule, own, report.fresh_s ?? 0, now);
        if (found) {
          oldSince.delete(rule.rule);
          settled.set(rule.rule, found);
          return found;
        }
        if (!oldSince.has(rule.rule)) oldSince.set(rule.rule, now);
        const last = settled.get(rule.rule);
        const tested = (own?.at ?? 0) > oldSince.get(rule.rule)!;
        // (another server in use now: the last state is not of it)
        if (!last || tested || last.now?.tag !== rule.now?.tag) return rule;
        return rule.state === 'old' ? last : { ...rule, now: last.now };
      });
      return { ...report, rules };
    },
    // whether a test of the page is still to tell of a rule that is shown with old results. One that was
    // tested since and is as it was is not waited for: the account may not be let to test.
    checking(shown: Podkop.RulesReport, now: number): boolean {
      const interval = (shown.interval_s ?? 0) * 1000;
      if (!interval) return false;
      return (shown.rules ?? []).some((rule) => {
        if (!isOld(rule) || !pageTests(rule)) return false;
        const at = tests.get(rule.rule)?.at;
        return (
          at === undefined ||
          (at <= (oldSince.get(rule.rule) ?? 0) && now - at >= interval)
        );
      });
    },
  };
}

// The pace: with the verdicts of the servers every 15 s, and every 2 s while the page waits for
// something that comes soon (podkop starts, a list is being downloaded, the first checks run, a router
// that did not answer), as it does while a check of a server runs.
export const RULES_IDLE_MS = 15000;
export const RULES_BUSY_MS = 2000;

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
  // a rule has old results only, and the page is about to test it
  checking?: boolean;
}

export interface RulesWatchOptions {
  read: () => Promise<RulesAnswer | undefined>;
  // a test of one server: its delay, 0 for no answer, undefined when the test was not made
  testServer: (tag: string) => Promise<number | undefined>;
  // a round of a rule by its selector; what it found is in the next answer
  testRound: (selector: string) => Promise<unknown>;
  // something is awaited: ask again soon
  busy: (answer: RulesAnswer) => boolean;
  show: (shown: RulesShown) => void;
}

// createRulesWatch asks for the state of the rules while the tab is open, tests what only the page
// tests, and shows what it knows. A read that fails shows the last answer as it was.
export function createRulesWatch(options: RulesWatchOptions) {
  const view = createRulesView();
  let running = false;
  let timer: ReturnType<typeof setTimeout> | undefined;
  let asking = false;
  let askAgain = false;
  let testing = false;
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
    if (answer) {
      // the page was hidden, or the router silent, for longer than a result counts: what was known of
      // the rules is as old, like at the first look
      if (now - shown.at > (answer.report.fresh_s ?? 0) * 1000) view.begin();
      const report = view.show(answer.report, now);
      shown = {
        failed: false,
        at: now,
        answer: { ...answer, report },
        checking: view.checking(report, now),
      };
    } else {
      shown = { ...shown, failed: true };
    }
    options.show(shown);
    if (askAgain) {
      askAgain = false;
      schedule(0);
      return;
    }
    schedule(!answer || options.busy(answer) ? RULES_BUSY_MS : RULES_IDLE_MS);
    if (answer) test(answer.report);
  }

  async function test(report: Podkop.RulesReport) {
    if (testing) return;
    const due = view.due(report, Date.now());
    if (!due) return;
    testing = true;
    const current = visit;
    let delay: number | undefined;
    let round = due.kind === 'round';
    if (due.kind === 'server')
      delay = await options.testServer(due.tag).catch(() => undefined);
    if (due.group && !delay) {
      if (running && current === visit) {
        round = true;
        await options.testRound(due.selector).catch(() => undefined);
      }
    }
    testing = false;
    if (!running || current !== visit) return;
    view.tests.set(due.rule, {
      at: Date.now(),
      round: round || !!view.tests.get(due.rule)?.round,
      last: round ? 'round' : 'server',
      ...(delay === undefined ? {} : { tag: due.tag, delay }),
    });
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
      view.begin();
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
