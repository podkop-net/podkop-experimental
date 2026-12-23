import { afterEach, beforeEach, describe, expect, it, vi } from 'vitest';
import type { RuleBlock } from '../helpers/ruleBlock';

// the dashboard of a page that was open while another page applied other settings

type Tab = { mount: () => void; unmount: () => void };
type Sections = Record<string, Record<string, unknown>>;
const page = vi.hoisted(() => ({
  tab: undefined as Tab | undefined,
  blocks: [] as RuleBlock[],
  rules: vi.fn(),
  lists: vi.fn(),
}));

vi.mock('../../tabController', () => ({
  createTabController: (tab: Tab) => {
    page.tab = tab;
    return () => {};
  },
}));
vi.mock('../../../methods', () => ({
  CustomPodkopMethods: {
    getRules: page.rules,
    getDashboardSections: page.lists,
    getVerdicts: async () => undefined,
    getStats: async () => undefined,
  },
  PodkopShellMethods: {},
}));
vi.mock('../../../services', async () => {
  const { store } = await import('../../../services/store.service');
  return { store, logger: { error: () => {}, warn: () => {} } };
});
vi.mock('../helpers/openRules', () => ({
  readOpenRules: () => ['rule1'],
  keepOpenRules: () => {},
}));
vi.mock('../helpers/drawKeyed', () => ({
  createKeyedDrawing: () => (_: unknown, parts: { draw: () => unknown }[]) => {
    page.blocks = [];
    parts.forEach((part) => part.draw());
  },
}));
vi.mock('../helpers/keepFocus', () => ({
  keepFocus: (_: unknown, draw: () => void) => draw(),
}));
vi.mock('../../../../helpers', () => ({
  preserveScrollForPage: (draw: () => void) => draw(),
}));
vi.mock('../partials', () => ({
  renderRates: () => [],
  renderRule: ({ block }: { block: RuleBlock }) => page.blocks.push(block),
  renderStatus: () => {},
  renderSections: () => {},
}));
vi.mock('../serverWindow', () => ({
  createServerWindow: () => ({ update: () => {}, isOpen: () => false }),
}));

import '../initController';

const section = (name: string, type: string, options = {}) => ({
  [name]: { '.name': name, '.type': type, ...options },
});
const servers = {
  ...section('src1', 'source', { type: 'links', link: ['socks5://h:1'] }),
  ...section('row1', 'member', { section: 'main', source: 'src1' }),
};
const opened: Sections = { ...section('main', 'section'), ...servers };
const elsewhere: Sections = {
  ...opened,
  ...section('rule1', 'section', { label: 'Phone rule' }),
  ...section('row2', 'member', { section: 'rule1', source: 'src1' }),
};

const report = (names: string[], last_at: string) => ({
  status: { running: true, last: { ok: true, message: '' }, last_at },
  rules: names.map((rule) => ({
    rule,
    name: rule,
    exit: 'servers',
    state: 'answers',
    mode: 'fastest',
    servers: { all: 1, answer: 1, silent: 0, old: 0, untested: 0 },
    now: { tag: 'a', kind: 'server', result: 'answer', delay: 40 },
  })),
});

describe('settings another page applied', () => {
  const callLoad = vi.fn();
  // uci.js as far as the dashboard reads it
  const fakeUci = (values: Sections) => ({
    state: { values: { podkop: values } },
    load: async () => 'podkop',
    sections: () => Object.values(values),
    get: (_config: string, name: string) => values[name],
    callLoad,
  });

  beforeEach(() => {
    vi.useFakeTimers();
    vi.stubGlobal('document', {
      hidden: false,
      addEventListener: () => {},
      removeEventListener: () => {},
      getElementById: () => ({
        replaceChildren: () => {},
        classList: { toggle: () => {} },
      }),
    });
    callLoad.mockReset();
    page.lists.mockReset().mockResolvedValue({ success: true, data: [] });
  });

  afterEach(() => {
    page.tab!.unmount();
    vi.useRealTimers();
    vi.unstubAllGlobals();
  });

  it('are those the rules are shown by', async () => {
    vi.stubGlobal('uci', fakeUci(opened));
    callLoad.mockResolvedValue(opened);
    page.rules.mockResolvedValue(report(['main'], '08:00'));
    page.tab!.mount();
    await vi.advanceTimersByTimeAsync(20000);
    expect(page.blocks.map((block) => block.rule)).toEqual(['main']);
    // read once after an apply, not with every answer
    expect(callLoad).toHaveBeenCalledTimes(1);

    callLoad.mockRejectedValueOnce(new Error('timed out'));
    callLoad.mockResolvedValue(elsewhere);
    page.rules.mockResolvedValue(report(['main', 'rule1'], '08:05'));
    const lists = page.lists.mock.calls.length;
    await vi.advanceTimersByTimeAsync(31000);
    const block = page.blocks.find(({ rule }) => rule === 'rule1');
    expect(block).toMatchObject({ notes: [], servers: true });
    expect(callLoad).toHaveBeenCalledTimes(3);
    expect(page.lists.mock.calls.length).toBeGreaterThan(lists);
  });

  it('give way to those the page loads itself later', async () => {
    vi.stubGlobal('uci', fakeUci(opened));
    callLoad.mockResolvedValue(elsewhere);
    page.rules.mockResolvedValue(report(['main', 'rule1'], '09:00'));
    page.tab!.mount();
    await vi.advanceTimersByTimeAsync(1000);
    expect(page.blocks.map(({ notes }) => notes)).toEqual([[], []]);
    page.tab!.unmount();
    // rule1 deleted here and saved: LuCI has loaded the settings anew
    vi.stubGlobal('uci', fakeUci({ ...opened }));
    page.tab!.mount();
    await vi.advanceTimersByTimeAsync(1000);
    expect(
      page.blocks.find(({ rule }) => rule === 'rule1')?.notes,
    ).toMatchObject([
      {
        text: 'not applied yet: the settings switch this rule off or delete it',
      },
    ]);
  });
});
