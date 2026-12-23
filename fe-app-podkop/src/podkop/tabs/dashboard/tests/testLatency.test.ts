import { afterEach, beforeEach, describe, expect, it, vi } from 'vitest';

// what the page reads after a press on "Test latency"

type Tab = { mount: () => void; unmount: () => void };
const page = vi.hoisted(() => ({
  tab: undefined as Tab | undefined,
  press: undefined as (() => Promise<void>) | undefined,
  verdicts: vi.fn(),
  group: vi.fn(),
  server: vi.fn(),
}));

vi.mock('../../tabController', () => ({
  createTabController: (tab: Tab) => {
    page.tab = tab;
    return () => {};
  },
}));
vi.mock('../../../methods/custom/getConfigModel', () => ({
  getConfigModel: async () => ({ rules: [], sources: [], members: [] }),
}));
vi.mock('../../../methods', () => ({
  CustomPodkopMethods: {
    getRules: async () => ({
      status: { running: true, last: { ok: true, message: '' } },
      rules: [
        { section: 'main', name: 'main', state: 'works', mode: 'fastest' },
      ],
    }),
    getDashboardSections: async () => ({
      success: true,
      data: [
        {
          rule: 'main',
          code: 'main-out',
          outbounds: [
            // (tested long ago: the results of a round under way are still to come)
            {
              code: 'a',
              displayName: 'a',
              type: 'VLESS',
              test: { result: 'passed', age_s: 900 },
            },
            { code: 'b', displayName: 'b', type: 'VLESS' },
          ],
        },
      ],
    }),
    getVerdicts: page.verdicts,
    getStats: async () => undefined,
  },
  PodkopShellMethods: {
    getClashApiGroupLatency: page.group,
    getClashApiProxyLatency: page.server,
  },
}));
vi.mock('../../../services', async () => {
  const { store } = await import('../../../services/store.service');
  return { store, logger: { error: () => {}, warn: () => {} } };
});
vi.mock('../helpers/openRules', () => ({
  readOpenRules: () => ['main'],
  keepOpenRules: () => {},
}));
vi.mock('../helpers/ruleBlock', () => ({
  ruleBlocks: () => [{ rule: 'main', servers: true }],
  shownNumbers: () => '',
}));
vi.mock('../helpers/drawKeyed', () => ({
  createKeyedDrawing: () => (_: unknown, parts: { draw: () => unknown }[]) =>
    parts.forEach((part) => part.draw()),
}));
vi.mock('../helpers/keepFocus', () => ({
  keepFocus: (_: unknown, draw: () => void) => draw(),
}));
vi.mock('../../../../helpers', () => ({
  preserveScrollForPage: (draw: () => void) => draw(),
}));
vi.mock('../partials', () => ({
  renderRates: () => {},
  renderRule: () => {},
  renderStatus: () => {},
  renderSections: (drawn: { onTestLatency: () => Promise<void> }) => {
    page.press = drawn.onTestLatency;
  },
}));
vi.mock('../serverWindow', () => ({
  createServerWindow: () => ({ update: () => {}, isOpen: () => false }),
}));

import '../initController';

describe('Test latency', () => {
  beforeEach(() => {
    vi.useFakeTimers();
    const container = {
      replaceChildren: () => {},
      classList: { toggle: () => {} },
    };
    vi.stubGlobal('document', {
      hidden: false,
      activeElement: null,
      addEventListener: () => {},
      removeEventListener: () => {},
      getElementById: () => container,
    });
    vi.stubGlobal('uci', { get: () => undefined });
    page.verdicts.mockReset().mockResolvedValue({
      verdicts: {},
      servers: {},
      queued: [],
      noprobe: [],
    });
  });

  afterEach(() => {
    page.tab!.unmount();
    vi.useRealTimers();
    vi.unstubAllGlobals();
  });

  // the verdict "no answer" of a server that answers again is over with the test: its chip stood beside the
  // new number until the next turn of the detector, 15 s at most
  it('reads the verdicts again with the numbers', async () => {
    page.group.mockResolvedValue({ success: true, data: { a: 42, b: 50 } });
    page.tab!.mount();
    await vi.advanceTimersByTimeAsync(10);
    expect(page.press).toBeDefined();
    const before = page.verdicts.mock.calls.length;
    page.press!();
    await vi.advanceTimersByTimeAsync(10);
    expect(page.verdicts.mock.calls.length).toBe(before + 1);
  });

  it('reads them with the numbers of a round that was under way, too', async () => {
    page.group.mockResolvedValue({ success: true, data: {} });
    page.server.mockResolvedValue({
      success: true,
      data: { result: 'passed' },
    });
    page.tab!.mount();
    await vi.advanceTimersByTimeAsync(10);
    const before = page.verdicts.mock.calls.length;
    page.press!();
    await vi.advanceTimersByTimeAsync(5050);
    expect(page.verdicts.mock.calls.length).toBe(before + 2);
  });
});
