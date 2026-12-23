import { beforeEach, describe, expect, it, vi } from 'vitest';
import type { StoreType } from '../../../services';

type Widget = StoreType['bitTorrentWidget'];
type Tab = { mount: () => void; unmount: () => void };

const page = vi.hoisted(() => ({
  tab: undefined as Tab | undefined,
  widget: { loading: true, failed: false } as Widget,
  listeners: new Set<(...args: unknown[]) => void>(),
  ask: vi.fn(),
  reset: vi.fn(),
}));

vi.mock('../../tabController', () => ({
  createTabController: (tab: Tab) => {
    page.tab = tab;
    return () => {};
  },
}));
vi.mock('../../../methods', () => ({
  CustomPodkopMethods: {
    getBitTorrent: page.ask,
    resetBitTorrent: page.reset,
  },
}));
vi.mock('../../../services', () => ({
  store: {
    get: () => ({ bitTorrentWidget: page.widget }),
    set: (next: { bitTorrentWidget: Widget }) => {
      page.widget = next.bitTorrentWidget;
      page.listeners.forEach((listener) => listener(null, null, next));
    },
    subscribe: (listener: () => void) => page.listeners.add(listener),
    unsubscribe: (listener: () => void) => page.listeners.delete(listener),
    reset: () => (page.widget = { loading: true, failed: false }),
  },
}));
const drawn = vi.hoisted(() => vi.fn());
vi.mock('../renderBitTorrent', () => ({ renderBitTorrent: drawn }));

import '../initController';

describe('the statistics of the tab BitTorrent', () => {
  beforeEach(() => {
    vi.useFakeTimers();
    page.ask.mockReset().mockResolvedValue({ mode: 'bypass' });
    page.reset.mockReset().mockResolvedValue({ mode: 'bypass', reset_at: 1 });
    drawn.mockReset();
    vi.stubGlobal('document', {
      hidden: false,
      getElementById: () => ({ replaceChildren: () => {} }),
    });
  });

  it('are asked at once and every 5 s, only while the tab is open and seen', async () => {
    page.tab!.mount();
    await vi.advanceTimersByTimeAsync(0);
    expect(page.ask).toHaveBeenCalledTimes(1);
    expect(page.widget).toEqual({
      loading: false,
      failed: false,
      data: { mode: 'bypass' },
    });
    await vi.advanceTimersByTimeAsync(10_000);
    expect(page.ask).toHaveBeenCalledTimes(3);
    (document as { hidden: boolean }).hidden = true;
    await vi.advanceTimersByTimeAsync(10_000);
    expect(page.ask).toHaveBeenCalledTimes(3);
    (document as { hidden: boolean }).hidden = false;
    page.tab!.unmount();
    await vi.advanceTimersByTimeAsync(20_000);
    expect(page.ask).toHaveBeenCalledTimes(3);
    expect(page.listeners.size).toBe(0);
  });

  it('tell that there is no answer, and count again at the press of the button', async () => {
    page.ask.mockResolvedValue(undefined);
    page.tab!.mount();
    await vi.advanceTimersByTimeAsync(0);
    expect(page.widget).toMatchObject({ failed: true });
    const [, countAgain] = drawn.mock.lastCall!;
    await (countAgain as () => Promise<void>)();
    expect(page.reset).toHaveBeenCalledOnce();
    expect(page.widget).toMatchObject({
      failed: false,
      data: { reset_at: 1 },
    });
    page.tab!.unmount();
  });
});
