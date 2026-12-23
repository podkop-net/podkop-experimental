import { afterEach, beforeEach, describe, expect, it, vi } from 'vitest';
import { store } from '../../../services/store.service';

// The windows of the diagnostics tab whose answer comes later: they never take the place of a window the
// user is in. What is on the page is told by the class of LuCI on the body and what its window holds.

const page = vi.hoisted(() => ({
  toasts: [] as string[],
  logs: vi.fn(),
}));

vi.mock('../../../../helpers/showToast', () => ({
  showToast: (message: string) => page.toasts.push(message),
}));
vi.mock('../../../services', async () => {
  const { store } = await import('../../../services/store.service');
  return { store, logger: { error: () => {} } };
});
vi.mock('../../../methods', () => ({
  PodkopShellMethods: { checkLogs: page.logs },
}));
vi.mock('../../../../partials', () => ({
  renderModal: (text: string) => text,
}));

import { openWhenFree } from '../../answerWindow';
import { showLog } from '../showLog';

// the window on the page: none, a report of podkop, or another (the window of a rule)
let shown: 'none' | 'report' | 'form' = 'none';
const openTab = (current: string) =>
  store.set({ tabService: { current, all: ['diagnostic', 'section'] } });

describe('a window whose answer comes later', () => {
  const open = vi.fn();

  beforeEach(() => {
    vi.useFakeTimers();
    page.toasts = [];
    open.mockReset();
    shown = 'none';
    openTab('diagnostic');
    vi.stubGlobal('document', {
      body: { classList: { contains: () => shown !== 'none' } },
      querySelector: () => (shown === 'report' ? {} : null),
    });
    vi.stubGlobal('ui', { showModal: open });
  });
  afterEach(() => {
    vi.useRealTimers();
    vi.unstubAllGlobals();
  });

  it('opens at once on its tab, over a report too', () => {
    openWhenFree('diagnostic', open, 'there');
    shown = 'report';
    openWhenFree('diagnostic', open, 'there');
    expect(open).toHaveBeenCalledTimes(2);
    expect(page.toasts).toEqual([]);
  });

  it('waits for the window of a rule and for its tab, and opens once', () => {
    openTab('section');
    shown = 'form';
    openWhenFree('diagnostic', open, 'there');
    expect(page.toasts).toEqual(['there']);
    vi.advanceTimersByTime(60000);
    // the window is closed, on the tab of the rules
    shown = 'none';
    vi.advanceTimersByTime(60000);
    // another one on the right tab: LuCI's list of the changes
    openTab('diagnostic');
    shown = 'form';
    vi.advanceTimersByTime(60000);
    expect(open).not.toHaveBeenCalled();
    shown = 'none';
    vi.advanceTimersByTime(60000);
    expect(open).toHaveBeenCalledTimes(1);
  });

  it('is the newest of two', () => {
    const older = vi.fn();
    openTab('section');
    openWhenFree('diagnostic', older, 'there');
    openWhenFree('diagnostic', open, 'there');
    openTab('diagnostic');
    vi.advanceTimersByTime(60000);
    expect(older).not.toHaveBeenCalled();
    expect(open).toHaveBeenCalledTimes(1);
  });

  it('is not the log of now for a user who has gone on', async () => {
    page.logs.mockResolvedValue({ success: true, data: 'a line' });
    await showLog('diagnostic');
    expect(open).toHaveBeenCalledTimes(1);
    shown = 'form';
    await showLog('diagnostic');
    shown = 'none';
    openTab('section');
    await showLog('diagnostic');
    expect(open).toHaveBeenCalledTimes(1);
  });
});
