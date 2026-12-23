import { beforeEach, describe, expect, it, vi } from 'vitest';

type State = { tabService: { current: string } };
type Listener = (next: State, prev: State, diff: Partial<State>) => void;

const page = vi.hoisted(() => ({
  state: { tabService: { current: '' } } as State,
  listeners: [] as Listener[],
  drawn: [] as (() => void)[],
}));

vi.mock('../../services', () => ({
  logger: { debug: () => {} },
  store: {
    get: () => page.state,
    subscribe: (listener: Listener) => page.listeners.push(listener),
  },
}));

// an element that LuCI has drawn: at once, or when the test says so
vi.mock('../../../helpers', () => ({
  onMount: (_id: string, previous?: unknown) =>
    previous === undefined
      ? Promise.resolve()
      : new Promise<void>((resolve) => page.drawn.push(resolve)),
}));

import { createTabController } from '../tabController';

const settle = () => new Promise((resolve) => setTimeout(resolve));

function openTab(name: string) {
  const prev = page.state;
  page.state = { tabService: { current: name } };
  page.listeners.forEach((listener) => listener(page.state, prev, page.state));
  return settle();
}

function tab() {
  let mounted = false;
  const mount = vi.fn(() => void (mounted = true));
  const unmount = vi.fn(() => void (mounted = false));
  const start = createTabController({
    name: 'mine',
    element: 'mine-page',
    mounted: () => mounted,
    mount,
    unmount,
  });
  return { start, mount, unmount };
}

describe('createTabController', () => {
  beforeEach(() => {
    page.state = { tabService: { current: 'source' } };
    page.listeners = [];
    page.drawn = [];
    vi.stubGlobal('document', { getElementById: () => ({}) });
  });

  it('works only while its tab is open', async () => {
    const { start, mount, unmount } = tab();
    await start();
    await settle();
    expect(mount).not.toHaveBeenCalled();
    await openTab('mine');
    expect(mount).toHaveBeenCalledOnce();
    await openTab('source');
    expect(unmount).toHaveBeenCalledOnce();
    await openTab('mine');
    expect(mount).toHaveBeenCalledTimes(2);
  });

  it('starts once, however often LuCI asks the field', async () => {
    const { start, mount } = tab();
    await start();
    await start();
    await start();
    expect(page.listeners).toHaveLength(1);
    await openTab('mine');
    expect(mount).toHaveBeenCalledOnce();
  });

  it('mounts again once on the page LuCI draws after a save', async () => {
    const { start, mount } = tab();
    await start();
    await openTab('mine');
    await start();
    await start();
    expect(page.drawn).toHaveLength(1);
    expect(mount).toHaveBeenCalledOnce();
    page.drawn[0]();
    await settle();
    expect(mount).toHaveBeenCalledTimes(2);
  });
});
