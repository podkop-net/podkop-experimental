import { afterEach, beforeEach, describe, expect, it, vi } from 'vitest';
import type { Podkop } from '../types';
import { FakeNode } from './viewHarness';

// what the bar tells of the things left out of the settings in use, from one visit of the page to the next

// the answers of get_status, one for each time it is asked
let answers: Promise<Podkop.GetStatus>[] = [];
vi.mock('../methods', () => ({
  PodkopShellMethods: {
    getStatus: async () => ({ success: true, data: await answers.shift() }),
  },
}));
vi.mock('../services', () => ({ logger: { warn: () => {} } }));
vi.mock('../../helpers', () => ({ withTimeout: (p: Promise<unknown>) => p }));

const told: unknown[] = [];
vi.mock('../notices', async (original) => ({
  ...(await original<object>()),
  tellNotices: (last: unknown) => told.push(last),
  tellStaged: () => {},
}));

const { createApplyBar, REPAIR_POLL_MS } = await import('../applyBar');

class Element extends FakeNode {
  style = {};
  setAttribute(name: string, value: string) {
    this.attrs[name] = value;
  }
  removeChild(child: FakeNode) {
    this.children = this.children.filter((known) => known !== child);
  }
}

class Storage {
  kept: Record<string, string> = {};
  getItem = (key: string) => this.kept[key] ?? null;
  setItem = (key: string, value: string) => void (this.kept[key] = value);
  removeItem = (key: string) => void delete this.kept[key];
}

let session: Storage;

beforeEach(() => {
  told.length = 0;
  session = new Storage();
  vi.stubGlobal('sessionStorage', session);
  vi.stubGlobal('localStorage', new Storage());
  vi.stubGlobal('document', { addEventListener: () => {} });
  vi.stubGlobal('ui', {});
  vi.stubGlobal('uci', { changes: async () => ({}) });
  vi.stubGlobal(
    'E',
    (tag: string, attrs: never, children: unknown) =>
      new Element(tag, attrs, children),
  );
});

const settle = () => new Promise((resolve) => setTimeout(resolve, 0));

function status(at: string, section?: string): Podkop.GetStatus {
  const notices = section ? [{ code: 'rule_no_list', section, count: 1 }] : [];
  return {
    enabled: 1,
    status: 'enabled',
    backend: true,
    last: { ok: true, message: 'applied', left_out: notices.length, notices },
    last_at: at,
  } as Podkop.GetStatus;
}

// a visit of the page, at which the router answers so
async function visit(...replies: (Podkop.GetStatus | Promise<never>)[]) {
  answers = replies.map((reply) => Promise.resolve(reply));
  const bar = createApplyBar({
    saveApply: () => {},
    place: () => ({ heading: '' }),
  }) as unknown as Element;
  await settle();
  return bar;
}

const kind = (bar: Element) => bar.getAttribute('data-kind');

describe('what is left out of the settings in use', () => {
  it('is told until it is dismissed, and again when it is something else', async () => {
    const bar = await visit(status('2026-12-23T01:00:00Z', 'rule1'));
    expect(kind(bar)).toBe('left');
    const dismiss = bar.querySelectorAll('button')[1];
    dismiss.emit('click');
    await settle();
    expect(kind(bar)).toBe('none');
    // the same after a later start of podkop
    expect(kind(await visit(status('2026-12-23T02:00:00Z', 'rule1')))).toBe(
      'none',
    );
    expect(kind(await visit(status('2026-12-23T03:00:00Z', 'rule2')))).toBe(
      'left',
    );
  });

  it('is that of the newest result, whichever answer comes last', async () => {
    session.setItem(
      'podkop-apply',
      JSON.stringify({
        started: Date.now(),
        base: '2026-12-23T01:00:00Z',
        backend: true,
      }),
    );
    let late: (value: never) => void = () => {};
    const old = new Promise<never>((resolve) => (late = resolve));
    // asked by the wait for the apply, and by the page that loads
    const bar = await visit(status('2026-12-23T02:00:00Z', 'rule1'), old);
    expect(kind(bar)).toBe('applied');
    late(status('2026-12-23T01:00:00Z') as never);
    await settle();
    expect(told).toHaveLength(1);
    expect(told[0]).toMatchObject({ left_out: 1 });
  });
});

describe('an apply podkop could finish only in part', () => {
  afterEach(() => vi.useRealTimers());

  it('is followed until podkop has set up the rest, without a reload of the page', async () => {
    vi.useFakeTimers({ now: Date.parse('2026-12-23T01:00:05Z') });
    session.setItem(
      'podkop-apply',
      JSON.stringify({
        started: Date.now() - 4000,
        base: '2026-12-23T00:00:00Z',
        backend: true,
      }),
    );
    const inPart = {
      ...status('2026-12-23T01:00:02Z'),
      last: {
        ok: false,
        code: 'incomplete',
        message:
          'sing-box runs the settings, but podkop could not set up the firewall: x; it is tried again by itself',
      },
    } as Podkop.GetStatus;
    answers = [inPart, inPart, inPart, status('2026-12-23T01:00:35Z')].map(
      (reply) => Promise.resolve(reply),
    );
    const bar = createApplyBar({
      saveApply: () => {},
      place: () => ({ heading: '' }),
    }) as unknown as Element;
    await vi.advanceTimersByTimeAsync(0);
    expect(kind(bar)).toBe('incomplete');
    await vi.advanceTimersByTimeAsync(REPAIR_POLL_MS);
    expect(kind(bar)).toBe('incomplete');
    await vi.advanceTimersByTimeAsync(REPAIR_POLL_MS);
    expect(kind(bar)).toBe('applied');
    // and nothing is asked any more
    await vi.advanceTimersByTimeAsync(10 * REPAIR_POLL_MS);
    expect(answers).toHaveLength(0);
    expect(kind(bar)).toBe('applied');
  });
});
