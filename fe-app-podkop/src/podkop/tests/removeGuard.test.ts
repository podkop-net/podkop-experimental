import { readFileSync } from 'node:fs';
import { join } from 'node:path';
import { afterEach, beforeEach, describe, expect, it, vi } from 'vitest';
import { guardRemoval, REMOVE_GUARD_MS } from '../removeGuard';
import { FakeUci, VIEWS } from './viewHarness';

// "Delete" pressed twice: when the list is drawn again another row is under the pointer.

let clock = 0;
const at = (timeStamp: number) => ({ timeStamp }) as Event;

beforeEach(() => {
  clock = 5000;
  vi.stubGlobal('performance', { now: () => clock });
});
afterEach(() => vi.unstubAllGlobals());

describe('guardRemoval', () => {
  it('removes nothing while a removal runs, and for a second after it', async () => {
    let done = () => {};
    const removed: string[] = [];
    const remove = guardRemoval((name: string, _event: Event) => {
      removed.push(name);
      return new Promise<void>((resolve) => (done = resolve));
    });
    const first = remove('a', at(5000));
    clock = 5400;
    await remove('b', at(5400));
    // the router was slow: the list is drawn again 3 s after the press
    clock = 8000;
    done();
    await first;
    clock = 8000 + REMOVE_GUARD_MS - 1;
    await remove('b', at(clock));
    expect(removed).toEqual(['a']);

    clock = 8000 + REMOVE_GUARD_MS;
    const second = remove('b', at(clock));
    done();
    await second;
    expect(removed).toEqual(['a', 'b']);
  });

  it('goes by the time of the finger: a press the page came to late meant the row that is gone', async () => {
    const remove = vi.fn();
    const guarded = guardRemoval(remove);
    await guarded('a', at(5000));
    clock = 7000;
    await guarded('b', at(5900));
    expect(remove).toHaveBeenCalledTimes(1);
  });

  it('lets the next one through after a removal that failed, and hands the failure on', async () => {
    const remove = vi.fn(() => Promise.reject(new Error('no answer')));
    const guarded = guardRemoval(remove);
    await expect(guarded()).rejects.toThrow('no answer');
    clock += REMOVE_GUARD_MS;
    await expect(guarded()).rejects.toThrow('no answer');
    expect(remove).toHaveBeenCalledTimes(2);
  });
});

describe('the lists of the rules and of the sources', () => {
  type Fn = (...args: unknown[]) => unknown;

  function list(main: Record<string, unknown>) {
    const text = readFileSync(join(VIEWS, 'podkop.js'), 'utf8').replace(
      /return view\.extend\(EntryPoint\);\s*$/,
      'return gridSection;',
    );
    const rule = { '.type': 'section' };
    const uci = Object.assign(
      new FakeUci({ main: rule, rule1: rule, rule2: rule }),
      { save: () => Promise.resolve() },
    );
    const gridSection = new Function('form', 'uci', 'main', text)(
      { GridSection: class {} },
      uci,
      main,
    ) as Fn;
    const grid: Record<string, unknown> = {
      sectiontype: 'section',
      map: {
        checkDepends: () => {},
        children: [],
        data: uci,
        load: () => Promise.resolve(),
        renderContents: () => {},
      },
    };
    const removed = vi.fn();
    gridSection(grid, 'rule', { removed });
    const press = (name: string) =>
      (grid.handleRemove as Fn).call(grid, name, at(clock));
    const left = () =>
      uci.sections('podkop', 'section').map((item) => item['.name']);
    return { press, left, removed };
  }

  it('lose one row for two presses, and the second row to a press a second later', async () => {
    const { press, left, removed } = list({ guardRemoval });
    await press('rule1');
    clock += 400;
    await press('main');
    expect(left()).toEqual(['main', 'rule2']);
    expect(removed).toHaveBeenCalledTimes(1);
    clock += REMOVE_GUARD_MS;
    await press('main');
    expect(left()).toEqual(['rule2']);
  });

  // right after an upgrade the browser may still hold the main.js of 0.8.28
  it('work where the bundle is older than the page', async () => {
    const { press, left } = list({});
    await press('rule1');
    expect(left()).toEqual(['main', 'rule2']);
  });
});
