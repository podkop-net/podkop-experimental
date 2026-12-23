import { readFileSync } from 'node:fs';
import { join } from 'node:path';
import { describe, expect, it, vi } from 'vitest';
import { RESERVED_NAMES } from '../sources';
import { FakeUci, Settings, VIEWS } from './viewHarness';

// "Add" of the lists of sources and rules (gridSection() of view/podkop/podkop.js): the name the new
// section gets. The page holds the settings it was opened with; the router may have more since.

type Fn = (...args: unknown[]) => unknown;

async function added(
  prefix: string,
  page: Settings,
  router: () => Promise<Settings | null>,
): Promise<string> {
  const text = readFileSync(join(VIEWS, 'podkop.js'), 'utf8').replace(
    /return view\.extend\(EntryPoint\);\s*$/,
    'return gridSection;',
  );
  const uci = Object.assign(new FakeUci(page), {
    callLoad: router,
    save: () => Promise.resolve(),
  });
  class GridSection {
    renderMoreOptionsModal(name: string) {
      return name;
    }
  }
  const gridSection = new Function('form', 'uci', 'main', text)(
    { GridSection },
    uci,
    { RESERVED_NAMES, heldSettings: () => null },
  ) as Fn;
  const grid: Record<string, unknown> = {
    sectiontype: 'section',
    map: { checkDepends: () => {}, children: [], data: uci },
  };
  gridSection(grid, prefix, {});
  return (await (grid.handleAdd as Fn).call(grid)) as string;
}

const rule = { '.type': 'section' };

describe('the name of a new source or rule', () => {
  it('is none another page has given since this one was opened', async () => {
    const page = { main: rule };
    const router = { main: rule, rule1: rule };
    expect(await added('rule', page, async () => router)).toBe('rule2');
    expect(
      await added('src', page, async () => ({
        src1: { '.type': 'source' },
        row: { '.type': 'member', section: 'main', source: 'src2' },
        src3: { '.type': 'source', outbound_json: '{"detour":"src4"}' },
      })),
    ).toBe('src5');
  });

  it('is none the page holds and the router does not know yet', async () => {
    const page = {
      rule1: rule,
      row: { '.type': 'member', section: 'rule2', source: 'src1' },
    };
    expect(await added('rule', page, async () => ({}))).toBe('rule3');
  });

  it('is given without an answer of the router as well', async () => {
    const silent = vi.fn(() => Promise.reject(new Error('timed out')));
    expect(await added('rule', { rule1: rule }, silent)).toBe('rule2');
    expect(silent).toHaveBeenCalledWith('podkop');
    expect(await added('rule', { rule1: rule }, async () => null)).toBe(
      'rule2',
    );
  });
});
