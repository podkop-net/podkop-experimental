import { readFileSync } from 'node:fs';
import { join } from 'node:path';
import { describe, expect, it, vi } from 'vitest';
import { VIEWS } from './viewHarness';

// stage() of view/podkop/podkop.js: what is typed on the page is staged before a window of a
// source or of a rule opens, because the window draws the page again from the staged settings.

class DummyValue {}
class GridSection {}
class SectionValue {}

type Fields = Record<string, { saved?: string; shown: string }>;

// an option of LuCI: cfgvalue() is what the form holds of the settings, set by a second argument
function field(name: string, { saved, shown }: Fields[string]) {
  let held: unknown = saved;
  return {
    option: name,
    isActive: () => true,
    cfgvalue: (_section_id: string, ...value: unknown[]) => {
      if (value.length) held = value[0];
      return held;
    },
    formvalue: () => shown,
    parse: vi.fn(() => Promise.resolve()),
  };
}

function stageOf(children: unknown[]) {
  const text = readFileSync(join(VIEWS, 'podkop.js'), 'utf8').replace(
    /return view\.extend\(EntryPoint\);\s*$/,
    'return stage;',
  );
  const stage = new Function('form', text)({
    DummyValue,
    GridSection,
    SectionValue,
  }) as (map: unknown) => Promise<unknown>;
  const save = vi.fn(() => Promise.resolve());
  return stage({ checkDepends: () => {}, children, data: { save } });
}

describe('what is staged before a window opens', () => {
  it('has the fields the user changed, those of a table inside the tab too', async () => {
    const same = field('dns_mode', { saved: 'order', shown: 'order' });
    const typed = field('dns_rewrite_ttl', { saved: '60', shown: '30' });
    const type = field('type', { saved: 'udp', shown: 'udp' });
    const server = field('server', { saved: '77.88.8.8', shown: '9.9.9.9' });
    const table = Object.assign(new SectionValue(), {
      isActive: () => true,
      cfgvalue: () => undefined,
      formvalue: () => undefined,
      parse: vi.fn(),
      subsection: { cfgsections: () => ['row'], children: [type, server] },
    });
    await stageOf([
      {
        sectiontype: 'settings',
        cfgsections: () => ['settings'],
        children: [table, same, typed],
      },
    ]);
    expect(typed.parse).toHaveBeenCalledWith('settings');
    expect(server.parse).toHaveBeenCalledWith('row');
    [same, type, table].forEach(({ parse }) =>
      expect(parse).not.toHaveBeenCalled(),
    );
  });

  it('is what the form holds then: a value typed back later differs from it and is written', async () => {
    const typed = field('server', { saved: '77.88.8.8', shown: '8.8.8.8' });
    const wrong = field('dns_rewrite_ttl', { saved: '60', shown: '1.5' });
    wrong.parse.mockRejectedValue(new Error('not a number'));
    await stageOf([
      {
        sectiontype: 'settings',
        cfgsections: () => ['settings'],
        children: [typed, wrong],
      },
    ]);
    expect(typed.cfgvalue('settings')).toBe('8.8.8.8');
    // what did not pass its check is not staged
    expect(wrong.cfgvalue('settings')).toBe('60');
  });
});
