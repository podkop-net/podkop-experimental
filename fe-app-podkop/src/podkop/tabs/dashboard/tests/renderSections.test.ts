import { beforeAll, describe, expect, it, vi } from 'vitest';
import { renderDefaultState } from '../partials/renderSections';
import type { ISectionChecks } from '../partials/renderSections';
import type { OldTest } from '../helpers/testAge';
import type { IDetectWidget } from '../../../services';
import type { Podkop } from '../../../types';

interface Node {
  tag: string;
  attr: Record<string, unknown>;
  children: (Node | string)[];
  // the children came as one string, which real LuCI puts in as HTML
  bare: boolean;
}

function walk(node: Node | string, found: Node[] = []): Node[] {
  if (typeof node === 'string') return found;
  found.push(node);
  node.children.forEach((child) => walk(child, found));
  return found;
}

const byClass = (root: Node, name: string) =>
  walk(root).filter((node) =>
    String(node.attr.class ?? '')
      .split(' ')
      .includes(name),
  );

const CHIP = 'pdk_dashboard-page__outbound-grid__item__block';
const NAME = 'pdk_dashboard-page__outbound-grid__item__name';
const TILE = 'pdk_dashboard-page__outbound-grid__item';
const FOOTER = 'pdk_dashboard-page__outbound-grid__item__footer';

const outbound = (
  code: string,
  change: Partial<Podkop.Outbound> = {},
): Podkop.Outbound => ({
  code,
  displayName: code,
  latency: 100,
  type: 'VLESS',
  selected: false,
  inUse: false,
  ...change,
});

function render(
  outbounds: Podkop.Outbound[],
  detect: Partial<IDetectWidget> = {},
  rule: Partial<Podkop.OutboundGroup> = {},
  old?: Record<string, OldTest>,
) {
  const checks: ISectionChecks = {
    detect: {
      verdicts: {},
      servers: {},
      staleCures: 0,
      requested: {},
      probing: '',
      queued: [],
      noprobe: [],
      batch: null,
      ...detect,
    },
    onCheckProblems: vi.fn(),
    onCancelChecks: vi.fn(),
  };
  const onOpenServer = vi.fn();
  const root = renderDefaultState({
    loading: false,
    failed: false,
    section: {
      withTagSelect: true,
      code: 'main-out',
      displayName: 'main',
      outbounds,
      ...rule,
    },
    onTestLatency: () => {},
    onOpenServer,
    latencyFetching: false,
    old,
    checks,
  }) as unknown as Node;
  return { root, checks, onOpenServer };
}

const click = (node: Node) => {
  const event = { stopPropagation: vi.fn() };
  (node.attr.click as (event: unknown) => void)(event);
  return event;
};

describe('the tile of a server', () => {
  beforeAll(() => {
    vi.stubGlobal(
      'E',
      (
        tag: string,
        attr: Record<string, unknown> | null,
        children?: (Node | string)[] | Node | string,
      ): Node => ({
        tag,
        attr: attr ?? {},
        children:
          children === undefined
            ? []
            : Array.isArray(children)
              ? children
              : [children],
        bare: typeof children === 'string',
      }),
    );
  });

  it('shows a number of a test that tells nothing of now in grey, with how long ago it was', () => {
    const LATENCY = 'pdk_dashboard-page__outbound-grid__item__latency';
    const AGO = 'pdk_dashboard-page__outbound-grid__item__ago';
    const { root } = render(
      [
        outbound('a', { latency: 183 }),
        outbound('b', { latency: 0 }),
        outbound('c', { latency: 50 }),
      ],
      {},
      {},
      {
        a: { ago: '16 min ago', text: 'of the last test' },
        b: { ago: '2 h ago', text: 'did not answer' },
      },
    );
    const tiles = byClass(root, TILE);
    const grey = tiles.map((tile) => byClass(tile, `${LATENCY}--old`));
    expect(grey.map((found) => found.length)).toEqual([1, 1, 0]);
    expect(grey[0][0].children[0]).toBe('183ms');
    expect(grey[0][0].attr.title).toBe('of the last test');
    expect(grey[1][0].children[0]).toBe('N/A');
    expect(
      tiles.map((tile) => byClass(tile, AGO).map((node) => node.children[0])),
    ).toEqual([['16 min ago'], ['2 h ago'], []]);
    expect(byClass(tiles[2], `${LATENCY}--green`)[0].attr.title).toBeNull();
  });

  it('opens the window of its server, wherever it is tapped, and does nothing else', () => {
    const { root, onOpenServer } = render(
      [outbound('a', { cure: { kind: 'record_fragment' } })],
      { verdicts: { a: { block: 'limit', source: 'passive', kb: 18 } } },
    );
    const [tile] = byClass(root, TILE);
    // the tile is the only thing with something to do on a press: what is in it lets it through
    expect(walk(tile).filter((node) => node.attr.click)).toEqual([tile]);
    (tile.attr.click as () => void)();
    expect(onOpenServer.mock.calls).toEqual([['a']]);
  });

  it('has its name as a real button, for the keyboard and a screen reader', () => {
    const { root } = render([outbound('a')]);
    const [tile] = byClass(root, TILE);
    const buttons = walk(tile).filter((node) => node.tag === 'button');
    expect(buttons).toHaveLength(1);
    expect(buttons[0].attr.class).toBe(NAME);
    expect(buttons[0].attr.type).toBe('button');
    expect(buttons[0].attr['aria-haspopup']).toBe('dialog');
    expect(buttons[0].children).toEqual(['a']);
  });

  it('says in words that its server is in use, and that it was chosen by hand', () => {
    const IN_USE = 'pdk_dashboard-page__outbound-grid__item__in-use';
    const words = (rule: Partial<Podkop.OutboundGroup>) => {
      const { root } = render(
        [outbound('a', { selected: true, active: true }), outbound('b')],
        {},
        rule,
      );
      return byClass(root, TILE).map((tile) =>
        byClass(tile, IN_USE).flatMap((node) => node.children),
      );
    };
    expect(words({})).toEqual([['in use'], []]);
    expect(
      words({ route: { mode: 'manual' } as Podkop.OutboundRoute }),
    ).toEqual([['in use, chosen by hand'], []]);
  });

  it('says it of each server of a balance that has a device', () => {
    const IN_USE = 'pdk_dashboard-page__outbound-grid__item__in-use';
    const route = (change: Partial<Podkop.OutboundRoute> = {}) =>
      ({ mode: 'auto', tier: 0, balance: ['a', 'b', 'c'], ...change }) as never;
    // the first is what the engine names as the choice of the group
    const marked = (
      devices: (number | undefined)[],
      change?: Partial<Podkop.OutboundRoute>,
      tier: number[] = [],
    ) => {
      const { root } = render(
        devices.map((count, index) =>
          outbound('abcd'[index], {
            active: index === 0,
            selected: index === 0,
            balanced: count !== undefined,
            devices: count,
            tier: tier[index] ?? 0,
          }),
        ),
        {},
        { route: route(change) },
      );
      return byClass(root, TILE).map((tile) => {
        const words = byClass(tile, IN_USE).flatMap((node) => node.children);
        const frame = String(tile.attr.class).includes('--active');
        expect(frame).toBe(words.length > 0);
        return words.join();
      });
    };
    expect(marked([5, 2, 3])).toEqual(['in use', 'in use', 'in use']);
    expect(marked([0, 2, 3, undefined])).toEqual(['', 'in use', 'in use', '']);
    // no device is counted yet: the choice of the group
    expect(marked([0, 0, 0])).toEqual(['in use', '', '']);
    // chosen by hand: all go through one, the devices of before are still counted
    expect(marked([1, 2, 3], { mode: 'manual' })).toEqual([
      'in use, chosen by hand',
      '',
      '',
    ]);
    // the balance of a fallback counts nothing for the rule until its turn has come
    expect(marked([0, 2, 3], {}, [0, 1, 1])).toEqual(['in use', '', '']);
    expect(marked([undefined, 2, 3], { balance: undefined })).toEqual([
      'in use',
      '',
      '',
    ]);
  });

  it('has its chip as a word, out of the footer', () => {
    const { root } = render([outbound('a')], {
      verdicts: { a: { block: 'limit', source: 'passive', kb: 18 } },
    });
    const [chip] = byClass(root, CHIP);
    expect(chip.tag).toBe('span');
    expect(chip.attr.class).toContain(`${CHIP}--warn`);
    const [footer] = byClass(root, FOOTER);
    expect(byClass(footer, CHIP)).toHaveLength(0);
  });

  it('tells its tag and section', () => {
    const { root } = render([outbound('a')]);
    expect(byClass(root, TILE)[0].attr['data-tag']).toBe('a');
    expect(root.attr['data-section']).toBe('main-out');
  });

  it('never puts what comes from a link or the Clash API in as HTML', () => {
    const name = '<img src=x onerror=alert(1)>';
    const { root } = render(
      [outbound(name, { displayName: name, type: name })],
      { verdicts: { [name]: { block: 'limit', source: 'passive', kb: 18 } } },
    );
    const texts = walk(root)
      .filter((node) => node.bare)
      .flatMap((node) => node.children);
    expect(texts.length).toBeGreaterThan(0);
    expect(texts).not.toContain(name);
    expect(
      walk(root).filter((node) => node.children.includes(name)),
    ).toHaveLength(2);
  });

  it('says that the check of its server is under way', () => {
    for (const [detect, label] of [
      [{ probing: 'a' }, 'checking…'],
      [{ queued: ['a'] }, 'queued'],
      [{ requested: { a: 1 } }, 'queued'],
    ] as [Partial<IDetectWidget>, string][]) {
      const { root } = render([outbound('a')], detect);
      expect(byClass(root, CHIP)[0].children).toEqual([label]);
    }
  });

  it('opens nothing for what is no server: the fallbacks Directly and Block', () => {
    const { root, onOpenServer } = render([
      outbound('direct-out', { type: 'Direct', selectable: false }),
      outbound('block', { type: 'Reject', selectable: false }),
      // an interface source is a server of the rule, whatever the Clash API calls it
      outbound('main-wan2', { type: 'Direct' }),
    ]);
    const tiles = byClass(root, TILE);
    expect(tiles.map((tile) => !!tile.attr.click)).toEqual([
      false,
      false,
      true,
    ]);
    expect(tiles.map((tile) => byClass(tile, NAME).length)).toEqual([0, 0, 1]);
    expect(onOpenServer).not.toHaveBeenCalled();
  });
});

describe('the buttons over the servers', () => {
  const PROBLEMS = 'dashboard-sections-grid-item-check-problems';
  const PROGRESS = 'dashboard-sections-grid-item-check-progress';
  const CANCEL = 'dashboard-sections-grid-item-check-cancel';

  it('offers the check only when there is a problem', () => {
    expect(byClass(render([outbound('a')]).root, PROBLEMS)).toHaveLength(0);
    const { root, checks } = render([outbound('a', { latency: 0 })]);
    const [button] = byClass(root, PROBLEMS);
    expect(button.attr.disabled).toBeNull();
    expect(button.attr.title).toBeNull();
    click(button);
    expect(checks.onCheckProblems).toHaveBeenCalled();
  });

  it('ends a press with a chip and no problem to check over a weak verdict', () => {
    const { root } = render([outbound('a', { latency: 0 })], {
      verdicts: {
        a: { block: 'unknown', source: 'active', notes: ['inconclusive'] },
      },
    });
    const [chip] = byClass(root, CHIP);
    expect(chip.children).toEqual(['details']);
    expect(String(chip.attr.class)).toContain(`${CHIP}--neutral`);
    expect(byClass(root, PROBLEMS)).toHaveLength(0);
  });

  it('shows the progress and the way to cancel', () => {
    const { root, checks } = render([outbound('a'), outbound('b')], {
      batch: { section: 'main-out', tags: ['a', 'b'] },
      queued: ['b'],
    });
    expect(byClass(root, PROGRESS)[0].children).toEqual(['1 of 2']);
    expect(byClass(root, PROGRESS)[0].attr['aria-live']).toBe('polite');
    expect(byClass(root, PROBLEMS)).toHaveLength(0);
    click(byClass(root, CANCEL)[0]);
    expect(checks.onCancelChecks).toHaveBeenCalled();
  });

  it('says when the queue took only the first of the tiles', () => {
    const { root } = render([outbound('a'), outbound('b')], {
      batch: { section: 'main-out', tags: ['a', 'b'], found: 70 },
      queued: ['b'],
    });
    expect(byClass(root, PROGRESS)[0].children).toEqual([
      '1 of 2, first 64 of 70',
    ]);
  });

  it('shows what waits when the progress is not known here', () => {
    const { root } = render([outbound('a'), outbound('b')], {
      queued: ['a', 'b', 'elsewhere'],
    });
    expect(byClass(root, PROGRESS)[0].children).toEqual(['Queued: 2']);
    expect(byClass(root, CANCEL)).toHaveLength(1);
  });

  it('holds the check of a section while another one runs', () => {
    const { root } = render([outbound('a', { latency: 0 })], {
      batch: { section: 'other-out', tags: ['x'] },
    });
    expect(byClass(root, PROBLEMS)[0].attr.disabled).toBe('disabled');
    expect(byClass(root, PROBLEMS)[0].attr.title).toBeTruthy();
    expect(byClass(root, PROGRESS)).toHaveLength(0);
  });
});

describe('the tiers of a rule', () => {
  const CELL = 'pdk_dashboard-page__outbound-grid__cell';
  const TIER = 'pdk_dashboard-page__outbound-grid__tier';
  const tiered = [
    outbound('a', { tier: 0 }),
    outbound('b', { tier: 0 }),
    outbound('c', { tier: 1, active: true }),
    outbound('d', { tier: 1, pick: true }),
    outbound('direct-out', { tier: 2, type: 'Direct', selectable: false }),
  ];
  const tiers = ['Fastest', 'Fallback 1 · sub', 'Fallback 2'];

  it('puts each tile on the tint of its tier, two in turn, and names a tier over its first tile', () => {
    const { root } = render(tiered, {}, { tiers });
    const cells = byClass(root, CELL);
    expect(
      cells.map((cell) => String(cell.attr.class).split('--tint-')[1]),
    ).toEqual(['0', '0', '1', '1', '0']);
    expect(cells.map((cell) => byClass(cell, TIER).length)).toEqual([
      1, 0, 1, 0, 1,
    ]);
    expect(byClass(root, TIER).map((name) => name.children[0])).toEqual(tiers);
  });

  it('keeps the plain grid for a rule without fallbacks', () => {
    const { root } = render([outbound('a'), outbound('b')], {}, { tiers: [] });
    expect(byClass(root, CELL)).toHaveLength(0);
    expect(byClass(root, TILE)).toHaveLength(2);
  });

  it('marks the server in use and the choice of a fallback', () => {
    const { root } = render(tiered, {}, { tiers });
    const tiles = byClass(root, TILE);
    expect(
      tiles.map((tile) => String(tile.attr.class).includes('--active')),
    ).toEqual([false, false, true, false, false]);
    expect(
      tiles.map((tile) => String(tile.attr.class).includes('--pick')),
    ).toEqual([false, false, false, true, false]);
  });
});

describe('the cure badge of a tile', () => {
  const CURE = 'pdk_dashboard-page__outbound-grid__item__cure';
  beforeAll(() => {
    vi.stubGlobal(
      'E',
      (
        tag: string,
        attr: Record<string, unknown> | null,
        children?: (Node | string)[] | Node | string,
      ): Node => ({
        tag,
        attr: attr ?? {},
        children:
          children === undefined
            ? []
            : Array.isArray(children)
              ? children
              : [children],
        bare: typeof children === 'string',
      }),
    );
  });
  const text = (node: Node) =>
    node.children.filter((c): c is string => typeof c === 'string').join('');

  it('renders a mask badge with the sni', () => {
    const { root } = render([
      outbound('a', { cure: { kind: 'spoof', sni: 'packagist.com' } }),
    ]);
    const nodes = byClass(root, CURE);
    expect(nodes).toHaveLength(1);
    expect(text(nodes[0])).toContain('packagist.com');
  });

  it('renders a record_fragment badge', () => {
    const { root } = render([
      outbound('a', { cure: { kind: 'record_fragment' } }),
    ]);
    const nodes = byClass(root, CURE);
    expect(nodes).toHaveLength(1);
    expect(text(nodes[0])).toContain('record fragment');
  });

  it('renders no badge without a cure, and keeps the chip', () => {
    const { root } = render([outbound('a')], {
      verdicts: { a: { block: 'limit', source: 'active', kb: 18 } },
    });
    expect(byClass(root, CURE)).toHaveLength(0);
    expect(byClass(root, CHIP)).toHaveLength(1);
  });
});
