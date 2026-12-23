import { beforeEach, describe, expect, it, vi } from 'vitest';
import { renderRule } from '../partials/renderRule';
import type { RuleBlock } from '../helpers/ruleBlock';
import { FakeNode } from '../../../tests/viewHarness';

const BLOCK: RuleBlock = {
  rule: 'a',
  name: 'YouTube',
  devices: ['192.168.1.20'],
  count: '1 of 2 answer',
  way: ['Own does not answer', 'chosen by hand'],
  tone: 'error',
  notes: [{ title: 'UDP', text: 'a note', tone: 'warning' }],
  servers: true,
  pinned: true,
};

const SERVERS = 'the servers';

function draw(change: Partial<RuleBlock> = {}, open = false) {
  const onFold = vi.fn();
  const onAutomatic = vi.fn();
  const node = renderRule({
    block: { ...BLOCK, ...change },
    open,
    servers: E('p', {}, [SERVERS]),
    onFold,
    onAutomatic,
  }) as unknown as FakeNode;
  return { node, onFold, onAutomatic };
}

// everything of the node a tap does something on
const pressed = (node: FakeNode): FakeNode[] => [
  ...(node.attrs.click ? [node] : []),
  ...node.children.flatMap((child) =>
    child instanceof FakeNode ? pressed(child) : [],
  ),
];

describe('renderRule', () => {
  beforeEach(() => {
    vi.stubGlobal(
      'E',
      (...args: ConstructorParameters<typeof FakeNode>) =>
        new FakeNode(...args),
    );
  });

  it('has the name, the count, the way and the notes, and no servers while it is folded', () => {
    const { node } = draw();
    for (const text of [
      'YouTube',
      'Only for: 192.168.1.20',
      '1 of 2 answer',
      'Own does not answer · chosen by hand',
      'UDP. a note',
      'Servers ▾',
    ])
      expect(node.textContent).toContain(text);
    expect(node.textContent).not.toContain(SERVERS);
  });

  it('unfolds its servers inside itself', () => {
    const { node } = draw({}, true);
    expect(node.textContent).toContain(SERVERS);
    expect(node.textContent).toContain('Servers ▴');
    const [fold] = node.querySelectorAll('button');
    expect(fold.getAttribute('aria-expanded')).toBe('true');
  });

  // a tap on the closed block of 0.8.28's page could choose a server by hand, which the rule then kept
  it('does something only on its two buttons while it is folded, and neither chooses a server', () => {
    const { node, onFold, onAutomatic } = draw();
    const active = pressed(node);
    expect(active.map((item) => [item.tag, item.textContent])).toEqual([
      ['button', 'Servers ▾'],
      ['button', 'Back to automatic choice'],
    ]);
    const currentTarget = {};
    active.forEach((item) =>
      (item.attrs.click as (event: unknown) => void)({ currentTarget }),
    );
    expect(onFold).toHaveBeenCalledExactlyOnceWith('a');
    expect(onAutomatic).toHaveBeenCalledExactlyOnceWith('a', currentTarget);
  });

  it('has no button for a rule without servers', () => {
    const { node } = draw({ servers: false, pinned: false, count: '' });
    expect(pressed(node)).toEqual([]);
  });

  it('gives every text to LuCI in an array', () => {
    const made: unknown[] = [];
    vi.stubGlobal('E', (tag: string, attrs: never, children?: unknown) => {
      made.push(children);
      return new FakeNode(tag, attrs, children);
    });
    draw({ name: '<img src=x>', way: ['<b>'] }, true);
    expect(made.filter((children) => typeof children === 'string')).toEqual([]);
  });
});
