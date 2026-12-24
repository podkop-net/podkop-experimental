import { afterAll, beforeAll, describe, expect, it, vi } from 'vitest';

interface Node {
  tag: string;
  attr: Record<string, unknown>;
  children: (Node | string)[];
  appendChild: (child: Node) => void;
}

function node(
  tag: string,
  attr: Record<string, unknown> | null,
  children?: (Node | string)[] | string,
): Node {
  const made: Node = {
    tag,
    attr: attr ?? {},
    children: Array.isArray(children) ? children : children ? [children] : [],
    appendChild: (child) => made.children.push(child),
  };
  return made;
}

vi.mock('../../../../icons', () => {
  const icon = () => node('svg', {});
  return {
    renderCheckIcon24: icon,
    renderCircleAlertIcon24: icon,
    renderCircleCheckIcon24: icon,
    renderCircleSlashIcon24: icon,
    renderCircleXIcon24: icon,
    renderLoaderCircleIcon24: icon,
    renderTriangleAlertIcon24: icon,
    renderXIcon24: icon,
  };
});
vi.mock('../../../services', () => ({}));

const NOTE = 'pdk_diagnostic_alert__summary__note';

describe('a line of a check', () => {
  let lines: (Node | string)[][];

  beforeAll(async () => {
    vi.stubGlobal('E', node);
    const { renderCheckSection } = await import(
      '../partials/renderCheckSection'
    );
    const card = renderCheckSection({
      order: 1,
      code: 'DNS',
      title: 'DNS checks',
      description: '',
      state: 'warning',
      items: [
        { state: 'success', key: 'key', value: 'value' },
        { state: 'error', key: 'key', value: '', note: 'the reason' },
        { state: 'warning', key: '', value: '', note: 'a sentence alone' },
      ],
    } as never) as unknown as Node;
    const summary = card.children[card.children.length - 1] as Node;
    lines = summary.children.map((line) => (line as Node).children);
  });
  afterAll(() => vi.unstubAllGlobals());

  const classes = (line: (Node | string)[]) =>
    line.map((child) => (child as Node).attr.class ?? (child as Node).tag);

  it('has its note under the key and the value, or beside the icon alone', () => {
    const icon = 'pdk_diagnostic_alert__summary__item__icon';
    expect(classes(lines[0])).toEqual([icon, 'b', 'div']);
    expect(classes(lines[1])).toEqual([icon, 'b', 'div', NOTE]);
    expect(classes(lines[2])).toEqual([icon, NOTE]);
    expect((lines[1][3] as Node).children).toEqual(['the reason']);
  });
});
