import { describe, expect, it, vi } from 'vitest';
import { renderStatus } from '../partials/renderStatus';
import type { StatusView } from '../helpers/statusLine';
import { FakeNode } from '../../../tests/viewHarness';

vi.mock('../../../services', () => ({}));
vi.mock('../../../../helpers', () => ({ svgEl: () => null }));
vi.stubGlobal(
  'E',
  (...args: ConstructorParameters<typeof FakeNode>) => new FakeNode(...args),
);

const VIEW: StatusView = {
  kind: 'pinned-silent',
  tone: 'error',
  title: 'title',
  text: 'text',
  buttons: ['automatic', 'diagnostics'],
  notes: [{ text: 'note', title: 'hint', warning: true }],
};

const draw = (view: StatusView | undefined, press = vi.fn(), rates?: never) =>
  renderStatus(view, press, rates) as unknown as FakeNode;

describe('renderStatus', () => {
  // Argon fills .success, .warning and .danger with !important, whatever a page says
  it('takes no class a theme colours', () => {
    const line = draw(VIEW);
    expect(line.getAttribute('class')).toBe(
      'pdk_dashboard-page__status pdk_dashboard-page__status--error',
    );
    expect(line.getAttribute('id')).toBe('podkop-status');
    expect(line.textContent).toContain('title');
    expect(line.textContent).toContain('text');
    expect(line.textContent).toContain('note');
  });

  it('calls the press of a button by its name', () => {
    const press = vi.fn();
    const line = draw(VIEW, press);
    const buttons = line.querySelectorAll('button');
    expect(buttons.map((button) => button.textContent)).toEqual([
      'Back to automatic choice',
      'Diagnostics',
    ]);
    const currentTarget = {};
    (buttons[0].attrs.click as (event: unknown) => void)({ currentTarget });
    expect(press).toHaveBeenCalledExactlyOnceWith('automatic', currentTarget);
  });

  // LuCI puts a string that is not in an array in as HTML, and the names and the reasons come from
  // the settings and the provider
  it('gives every text to LuCI in an array', () => {
    const made: unknown[] = [];
    vi.stubGlobal('E', (tag: string, attrs: never, children?: unknown) => {
      made.push(children);
      return new FakeNode(tag, attrs, children);
    });
    draw({
      ...VIEW,
      title: '<img src=x>',
      text: '<b>',
      notes: [{ text: '<i>' }],
    });
    expect(made.filter((children) => typeof children === 'string')).toEqual([]);
  });

  it('is a skeleton before the first answer', () => {
    expect(draw(undefined).getAttribute('class')).toContain('skeleton');
  });
});
