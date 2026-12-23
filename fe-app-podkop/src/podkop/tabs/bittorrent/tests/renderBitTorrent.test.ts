import { beforeEach, describe, expect, it, vi } from 'vitest';
import { renderBitTorrent } from '../renderBitTorrent';
import type { Podkop } from '../../../types';
import { FakeNode } from '../../../tests/viewHarness';

const REPORT: Podkop.BitTorrentReport = {
  mode: 'bypass',
  lan: false,
  since: 7380,
  read: 2,
  counted: true,
  rows: [],
  blocked: [],
  utp_to_tcp: { packets: 0, bytes: 0 },
};

const draw = (
  widget: Partial<Parameters<typeof renderBitTorrent>[0]>,
  onReset?: () => void,
) =>
  renderBitTorrent(
    { loading: false, failed: false, ...widget },
    onReset,
  ) as unknown as FakeNode;

describe('renderBitTorrent', () => {
  beforeEach(() => {
    vi.stubGlobal(
      'E',
      (...args: ConstructorParameters<typeof FakeNode>) =>
        new FakeNode(...args),
    );
  });

  it('says why there are no numbers', () => {
    expect(draw({ loading: true }).getAttribute('class')).toContain('skeleton');
    expect(draw({ failed: true }).textContent).toContain(
      'podkop does not run, or the router did not answer',
    );
    expect(draw({ data: { ...REPORT, mode: '' } }).textContent).toContain(
      'podkop does not count BitTorrent while it goes as the other traffic',
    );
    expect(
      draw({ data: { ...REPORT, mode: '', problem: 'rule', rule: 'T' } })
        .textContent,
    ).toContain('The rule «T» chosen above for BitTorrent is switched off');
    expect(draw({ data: REPORT }).textContent).toContain(
      'No BitTorrent traffic seen yet',
    );
  });

  it('has the rows and the button that counts again', () => {
    const onReset = vi.fn();
    const count = { packets: 3, bytes: 2_000_000 };
    const node = draw(
      {
        data: {
          ...REPORT,
          rows: [
            {
              kind: 'utp',
              way: 'past',
              open: 1,
              connections: 41,
              sent: count,
              received: count,
            },
          ],
        },
      },
      onReset,
    );
    expect(node.textContent).toContain('Past podkop');
    expect(node.textContent).toContain('41');
    const [button] = node.querySelectorAll('button');
    expect(button.textContent).toBe('Count again');
    (button.attrs.click as () => void)();
    expect(onReset).toHaveBeenCalledOnce();
  });
});
