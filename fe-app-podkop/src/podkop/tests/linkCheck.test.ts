import { beforeEach, describe, expect, it, vi } from 'vitest';

// the router, standing in: check_links answers by what a link holds
const asked: string[][] = [];
let answer: (links: string[]) => unknown = (links) => ({
  success: true,
  data: links.map((link) =>
    link.includes('type=kcp')
      ? {
          ok: false,
          code: 'server_refused',
          args: ['the mKCP transport is not supported'],
          error: 'the mKCP transport is not supported',
          name: decodeURIComponent(link.split('#')[1] ?? ''),
        }
      : { ok: true },
  ),
});
vi.mock('../methods', () => ({
  PodkopShellMethods: {
    checkLinks: async (links: string[]) => {
      asked.push(links);
      return answer(links);
    },
  },
}));
vi.mock('../services', () => ({ logger: { warn: () => {} } }));

const { checkLinks, linkBatches, refusedItems } = await import('../linkCheck');

const GOOD = 'vless://b831381d-6324-4d53-ad4f-8cda48b30811@192.0.2.1:443#DE-1';
const KCP =
  'vless://b831381d-6324-4d53-ad4f-8cda48b30811@[2001:db8::1]:443?type=kcp#NL%20kcp';

describe('checkLinks', () => {
  beforeEach(() => {
    asked.length = 0;
  });

  it('asks once and gives the answers in the order of the links', async () => {
    const answers = await checkLinks([KCP, GOOD]);
    expect(asked).toEqual([[KCP, GOOD]]);
    expect(answers?.map(({ ok }) => ok)).toEqual([false, true]);
  });

  it('asks for many long links in parts below the limit of uhttpd', async () => {
    const long = Array.from(
      { length: 150 },
      (_x, index) => `${GOOD}&extra=${'x'.repeat(500)}${index}`,
    );
    const answers = await checkLinks([...long, KCP]);
    expect(asked.length).toBeGreaterThan(1);
    expect(asked.flat()).toEqual([...long, KCP]);
    for (const part of asked)
      expect(JSON.stringify(part).length).toBeLessThan(65536 - 1024);
    expect(answers?.findIndex(({ ok }) => !ok)).toBe(150);
  });

  it('keeps a link longer than a part alone', () => {
    expect(
      linkBatches(['a', 'x'.repeat(50000), 'b']).map((part) => part.length),
    ).toEqual([1, 1, 1]);
  });

  it('tells nothing when the router does not answer, or answers something else', async () => {
    const before = answer;
    answer = () => ({ success: false, error: '' });
    expect(await checkLinks([KCP])).toBeNull();
    answer = () => ({ success: true, data: [] });
    expect(await checkLinks([KCP])).toBeNull();
    answer = () => {
      throw new Error('timeout');
    };
    expect(await checkLinks([KCP])).toBeNull();
    answer = before;
  });
});

describe('refusedItems', () => {
  it('makes one notice of the links refused for the same reason, by name or place', () => {
    const vmess = (name: string) => ({
      ok: false,
      code: 'server_not_in_build',
      args: ['vmess', 'full'],
      error: 'this package has no protocol vmess',
      name,
    });
    expect(
      refusedItems([
        vmess('A'),
        { ok: true },
        vmess(''),
        vmess('C'),
        vmess('D'),
        { ok: false, code: 'server_refused', args: ['bad port'], error: 'x' },
      ]),
    ).toEqual([
      {
        code: 'server_not_in_build',
        args: ['vmess', 'full'],
        error: 'this package has no protocol vmess',
        names: ['A', '#3', 'C'],
        count: 4,
      },
      {
        code: 'server_refused',
        args: ['bad port'],
        error: 'x',
        names: ['#6'],
        count: 1,
      },
    ]);
  });

  it('takes the answer of a backend that has no codes', () => {
    expect(refusedItems([{ ok: false, error: 'no VMess here' }])).toEqual([
      {
        code: '',
        args: undefined,
        error: 'no VMess here',
        names: ['#1'],
        count: 1,
      },
    ]);
  });
});
