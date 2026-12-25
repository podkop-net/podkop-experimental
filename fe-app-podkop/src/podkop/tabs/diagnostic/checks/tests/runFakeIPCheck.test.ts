import { beforeEach, describe, expect, it, vi } from 'vitest';

type Item = { state: string; key: string; note?: string };
let card: { state: string; items: Item[] };
const methods = {
  checkFakeIP: vi.fn(),
  checkFakeIPClient: vi.fn(),
  checkBrowserDns: vi.fn(),
};
const stop = vi.fn();
const knockFakeIpRepeatedly = vi.fn(() => ({
  label: '0a1b2c3d4e5f',
  port: 40001,
  stop,
}));
vi.mock('../../../../methods', () => ({
  PodkopShellMethods: methods,
  RemoteFakeIPMethods: { knockFakeIpRepeatedly },
}));
vi.mock('../updateCheckStore', () => ({
  updateCheckStore: (check: typeof card) => {
    card = check;
  },
}));

const { runFakeIPCheck } = await import('../runFakeIPCheck');

const ok = (data: unknown) => ({ success: true, data });
const NOT_ROUTED = 'Browser DNS is not routed through podkop';

async function run(first: unknown, second?: unknown, router = true) {
  methods.checkFakeIP.mockResolvedValue(ok({ fakeip: router }));
  methods.checkFakeIPClient.mockResolvedValue(first);
  methods.checkBrowserDns.mockResolvedValue(second);
  await runFakeIPCheck('a'.repeat(20));
  return card.items.slice(1);
}

beforeEach(() => {
  vi.clearAllMocks();
});

describe('the lines of this browser', () => {
  it('are two green ones without a second question when all is well', async () => {
    const items = await run(ok({ dns: true, connection: true }));
    expect(items.map(({ state }) => state)).toEqual(['success', 'success']);
    expect(card.state).toBe('success');
    expect(knockFakeIpRepeatedly).not.toHaveBeenCalled();
    expect(methods.checkBrowserDns).not.toHaveBeenCalled();
  });

  it('are one line with its reason when the question did not come', async () => {
    const silent = ok({ dns: false, connection: false });
    const device = '192.168.1.40';
    const server = '8.8.8.8';
    for (const [answer, state, part] of [
      [{ reason: 'other_server', device, server }, 'error', server],
      [{ reason: 'dropped', device, rule: 'a rule' }, 'error', 'a rule'],
      [{ reason: 'redirected', device, rule: 'a rule' }, 'error', 'a rule'],
      [{ reason: 'router', device }, 'error', '127.0.0.42'],
      [{ reason: 'stopped' }, 'error', 'press Start podkop'],
      [{ reason: 'idle' }, 'error', 'no rule has a server'],
      [{ reason: 'none' }, 'warning', 'Tailscale'],
      [{ reason: 'unknown' }, 'warning', 'cannot tell why'],
      [{ reason: 'lost' }, 'warning', 'cannot tell why'],
      [{ reason: 'of_a_later_backend' }, 'error', 'cannot tell why'],
    ] as const) {
      const items = await run(
        silent,
        ok({ dns: false, connection: false, ...answer }),
      );
      expect(items).toHaveLength(1);
      expect(items[0]).toMatchObject({ state, key: NOT_ROUTED });
      expect(items[0].note).toContain(part);
      expect(card.state).toBe('warning');
    }
    expect(methods.checkBrowserDns).toHaveBeenCalledWith('0a1b2c3d4e5f', 40001);
    expect(stop).toHaveBeenCalledTimes(10);
  });

  // the one who asks is told by its address: a DNS filter of the home asks for all its devices
  it('tell who asked which server, and what to do', async () => {
    const device = '192.168.1.40';
    const note = async (answer: object) =>
      (
        await run(
          ok({ dns: false, connection: false }),
          ok({ dns: false, connection: false, device, ...answer }),
        )
      )[0].note ?? '';
    const rule = 'inet fw4 dstnat: udp dport 53 drop';
    for (const reason of ['other_server', 'dropped', 'redirected']) {
      const text = await note({ reason, server: '8.8.8.8', rule });
      expect(text).toContain(
        'The device 192.168.1.40 asks the DNS server 8.8.8.8, not the router',
      );
      expect(text).toContain('If 192.168.1.40 is the device you are on now');
      expect(text).toContain('If it is a DNS filter of your home');
      expect(text.endsWith(`The rule: ${rule}`)).toBe(
        reason !== 'other_server',
      );
    }
    // a rule that forbids other DNS servers is right
    expect(
      await note({ reason: 'dropped', server: '8.8.8.8', rule }),
    ).toContain('Leave the rule as it is');
    // the device asks the router: its DNS setting is not the matter
    for (const reason of ['dropped', 'redirected']) {
      const text = await note({ reason, rule });
      expect(text).toContain('The device 192.168.1.40 asks the router');
      expect(text).not.toContain('automatic');
      expect(text).toContain('port 53 of the router');
      expect(text.endsWith(`The rule: ${rule}`)).toBe(true);
    }
    expect(await note({ reason: 'router' })).toContain(
      'The DNS questions of the device 192.168.1.40 reach the router',
    );
    expect(await note({ reason: 'none' })).toContain('AdGuard Home or Pi-hole');
  });

  it('are green when the second question came', async () => {
    const items = await run(
      ok({ dns: false, connection: false }),
      ok({ dns: true, connection: true }),
    );
    expect(items.map(({ state }) => state)).toEqual(['success', 'success']);
    expect(card.state).toBe('success');
  });

  // browsers keep main.js over an update: the new page may ask the backend of 0.8.29
  it('are the two red ones of before with a backend without the command', async () => {
    const silent = ok({ dns: false, connection: false });
    for (const answer of [
      { success: false, error: 'exit status 1' },
      ok('Usage: podkop COMMAND'),
      undefined,
    ]) {
      const items = await run(silent, answer);
      expect(items).toEqual([
        { state: 'error', key: NOT_ROUTED, value: '' },
        { state: 'error', key: 'Browser is not using FakeIP', value: '' },
      ]);
    }
    methods.checkBrowserDns.mockRejectedValue(new Error('timeout'));
    await runFakeIPCheck('a'.repeat(20));
    expect(card.items).toHaveLength(3);
    expect(stop).toHaveBeenCalledTimes(4);
  });

  it('say where to look when only the connection did not come', async () => {
    const items = await run(ok({ dns: true, connection: false }));
    expect(items.map(({ state }) => state)).toEqual(['success', 'error']);
    expect(items[1].note).toContain('global check');
    expect(methods.checkBrowserDns).not.toHaveBeenCalled();
  });
});
