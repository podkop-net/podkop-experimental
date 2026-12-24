import { beforeEach, describe, expect, it, vi } from 'vitest';

type Item = { state: string; key: string; value: string; note?: string };
let card: { state: string; description: string; items: Item[] };
const methods = { checkDNSAvailable: vi.fn() };
vi.mock('../../../../methods', () => ({ PodkopShellMethods: methods }));
vi.mock('../updateCheckStore', () => ({
  updateCheckStore: (check: typeof card) => {
    card = check;
  },
}));
// the helpers of the page bring its services, which need a document
vi.mock('../../../../../helpers', () => ({
  insertIf: <T>(condition: boolean, items: T[]) => (condition ? items : []),
}));

const { dnsServerItems, bootstrapItems, runDnsCheck } = await import(
  '../runDnsCheck'
);
const { dnsStateSentence, dnsLooksUp } = await import('../dnsState');

describe('dnsServerItems', () => {
  it('keeps the line of one server as before the list', () => {
    expect(
      dnsServerItems([{ type: 'doh', server: '1.1.1.1', status: 1 }], 'order'),
    ).toEqual([{ state: 'success', key: 'Main DNS', value: '1.1.1.1 [doh]' }]);
  });

  it('names the servers of the provider', () => {
    expect(
      dnsServerItems(
        [
          {
            type: 'provider',
            server: '',
            providers: ['192.0.2.53', '192.0.2.54'],
            status: 0,
          },
        ],
        undefined,
      ),
    ).toEqual([
      {
        state: 'error',
        key: 'Main DNS',
        value: "The provider's DNS: 192.0.2.53, 192.0.2.54",
      },
    ]);
    expect(
      dnsServerItems([{ type: 'provider', server: '', status: 0 }], 'order')[0]
        .value,
    ).toBe("The provider's DNS: the router knows none now");
  });

  it('gives each server of a list its line, the first telling how they are asked', () => {
    const servers = [
      { type: 'udp' as const, server: '77.88.8.8', status: 0 as const },
      {
        type: 'provider' as const,
        server: '',
        providers: ['192.0.2.53'],
        status: 1 as const,
      },
    ];
    expect(dnsServerItems(servers, 'fastest')).toEqual([
      {
        state: 'error',
        key: 'DNS 1 of 2, the fastest first',
        value: '77.88.8.8 [udp]',
      },
      {
        state: 'success',
        key: 'DNS 2',
        value: "The provider's DNS: 192.0.2.53",
      },
    ]);
    expect(dnsServerItems(servers, 'order')[0].key).toBe(
      'DNS 1 of 2, in their order',
    );
  });

  it('warns of a server that replies with a refusal', () => {
    expect(
      dnsServerItems(
        [{ type: 'udp', server: '77.88.8.8', status: 0, refusal: 'REFUSED' }],
        'order',
      ),
    ).toEqual([
      {
        state: 'warning',
        key: 'Main DNS',
        value: '77.88.8.8 [udp] — replies REFUSED',
      },
    ]);
  });

  it('gives a silent server the colour of what the state means', () => {
    const silent = { type: 'udp' as const, server: '77.88.8.8', status: 0 };
    const line = (state: string, refusal?: string) =>
      dnsServerItems([{ ...silent, status: 0, refusal }], 'order', state)[0];
    ['next_server', 'provider', 'late'].forEach((state) =>
      expect(line(state)).toEqual({
        state: 'warning',
        key: 'Main DNS',
        value: '77.88.8.8 [udp] — no reply',
      }),
    );
    ['silent', 'no_fallback', 'router'].forEach((state) => {
      expect(line(state).state).toBe('error');
      expect(line(state, 'REFUSED')).toEqual({
        state: 'error',
        key: 'Main DNS',
        value: '77.88.8.8 [udp] — replies REFUSED',
      });
    });
  });

  it('tells a server that is slow', () => {
    expect(
      dnsServerItems(
        [{ type: 'udp', server: '77.88.8.8', status: 1, slow_ms: 2520 }],
        'order',
        'well',
      ),
    ).toEqual([
      {
        state: 'warning',
        key: 'Main DNS',
        value: '77.88.8.8 [udp] — slow: it answered after 2.5 s',
      },
    ]);
  });
});

describe('the DNS card', () => {
  const answer = (changes: Record<string, unknown>) => ({
    success: true,
    data: {
      dns_type: 'udp',
      dns_server: '77.88.8.8',
      dns_status: 1,
      dns_mode: 'order',
      dns_servers: [{ type: 'udp', server: '77.88.8.8', status: 1 }],
      dns_on_router: 1,
      bootstrap_dns_status: 1,
      dhcp_config_status: 1,
      dhcp_writers: [],
      ...changes,
    },
  });
  const silent = {
    dns_status: 0,
    dns_servers: [{ type: 'udp', server: '77.88.8.8', status: 0 }],
  };
  const run = async (changes: Record<string, unknown>) => {
    methods.checkDNSAvailable.mockResolvedValue(answer(changes));
    await runDnsCheck().catch(() => undefined);
    return card;
  };
  const closing = () => card.items.filter(({ note }) => note);

  beforeEach(() => {
    card = { state: '', description: '', items: [] };
  });

  it('is green without a sentence when all is well', async () => {
    await run({ dns_state: 'well' });
    expect(card.state).toBe('success');
    expect(card.items.map(({ state }) => state)).toEqual([
      'success',
      'success',
      'success',
    ]);
    expect(closing()).toEqual([]);
  });

  it('closes with one sentence of the state, in its colour', async () => {
    for (const [state, colour, router] of [
      ['provider', 'warning', 1],
      ['late', 'warning', 1],
      ['past_podkop', 'error', 1],
      ['silent', 'error', 0],
      ['no_fallback', 'error', 0],
    ] as const) {
      await run({ ...silent, dns_state: state, dns_on_router: router });
      expect(card.state).toBe(colour);
      expect(closing()).toEqual([
        {
          state: colour,
          key: '',
          value: '',
          note: dnsStateSentence(state)?.text,
        },
      ]);
      expect(card.items[card.items.length - 1]).toEqual(closing()[0]);
      expect(card.items[0].state).toBe(colour);
    }
  });

  it('is a failure when the resolver of the router does not answer', async () => {
    await run({ dns_state: 'router', dns_on_router: 0 });
    expect(card.state).toBe('error');
    expect(card.items[0].state).toBe('success');
    expect(closing()).toHaveLength(1);
  });

  it('fails a server that cannot be used, also while names are looked up', async () => {
    await run({
      dns_state: 'provider',
      dns_servers: [
        { type: 'udp', server: '8.8.8.8:99999', status: 0, unusable: 1 },
      ],
    });
    expect(card.state).toBe('warning');
    expect(card.items[0]).toEqual({
      state: 'error',
      key: 'Main DNS',
      value:
        '8.8.8.8:99999 [udp] — cannot be used: the port is not a number from 1 to 65535',
    });
  });

  it('warns of a slow server without a sentence', async () => {
    await run({
      dns_state: 'well',
      dns_servers: [
        { type: 'udp', server: '77.88.8.8', status: 1, slow_ms: 2500 },
      ],
    });
    expect(card.state).toBe('warning');
    expect(closing()).toEqual([]);
  });

  // browsers keep main.js over an update: the new page may ask the backend of 0.8.29, which tells
  // no state; and a backend whose sing-box does not run tells an empty one
  it('shows the answer of a backend without a state as before', async () => {
    for (const changes of [{}, { dns_state: '' }]) {
      await run({ ...silent, ...changes });
      expect(card.state).toBe('warning');
      expect(card.items[0]).toEqual({
        state: 'error',
        key: 'Main DNS',
        value: '77.88.8.8 [udp]',
      });
      expect(closing()).toEqual([]);
      await run(changes);
      expect(card.state).toBe('success');
    }
    await run({ dns_state: 'a_word_of_a_later_backend' });
    expect(card.state).toBe('success');
    expect(closing()).toEqual([]);
  });

  it('knows in which states names are looked up', () => {
    ['well', 'next_server', 'provider', 'late'].forEach((state) =>
      expect(dnsLooksUp(state)).toBe(true),
    );
    ['silent', 'no_fallback', 'router', '', undefined].forEach((state) =>
      expect(dnsLooksUp(state)).toBe(false),
    );
  });
});

describe('bootstrapItems', () => {
  const quad9 = { type: 'udp' as const, server: '9.9.9.9', status: 1 as const };
  const provider = {
    type: 'provider' as const,
    server: '',
    providers: ['192.0.2.53'],
    status: 1 as const,
  };

  it('shows nothing when no DNS server is given by name', () => {
    expect(bootstrapItems([], [], true)).toEqual([]);
  });

  it('names the servers in the order they are asked', () => {
    expect(
      bootstrapItems(
        [quad9, provider],
        [{ name: 'dns.example', by: 0, addresses: ['192.0.2.1'] }],
        true,
      ),
    ).toEqual([
      {
        state: 'success',
        key: 'Names of the DNS servers are looked up at',
        value: "9.9.9.9 [udp], The provider's DNS: 192.0.2.53",
      },
    ]);
  });

  it('tells what a server that gave no address did, without an error while the names are found', () => {
    expect(
      bootstrapItems(
        [
          { ...quad9, status: 0, refusal: 'REFUSED' },
          provider,
          { type: 'udp', server: '77.88.8.8', status: 0 },
        ],
        [{ name: 'dns.example', by: 1, addresses: ['192.0.2.1'] }],
        true,
      ),
    ).toEqual([
      {
        state: 'success',
        key: 'Names of the DNS servers are looked up at',
        value:
          "9.9.9.9 [udp] (replies REFUSED), The provider's DNS: 192.0.2.53, 77.88.8.8 [udp] (no reply)",
      },
    ]);
  });

  it('gives a line to each name without an address', () => {
    expect(
      bootstrapItems(
        [{ ...quad9, status: 0, refusal: 'NXDOMAIN' }, provider],
        [
          { name: 'dns.example', by: 0, addresses: [], refusal: 'NXDOMAIN' },
          { name: 'dns.other.example', by: -1, addresses: [] },
          { name: 'dns.third.example', by: 1, addresses: ['192.0.2.1'] },
        ],
        false,
      ),
    ).toEqual([
      {
        state: 'error',
        key: 'Names of the DNS servers are looked up at',
        value:
          "9.9.9.9 [udp] (replies NXDOMAIN), The provider's DNS: 192.0.2.53",
      },
      {
        state: 'error',
        key: 'dns.example',
        value: 'no address: 9.9.9.9 [udp] replies NXDOMAIN',
      },
      {
        state: 'error',
        key: 'dns.other.example',
        value: 'no server gave its address',
      },
    ]);
  });
});
