import { describe, expect, it, vi } from 'vitest';

vi.mock('../../../../methods', () => ({ PodkopShellMethods: {} }));
vi.mock('../updateCheckStore', () => ({ updateCheckStore: () => {} }));
// the helpers of the page bring its services, which need a document
vi.mock('../../../../../helpers', () => ({
  insertIf: <T>(condition: boolean, items: T[]) => (condition ? items : []),
}));

const { dnsServerItems, bootstrapItems } = await import('../runDnsCheck');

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
