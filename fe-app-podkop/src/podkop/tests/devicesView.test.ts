import { describe, expect, it } from 'vitest';
import { loadView } from './viewHarness';

// The lists of devices of the settings (view/podkop/devices.js): what the field of an interface
// source and the output interface ("out") offer, against LuCI's devices as network.js gives them.

interface FakeNetwork {
  name: string;
  proto: string;
}

// a device of LuCI's network.js: its name, the type LuCI gives it, the networks of netifd that use
// it, the kernel's state (dev: empty when the device is only named in the settings) and its
// addresses
function device(
  name: string,
  type: string,
  networks: FakeNetwork[],
  dev: Record<string, unknown>,
  ipv4: string[] = [],
) {
  return {
    // LuCI's state of a device of the kernel carries its name; one only named in the settings has none
    dev: Object.keys(dev).length ? { name, ...dev } : dev,
    getName: () => name,
    getType: () => type,
    getMAC: () => (dev.macaddr as string | undefined) ?? null,
    getNetworks: () =>
      networks.map((network) => ({
        getName: () => network.name,
        getProtocol: () => network.proto,
      })),
    getIPAddrs: () => ipv4,
    getIP6Addrs: () => [],
  };
}

// the kernel flags luci-rpc getNetworkDevices gives (a device only named in the settings has none);
// a tun of a program has no mac and is called "ethernet", and its flags are all false until it has
// an address (stand, OpenWrt 24.10.8)
const ETHER = {
  broadcast: true,
  multicast: true,
  pointtopoint: false,
  noarp: false,
};
const P2P = {
  broadcast: false,
  multicast: true,
  pointtopoint: true,
  noarp: true,
};
const NOFLAGS = {
  up: false,
  broadcast: false,
  noarp: false,
  multicast: false,
  pointtopoint: false,
};
const LOOPBACK = { loopback: true, pointtopoint: false, noarp: false };

const DEVICES = [
  // the LAN and the WAN
  device(
    'br-lan',
    'bridge',
    [{ name: 'lan', proto: 'static' }],
    { flags: ETHER, macaddr: '02:00:00:00:00:01' },
    ['192.168.1.1/24'],
  ),
  device('lan1', 'ethernet', [], {
    flags: ETHER,
    macaddr: '02:00:00:00:00:02',
  }),
  device(
    'eth0',
    'ethernet',
    [{ name: 'wan', proto: 'dhcp' }],
    { flags: ETHER, macaddr: '02:00:00:00:00:03' },
    ['100.64.0.2/24'],
  ),
  device('pppoe-wan', 'ethernet', [{ name: 'wan6', proto: 'pppoe' }], {
    flags: P2P,
  }),
  device(
    'lo',
    'ethernet',
    [{ name: 'loopback', proto: 'static' }],
    { flags: LOOPBACK, macaddr: '00:00:00:00:00:00' },
    ['127.0.0.1/8'],
  ),
  // tunnels netifd knows
  device(
    'wg0',
    'wireguard',
    [{ name: 'vpn', proto: 'wireguard' }],
    { flags: P2P },
    ['10.8.0.2/32'],
  ),
  // the tun of a program, no interface of netifd: a name of the list, and names of their own (a
  // VK TURN client such as CSQTT names its tun as it likes)
  device('tun0', 'ethernet', [], { flags: P2P }, ['10.9.0.2/30']),
  device('csqtt0', 'ethernet', [], { flags: P2P }, ['10.10.0.2/30']),
  // with no address: luci-rpc gives it flags all false, and no MAC
  device('vkturn', 'ethernet', [], { flags: NOFLAGS }),
  // the same kind of tun with an interface of netifd of the protocol "none", in a zone of its own
  device('mytunnel', 'ethernet', [{ name: 'turn', proto: 'none' }], {
    flags: NOFLAGS,
  }),
  // a device only named in the settings (a USB modem not plugged in): no state of the kernel
  device('eth9', 'ethernet', [{ name: 'guest', proto: 'static' }], {}),
];

function offered(role: string): string[] {
  const view = loadView('devices.js', {});
  const option: Record<string, unknown> = {};
  view.exports.forRole(option, role);
  option.devices = DEVICES;
  option.wanNetworks = ['wan', 'wan6'];
  const filter = option.filter as (sid: string, name: string) => boolean;
  return DEVICES.map((dev) => dev.getName()).filter((name) =>
    filter.call(option, 'src1', name),
  );
}

describe('the devices an interface source and the output offer', () => {
  it('offers the WAN, the tunnels of netifd and the tun of any program, whatever its name', () => {
    expect(offered('out')).toEqual([
      'eth0',
      'pppoe-wan',
      'wg0',
      'tun0',
      'csqtt0',
      'vkturn',
      'mytunnel',
    ]);
  });

  it('leaves the LAN side out: bridges, ports, the loopback, a device the kernel does not have', () => {
    const out = offered('out');
    for (const name of ['br-lan', 'lan1', 'lo', 'eth9']) {
      expect(out).not.toContain(name);
    }
  });

  it('keeps the LAN list as it was: a device with an IPv4 address that is not of the WAN', () => {
    expect(offered('lan')).toEqual(['br-lan', 'wg0', 'tun0', 'csqtt0']);
  });
});

// The networks of a router and its firewall zones, as the field "Source Network Interface" asks
// LuCI for them: which devices it offers. route is a default route netifd has now.
interface RouterNetwork {
  device: string;
  proto: string;
  ipv4?: string;
  gateway?: string;
  route?: boolean;
  type?: string;
  // the kernel's state of a device that is no ethernet
  dev?: Record<string, unknown>;
}

interface Zone {
  networks: string[];
  masq: boolean;
}

async function sources(
  networks: Record<string, RouterNetwork>,
  zones: Zone[],
): Promise<string[]> {
  const names = [...new Set(Object.values(networks).map((n) => n.device))];
  const devices = names.map((name) => {
    const own = Object.entries(networks).filter(([, n]) => n.device === name);
    return device(
      name,
      own[0][1].type ?? 'ethernet',
      own.map(([network, { proto }]) => ({ name: network, proto })),
      own[0][1].dev ?? { flags: ETHER, macaddr: '02:00:00:00:00:01' },
      own.flatMap(([, { ipv4 }]) => (ipv4 ? [ipv4] : [])),
    );
  });
  class DeviceSelect {
    devices: unknown[] = [];
    load() {
      this.devices = devices;
      return Promise.resolve('');
    }
  }
  const view = loadView(
    'devices.js',
    {},
    {},
    {
      widgets: { DeviceSelect },
      firewall: {
        getZones: () =>
          Promise.resolve(
            zones.map((zone) => ({
              isMasquerade: () => zone.masq,
              getNetworks: () => zone.networks,
            })),
          ),
      },
      network: {
        flushCache: () => Promise.resolve(),
        getNetworks: () =>
          Promise.resolve(
            Object.entries(networks).map(([name, network]) => ({
              getName: () => name,
              getProtocol: () => network.proto,
              getGatewayAddr: () => (network.route ? '100.64.0.1' : null),
              get: (option: string) =>
                ({ proto: network.proto, gateway: network.gateway })[option],
            })),
          ),
      },
    },
  );
  const option = new DeviceSelect() as unknown as {
    load: (sid: string) => Promise<unknown>;
    filter: (sid: string, name: string) => boolean;
  };
  view.exports.forRole(option, 'lan');
  await option.load('settings');
  return names.filter((name) => option.filter('settings', name));
}

const LAN = { device: 'br-lan', proto: 'static', ipv4: '192.168.1.1/24' };
const GUEST = { device: 'br-guest', proto: 'static', ipv4: '192.168.3.1/24' };
const WAN = {
  device: 'eth0',
  proto: 'dhcp',
  ipv4: '100.64.0.2/24',
  route: true,
};
const PPPOE = {
  device: 'pppoe-wan',
  proto: 'pppoe',
  ipv4: '100.64.0.2/32',
  route: true,
  dev: { flags: P2P },
};
const WG = {
  device: 'wg0',
  proto: 'wireguard',
  ipv4: '10.8.0.2/32',
  type: 'wireguard',
  dev: { flags: P2P },
};
const plain = (...networks: string[]) => ({ networks, masq: false });
const masq = (...networks: string[]) => ({ networks, masq: true });

describe('Source Network Interface when a zone of the LAN has masquerading', () => {
  it('offers the LAN and the network of the guests, not the WAN', async () => {
    const networks = { lan: LAN, guest: GUEST, wan: WAN };
    const today = [plain('lan'), plain('guest'), masq('wan')];
    expect(await sources(networks, today)).toEqual(['br-lan', 'br-guest']);
    const both = [masq('lan'), masq('guest'), masq('wan')];
    expect(await sources(networks, both)).toEqual(['br-lan', 'br-guest']);
  });

  it('leaves out every WAN: several, without a route now, with a gateway in the settings', async () => {
    const networks = {
      lan: LAN,
      wan: WAN,
      wanb: { ...WAN, device: 'eth2', route: false },
      wanc: {
        device: 'eth3',
        proto: 'static',
        ipv4: '100.65.0.2/24',
        gateway: '100.65.0.1',
      },
      wand: {
        device: 'eth4',
        proto: 'static',
        ipv4: '100.66.0.2/24',
        route: true,
      },
    };
    const zones = [
      masq('lan'),
      masq('wan'),
      masq('wanb'),
      masq('wanc'),
      masq('wand'),
    ];
    expect(await sources(networks, zones)).toEqual(['br-lan']);
  });

  it('leaves out the page of a modem behind PPPoE and behind L2TP, up or down', async () => {
    const modem = { device: 'eth0', proto: 'static', ipv4: '192.168.100.2/24' };
    const zones = [masq('lan'), masq('wan', 'modem')];
    const down = { ...PPPOE, ipv4: undefined, route: false };
    for (const wan of [PPPOE, down, { ...down, proto: 'l2tp' }]) {
      expect(await sources({ lan: LAN, wan, modem }, zones)).toEqual([
        'br-lan',
      ]);
    }
  });

  it('keeps what was offered without masquerading: a LAN with a gateway, a VPN with the default route', async () => {
    const networks = {
      lan: { ...LAN, gateway: '192.168.1.254', route: true },
      vpn: { ...WG, route: true },
      wan: WAN,
    };
    const zones = [plain('lan'), plain('vpn'), masq('wan')];
    expect(await sources(networks, zones)).toEqual(['br-lan', 'wg0']);
  });

  it('does not offer a tunnel or a device of another program whose zone has masquerading, alone or in the zone of the LAN', async () => {
    const gre = {
      device: 'gre4-tun',
      proto: 'static',
      ipv4: '10.9.0.2/30',
      type: 'tunnel',
      dev: { flags: P2P },
    };
    // an address a program gave to a port netifd does not manage
    const other = { device: 'eth5', proto: 'none', ipv4: '10.10.0.2/24' };
    const networks = { lan: LAN, vpn: WG, gre, other };
    for (const zones of [
      [masq('lan'), masq('vpn'), masq('gre'), masq('other')],
      [masq('lan', 'vpn', 'gre', 'other')],
    ]) {
      expect(await sources(networks, zones)).toEqual(['br-lan']);
    }
  });
});
