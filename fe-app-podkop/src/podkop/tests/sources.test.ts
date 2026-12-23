import { describe, expect, it } from 'vitest';
import {
  choosesProtocols,
  detectPasted,
  filterWords,
  isMultiServer,
  knownProtocol,
  offeredProtocols,
  nameHas,
  PROTOCOLS,
  protocolLabel,
  protocolName,
  protocolNames,
  rowTakes,
  ruleExit,
  ruleRowProblems,
  serverDisplayName,
  sourceAutoLabel,
  sourceFilled,
  sourceLabel,
  sourceServerNames,
  sourceServerProtocols,
  noServerLink,
  stagedChange,
  takesProtocol,
  unwrapSubscription,
  validateRoutingMark,
} from '../sources';
import { PROXY_LINK_SCHEMES } from '../../validators/validateProxyUrl';

const SUB_URL = 'https://sub.labvpn.example/api/sub/Q2xhdWRlUHJvdG8';
const VLESS =
  'vless://6f1c9a0e-3b52-4c1e-9a55-2d4a1b0f7c11@203.0.113.7:443?type=tcp&security=reality&fp=chrome&sni=www.example.com#%F0%9F%87%B3%F0%9F%87%B1%20My%20VPS';
const HY2 = 'hy2://lab@203.0.113.22:443?sni=www.example.com#Helsinki';
const TROJAN = 'trojan://pass@203.0.113.23:443?sni=www.example.com#Warsaw';

describe('detectPasted', () => {
  it('takes an address of https for a subscription', () => {
    expect(detectPasted(`  ${SUB_URL}\n`)).toMatchObject({
      kind: 'subscription',
      url: SUB_URL,
    });
  });

  it('takes the address out of the links of apps that add a subscription', () => {
    expect(detectPasted(`happ://add/${SUB_URL}`)).toMatchObject({
      kind: 'subscription',
      url: SUB_URL,
    });
    expect(
      detectPasted(
        `v2rayng://install-config?url=${encodeURIComponent(SUB_URL)}#name`,
      ),
    ).toMatchObject({ kind: 'subscription', url: SUB_URL });
    expect(unwrapSubscription(`hiddify://import/${SUB_URL}`)).toEqual({
      url: SUB_URL,
      app: 'Hiddify',
    });
    expect(unwrapSubscription('happ://add/not-an-address')).toBeNull();
  });

  it('takes the address out of the link of INCY and tells of the choice in Ask as', () => {
    const found = detectPasted(`incy://import/${encodeURIComponent(SUB_URL)}`);
    expect(found).toMatchObject({ kind: 'subscription', url: SUB_URL });
    expect(found.note).toContain('choose INCY in “Ask as”');
    expect(unwrapSubscription(`INCY://import/${SUB_URL}`)).toEqual({
      url: SUB_URL,
      app: 'INCY',
    });
    // the other apps keep their note
    expect(detectPasted(`happ://add/${SUB_URL}`).note).not.toContain(
      'User-Agent',
    );
  });

  it('tells why an encrypted link of Happ and a key of Amnezia cannot be used', () => {
    const crypt = detectPasted('happ://crypt3/Xk2vLq9P0aZt7Hc1Wm4Rb8Ns5Ue3Yo6');
    expect(crypt.kind).toBe('error');
    expect(crypt.note).toContain('https://');
    const amnezia = detectPasted('vpn://AAAB3nicbVBNT8MwDP0rVc5I4yDHZ');
    expect(amnezia.kind).toBe('error');
    expect(amnezia.title).toContain('a key of AmneziaVPN');
    expect(amnezia.title).toContain('choose the type Interface');
  });

  // before 0.8.29 the file was "Invalid JSON format" (it begins with a bracket), the links "Check that
  // the text is copied whole"
  it('tells what to do with a file of WireGuard and with links sing-box has none of', () => {
    const file =
      '# phone\n[Interface]\nPrivateKey = AAAA=\nJc = 4\n\n[Peer]\nEndpoint = 192.0.2.1:51820\n';
    for (const text of [
      file,
      file.replace('# phone\n', ''),
      // as a field of one line has it
      file.replace(/\n/g, ''),
      '\uFEFF' + file.toUpperCase(),
    ]) {
      const found = detectPasted(text);
      expect(found.kind).toBe('error');
      expect(found.title).toContain('the file of a WireGuard or AmneziaWG');
      expect(found.title).toContain('choose the type Interface');
      expect(found.title).not.toContain('AAAA');
    }
    for (const scheme of ['wireguard', 'WG', 'awg']) {
      const found = detectPasted(`${scheme}://key@192.0.2.1:51820`);
      expect(found.kind).toBe('error');
      expect(found.title).toContain('choose the type Interface');
    }
    for (const scheme of ['snell', 'ssh', 'shadowtls']) {
      const found = detectPasted(`${scheme}://secret@192.0.2.1:443`);
      expect(found.kind).toBe('error');
      expect(found.title).toContain('the type Outbound JSON');
      expect(found.title).toContain(`{"type": "${scheme}", …}`);
      expect(found.title).not.toContain('secret');
    }
    // a list in brackets and a text of nothing known keep their answers
    expect(detectPasted('[Interface').title).toBe('Invalid JSON format');
    expect(detectPasted('[Interface]').title).toBe('Invalid JSON format');
    expect(detectPasted('ftp://example.org').title).toBe('Not recognized');
    expect(noServerLink(VLESS)).toBe('');
    expect(noServerLink('')).toBe('');
  });

  it('takes links of servers, one or several, by white space', () => {
    expect(detectPasted(VLESS)).toMatchObject({
      kind: 'links',
      links: [VLESS],
    });
    expect(detectPasted(`${VLESS}\n${HY2}\r\n\n${TROJAN}`)).toMatchObject({
      kind: 'links',
      links: [VLESS, HY2, TROJAN],
    });
  });

  it('takes links in base64, as a provider sends them', () => {
    const text = Buffer.from(`${VLESS}\n${HY2}\n`).toString('base64');
    expect(detectPasted(text)).toMatchObject({
      kind: 'links',
      links: [VLESS, HY2],
    });
  });

  it('takes an HTTP proxy with a user for a link, not a subscription', () => {
    expect(detectPasted('http://user:pass@192.0.2.5:3128')).toMatchObject({
      kind: 'links',
    });
  });

  it('refuses a text with something else among the links', () => {
    expect(detectPasted(`${VLESS}\nhello`).kind).toBe('error');
    expect(detectPasted('hello world').kind).toBe('error');
    expect(detectPasted(`${SUB_URL}\n${SUB_URL}`).kind).toBe('error');
  });

  it('takes one outbound JSON and refuses a configuration or a list', () => {
    const json =
      '{"type": "trojan", "server": "198.51.100.4", "server_port": 443}';
    expect(detectPasted(json)).toMatchObject({ kind: 'json', json });
    expect(detectPasted('{"outbounds": []}').kind).toBe('error');
    expect(detectPasted('[{"type": "direct"}]').kind).toBe('error');
    expect(detectPasted('{"tag": "x"}').kind).toBe('error');
    expect(detectPasted('{"type": ').kind).toBe('error');
  });

  it('finds nothing in nothing', () => {
    expect(detectPasted('  \n ').kind).toBe('');
  });
});

describe('nameHas and rowTakes', () => {
  it('finds the start of a word, in any case', () => {
    expect(nameHas('🇺🇸 USA AI-1', 'AI')).toBe(true);
    expect(nameHas('🇪🇸 Spain', 'AI')).toBe(false);
    expect(nameHas('🇳🇱 Netherlands 2', 'nether')).toBe(true);
  });

  it('looks for a word with a flag, a dash or a space as it is', () => {
    expect(nameHas('🇺🇸 USA AI-1', 'AI-1')).toBe(true);
    expect(nameHas('🇺🇸 USA 1', '🇺🇸')).toBe(true);
    expect(nameHas('USA 1', 'a 1')).toBe(true);
    expect(nameHas('USA 1', '  ')).toBe(false);
  });

  it('takes every server without words, none of the excluded', () => {
    expect(rowTakes('NL 1', [], [])).toBe(true);
    expect(rowTakes('NL AI', ['NL'], ['AI'])).toBe(false);
    expect(rowTakes('DE 1', ['NL', 'DE'], [])).toBe(true);
    expect(rowTakes('FR 1', ['NL', 'DE'], [])).toBe(false);
  });

  it('splits the text of a filter by commas', () => {
    expect(filterWords('USA, AI-1 ,, 🇳🇱')).toEqual(['USA', 'AI-1', '🇳🇱']);
    expect(filterWords(['NL', ' DE '])).toEqual(['NL', 'DE']);
    expect(filterWords(undefined)).toEqual([]);
  });
});

describe('the protocols of the rows', () => {
  it('names a protocol by the scheme of its links too, in any case', () => {
    expect(protocolName(' VLESS ')).toBe('vless');
    expect(protocolName('ss')).toBe('shadowsocks');
    expect(protocolName('hy2')).toBe('hysteria2');
    expect(protocolName('SOCKS5H')).toBe('socks');
    expect(protocolName('https')).toBe('http');
    expect(protocolName('naive+quic')).toBe('naive');
    expect(protocolName('vles')).toBe('vles');
    expect(protocolName('constructor')).toBe('constructor');
  });

  it('shows a protocol as the dashboard does', () => {
    expect(protocolLabel('hysteria2')).toBe('Hysteria2');
    expect(protocolLabel('vles')).toBe('vles');
    expect(protocolLabel('constructor')).toBe('constructor');
    expect(knownProtocol('tuic')).toBe(true);
    expect(knownProtocol('constructor')).toBe(false);
  });

  // the backend's list (model.Protocols) and the schemes it reads, each a protocol of the page
  it('reads the protocols of every link the page takes', () => {
    expect(Object.keys(PROTOCOLS)).toEqual([
      'vless',
      'vmess',
      'trojan',
      'shadowsocks',
      'hysteria2',
      'hysteria',
      'tuic',
      'anytls',
      'naive',
      'socks',
      'http',
    ]);
    for (const scheme of PROXY_LINK_SCHEMES) {
      expect(knownProtocol(protocolName(scheme)), scheme).toBe(true);
    }
  });

  it('reads the names of a row: a list, or names by commas or spaces', () => {
    expect(protocolNames(undefined)).toEqual([]);
    expect(protocolNames('')).toEqual([]);
    expect(protocolNames(' , ')).toEqual([]);
    expect(protocolNames(['Hysteria2', 'vles', 'VLESS', 'hy2'])).toEqual([
      'vless',
      'hysteria2',
      'vles',
    ]);
    expect(protocolNames('trojan, ss vless')).toEqual([
      'vless',
      'trojan',
      'shadowsocks',
    ]);
  });

  it('takes every protocol without names, else those named', () => {
    expect(takesProtocol('vless', [])).toBe(true);
    expect(takesProtocol('hy2', ['hysteria2'])).toBe(true);
    expect(takesProtocol('vless', ['hysteria2'])).toBe(false);
    expect(takesProtocol('', ['vless'])).toBe(false);
  });

  it('knows the protocols of links and of an outbound JSON', () => {
    const links = {
      '.name': 'a',
      type: 'links',
      link: [VLESS, HY2, TROJAN, 'SS://x@203.0.113.9:8388#S'],
    };
    expect(sourceServerProtocols(links)).toEqual([
      'vless',
      'hysteria2',
      'trojan',
      'shadowsocks',
    ]);
    expect(sourceServerNames(links)).toHaveLength(4);
    expect(
      sourceServerProtocols({
        '.name': 'a',
        type: 'json',
        outbound_json: '\uFEFF{"type": "ssh", "server": "203.0.113.9"}',
      }),
    ).toEqual(['ssh']);
    expect(
      sourceServerProtocols({ '.name': 'a', type: 'json', outbound_json: '{' }),
    ).toEqual(['']);
    expect(
      sourceServerProtocols({ '.name': 'a', type: 'subscription', url: 'x' }),
    ).toEqual([]);
    expect(sourceServerProtocols({ '.name': 'a', type: 'interface' })).toEqual(
      [],
    );
  });

  it('is asked of every source but an interface', () => {
    for (const type of ['subscription', 'links', 'json']) {
      expect(choosesProtocols({ '.name': 'a', type }), type).toBe(true);
    }
    expect(choosesProtocols({ '.name': 'a', type: 'interface' })).toBe(false);
    expect(choosesProtocols({ '.name': 'a' })).toBe(false);
    expect(choosesProtocols(null)).toBe(false);
  });
});

describe('the names of the sources', () => {
  it('names a source by its label, else by what it holds', () => {
    expect(
      sourceLabel({
        '.name': 'src1',
        type: 'subscription',
        url: SUB_URL,
        label: ' Lab ',
      }),
    ).toBe('Lab');
    expect(
      sourceAutoLabel({ '.name': 'src1', type: 'subscription', url: SUB_URL }),
    ).toBe('sub.labvpn.example');
    expect(
      sourceAutoLabel({ '.name': 'src2', type: 'links', link: [VLESS] }),
    ).toBe('🇳🇱 My VPS');
    expect(
      sourceAutoLabel({ '.name': 'src2', type: 'links', link: [VLESS, HY2] }),
    ).toBe('My servers (2)');
    expect(
      sourceAutoLabel({
        '.name': 'src3',
        type: 'json',
        outbound_json: '{"type":"trojan","tag":"my-trojan"}',
      }),
    ).toBe('my-trojan');
    expect(
      sourceAutoLabel({
        '.name': 'src4',
        type: 'interface',
        interface: 'awg0',
      }),
    ).toBe('awg0');
    expect(sourceAutoLabel({ '.name': 'src4', type: 'interface' })).toBe(
      'Main route',
    );
    expect(sourceAutoLabel({ '.name': 'src5' })).toBe('src5');
  });

  it('tells a filled source and one of several servers', () => {
    expect(sourceFilled({ '.name': 'a' })).toBe(false);
    expect(sourceFilled({ '.name': 'a', type: 'subscription', url: ' ' })).toBe(
      false,
    );
    expect(sourceFilled({ '.name': 'a', type: 'interface' })).toBe(true);
    expect(isMultiServer({ '.name': 'a', type: 'links', link: [VLESS] })).toBe(
      false,
    );
    expect(
      isMultiServer({ '.name': 'a', type: 'links', link: `${VLESS} ${HY2}` }),
    ).toBe(true);
    expect(isMultiServer({ '.name': 'a', type: 'subscription' })).toBe(true);
  });

  it('names the outbounds of servers by the labels of their sources', () => {
    const sources = [
      { '.name': 'src1', type: 'subscription', url: SUB_URL, label: 'Lab' },
      { '.name': 'src2', type: 'links', link: [HY2] },
      { '.name': 'src3', type: 'interface', interface: 'awg0', label: 'WARP' },
    ];
    expect(serverDisplayName('src1: 🇺🇸 USA AI-1', sources)).toBe(
      'Lab: 🇺🇸 USA AI-1',
    );
    expect(serverDisplayName('src1: USA via src3', sources)).toBe(
      'Lab: USA via WARP',
    );
    expect(serverDisplayName('src2', sources)).toBe('Helsinki');
    expect(serverDisplayName('other: x', sources)).toBe('other: x');
  });

  it('names a server by what the backend tells of its tag, not by the tag', () => {
    const sources = [
      { '.name': 'src1', type: 'subscription', url: SUB_URL, label: 'Lab' },
      { '.name': 'src2', type: 'links', link: [HY2], label: 'dog' },
    ];
    // the tags were made of the names of a configuration before a label changed
    const tags = {
      outbounds: {
        'Old: USA via cat': { source: 'src1', server: 'USA', via: 'src2' },
        cat: { source: 'src2' },
        'gone via cat': { source: 'src9', via: 'src2' },
      },
    };
    expect(serverDisplayName('Old: USA via cat', sources, tags)).toBe(
      'Lab: USA via dog',
    );
    expect(serverDisplayName('cat', sources, tags)).toBe('dog');
    expect(serverDisplayName('gone via cat', sources, tags)).toBe(
      'gone via cat',
    );
    expect(serverDisplayName('untold', sources, tags)).toBe('untold');
  });

  it('names the direct outbound of a rule with Directly and fallbacks Directly', () => {
    const tags = { outbounds: { 'main-direct-out': { source: 'direct' } } };
    expect(serverDisplayName('main-direct-out', [], tags)).toBe('Directly');
  });
});

describe('validateRoutingMark', () => {
  it('takes a number whose bits are free', () => {
    expect(validateRoutingMark('')).toBe('');
    expect(validateRoutingMark('0x10000')).toBe('');
    expect(validateRoutingMark('65536')).toBe('');
  });

  it('refuses what is no number and the bits of podkop and mwan3', () => {
    expect(validateRoutingMark('mark')).not.toBe('');
    expect(validateRoutingMark('0')).not.toBe('');
    expect(validateRoutingMark('0x200000')).not.toBe('');
    expect(validateRoutingMark('0x100000')).not.toBe('');
    expect(validateRoutingMark('0x110000')).not.toBe('');
    expect(validateRoutingMark('0x400000')).not.toBe('');
    expect(validateRoutingMark('0x100')).not.toBe('');
  });
});

describe('ruleExit and ruleRowProblems', () => {
  const sources = [
    { '.name': 'src1', type: 'subscription', url: SUB_URL },
    { '.name': 'src2' },
    { '.name': 'src3', type: 'interface', interface: 'awg0' },
  ];

  it('tells where a rule goes as the backend does', () => {
    const exit = (members: object[]) =>
      ruleExit({ '.name': 'r' }, sources, members as never);
    expect(exit([{ section: 'r', source: 'direct' }])).toBe('direct');
    expect(exit([{ section: 'r', role: 'server', source: 'block' }])).toBe(
      'block',
    );
    expect(
      exit([
        { section: 'r', source: 'direct' },
        { section: 'r', role: 'fallback', source: 'block' },
      ]),
    ).toBe('servers');
    expect(
      exit([
        { section: 'r', source: 'direct' },
        { section: 'r', source: 'direct' },
      ]),
    ).toBe('direct');
    expect(
      exit([
        { section: 'r', source: 'direct' },
        { section: 'r', source: 'block' },
      ]),
    ).toBe('servers');
    expect(exit([{ section: 'r', source: 'src2' }])).toBe('');
    expect(exit([{ section: 'r', source: 'gone' }])).toBe('');
    expect(exit([{ section: 'r', source: 'src1' }])).toBe('servers');
    expect(exit([])).toBe('');
  });

  it('lists the rows the backend would refuse for their "through"', () => {
    const rules = [{ '.name': 'r' }, { '.name': 'off', enabled: '0' }];
    const members = [
      { section: 'r', role: 'server', source: 'src1', via: 'src3' },
      { section: 'r', role: 'server', source: 'src1', via: 'gone' },
      { section: 'r', role: 'server', source: 'src1', via: 'src1' },
      { section: 'r', role: 'fallback', source: 'src1', via: 'src2' },
      { section: 'r', role: 'fallback', source: 'src3', via: 'src1' },
      { section: 'r', role: 'fallback', source: 'src2', via: 'gone' },
      { section: 'off', role: 'server', source: 'src1', via: 'gone' },
    ];
    expect(
      ruleRowProblems(rules, sources, members as never).map((problem) => [
        problem.rule,
        problem.role,
        problem.index,
      ]),
    ).toEqual([
      ['r', 'server', 2],
      ['r', 'server', 3],
      ['r', 'fallback', 1],
      ['r', 'fallback', 2],
    ]);
  });
});

// the records are those of rpcd's uci changes, as LuCI's uci.changes() gives them for a config
describe('stagedChange', () => {
  const OPTIONS = ['user_agent', 'header'];

  it('finds the options of the section saved and not applied', () => {
    expect(
      stagedChange([['set', 'src1', 'user_agent', 'INCY']], 'src1', OPTIONS),
    ).toBe(true);
    expect(stagedChange([['remove', 'src1', 'header']], 'src1', OPTIONS)).toBe(
      true,
    );
    expect(
      stagedChange(
        [['list-add', 'src1', 'header', 'Authorization: Bearer k']],
        'src1',
        OPTIONS,
      ),
    ).toBe(true);
    expect(
      stagedChange([['list-del', 'src1', 'header', 'A: 1']], 'src1', OPTIONS),
    ).toBe(true);
    expect(
      stagedChange([['rename', 'src1', 'header', 'old']], 'src1', OPTIONS),
    ).toBe(true);
  });

  it('counts the section itself added, created by name, renamed or removed', () => {
    expect(stagedChange([['add', 'src1', 'source']], 'src1', OPTIONS)).toBe(
      true,
    );
    expect(stagedChange([['set', 'src1', 'source']], 'src1', OPTIONS)).toBe(
      true,
    );
    expect(stagedChange([['rename', 'src1', 'src9']], 'src1', OPTIONS)).toBe(
      true,
    );
    expect(stagedChange([['remove', 'src1']], 'src1', OPTIONS)).toBe(true);
  });

  it('leaves out other options, other sections, the order and what is not records', () => {
    const records = [
      ['set', 'src1', 'url', 'https://example.com/sub'],
      ['set', 'src2', 'user_agent', 'INCY'],
      ['list-add', 'src2', 'header', 'A: 1'],
      ['order', 'src1', 3],
      'set',
      null,
    ];
    expect(stagedChange(records, 'src1', OPTIONS)).toBe(false);
    expect(stagedChange(records, 'src1', ['url'])).toBe(true);
    expect(stagedChange(undefined, 'src1', OPTIONS)).toBe(false);
    expect(stagedChange({}, 'src1', OPTIONS)).toBe(false);
  });
});

describe('offeredProtocols', () => {
  it('offers the protocols of podkop-exp, and those of podkop-exp-full where the backend has them', () => {
    expect(offeredProtocols([])).toEqual([
      'vless',
      'trojan',
      'shadowsocks',
      'hysteria2',
      'tuic',
      'socks',
      'http',
    ]);
    expect(offeredProtocols(['urltest.modes', 'outbounds.full'])).toEqual([
      'vless',
      'vmess',
      'trojan',
      'shadowsocks',
      'hysteria2',
      'hysteria',
      'tuic',
      'anytls',
      'socks',
      'http',
    ]);
    expect(offeredProtocols(['outbounds.full'])).not.toContain('naive');
    expect(offeredProtocols(['outbounds.full', 'outbounds.naive'])).toEqual([
      'vless',
      'vmess',
      'trojan',
      'shadowsocks',
      'hysteria2',
      'hysteria',
      'tuic',
      'anytls',
      'naive',
      'socks',
      'http',
    ]);
  });
});
