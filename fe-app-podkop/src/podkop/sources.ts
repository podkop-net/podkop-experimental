import { PROXY_LINK_SCHEMES } from '../validators/validateProxyUrl';
import { noticeText } from './noticeTexts';
import type { Podkop } from './types';

// The sources of servers (config source, tab Servers) and the rows of the rules (config
// member) as the page reads them: what a pasted text is, the names a source and its servers
// are shown by, which servers a row takes, and the rows the backend would refuse.

export const SOURCE_KINDS = [
  'subscription',
  'links',
  'json',
  'interface',
] as const;

export type SourceKind = (typeof SOURCE_KINDS)[number];

// the words a row names where it goes without a server; no source may be named so
export const ROW_DIRECT = 'direct';
export const ROW_BLOCK = 'block';
export const RESERVED_NAMES = [ROW_DIRECT, ROW_BLOCK];

// the items of a list option of UCI: an array, or one value
export function asList(value: unknown): string[] {
  const items = Array.isArray(value) ? value : value == null ? [] : [value];
  return items.map((item) => String(item).trim()).filter(Boolean);
}

// the links of a source of links: the backend splits the option by white space
export function sourceLinks(source?: Podkop.ConfigSource | null): string[] {
  return asList(source?.link).flatMap((item) => item.split(/\s+/));
}

export function sourceKind(
  source?: Podkop.ConfigSource | null,
): SourceKind | '' {
  const type = source?.type ?? '';
  return (SOURCE_KINDS as readonly string[]).includes(type)
    ? (type as SourceKind)
    : '';
}

// sourceFilled tells whether a source names servers, as the backend does (Source.Filled)
export function sourceFilled(source?: Podkop.ConfigSource | null): boolean {
  switch (sourceKind(source)) {
    case 'subscription':
      return !!String(source?.url ?? '').trim();
    case 'links':
      return sourceLinks(source).length > 0;
    case 'json':
      return !!String(source?.outbound_json ?? '').trim();
    case 'interface':
      return true;
  }
  return false;
}

// stagedChange tells whether the settings saved and not applied yet change these options of a
// section, or the section itself. The records are those of one config as LuCI's uci.changes()
// gives them (rpcd's uci changes): [operation, section, option, value], the option left out when
// the record is of the section: ["set", name, type] and ["add", name, type] create it,
// ["remove", name] removes it, ["rename", name, new name] renames it.
export function stagedChange(
  records: unknown,
  section: string,
  options: string[],
): boolean {
  if (!Array.isArray(records)) return false;
  return records.some((record) => {
    if (!Array.isArray(record) || record[1] !== section) return false;
    const option = String(record[2] ?? '');
    switch (record[0]) {
      case 'add':
        return true;
      case 'set':
      case 'rename':
        return record.length < 4 || options.includes(option);
      case 'remove':
        return record.length < 3 || options.includes(option);
      case 'list-add':
      case 'list-del':
        return options.includes(option);
    }
    return false;
  });
}

// isMultiServer tells whether the rows of a source choose its servers by their names: a
// subscription, or several links (the backend filters only these)
export function isMultiServer(source?: Podkop.ConfigSource | null): boolean {
  const kind = sourceKind(source);
  return (
    kind === 'subscription' ||
    (kind === 'links' && sourceLinks(source).length > 1)
  );
}

function linkScheme(link: string): string {
  return link.includes('://')
    ? link.slice(0, link.indexOf('://')).toLowerCase()
    : '';
}

// The protocols of the servers a link makes, as a row chooses them (the type of the outbound) and
// as the dashboard shows them, in the order of the field. The backend's list (model.Protocols).
export const PROTOCOLS: Record<string, string> = {
  vless: 'VLESS',
  vmess: 'VMess',
  trojan: 'Trojan',
  shadowsocks: 'Shadowsocks',
  hysteria2: 'Hysteria2',
  hysteria: 'Hysteria',
  tuic: 'TUIC',
  anytls: 'AnyTLS',
  naive: 'Naive',
  socks: 'SOCKS',
  http: 'HTTP',
};

// the schemes of links that are not the name of their protocol (model.protocolSchemes)
const PROTOCOL_SCHEMES = new Map([
  ['ss', 'shadowsocks'],
  ['hy2', 'hysteria2'],
  ['https', 'http'],
  ['naive+https', 'naive'],
  ['naive+quic', 'naive'],
  ['socks4', 'socks'],
  ['socks4a', 'socks'],
  ['socks5', 'socks'],
  ['socks5h', 'socks'],
]);

// The protocols the field offers: those the engine of the package podkop-exp connects by (its
// build, podkop_slim without podkop_full, has no outbound of the others)
export const OFFERED_PROTOCOLS = [
  'vless',
  'trojan',
  'shadowsocks',
  'hysteria2',
  'tuic',
  'socks',
  'http',
];

// The protocols the engine of the package podkop-exp-full connects by besides: get_sing_box_features
// names outbounds.full (podkop_full), and outbounds.naive where it has naive's outbound too (cronet,
// not on every architecture)
export const FULL_OFFERED_PROTOCOLS = ['vmess', 'hysteria', 'anytls'];

// offeredProtocols: the protocols the field offers with the features of the backend, in the order
// of PROTOCOLS
export function offeredProtocols(features: string[] = []): string[] {
  const full = features.includes('outbounds.full');
  const naive = features.includes('outbounds.naive');
  return Object.keys(PROTOCOLS).filter(
    (name) =>
      OFFERED_PROTOCOLS.includes(name) ||
      (full && FULL_OFFERED_PROTOCOLS.includes(name)) ||
      (naive && name === 'naive'),
  );
}

// knownProtocol tells whether a name is one of PROTOCOLS
export function knownProtocol(name: string): boolean {
  return Object.keys(PROTOCOLS).includes(name);
}

// protocolName is a protocol by its name in PROTOCOLS, the scheme of a link taken too; another
// text stays, in small letters (model.ProtocolName)
export function protocolName(text: string): string {
  const name = String(text).trim().toLowerCase();
  return PROTOCOL_SCHEMES.get(name) ?? name;
}

// protocolNames are the protocols of a row, each once, in the order of PROTOCOLS, those that are
// none last: the names of the list go by commas or spaces too (model.ProtocolNames)
export function protocolNames(value: unknown): string[] {
  const order = Object.keys(PROTOCOLS);
  const place = (name: string) =>
    knownProtocol(name) ? order.indexOf(name) : order.length;
  return [
    ...new Set(
      asList(value)
        .flatMap((item) => item.split(/[\s,]+/))
        .filter(Boolean)
        .map(protocolName),
    ),
  ].sort((a, b) => place(a) - place(b));
}

// protocolLabel is a protocol as the dashboard shows it; one the page does not know as it is
export function protocolLabel(name: string): string {
  return knownProtocol(name) ? PROTOCOLS[name] : name;
}

// takesProtocol tells whether a row with these protocols takes a server of the protocol
export function takesProtocol(protocol: string, protocols: string[]): boolean {
  return !protocols.length || protocols.includes(protocolName(protocol));
}

// choosesProtocols tells whether a row of the source chooses its servers by their protocols: an
// interface has none
export function choosesProtocols(source?: Podkop.ConfigSource | null): boolean {
  const kind = sourceKind(source);
  return kind !== '' && kind !== 'interface';
}

function decoded(text: string): string {
  try {
    return decodeURIComponent(text);
  } catch (_e) {
    return text;
  }
}

// linkHost is the server of a link as host:port, '' when the link does not show it
export function linkHost(link: string): string {
  const match = link.match(
    /^[a-z0-9+.-]+:\/\/(?:[^@/?#]*@)?(\[[^\]]+\]|[^:/?#]+)(?::(\d+))?/i,
  );
  if (!match || !link.slice(link.indexOf('://') + 3).includes('@')) {
    // vmess:// and ss:// may keep the server inside base64
    if (!match || ['vmess', 'ss'].includes(linkScheme(link))) return '';
  }
  return match[1] + (match[2] ? ':' + match[2] : '');
}

// linkName is the name of a link after #, the name the backend filters it by
export function linkName(link: string): string {
  const hash = link.indexOf('#');
  return hash >= 0 ? decoded(link.slice(hash + 1)).trim() : '';
}

// the host of an address, '' when it is not one
function hostOf(address: string): string {
  try {
    return new URL(address).hostname;
  } catch (_e) {
    return '';
  }
}

// the outbound of an outbound JSON, null when it is not one object
function parseOutbound(text: string): Record<string, unknown> | null {
  try {
    const value = JSON.parse(String(text ?? '').replace(/^\uFEFF/, ''));
    return value && typeof value === 'object' && !Array.isArray(value)
      ? value
      : null;
  } catch (_e) {
    return null;
  }
}

// sourceAutoLabel is the name the page gives a source without a label of its own: the host
// of a subscription, the name of the one link, the tag of the outbound, the interface
export function sourceAutoLabel(source: Podkop.ConfigSource): string {
  const name = source['.name'];
  switch (sourceKind(source)) {
    case 'subscription':
      return hostOf(String(source.url ?? '').trim()) || name;
    case 'links': {
      const links = sourceLinks(source);
      if (links.length === 1) {
        return (
          linkName(links[0]) ||
          [linkScheme(links[0]), linkHost(links[0])]
            .filter(Boolean)
            .join(' ') ||
          name
        );
      }
      return links.length ? _('My servers (%d)').format(links.length) : name;
    }
    case 'json': {
      const outbound = parseOutbound(String(source.outbound_json ?? ''));
      const tag = outbound?.tag ?? outbound?.type;
      return typeof tag === 'string' && tag ? tag : name;
    }
    case 'interface':
      return source.interface || _('Main route');
  }
  return name;
}

export function sourceLabel(source: Podkop.ConfigSource): string {
  return String(source.label ?? '').trim() || sourceAutoLabel(source);
}

// The names of the servers of a source of links, as the backend filters them
export function sourceServerNames(source: Podkop.ConfigSource): string[] {
  return sourceLinks(source).map(linkName);
}

// The protocols of the servers the page knows of a source, in their order: those of its links, the
// type of its outbound JSON; none of a subscription, whose list is on the router
export function sourceServerProtocols(source: Podkop.ConfigSource): string[] {
  switch (sourceKind(source)) {
    case 'links':
      return sourceLinks(source).map((link) => protocolName(linkScheme(link)));
    case 'json': {
      const type = parseOutbound(String(source.outbound_json ?? ''))?.type;
      return [typeof type === 'string' ? protocolName(type) : ''];
    }
  }
  return [];
}

// nameHas tells whether a word of the name starts with the word: "AI" finds "USA AI-1" and
// not "Spain". A word with other characters than letters and digits (a flag, a dash, a
// space) is looked for in the name as it is. As the backend does (model.NameHas).
export function nameHas(name: string, word: string): boolean {
  const lowName = String(name).toLowerCase();
  const lowWord = String(word).trim().toLowerCase();
  if (!lowWord) return false;
  if (/[^\p{L}\p{Nd}]/u.test(lowWord)) return lowName.includes(lowWord);
  return lowName
    .split(/[^\p{L}\p{Nd}]+/u)
    .some((part) => part.startsWith(lowWord));
}

// rowTakes tells whether a row with these words takes a server of the name
export function rowTakes(
  name: string,
  include: string[],
  exclude: string[],
): boolean {
  if (exclude.some((word) => nameHas(name, word))) return false;
  return !include.length || include.some((word) => nameHas(name, word));
}

// filterWords splits the text of a filter field into its words: by commas
export function filterWords(text: unknown): string[] {
  return asList(text)
    .flatMap((item) => item.split(','))
    .map((item) => item.trim())
    .filter(Boolean);
}

// What a pasted text is: a subscription, links of servers, an outbound JSON, or why none.
export interface PastedText {
  kind: SourceKind | 'error' | '';
  url?: string;
  links?: string[];
  json?: string;
  // what was found, and a note on it
  title: string;
  note?: string;
}

// the links of apps that add a subscription: the address is inside
const WRAPPERS: [RegExp, string][] = [
  [/^happ:\/\/add\/(.+)$/i, 'Happ'],
  [/^hiddify:\/\/import\/(.+)$/i, 'Hiddify'],
  [/^streisand:\/\/import\/(.+)$/i, 'Streisand'],
  [/^v2rayng:\/\/install-config\?url=([^&#]+)/i, 'v2rayNG'],
  [/^clash:\/\/install-config\?url=([^&#]+)/i, 'Clash'],
  [/^sing-box:\/\/import-remote-profile\?url=([^&#]+)/i, 'sing-box'],
  [/^incy:\/\/import\/(.+)$/i, 'INCY'],
];

// unwrapSubscription takes the address of a subscription out of the link of an app that
// adds it; null when the text is not such a link
export function unwrapSubscription(
  text: string,
): { url: string; app: string } | null {
  const trimmed = String(text ?? '').trim();
  for (const [pattern, app] of WRAPPERS) {
    const match = trimmed.match(pattern);
    if (!match) continue;
    const url = decoded(match[1]).trim();
    if (/^https?:\/\/\S+$/i.test(url)) return { url, app };
  }
  return null;
}

// an HTTP proxy with a user: http(s)://user:password@host:port, not a subscription
function isHttpProxy(line: string): boolean {
  return /^https?:\/\/[^@/?#\s]+@[^:/?#\s]+(?::\d+)?\/?$/i.test(line);
}

function isServerLink(line: string): boolean {
  const scheme = linkScheme(line);
  if (scheme === 'http' || scheme === 'https') return isHttpProxy(line);
  return PROXY_LINK_SCHEMES.includes(scheme);
}

// the text of base64 (of a list of a provider, say), '' when it is not base64
function fromBase64(text: string): string {
  const compact = text
    .replace(/\s+/g, '')
    .replace(/-/g, '+')
    .replace(/_/g, '/');
  if (!compact || !/^[A-Za-z0-9+/]+=*$/.test(compact)) return '';
  try {
    const padded = compact + '='.repeat((4 - (compact.length % 4)) % 4);
    const binary = atob(padded);
    return new TextDecoder().decode(
      Uint8Array.from(binary, (char) => char.charCodeAt(0)),
    );
  } catch (_e) {
    return '';
  }
}

function linksFound(links: string[], note?: string): PastedText {
  const schemes = [...new Set(links.map(linkScheme))].join(', ');
  return {
    kind: 'links',
    links,
    title:
      links.length === 1
        ? _('Server link: %s').format(
            [schemes, linkHost(links[0])].filter(Boolean).join(', '),
          )
        : _('Server links: %d (%s)').format(links.length, schemes),
    note,
  };
}

// noServerLink tells what to do with a text that is no link of a server and is often taken for one,
// '' for any other: a connection of WireGuard or AmneziaWG, which is an interface of the router, and
// the kinds of servers sing-box has no links for.
export function noServerLink(text: string): string {
  const lower = String(text ?? '')
    .trim()
    .toLowerCase();
  // as the backend tells such a file (model.IsWireGuardFile); a field of one line takes it as one
  if (
    lower.includes('[interface]') &&
    (lower.includes('privatekey') || lower.includes('[peer]'))
  ) {
    return noticeText({ code: 'wireguard_file', count: 1 });
  }
  const scheme = linkScheme(lower);
  switch (scheme) {
    case 'vpn':
      return noticeText({ code: 'amnezia_key', count: 1 });
    case 'wireguard':
    case 'wg':
    case 'awg':
      return _(
        'podkop does not take links of WireGuard or AmneziaWG. Make an interface of it in Network, Interfaces, then choose the type Interface here.',
      );
    case 'snell':
    case 'ssh':
    case 'shadowtls':
      return _(
        'sing-box reads no links %s. Choose the type Outbound JSON and describe the server there: %s',
      ).format(scheme + '://', `{"type": "${scheme}", …}`);
  }
  return '';
}

// detectPasted tells what a pasted text is
export function detectPasted(text: string): PastedText {
  const trimmed = String(text ?? '')
    .replace(/^\uFEFF/, '')
    .trim();
  if (!trimmed) return { kind: '', title: '' };

  const wrapped = unwrapSubscription(trimmed);
  if (wrapped) {
    return {
      kind: 'subscription',
      url: wrapped.url,
      title: _('Subscription: %s').format(hostOf(wrapped.url)),
      // a provider whose page has a button for INCY may give the list to INCY only: the
      // field is the user's to fill, the page does not fill it
      note:
        wrapped.app === 'INCY'
          ? _(
              'The address is taken from the link that adds it to INCY. If the provider gives the list to INCY only, choose INCY in “Ask as”',
            )
          : _('The address is taken from the link that adds it to %s').format(
              wrapped.app,
            ),
    };
  }
  if (/^happ:\/\/crypt/i.test(trimmed)) {
    return {
      kind: 'error',
      title: _('An encrypted link of Happ'),
      note: _(
        'Only Happ opens it. Paste the plain subscription address https://… from the account at your provider',
      ),
    };
  }
  const other = noServerLink(trimmed);
  if (other) return { kind: 'error', title: other };
  if (/^ssconf:\/\//i.test(trimmed)) {
    const url = 'https://' + trimmed.slice('ssconf://'.length);
    return {
      kind: 'subscription',
      url,
      title: _('Subscription: %s').format(hostOf(url)),
      note: _('A dynamic key of Outline: it is loaded as a subscription'),
    };
  }
  if (trimmed[0] === '{' || trimmed[0] === '[') {
    let value: unknown;
    try {
      value = JSON.parse(trimmed);
    } catch (err) {
      return {
        kind: 'error',
        title: _('Invalid JSON format'),
        note: String((err as Error)?.message ?? err),
      };
    }
    if (Array.isArray(value)) {
      return {
        kind: 'error',
        title: _('A list of outbounds'),
        note: _('One outbound is expected: {"type": "vless", …}'),
      };
    }
    const outbound = value as Record<string, unknown>;
    if (outbound && 'outbounds' in outbound) {
      return {
        kind: 'error',
        title: _('A whole configuration of sing-box'),
        note: _('One outbound is expected: {"type": "vless", …}'),
      };
    }
    if (!outbound || typeof outbound.type !== 'string' || !outbound.type) {
      return {
        kind: 'error',
        title: _('The JSON has no field type'),
        note: _('An outbound of sing-box is expected: {"type": "vless", …}'),
      };
    }
    const server =
      typeof outbound.server === 'string'
        ? outbound.server +
          (outbound.server_port ? ':' + outbound.server_port : '')
        : '';
    return {
      kind: 'json',
      json: trimmed,
      title: _('Outbound JSON: %s').format(
        [outbound.type, server].filter(Boolean).join(', '),
      ),
    };
  }

  const lines = trimmed.split(/\s+/).filter(Boolean);
  if (lines.length === 1 && /^https?:\/\//i.test(trimmed)) {
    if (isHttpProxy(trimmed)) {
      return linksFound(
        lines,
        _('An HTTP proxy. If it is a subscription, choose the type by hand'),
      );
    }
    return {
      kind: 'subscription',
      url: trimmed,
      title: _('Subscription: %s').format(hostOf(trimmed)),
    };
  }
  const links = lines.filter(isServerLink);
  if (links.length && links.length === lines.length) {
    return linksFound(links);
  }
  if (links.length) {
    const unknown = lines.filter((line) => !isServerLink(line));
    return {
      kind: 'error',
      title: _('Not recognized'),
      note: _('These are not links of servers: %s').format(
        unknown
          .slice(0, 3)
          .map((line) => line.slice(0, 24))
          .join(', '),
      ),
    };
  }
  const decodedText = fromBase64(trimmed);
  if (decodedText.includes('://')) {
    const decodedLines = decodedText.split(/\s+/).filter(Boolean);
    const decodedLinks = decodedLines.filter(isServerLink);
    if (decodedLinks.length) {
      return linksFound(decodedLinks, _('The text was decoded from base64'));
    }
  }
  return {
    kind: 'error',
    title: _('Not recognized'),
    note: _('Check that the text is copied whole, or choose the type by hand'),
  };
}

// validateRoutingMark checks a routing mark of an interface: a number whose bits are not
// the marks of podkop (0x100000, 0x200000, 0x400000: a connection with 0x100000 or 0x400000
// would come back into sing-box) or the mask of mwan3 (0x3F00); '' when it is fine
export function validateRoutingMark(value: string): string {
  const text = String(value ?? '').trim();
  if (!text) return '';
  const number = /^0x[0-9a-f]+$/i.test(text)
    ? parseInt(text, 16)
    : /^\d+$/.test(text)
      ? parseInt(text, 10)
      : NaN;
  if (isNaN(number) || number <= 0 || number > 0xffffffff) {
    return _('A number is expected, as 0x10000');
  }
  if (number & 0x700000) {
    return _(
      'The bits 0x100000, 0x200000 and 0x400000 are the marks of podkop',
    );
  }
  if (number & 0x3f00) {
    return _('The bits 0x3F00 are the mask of mwan3');
  }
  return '';
}

// Where the traffic of a rule goes, as the backend tells it (Config.Exit): 'direct' or
// 'block' (its rows of the servers are all that, with no fallback), 'servers' (an outbound of
// its own), or '' (no row names a filled source yet: the rule does nothing)
export function ruleExit(
  rule: Podkop.ConfigRule,
  sources: Podkop.ConfigSource[],
  members: Podkop.ConfigMember[],
): 'direct' | 'block' | 'servers' | '' {
  const rows = members.filter((row) => row.section === rule['.name']);
  const servers = rows.filter((row) => row.role !== 'fallback');
  const fallbacks = rows.filter((row) => row.role === 'fallback');
  if (servers.length && !fallbacks.length) {
    for (const only of [ROW_DIRECT, ROW_BLOCK]) {
      if (servers.every((row) => row.source === only)) {
        return only === ROW_DIRECT ? 'direct' : 'block';
      }
    }
  }
  for (const row of [...servers, ...fallbacks]) {
    if (row.source === ROW_DIRECT || row.source === ROW_BLOCK) {
      return 'servers';
    }
    const source = sources.find((item) => item['.name'] === row.source);
    if (sourceFilled(source)) return 'servers';
  }
  return '';
}

// A row of a rule the backend would refuse the whole configuration for
export interface RowProblem {
  rule: string;
  role: 'server' | 'fallback';
  // the place of the row among the rows of its role, from 1
  index: number;
  error: string;
}

// ruleRowProblems lists the rows of the enabled rules whose "through" the backend refuses:
// a source that is not there, not filled, the row's own source, or a row of an interface
export function ruleRowProblems(
  rules: Podkop.ConfigRule[],
  sources: Podkop.ConfigSource[],
  members: Podkop.ConfigMember[],
): RowProblem[] {
  const problems: RowProblem[] = [];
  const find = (name?: string) =>
    sources.find((item) => item['.name'] === name);
  for (const rule of rules) {
    if (rule.enabled === '0') continue;
    if (ruleExit(rule, sources, members) !== 'servers') continue;
    for (const role of ['server', 'fallback'] as const) {
      const rows = members.filter(
        (row) =>
          row.section === rule['.name'] &&
          (row.role === 'fallback') === (role === 'fallback'),
      );
      rows.forEach((row, index) => {
        const via = String(row.via ?? '').trim();
        const source = find(row.source);
        if (!via || !source || !sourceFilled(source)) return;
        let error = '';
        if (sourceKind(source) === 'interface') {
          error = _('An interface does not connect through another source');
        } else if (via === row.source) {
          error = _('The row connects through its own source');
        } else if (!find(via)) {
          error = _('The source %s to connect through is deleted').format(via);
        } else if (!sourceFilled(find(via))) {
          error = _('The source %s to connect through is not filled').format(
            sourceLabel(find(via)!),
          );
        }
        if (error)
          problems.push({ rule: rule['.name'], role, index: index + 1, error });
      });
    }
  }
  return problems;
}

// serverDisplayName names an outbound of a server by the labels of the sources. What it is comes
// with the tag from the backend (Podkop.Tags); a tag of a backend that does not tell is
// "<source>", "<source>: <name>", with " via <source>" for a row that connects through one, the
// sources by their sections. A source the page does not have leaves the tag as it is.
export function serverDisplayName(
  tag: string,
  sources: Podkop.ConfigSource[],
  tags?: Podkop.Tags,
): string {
  const byName = (name: string) =>
    sources.find((source) => source['.name'] === name);
  if (tags?.outbounds) {
    const what = tags.outbounds[tag];
    // the direct outbound of a rule's own, for its one server row Directly with fallbacks
    if (what?.source === ROW_DIRECT) return _('Directly');
    const source = what?.source ? byName(what.source) : undefined;
    const through = what?.via ? byName(what.via) : undefined;
    if (!source || (what?.via && !through)) return tag;
    const shown = what?.server
      ? `${sourceLabel(source)}: ${what.server}`
      : sourceLabel(source);
    return through ? _('%s via %s').format(shown, sourceLabel(through)) : shown;
  }
  let base = tag;
  let through = '';
  const via = tag.match(/^(.*) via ([A-Za-z0-9_]+)$/);
  if (via && byName(via[2])) {
    base = via[1];
    through = sourceLabel(byName(via[2])!);
  }
  let shown = base;
  const own = byName(base);
  if (own) {
    shown = sourceLabel(own);
  } else {
    const colon = base.indexOf(': ');
    const source = colon > 0 ? byName(base.slice(0, colon)) : undefined;
    if (source) shown = sourceLabel(source) + base.slice(colon);
  }
  return through ? _('%s via %s').format(shown, through) : shown;
}
