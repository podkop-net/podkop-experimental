import type { Podkop } from './types';

// The texts of what was left out of the settings, or is worth knowing of them, by the code the router
// tells it with (backend, notice/codes.go; tests/noticeTexts.test.ts compares the two). {names} are the
// things it is about, {count} how many there are, {1} and {2} its arguments.
const codeTexts = (): Record<string, string> => ({
  server_not_in_build: _(
    'Left out: {names}. This package has no protocol {1}: {2}.',
  ),
  server_refused: _('Left out: {names}. sing-box does not take it: {1}.'),
  server_through_left_out: _(
    'Left out: {names}. It connects through {1}, which is not there.',
  ),
  group_members_left_out: _(
    'Left out of the group: {names}. There are no such servers.',
  ),
  wireguard_file: _(
    'This is the file of a WireGuard or AmneziaWG connection, not a link. Make an interface of it in Network, Interfaces, then choose the type Interface here.',
  ),
  amnezia_key: _(
    'This is a key of AmneziaVPN, not a link. Make an AmneziaWG interface in Network, Interfaces, then choose the type Interface here.',
  ),
  outbound_unreadable: _(
    'The outbound is not a JSON object: the source has no server.',
  ),
  tor_program_missing: _(
    'The Tor server needs the program {1}, which this router does not have. The source has no server until the settings are applied with it.',
  ),
  tor_restricted: _(
    'The source has no server: podkop does not permit its Tor outbound to start other programs or to open tor to others ({1}), as they would run as root. If you trust this JSON, turn on “Let a Tor server start other programs” (Settings → Advanced). A Tor server with bridges (obfs4) needs it.',
  ),
  interface_unusable: _('The source is left out: {1}.'),
  source_type_unknown: _(
    'podkop does not know the type {names} of this source: it has no server.',
  ),
  treatment_left_off: _('The treatment is left off for {names}: {1}.'),
  link_part_ignored: _('{names}: a part of the link is not used: {1}.'),
  tls_not_verified: _(
    'The certificate is not checked for {names} (in all: {count}): the link asks for that. Anyone on the way can pose as this server.',
  ),
  ssh_no_host_key: _(
    'The key of the SSH server is not checked, as the outbound names no host_key. Anyone on the way can pose as this server.',
  ),
  rule_left_refused: _(
    'It has no server it can use: its connections are refused.',
  ),
  rule_left_direct: _(
    'It has no server it can use: its traffic goes out directly, past any server, until it has one.',
  ),
  rule_left_fallback: _(
    'It has no server it can use: it goes through its fallbacks.',
  ),
  rule_not_filled: _('Its sources are not filled yet: the rule does nothing.'),
  rule_no_servers: _('The rule has no servers: it does nothing.'),
  rule_no_list: _('The rule has no list: it takes no traffic.'),
  rule_no_device: _(
    'None of its devices is an address or a subnet: the rule takes no traffic.',
  ),
  row_direct_left_out: _(
    'The row Directly is left out: next to servers it would win every check. It works as the only row, or as a fallback.',
  ),
  row_block_left_out: _(
    'The row Block is left out: it works as the only row of a rule without fallbacks, or as a fallback.',
  ),
  row_source_gone: _(
    'A row names the source {names}, which is not there: it takes no server.',
  ),
  row_protocol_unknown: _(
    'No server is of the protocol {names}: the row takes none by it.',
  ),
  row_through_itself: _(
    'The row of {names} connects through the same source: it takes no server.',
  ),
  row_through_unusable: _(
    'A row connects through the source {names} and takes no server: {1}.',
  ),
  row_interface_through: _(
    'An interface does not connect through another source: the row of {names} takes no server.',
  ),
  row_group_through: _(
    'The outbound of {names} is a group, which connects through nothing: the row takes no server. Set detour in the outbounds the group chooses from.',
  ),
  shadowtls_alone: _(
    '{names} is a ShadowTLS server: by itself it carries no traffic, it only covers another protocol, usually Shadowsocks. Put the server of that protocol in the row and choose this source in its column Through.',
  ),
  check_url_left_out: _(
    'Check URLs left out: {count}. A URL with http or https and a host is needed.',
  ),
  mixed_proxy_no_address: _(
    'The mixed proxy is not made: the address to listen on is not known.',
  ),
  mixed_proxy_login: _('The mixed proxy is not made: its login has {1}.'),
  mixed_proxy_port_taken: _(
    'The mixed proxy is not made: another program of the router has its port ({1}). podkop makes it by itself, within half a minute after the port is free.',
  ),
  only_devices_useless: _(
    'The devices limit the lists and the fully routed addresses of the rule, and it has neither: the field does nothing.',
  ),
  routed_outside_devices: _(
    'Fully routed addresses left out: {names} (in all: {count}). They are not among the devices of the rule.',
  ),
  domains_left_out: _('Not a domain, left out: {names} (in all: {count}).'),
  subnets_left_out: _(
    'Not an address or a subnet, left out: {names} (in all: {count}).',
  ),
  devices_left_out: _(
    'Not an address or a subnet, left out: {names} (in all: {count}).',
  ),
  community_list_gone: _(
    'The community list {names} is in no release: it is left out.',
  ),
  community_list_old: _(
    'The community list {names} is no longer made: it is taken as the release {1} had it. Choose another list.',
  ),
  local_list_unreadable: _(
    'The list {names} is left empty: {1}. Apply the settings again when it is mended.',
  ),
  local_list_items_left_out: _(
    'Lines of the list {names} that are no domain and no subnet are left out (in all: {count}), the first: {1}.',
  ),
  setting_replaced: _('The value {names} cannot be used here: {1} is used.'),
  ipv6_missing: _('The router has no IPv6: IPv6 goes past podkop.'),
  ipv6_failed: _(
    'IPv6 could not be set up on this router: IPv6 goes past podkop.',
  ),
  dns_row_empty: _('Empty rows of the DNS servers left out: {count}.'),
  dns_row_twice: _('A DNS server is in the list twice: it is asked once.'),
  dns_row_own: _(
    'Left out of the DNS servers: row {names}. It is this router itself, which asks podkop: a question would go round without end.',
  ),
  dns_row_port: _(
    'Left out of the DNS servers: row {names}. The port in its address is not a number from 1 to 65535.',
  ),
  dns_no_row_left: _(
    'None of the DNS servers of the list can be used: podkop asks the DNS servers of the internet provider.',
  ),
  rule_dns_server_unusable: _(
    'The DNS server asked through the servers of the rules cannot be used: questions of other types get an empty answer.',
  ),
  bittorrent_rule_gone: _(
    'The rule for BitTorrent is not there, is off or goes nowhere: BitTorrent goes as the other traffic.',
  ),
  bittorrent_user_left_out: _('The user {names} is left out: {1}.'),
  yacd_missing: _('There is no YACD to show: the panel does not open.'),
  converted_choice: _(
    'In the settings of the earlier version a server was chosen by hand. The rule takes the fastest one now. To go through one server again, press it on the dashboard and choose “Use only this server”.',
  ),
  converted_other: _(
    'Changed when the settings of the earlier version were converted: {1}.',
  ),
});

// an argument that is one of these words has a text of its own. Any other is shown as it is: a reason
// in the words of sing-box, a value, or a text of the user, which the router puts in quotes when it
// happens to be one of these words
const wordTexts = (): Record<string, string> => ({
  full: _('the package podkop-exp-full has it'),
  nowhere: _('no package of podkop-exp has it for this router'),
  default: _('the default'),
  refused: _('sing-box refuses it'),
  no_tls: _('it needs TLS, which this server has none of'),
  mask_name: _('the mask is not a host name'),
  mask_unusable: _('the mask cannot be used with this server'),
  cut_useless: _('the cut of the first message does not act on this server'),
  whole_hello: _(
    'a ShadowTLS server takes the first message only in one piece',
  ),
  loop: _('the server is itself the way of another treated server'),
  itself: _('it leads through the server itself'),
  chain: _('the server it leads through is led through another one itself'),
  relay_gone: _('the server it leads through is not there now'),
  relays_chained: _(
    'every server it could lead through is led through another one itself',
  ),
  through_proxy: _('it does not work through another server'),
  gone: _('it is not there'),
  not_filled: _('it is not filled'),
  left_out: _('its servers were left out'),
  missing: _('there is none'),
  unreadable: _('it cannot be read as a list'),
  root: _('nearly every program of the router runs as root'),
  mark: _('the routing mark is not a number'),
  mark_of_podkop: _("the routing mark is one of podkop's own"),
  resolver_empty: _('its domain resolver has no DNS server'),
  resolver: _('the DNS server of its domain resolver cannot be used'),
  no_password: _('a user name and no password'),
  no_user: _('a password and no user name'),
  login_text: _('a character or a length the proxy cannot take'),
  check_merged: _(
    'rules checked their servers differently, and there is one check for all of them now',
  ),
  type_unknown: _(
    'the rule was of a type podkop does not know: it has no servers',
  ),
  group_gone: _('the rule used a group that was not there: it has no servers'),
  empty_unknown: _(
    'what the rule did with an empty group is not known: it has no fallback',
  ),
  fallback_block: _(
    'an empty group sent the rule to another one, which has no servers: its fallback is Block',
  ),
  chain_cut: _(
    'the rule went through two other rules in turn: it goes through the servers of the first alone',
  ),
  direct_now: _(
    'the rule connected through another one, which has no server: it connects without it',
  ),
  best_of_group: _(
    'the rule connected through the group of another one: it goes through the best server of its first subscription',
  ),
});

// they are read when they are first needed: the catalogue of LuCI is there by then
let codes: Map<string, string> | undefined;
let words: Map<string, string> | undefined;

export const noticeCodes = () =>
  (codes ??= new Map(Object.entries(codeTexts())));
export const noticeWords = () =>
  (words ??= new Map(Object.entries(wordTexts())));

// noticeText is a notice in the language of the page. '' for a code the page does not know (a newer
// router): such a thing is counted only, and the log of the router tells it.
export function noticeText(item: Podkop.NoticeItem): string {
  const text = noticeCodes().get(item.code);
  if (!text) return '';
  const names = item.names?.length
    ? item.names
    : (item.rows ?? []).map((row) => '#' + row);
  const shown =
    names.join(', ') + (names.length && item.count > names.length ? ', …' : '');
  const args = (item.args ?? []).map((arg) => noticeWords().get(arg) ?? arg);
  return (
    text
      .replace(/\{(names|count|[12])\}/g, (_place, name: string) => {
        if (name === 'names') return shown;
        if (name === 'count') return String(item.count);
        return args[Number(name) - 1] ?? '';
      })
      // a value the router does not repeat (an address that may hold a key) leaves its place empty
      .replace(/\s+/g, ' ')
      .trim()
  );
}

// noticeBlock is some of them as they stand at their place: texts only, whatever a name holds
export function noticeBlock(
  lines: { text: string; note?: boolean }[],
  attrs?: Record<string, string>,
): HTMLElement {
  return E(
    'div',
    { class: 'pdk-notices', ...(attrs ?? {}) },
    lines.map(({ text, note }) =>
      E('div', { class: note ? 'pdk-notice pdk-notice-note' : 'pdk-notice' }, [
        text,
      ]),
    ),
  );
}
