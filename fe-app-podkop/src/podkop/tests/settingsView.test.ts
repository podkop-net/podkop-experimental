import { describe, expect, it } from 'vitest';
import { loadView, type Settings, type View } from './viewHarness';

// The tab Settings (view/podkop/settings.js): four inner tabs, and what a save leaves in the file.

const FEATURES = [
  'urltest.fallbacks',
  'urltest.download_url',
  'urltest.modes',
  'tls.utls-fallback',
  'tls.cipher-order',
];

const FRESH: Settings = {
  settings: {
    '.type': 'settings',
    dns_type: 'udp',
    dns_server: '77.88.8.8',
  },
};

function open(
  settings: Settings = FRESH,
  features = FEATURES,
  before: (view: View) => void = () => undefined,
) {
  const view = loadView('settings.js', structuredClone(settings), {});
  before(view);
  view.exports.createSettingsContent(view.section, features);
  return view;
}

describe('the inner tabs of Settings', () => {
  // every field in its place: a new one gets a line here
  const TABS = {
    dns: [
      '_dns_servers',
      'dns_mode',
      'dns_addresses',
      'dns_other_types',
      'rule_dns_type',
      'rule_dns_server',
      'dont_touch_dhcp',
    ],
    network: [
      'source_network_interfaces',
      'routing_excluded_ips',
      'ipv6_routing',
      'disable_quic',
      'exclude_ntp',
      'enable_output_network_interface',
      'output_network_interface',
    ],
    checks: [
      'urltest_check_interval',
      'urltest_testing_url',
      'urltest_tolerance',
      'urltest_download_check',
      'urltest_download_url',
      'utls_fallback',
      'tls_cipher_order',
      'mask_list',
      'mask_list_url',
    ],
    advanced: [
      'update_interval',
      'enable_yacd',
      'yacd_interfaces',
      'yacd_secret_key',
      '_yacd_links',
      'log_level',
      'cache_path',
      'dns_rewrite_ttl',
    ],
  };

  it('are DNS, Network, Checks and Advanced, each with its fields in their order', () => {
    const tabs: unknown[] = [];
    const { section } = open(FRESH, FEATURES, (view) => {
      view.section.tab = (...args: unknown[]) => tabs.push(args);
    });
    expect(tabs).toEqual([
      ['dns', 'DNS'],
      ['network', 'Network'],
      ['checks', 'Checks'],
      ['advanced', 'Advanced'],
    ]);
    const shown: Record<string, string[]> = {};
    section.children.forEach(({ tab, option }) =>
      (shown[String(tab)] ??= []).push(option),
    );
    expect(shown).toEqual(TABS);
  });

  it('do not open with a field that has no tab: LuCI would delete its value', () => {
    const astray = (view: View) => view.section.option(view.form.Flag, 'new');
    expect(() => open(FRESH, FEATURES, astray)).toThrow(/no tab for new:/);
  });

  it('keep what a hidden field holds, where its switch turns the option off too', () => {
    const { section } = open();
    const hideable = section.children.filter(({ deps }) => deps);
    const kept = (retain: boolean) =>
      hideable
        .filter((field) => Boolean(field.retain) === retain)
        .map(({ option }) => option);
    expect(kept(true)).toEqual([
      'rule_dns_type',
      'rule_dns_server',
      'urltest_download_url',
      'mask_list_url',
      'yacd_interfaces',
      'yacd_secret_key',
    ]);
    // the backend sends podkop's connections out through this one with the switch off as well
    // (model.Load), and links are no setting
    expect(kept(false)).toEqual(['output_network_interface', '_yacd_links']);
  });
});
