import { readFileSync } from 'node:fs';
import { join } from 'node:path';
import { describe, expect, it, vi } from 'vitest';
import * as constants from '../../constants';
import { cacheNote } from '../tabs/dashboard/helpers/statusLine';
import {
  FakeSection,
  loadView,
  VIEWS,
  type Settings,
  type View,
} from './viewHarness';

// The tab Settings (view/podkop/settings.js): four inner tabs, and what a save leaves in the file.

const FEATURES = [
  'urltest.fallbacks',
  'urltest.download_url',
  'urltest.modes',
  'tls.cipher-order',
  'outbounds.full',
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
      'hysteria2_old_mode',
      'tor_unrestricted',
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

describe('the table of the DNS servers', () => {
  // its rows are the sections of their type, as in LuCI; loaded as LuCI loads it before it is drawn
  async function table(settings: Settings) {
    const view = open(settings, FEATURES, ({ form, uci }) =>
      Object.assign(form.TableSection.prototype, {
        cfgsections: () =>
          uci.sections('podkop', 'dns_server').map((row) => row['.name']),
        handleRemove: () => 'removed',
      }),
    );
    const rows = view.section.lookup('_dns_servers').subsection as FakeSection;
    rows.sectiontype = 'dns_server';
    view.map.save = vi.fn();
    Object.assign(view.ui, { addTimeLimitedNotification: vi.fn() });
    // a method of the view, else that of LuCI
    const base = view.form.TableSection.prototype as Record<string, unknown>;
    const method = (name: string, ...args: unknown[]) =>
      ((rows[name] ?? base[name]) as (...args: unknown[]) => unknown).apply(
        rows,
        args,
      );
    await method('load');
    const servers = () =>
      view.uci
        .sections('podkop', 'dns_server')
        .map(({ type, server }) => ({ type, server }));
    return { ...view, rows, method, servers };
  }

  const LISTED: Settings = {
    ...FRESH,
    one: { '.type': 'dns_server', type: 'dot', server: '9.9.9.9' },
  };

  it('shows the server the program asks where the settings have no list, and writes nothing', async () => {
    const { rows, method, servers } = await table(FRESH);
    const [row, ...others] = method('cfgsections') as string[];
    expect(others).toEqual([]);
    expect(rows.lookup('type').load(row)).toBe('udp');
    expect(rows.lookup('server').load(row)).toBe('77.88.8.8');
    expect(servers()).toEqual([]);

    const bare = await table({ settings: { '.type': 'settings' } });
    const [only] = bare.method('cfgsections') as string[];
    expect(bare.rows.lookup('type').load(only)).toBe('doh');
    expect(bare.rows.lookup('server').load(only)).toBe('1.1.1.1');
  });

  it('makes a row of the settings of it when the user changes it', async () => {
    const { rows, method, servers } = await table(FRESH);
    const [row] = method('cfgsections') as string[];
    rows.lookup('server').write(row, '8.8.8.8');
    expect(servers()).toEqual([{ type: 'udp', server: '8.8.8.8' }]);
    // it stays the row on the screen until the table is loaded again: what is typed next is not lost
    expect(method('cfgsections')).toEqual([row]);
    rows.lookup('type').write(row, 'provider');
    rows.lookup('server').remove(row);
    expect(servers()).toEqual([{ type: 'provider', server: undefined }]);
    await method('load');
    expect(method('cfgsections')).not.toEqual([row]);
    expect(method('cfgsections')).toHaveLength(1);
  });

  it('keeps it beside a server the user adds, and never as the only one removed', async () => {
    const { method, servers, map } = await table(FRESH);
    await method('handleRemove', method('cfgsections'));
    expect(servers()).toEqual([]);
    method('handleAdd');
    expect(servers()).toEqual([
      { type: 'udp', server: '77.88.8.8' },
      { type: 'doh', server: '1.1.1.1' },
    ]);
    expect(map.save).toHaveBeenCalledOnce();
  });

  // the row below takes the place of the one removed
  it('removes one row for a Delete pressed twice', async () => {
    const { method } = await table({
      ...LISTED,
      two: { '.type': 'dns_server', type: 'doh', server: '1.1.1.1' },
      three: { '.type': 'dns_server', type: 'doh', server: '8.8.8.8' },
    });
    expect(await method('handleRemove', 'one')).toBe('removed');
    expect(await method('handleRemove', 'two')).toBeUndefined();
  });

  it('shows the rows of the settings where there are some', async () => {
    const { rows, method, servers } = await table(LISTED);
    expect(method('cfgsections')).toEqual(['one']);
    expect(rows.lookup('server').load('one')).toBe('9.9.9.9');
    rows.lookup('server').write('one', '8.8.4.4');
    method('handleAdd');
    expect(servers()).toEqual([
      { type: 'dot', server: '8.8.4.4' },
      { type: 'doh', server: '1.1.1.1' },
    ]);
  });
});

describe('the settings for the protocols', () => {
  it('have no uTLS-fallback any more', () => {
    const { section } = open(FRESH, [...FEATURES, 'tls.utls-fallback']);
    expect(section.find('utls_fallback')).toBeUndefined();
  });

  it('show the encryption on a processor without AES alone, and Tor where the engine has it', () => {
    const { section } = open(FRESH, ['urltest.download_url']);
    expect(section.find('tls_cipher_order')).toBeUndefined();
    expect(section.find('tor_unrestricted')).toBeUndefined();
  });

  it.each(['auto', 'chacha20_first', undefined])(
    'show the encryption stored as %s as the default, and leave it in the file',
    (stored) => {
      const { section, uci } = open({
        settings: { '.type': 'settings', tls_cipher_order: stored },
      });
      const field = section.lookup('tls_cipher_order');
      expect(field.keylist).toEqual(['', 'aes_first']);
      expect(field.load('settings')).toBe('');
      // what LuCI does with an empty value at a save
      field.remove('settings');
      expect(uci.get('podkop', 'settings', 'tls_cipher_order')).toBe(stored);
    },
  );

  // the new mode is what a file without the option has: the switch is off then, whatever the engine
  // has, and off leaves no option behind
  it('have the previous mode of Hysteria2 as a switch that is off by default', () => {
    const { section } = open(FRESH, []);
    const field = section.lookup('hysteria2_old_mode');
    expect(field.tab).toBe('advanced');
    expect(field.default).toBeUndefined();
    expect(field.rmempty).toBeUndefined();
    expect(field.deps).toBeUndefined();
    expect(field.description).toContain('after the update to 0.8.30');
  });

  it('take AES back when the user chooses the default', () => {
    const { section, uci } = open({
      settings: { '.type': 'settings', tls_cipher_order: 'aes_first' },
    });
    const field = section.lookup('tls_cipher_order');
    expect(field.load('settings')).toBe('aes_first');
    field.remove('settings');
    expect(uci.values.settings).toEqual({ '.type': 'settings' });
  });
});

describe('the texts of Settings', () => {
  it('offer the DNS server of a fresh install among the others', () => {
    const { section } = open();
    const { keylist } = section.lookup('rule_dns_server');
    expect(keylist).toContain('77.88.8.8');
  });

  // the names of a rule that goes directly, or resolves the real address, reach these servers too
  it('do not tell that the DNS servers never get a name of the lists', () => {
    const view = readFileSync(join(VIEWS, 'settings.js'), 'utf8');
    expect(view).toContain(
      'Asked for every name that goes directly, one of the lists too, and for the names of a rule with “Resolve real IP for routing”',
    );
  });

  it('tell what the checks cost where their interval is chosen', () => {
    const { section } = open();
    expect(section.lookup('urltest_check_interval').description).toMatch(
      /30 MB .* a day/,
    );
  });

  it('name every update interval, in Russian too', () => {
    const { section } = open();
    const field = section.lookup('update_interval');
    expect(field.keylist).toEqual(['1h', '3h', '12h', '1d', '3d']);
    // (a label that is only in a constant is not found for the catalogue)
    const catalogue = readFileSync(
      join(__dirname, '..', '..', '..', 'locales', 'podkop.ru.po'),
      'utf8',
    );
    (field.vallist as string[]).forEach((label) =>
      expect(catalogue).toContain(`msgid "${label}"`),
    );
    // the settings.js of 0.8.28, which a browser may still hold, asks the bundle for them
    expect(Object.entries(constants.UPDATE_INTERVAL_OPTIONS)).toEqual(
      (field.keylist as string[]).map((key, at) => [
        key,
        (field.vallist as string[])[at],
      ]),
    );
  });

  it('are found where the dashboard says: the cache file on the tab Advanced', () => {
    const { section } = open();
    expect(section.lookup('cache_path').tab).toBe('advanced');
    expect(cacheNote({ ram: '/tmp/cache.db' })?.title).toContain(
      '(Settings → Advanced → Cache File Path)',
    );
  });
});
