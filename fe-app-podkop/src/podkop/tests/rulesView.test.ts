import { describe, expect, it, vi } from 'vitest';
import { FakeNode, type FakeOption, loadView } from './viewHarness';

// The window of a rule (view/podkop/rules.js): "Only for devices" against Fully Routed IPs. A
// hand edit can store a fully routed IP outside the devices; the window is then not saved
// (isValid of only_devices).

const CONFLICT = {
  '.type': 'section',
  only_devices: ['192.168.1.10'],
  fully_routed_ips: ['192.168.1.20'],
};

const NOTE =
  'Fully Routed IPs 192.168.1.20 are not among the devices of “Only for devices”';

// the field of only_devices as LuCI draws it
function drawnField() {
  const field = new FakeNode('div', { class: 'cbi-value-field' });
  const frame = new FakeNode(
    'div',
    { class: 'cbi-value', id: 'cbi-podkop-rule1-only_devices' },
    [field],
  );
  return { field, frame };
}

async function ruleWindow(
  settings: Record<string, unknown> = CONFLICT,
  more: Record<string, Record<string, unknown>> = {},
) {
  const view = loadView('rules.js', {
    rule1: { '.type': 'section', ...settings },
    ...more,
  });
  view.exports.createRulesContent(view.section, [], null, []);
  await view.section.loadOptions('rule1');
  // the window holds what it opened with
  view.section.children.forEach((option) => {
    option.window.rule1 = option.cfgvalue('rule1');
  });
  const devices = view.section.lookup('only_devices');
  const fully = view.section.lookup('fully_routed_ips');
  const drawn = drawnField();
  view.map.elements['cbi-podkop-rule1-only_devices'] = drawn.frame;
  const root = new FakeNode('div');
  view.map.root = root;
  view.form.DynamicList.prototype.render = () => Promise.resolve(drawn.frame);
  expect(await devices.call('render', 0, 'rule1', false)).toBe(drawn.frame);
  // a change of any field of the window
  const change = (option: string, value: unknown) => {
    view.section.lookup(option).window.rule1 = value;
    root.emit('widget-change');
  };
  return { ...view, devices, fully, drawn, change };
}

const notes = (field: FakeNode) => field.querySelectorAll('.pdk-devices-note');

describe('the devices of a rule in its window', () => {
  it('tells the stored conflict when the window opens', async () => {
    const { drawn } = await ruleWindow();
    expect(notes(drawn.field)).toHaveLength(1);
    expect(drawn.field.textContent).toContain(NOTE);
  });

  it('draws no note when the lists agree', async () => {
    const { drawn } = await ruleWindow({
      ...CONFLICT,
      only_devices: ['192.168.1.0/24'],
    });
    expect(notes(drawn.field)).toHaveLength(0);
  });

  // the window asks its fields before a Save (windowSave.ts), and this field answers for both lists
  it('is no valid field while the lists disagree, with the reason', async () => {
    const { devices, drawn, change } = await ruleWindow();
    expect(devices.call('isValid', 'rule1')).toBe(false);
    expect(devices.call('getValidationError', 'rule1')).toContain(NOTE);
    change('fully_routed_ips', ['192.168.1.10']);
    expect(notes(drawn.field)).toHaveLength(0);
    expect(devices.call('isValid', 'rule1')).toBe(true);
    expect(devices.call('getValidationError', 'rule1')).toBe('');
    change('fully_routed_ips', ['192.168.1.10', '192.168.1.20']);
    expect(notes(drawn.field)).toHaveLength(1);
  });

  // devices are no list: such a rule takes nothing, unless something else brings it traffic
  describe('without a list', () => {
    const NOTHING = 'This rule takes nothing: it has no list.';
    const ONLY = { only_devices: ['192.168.1.10'] };

    it('says that it takes nothing, until a field of any tab changes that', async () => {
      const { drawn, change, devices } = await ruleWindow(ONLY);
      expect(drawn.field.textContent).toContain(NOTHING);
      // a rule that waits for its list may be saved
      expect(devices.call('isValid', 'rule1')).toBe(true);
      const cures: [string, unknown, unknown][] = [
        ['community_lists', ['youtube'], []],
        ['_domain_links', ['https://a.example/x.srs'], []],
        ['_subnet_links', ['/etc/nets.lst'], []],
        ['fully_routed_ips', ['192.168.1.10'], []],
        ['mixed_proxy_enabled', '1', '0'],
      ];
      cures.forEach(([option, value, back]) => {
        change(option, value);
        expect(drawn.field.textContent).not.toContain(NOTHING);
        change(option, back);
        expect(drawn.field.textContent).toContain(NOTHING);
      });
      change('user_domains', ['a.example']);
      expect(drawn.field.textContent).toContain(NOTHING);
      change('user_domain_list_type', 'dynamic');
      expect(drawn.field.textContent).not.toContain(NOTHING);
      change('user_domain_list_type', 'text');
      change('user_domains_text', '// only a comment');
      expect(drawn.field.textContent).toContain(NOTHING);
      change('user_domains_text', 'a.example // a site');
      expect(drawn.field.textContent).not.toContain(NOTHING);
      change('only_devices', []);
      change('user_domains_text', '');
      expect(drawn.field.textContent).not.toContain(NOTHING);
    });

    it('is right as the rule BitTorrent goes through', async () => {
      const bitTorrent = (rule: string) => ({
        settings: {
          '.type': 'settings',
          bittorrent: 'section',
          bittorrent_section: rule,
        },
      });
      const own = await ruleWindow(ONLY, bitTorrent('rule1'));
      expect(notes(own.drawn.field)).toHaveLength(0);
      const other = await ruleWindow(ONLY, bitTorrent('rule2'));
      expect(notes(other.drawn.field)).toHaveLength(1);
    });
  });
});

// The tabs of the window: what is changed together stands together
describe('the tabs of the window', () => {
  const tabs = (features: string[]) => {
    const view = loadView('rules.js', { rule1: { '.type': 'section' } });
    const declared: string[] = [];
    view.section.tab = (...args: unknown[]) => {
      declared.push(args[0] as string);
    };
    view.exports.createRulesContent(view.section, features, null, []);
    const on: Record<string, string[]> = {};
    view.section.children.forEach((option) => {
      if (option.tab) (on[option.tab as string] ??= []).push(option.option);
    });
    // LuCI removes at a Save the value of a field that is not on the page: each has a tab
    expect(Object.keys(on).filter((tab) => !declared.includes(tab))).toEqual(
      [],
    );
    return { on, declared, view };
  };

  it('has the choice of a server under the servers, and the devices on a tab of their own', () => {
    const { on, declared } = tabs(['urltest.fallbacks', 'urltest.modes']);
    expect(declared).toEqual([
      'main',
      'servers',
      'fallback',
      'devices',
      'extra',
    ]);
    expect(on).toEqual({
      main: [
        'label',
        'community_lists',
        'user_domain_list_type',
        'user_domains',
        'user_domains_text',
        '_domain_links',
        'user_subnet_list_type',
        'user_subnets',
        'user_subnets_text',
        '_subnet_links',
      ],
      servers: [
        '_servers',
        'server_choice',
        'loss_check_interval',
        'loss_threshold',
        'check_url',
      ],
      fallback: ['_fallbacks', 'fallback_choice'],
      devices: ['only_devices', 'fully_routed_ips'],
      extra: [
        'mixed_proxy_enabled',
        'mixed_proxy_port',
        'mixed_proxy_username',
        'mixed_proxy_password',
        'resolve_real_ip_for_routing',
      ],
    });
  });

  it('offers only what the engine has', () => {
    const { on, declared } = tabs([]);
    expect(declared).toEqual(['main', 'servers', 'devices', 'extra']);
    expect(on.servers).toEqual(['_servers']);
  });

  // the loss fields hang on the choices of two tabs: hidden, they keep what they had
  it('keeps the values of the loss checks while the choice does not use them', () => {
    const { view } = tabs(['urltest.fallbacks', 'urltest.modes']);
    for (const name of ['loss_check_interval', 'loss_threshold']) {
      expect(view.section.lookup(name).retain).toBe(true);
    }
  });
});

// The lists of the user: two forms of each, a list and a text
describe("the user's own lists", () => {
  const window = (rule: Row = {}) => {
    const view = loadView('rules.js', {
      rule1: { '.type': 'section', ...rule },
    });
    view.exports.createRulesContent(view.section, [], null, []);
    return view;
  };

  it('keep the form that is not chosen, and may be emptied', () => {
    const { section } = window();
    for (const name of [
      'user_domains',
      'user_domains_text',
      'user_subnets',
      'user_subnets_text',
    ]) {
      expect(section.lookup(name).retain).toBe(true);
      expect(section.lookup(name).rmempty).toBe(true);
    }
  });

  it('take a domain as it is typed or pasted, and show what podkop makes of it', () => {
    const { form, section, map, uci } = window();
    const domains = section.lookup('user_domains');
    expect(domains.call('validate', 'rule1', 'https://YouTube.com/x')).toBe(
      true,
    );
    expect(domains.call('validate', 'rule1', 'https://1.2.3.4/x')).toBe(
      'Invalid domain address',
    );
    // the items as LuCI draws them; one of them was just added
    const item = (text: string) => {
      const input: FakeNode & { value?: string } = new FakeNode('input');
      input.value = text;
      return new FakeNode('div', { class: 'item' }, [
        new FakeNode('span', {}, [text]),
        input,
      ]);
    };
    const field = new FakeNode('div', { class: 'cbi-value-field' }, [
      item('a.example'),
      item('https://YouTube.com/x'),
      item('A.example'),
    ]);
    map.elements['cbi-podkop-rule1-user_domains'] = new FakeNode('div', {}, [
      field,
    ]);
    domains.call('onchange', null, 'rule1');
    expect(
      field
        .querySelectorAll('.item')
        .map((one) => [
          one.textContent,
          (one.querySelector('input') as FakeNode & { value?: string }).value,
        ]),
    ).toEqual([
      ['a.example', 'a.example'],
      ['youtube.com', 'youtube.com'],
    ]);
    // left without "+", the text is an item at the Save
    domains.call('write', 'rule1', ['a.example', 'B.example/x', 'a.example']);
    expect(uci.get('podkop', 'rule1', 'user_domains')).toEqual([
      'a.example',
      'b.example',
    ]);
    // the text being typed, and the text list, when the field is left
    const node = new FakeNode('div');
    (form.DynamicList.prototype as Row).renderWidget = () => node;
    domains.call('renderWidget', 'rule1', 0, []);
    const target = { value: 'https://YouTube.com/x' };
    node.emit('change', { target });
    expect(target.value).toBe('youtube.com');
    const text = section.lookup('user_domains_text');
    expect(text.call('validate', 'rule1', 'https://A.example/ // mine')).toBe(
      true,
    );
    const area = new FakeNode('div');
    (form.TextValue.prototype as Row).renderWidget = () => area;
    text.call('renderWidget', 'rule1', 0, '');
    target.value = 'https://A.example/, b.example // Mine';
    area.emit('change', { target });
    expect(target.value).toBe('a.example, b.example // Mine');
  });
});

// A new rule is the last one: one for YouTube below "Russia inside" never gets anything
describe('a list a rule above takes first', () => {
  async function window(rules: Record<string, Row>) {
    const view = loadView(
      'rules.js',
      Object.fromEntries(
        Object.entries(rules).map(([name, rule]) => [
          name,
          { '.type': 'section', ...rule },
        ]),
      ),
    );
    view.exports.createRulesContent(view.section, [], null, []);
    await view.section.loadOptions('new');
    const lists = view.section.lookup('community_lists');
    view.section.children.forEach((option) => {
      option.window.new = option.cfgvalue('new');
    });
    const field = new FakeNode('div', { class: 'cbi-value-field' });
    const frame = new FakeNode('div', {}, [field]);
    view.map.elements['cbi-podkop-new-community_lists'] = frame;
    const root = new FakeNode('div');
    view.map.root = root;
    view.form.DynamicList.prototype.render = () => Promise.resolve(frame);
    await lists.call('render', 0, 'new', false);
    return {
      ...view,
      field,
      choose: (...keys: string[]) => {
        lists.window.new = keys;
        root.emit('widget-change');
      },
      text: () => field.querySelector('.pdk-above-note')?.textContent ?? '',
      button: () => field.querySelector('button'),
      order: () =>
        view.uci.sections('podkop', 'section').map((rule) => rule['.name']),
    };
  }

  const ABOVE = {
    first: { label: 'First', community_lists: ['meta'] },
    ru: { label: 'Blocked', community_lists: ['russia_inside'] },
    more: { label: 'More', community_lists: ['youtube'] },
  };

  it('is told under the field, with a button that puts the rule above', async () => {
    const win = await window({ ...ABOVE, new: {} });
    expect(win.text()).toBe('');
    win.choose('youtube');
    expect(win.text()).toContain(
      'Youtube is in Russia inside of the rule Blocked above',
    );
    expect(win.text()).toContain('Youtube is in the rule More above already');
    const button = win.button();
    // above the topmost one that has it, not above them all
    expect(button?.textContent).toBe('Put this rule above “Blocked”');
    (button?.attrs.click as (ev: unknown) => void)({ preventDefault() {} });
    expect(win.order()).toEqual(['first', 'new', 'ru', 'more']);
    expect(win.text()).toBe('After Save this rule is above “Blocked”');
    expect(win.button()).toBeNull();
    // another list that a rule above it still has
    win.choose('youtube', 'meta');
    expect(win.button()?.textContent).toBe('Put this rule above “First”');
  });

  it('is not offered past a rule for some devices only', async () => {
    const win = await window({
      tv: { community_lists: ['youtube'], only_devices: ['192.168.1.9'] },
      new: { community_lists: ['youtube'] },
    });
    expect(win.text()).toBe(
      'Youtube is in the rule tv above, for its devices only',
    );
    expect(win.button()).toBeNull();
  });

  it('is nothing of a rule that is off', async () => {
    const win = await window({
      ru: { ...ABOVE.ru, enabled: '0' },
      new: { community_lists: ['youtube'] },
    });
    expect(win.text()).toBe('');
  });
});

describe('the devices offered to Only for devices and Fully Routed IPs', () => {
  it("are the devices the router knows, not the router's own addresses", () => {
    const view = loadView('rules.js', { rule1: { '.type': 'section' } });
    const hints = {
      hosts: {
        'D4:5F:AA:00:00:01': { name: 'OpenWrt', ipaddrs: ['192.168.1.1'] },
        'D4:5F:AA:00:00:02': { name: 'OpenWrt', ipaddrs: ['192.168.0.2'] },
        'AA:BB:CC:00:00:02': { name: 'tv', ipaddrs: ['192.168.1.50'] },
      },
    };
    view.exports.createRulesContent(view.section, [], hints, [
      'D4:5F:AA:00:00:01',
      'D4:5F:AA:00:00:02',
    ]);
    for (const field of ['only_devices', 'fully_routed_ips']) {
      expect(view.section.lookup(field).keylist).toEqual(['192.168.1.50']);
      expect(view.section.lookup(field).vallist).toEqual(['192.168.1.50 (tv)']);
    }
  });
});

describe('the choices of Community Lists', () => {
  it('are the lists the page knows when the backend does not tell its catalogue', () => {
    const view = loadView('rules.js', { rule1: { '.type': 'section' } });
    view.exports.createRulesContent(view.section, [], null, []);
    const lists = view.section.lookup('community_lists');
    expect(lists.keylist).toContain('google_meet');
    expect(lists.vallist).toContain('Google Meet');
  });

  it('are the lists of the release the backend keeps, a new one by its name', () => {
    const view = loadView('rules.js', { rule1: { '.type': 'section' } });
    view.exports.createRulesContent(view.section, [], null, [], {
      lists: [],
      built_in: ['youtube', 'russia_inside'],
      released: ['youtube', 'brand_new_list', 'russia_inside'],
    });
    const lists = view.section.lookup('community_lists');
    expect(lists.keylist).toEqual([
      'russia_inside',
      'youtube',
      'brand_new_list',
    ]);
    expect(lists.vallist).toEqual([
      'Russia inside',
      'Youtube',
      'brand_new_list',
    ]);
  });
});

// The rows of a rule: the field Protocols of the tabs Servers and Fallback, the line of a row in the
// list, and Matched
const VLESS = 'vless://u@203.0.113.7:443#NL%201';
const HY2 = 'hy2://p@203.0.113.8:443#NL%202';
const TROJAN = 'trojan://p@203.0.113.9:443#DE%201';

type Row = Record<string, unknown>;

function rowsOfRule(row: Row, source: Row, main: Row = {}) {
  const view = loadView(
    'rules.js',
    {
      rule1: { '.type': 'section' },
      src1: { '.type': 'source', label: 'Lab', ...source },
      row1: {
        '.type': 'member',
        section: 'rule1',
        role: 'server',
        source: 'src1',
        ...row,
      },
    },
    main,
  );
  view.exports.createRulesContent(
    view.section,
    ['urltest.fallbacks'],
    null,
    [],
  );
  const table = (option: string) => {
    const found = view.section.lookup(option).subsection;
    if (!found) throw new Error(`${option} has no table`);
    return found;
  };
  return {
    ...view,
    servers: table('_servers'),
    fallbacks: table('_fallbacks'),
  };
}

const links = (...list: string[]) => ({ type: 'links', link: list });

// the text of Matched, and its title, for the row as it is
function matched(view: ReturnType<typeof rowsOfRule>): FakeNode {
  return view.servers.lookup('_matched').call('cfgvalue', 'row1') as FakeNode;
}

// the line of the rule in the list
function line(view: ReturnType<typeof rowsOfRule>): string {
  return (view.section.lookup('_rows').call('textvalue', 'rule1') as FakeNode)
    .textContent;
}

describe('a row added or removed in the window', () => {
  type Handler = (id?: string) => unknown;
  const press = async (main: Row) => {
    const view = rowsOfRule({}, links(VLESS), main);
    const save = vi.fn(() => Promise.resolve());
    Object.assign(view.map, { save });
    view.servers.rule = 'rule1';
    await (view.servers.handleAdd as Handler).call(view.servers);
    const rows = view.uci.sections('podkop', 'member').length;
    await (view.servers.handleRemove as Handler).call(view.servers, 'row1');
    return { save, rows };
  };
  it('is drawn by the bundle', async () => {
    const redrawWindow = vi.fn((_map: unknown, change: () => void) => change());
    const { save, rows } = await press({ redrawWindow });
    expect(redrawWindow).toHaveBeenCalledTimes(2);
    expect([rows, save.mock.calls.length]).toEqual([2, 0]);
  });

  // the row below takes the place of the one removed
  it('is one row for a Delete pressed twice', async () => {
    const view = rowsOfRule({}, links(VLESS), { redrawWindow: undefined });
    const save = vi.fn(() => Promise.resolve());
    Object.assign(view.map, { save });
    view.servers.rule = 'rule1';
    const remove = (view.servers.handleRemove as Handler).bind(view.servers);
    await (view.servers.handleAdd as Handler).call(view.servers);
    const rows = () =>
      view.uci.sections('podkop', 'member').map((row) => row['.name']);
    const [first, second] = rows();
    await Promise.all([remove(first), remove(second)]);
    await remove(second);
    expect(rows()).toEqual([second]);
  });

  // right after an upgrade the browser may still hold the main.js of 0.8.28
  it('is drawn by LuCI where the bundle is older than the page', async () => {
    const { save, rows } = await press({ redrawWindow: undefined });
    expect(rows).toBe(2);
    expect(save.mock.calls).toEqual([
      [null, true],
      [null, true],
    ]);
  });
});

describe('the protocols of a row', () => {
  it('is a field of the servers and of the fallbacks, all by default', () => {
    const view = rowsOfRule({}, links(VLESS, HY2));
    for (const table of [view.servers, view.fallbacks]) {
      const field = table.lookup('protocols');
      expect(field).toBeInstanceOf(view.form.MultiValue);
      expect(field.placeholder).toBe('all');
      expect(field.load('row1')).toEqual([]);
    }
  });

  it('offers the protocols by the names of the dashboard', () => {
    const view = rowsOfRule(
      { protocols: 'hy2, vles, vmess' },
      links(VLESS, HY2),
    );
    const field = view.servers.lookup('protocols');
    const widget = { style: { minWidth: '' } };
    const shown = vi.fn(() => widget);
    (view.form.MultiValue.prototype as Row).renderWidget = shown;
    const stored = field.load('row1');
    expect(stored).toEqual(['vmess', 'hysteria2', 'vles']);
    expect(field.call('renderWidget', 'row1', 0, stored)).toBe(widget);
    expect(shown).toHaveBeenCalledWith('row1', 0, stored);
    // the source of the row keeps its place
    expect(widget.style.minWidth).toBe('110px');
    // those the engine of the packages has, then what the settings have besides
    expect(field.keylist).toEqual([
      'vless',
      'trojan',
      'shadowsocks',
      'hysteria2',
      'tuic',
      'socks',
      'http',
      'vmess',
      'vles',
    ]);
    expect(field.vallist).toEqual([
      'VLESS',
      'Trojan',
      'Shadowsocks',
      'Hysteria2',
      'TUIC',
      'SOCKS',
      'HTTP',
      'VMess (not in this build)',
      'vles (unknown protocol)',
    ]);
  });

  it('knows the type of an outbound JSON', () => {
    const view = rowsOfRule(
      { protocols: ['ssh'] },
      { type: 'json', outbound_json: '{"type":"ssh"}' },
    );
    const field = view.servers.lookup('protocols');
    (view.form.MultiValue.prototype as Row).renderWidget = () => ({
      style: {},
    });
    field.call('renderWidget', 'row1', 0, field.load('row1'));
    expect((field.vallist as string[]).at(-1)).toBe('ssh');
  });

  it('is asked of a source with servers, not of an interface', () => {
    const asked = (source: Row) =>
      rowsOfRule({}, source)
        .servers.lookup('protocols')
        .call('checkDepends', 'row1');
    expect(asked(links(VLESS))).toBe(true);
    expect(asked({ type: 'subscription', url: 'https://a.example/s' })).toBe(
      true,
    );
    expect(asked({ type: 'json', outbound_json: '{"type":"ssh"}' })).toBe(true);
    expect(asked({ type: 'interface', interface: 'awg0' })).toBe(false);
    expect(asked({})).toBe(false);
  });

  it('counts the servers of links the words and the protocols take', () => {
    const count = (row: Row, ...list: string[]) =>
      matched(rowsOfRule(row, links(...list))).textContent;
    expect(count({}, VLESS, HY2, TROJAN)).toBe('3 of 3');
    expect(count({ protocols: ['vless'] }, VLESS, HY2, TROJAN)).toBe('1 of 3');
    expect(
      count(
        { include: ['NL'], protocols: ['hy2', 'trojan'] },
        VLESS,
        HY2,
        TROJAN,
      ),
    ).toBe('1 of 3');
    expect(count({ include: ['JP'] }, VLESS, HY2)).toBe(
      '0 of 2, check the words',
    );
    expect(count({ protocols: ['tuic'] }, VLESS, HY2)).toBe(
      '0 of 2, check the words and the protocols',
    );
    // one server: the words do not choose, the protocols do
    expect(count({ include: ['JP'] }, VLESS)).toBe('1');
    expect(count({ protocols: ['vless'] }, VLESS)).toBe('1');
    expect(count({ protocols: ['tuic'] }, VLESS)).toBe(
      '0 of 1, check the words and the protocols',
    );
  });

  it('counts the server of an outbound JSON by its type, an interface always', () => {
    const json = { type: 'json', outbound_json: '{"type":"socks"}' };
    const count = (row: Row, source: Row) =>
      matched(rowsOfRule(row, source)).textContent;
    expect(count({ protocols: 'SOCKS5' }, json)).toBe('1');
    expect(count({ protocols: 'vless' }, json)).toBe(
      '0 of 1, check the words and the protocols',
    );
    expect(count({ protocols: 'vless' }, { type: 'interface' })).toBe('1');
  });

  it('asks the router for a subscription with the protocols', async () => {
    vi.useFakeTimers();
    const groupCheck = vi.fn(() =>
      Promise.resolve({
        success: true,
        data: { chosen: ['NL 1'], total: 4 },
      }),
    );
    const view = rowsOfRule(
      { include: ['NL'], protocols: ['Hysteria2', 'vless'] },
      { type: 'subscription', url: 'https://a.example/s' },
      { PodkopShellMethods: { groupCheck }, listRequest: () => ({}) },
    );
    const node = matched(view);
    await vi.runAllTimersAsync();
    vi.useRealTimers();
    expect(groupCheck).toHaveBeenCalledOnce();
    expect(groupCheck.mock.calls[0]).toMatchObject([
      {
        subscriptions: ['src1'],
        include: ['NL'],
        exclude: [],
        protocols: ['vless', 'hysteria2'],
      },
    ]);
    expect(node.textContent).toBe('1 of 4');
    expect(node.title).toBe('NL 1');
  });

  it('is told in the line of the rule', () => {
    expect(
      line(
        rowsOfRule(
          { include: ['NL'], exclude: ['2'], protocols: ['hy2', 'VLESS'] },
          links(VLESS, HY2),
        ),
      ),
    ).toContain('Lab: NL, without 2, only VLESS, Hysteria2');
    expect(line(rowsOfRule({ protocols: ['vless'] }, links(VLESS)))).toContain(
      'Lab: only VLESS',
    );
    expect(
      line(rowsOfRule({ protocols: ['vless'] }, { type: 'interface' })),
    ).not.toContain('only');
  });
});

// How a rule chooses among its fallbacks: the field of the tab Fallback, the fields of the loss it
// brings, and the line of the rule in the list
// "Through" of a row: a row connected through its own source is refused, so it is not offered
describe('what a row connects through', () => {
  const SOURCES = {
    alpha: {
      '.type': 'source',
      label: 'Alpha',
      type: 'subscription',
      url: 'https://a.example/s',
    },
    beta: { '.type': 'source', label: 'Beta', type: 'links', link: [VLESS] },
    empty: { '.type': 'source', label: 'Empty', type: 'links' },
  };

  function through(row: Row, sources: Row = SOURCES) {
    const view = loadView('rules.js', {
      rule1: { '.type': 'section' },
      ...(sources as Record<string, Row>),
      row1: {
        '.type': 'member',
        section: 'rule1',
        role: 'server',
        source: 'alpha',
        ...row,
      },
    });
    view.exports.createRulesContent(
      view.section,
      ['urltest.fallbacks'],
      null,
      [],
    );
    const table = view.section.lookup('_servers').subsection;
    if (!table) throw new Error('no table');
    (view.form.ListValue.prototype as Row).renderWidget = () => null;
    const field = table.lookup('via');
    field.call('renderWidget', 'row1', 0, row.via);
    return { view, table, field };
  }

  // the list as the browser holds it: the value chosen, and the entries
  function drawnList(view: ReturnType<typeof loadView>, field: FakeOption) {
    const list = new FakeNode('select') as FakeNode & {
      value: string;
      options: { value: unknown; label: unknown }[];
    };
    Object.defineProperty(list, 'options', {
      get: () =>
        list.elements.map((entry) => ({
          value: entry.attrs.value,
          label: entry.textContent,
          disabled: entry.attrs.disabled,
        })),
    });
    list.replaceChildren(
      ...(field.keylist as string[]).map(
        (value, index) =>
          new FakeNode('option', { value }, [
            (field.vallist as string[])[index],
          ]),
      ),
    );
    view.map.elements['widget.cbid.podkop.row1.via'] = list;
    return list;
  }

  const values = (list: { options: { value: unknown }[] }) =>
    list.options.map((entry) => entry.value);

  it('is not its own source, nor one that is not filled', () => {
    const { field } = through({});
    expect(field.keylist).toEqual(['', 'beta']);
    expect(field.vallist).toEqual(['directly', 'Beta']);
  });

  it('is only directly with one subscription', () => {
    const { field } = through({}, { alpha: SOURCES.alpha });
    expect(field.keylist).toEqual(['']);
  });

  it('keeps its own source when it is chosen already, for the check to refuse', () => {
    const { field } = through({ via: 'alpha' });
    expect(field.keylist).toEqual(['', 'alpha', 'beta']);
    expect(field.vallist).toEqual(['directly', 'best of Alpha', 'Beta']);
    expect(field.call('validate', 'row1', 'alpha')).toBe(
      'A row cannot connect through its own source',
    );
  });

  it('follows the source of the row, and never drops what is chosen', () => {
    const { view, table, field } = through({ via: 'beta' });
    const list = drawnList(view, field);
    list.value = 'beta';
    const source = table.lookup('source');
    source.window.row1 = 'beta';
    source.call('onchange', null, 'row1');
    expect(values(list)).toEqual(['', 'alpha', 'beta']);
    expect(list.value).toBe('beta');
    // another choice: the own source goes from the list, and no entry is only disabled
    list.value = 'alpha';
    field.call('onchange', null, 'row1');
    expect(values(list)).toEqual(['', 'alpha']);
    expect(list.options.map((entry) => entry.label)).toEqual([
      'directly',
      'best of Alpha',
    ]);
    expect(list.elements.some((entry) => 'disabled' in entry.attrs)).toBe(
      false,
    );
  });
});

describe('the choice among the fallbacks', () => {
  function rule(features: string[], options: Row = {}) {
    const view = loadView('rules.js', {
      rule1: { '.type': 'section', ...options },
      src1: { '.type': 'source', label: 'Lab', ...links(VLESS, HY2) },
      row1: {
        '.type': 'member',
        section: 'rule1',
        role: 'server',
        source: 'src1',
      },
      row2: {
        '.type': 'member',
        section: 'rule1',
        role: 'fallback',
        source: 'src1',
      },
      row3: {
        '.type': 'member',
        section: 'rule1',
        role: 'fallback',
        source: 'block',
      },
    });
    view.exports.createRulesContent(view.section, features, null, []);
    return view;
  }
  const MODES = ['urltest.fallbacks', 'urltest.modes'];

  it('is in order by default, or one of the modes of the engine', () => {
    const view = rule(MODES);
    const field = view.section.lookup('fallback_choice');
    expect(field).toBeInstanceOf(view.form.ListValue);
    expect(field.tab).toBe('fallback');
    expect(field.keylist).toEqual(['', 'fastest', 'loss', 'balance']);
    expect(field.vallist).toEqual([
      'In order',
      'Fastest',
      'Fastest, avoiding loss',
      'Balance between the best',
    ]);
    // "in order" is not written: the settings of a rule nobody touched stay as they are
    expect(field.default).toBe('');
    expect(field.rmempty).toBe(true);
  });

  it('shows "order" as in order', () => {
    const loaded = (choice?: string) =>
      rule(MODES, choice ? { fallback_choice: choice } : {})
        .section.lookup('fallback_choice')
        .load('rule1');
    expect(loaded('order')).toBe('');
    expect(loaded('loss')).toBe('loss');
    expect(loaded()).toBeUndefined();
  });

  // LuCI removes a field that is empty at a Save
  it('leaves "order" of the settings as it is, and takes another choice back', () => {
    const removed = (choice: string) => {
      const view = rule(MODES, { fallback_choice: choice });
      view.section.lookup('fallback_choice').call('remove', 'rule1');
      return view.uci.get('podkop', 'rule1', 'fallback_choice');
    };
    expect(removed('order')).toBe('order');
    expect(removed('loss')).toBeUndefined();
  });

  it('offers what the engine has', () => {
    expect(
      rule(['urltest.fallbacks']).section.lookup('fallback_choice').keylist,
    ).toEqual(['', 'fastest']);
  });

  it('brings the fields of the loss, as the server choice does', () => {
    const { section } = rule(MODES);
    expect(section.lookup('loss_check_interval').deps).toEqual([
      { server_choice: 'loss' },
      { server_choice: 'balance' },
      { fallback_choice: 'loss' },
      { fallback_choice: 'balance' },
    ]);
    expect(section.lookup('loss_threshold').deps).toEqual([
      { server_choice: 'balance' },
      { fallback_choice: 'balance' },
    ]);
  });

  it('is told in the list of the rules', () => {
    const told = (choice?: string) =>
      (
        rule(MODES, choice ? { fallback_choice: choice } : {})
          .section.lookup('_rows')
          .call('textvalue', 'rule1') as FakeNode
      ).textContent;
    const rows = 'Lab; Block';
    expect(told()).toContain(`Fallback: ${rows}`);
    expect(told('order')).toContain(`Fallback: ${rows}`);
    expect(told('random')).toContain(`Fallback: ${rows}`);
    expect(told('fastest')).toContain(`Fallback, the fastest: ${rows}`);
    expect(told('loss')).toContain(`Fallback, avoiding loss: ${rows}`);
    expect(told('balance')).toContain(`Fallback, balance: ${rows}`);
  });
});
