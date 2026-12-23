import { beforeEach, describe, expect, it, vi } from 'vitest';
import { FakeNode } from './viewHarness';

type Fn = (...args: unknown[]) => unknown;

// the router, standing in for check_links
const asked: string[][] = [];
let refuse: (link: string) => object = () => ({ ok: true });
// what its answer waits for
let slow: Promise<void> | undefined;
vi.mock('../methods', () => ({
  PodkopShellMethods: {
    checkLinks: async (links: string[]) => {
      asked.push(links);
      const data = links.map(refuse);
      await slow;
      return { success: true, data };
    },
  },
}));
vi.mock('../services', () => ({ logger: { warn: () => {} } }));

const {
  followNotices,
  leftOut,
  leftProblems,
  showField,
  tellNotices,
  tellStaged,
} = await import('../notices');

const instances = new Map<FakeNode, Record<string, unknown>>();
let settings: Record<string, Record<string, unknown>> = {};
let local: Record<string, unknown> = {};

beforeEach(() => {
  asked.length = 0;
  refuse = () => ({ ok: true });
  slow = undefined;
  instances.clear();
  settings = {
    src1: { '.type': 'source' },
    rule1: { '.type': 'section' },
    row1: { '.type': 'member', section: 'rule1' },
    row2: { '.type': 'member', section: 'rule2' },
  };
  local = {};
  vi.stubGlobal(
    'E',
    (tag: string, attrs: never, children: unknown) =>
      new FakeNode(tag, attrs, children),
  );
  vi.stubGlobal('L', {
    dom: { findClassInstance: (node: FakeNode) => instances.get(node) ?? null },
  });
  vi.stubGlobal('uci', {
    get: (_config: string, name: string) => settings[name] ?? null,
    get state() {
      return local;
    },
  });
  tellStaged([]);
  tellNotices(null);
});

const texts = (node: FakeNode | null) =>
  node
    ?.querySelectorAll('.pdk-notices')
    .map((block) => block.elements.map((line) => line.textContent)) ?? [];

// a map of LuCI whose contents are drawn anew each time, into the same root
function mapOf(draw: () => FakeNode[]) {
  const root = new FakeNode('div', { class: 'cbi-map' });
  const map = {
    root,
    renderContents: async () => {
      root.replaceChildren(...draw());
      return root;
    },
  };
  return map as unknown as Omit<Parameters<typeof followNotices>[0], 'root'> & {
    root: FakeNode & HTMLElement;
  };
}

function field(
  section: string,
  option: string,
  value?: unknown,
  state: { active?: boolean; valid?: boolean } = {},
) {
  const frame = new FakeNode(
    'div',
    { 'data-field': `cbid.podkop.${section}.${option}`, 'data-name': option },
    [new FakeNode('div', { class: 'cbi-value-field' })],
  );
  instances.set(frame, {
    option,
    isActive: () => state.active !== false,
    isValid: () => state.valid !== false,
    formvalue: () => value,
  });
  return frame;
}

const row = (section: string, cells: string[]) =>
  new FakeNode(
    'tr',
    { 'data-sid': section },
    cells.map((name) => new FakeNode('td', { 'data-name': name })),
  );

const settle = () => new Promise((resolve) => setTimeout(resolve, 0));

const REFUSED = {
  code: 'server_refused',
  section: 'src1',
  field: 'link',
  names: ['A'],
  count: 1,
  args: ['bad port'],
};
const REFUSED_TEXT = 'Left out: A. sing-box does not take it: bad port.';
const DIRECT = {
  code: 'rule_left_direct',
  section: 'rule1',
  field: 'servers',
  count: 1,
};
const DIRECT_TEXT =
  'It has no server it can use: its traffic goes out directly, past any server, until it has one.';
const DOMAINS = {
  code: 'domains_left_out',
  section: 'rule1',
  field: 'user_domains',
  names: ['a_b'],
  count: 1,
};
const DOMAINS_TEXT = 'Not a domain, left out: a_b (in all: 1).';
const last = (notices: object[], left_out = notices.length) =>
  ({ ok: true, message: '', notices, left_out }) as never;

describe('the notices in the lists', () => {
  const lists = () => [
    row('src1', ['_name', '_type', '_state']),
    row('src2', ['_name', '_type', '_state']),
    row('rule1', ['enabled', '_label', '_lists', '_rows']),
  ];
  const cell = (root: FakeNode, section: string, name: string) =>
    root.querySelector(`[data-sid="${section}"] [data-name="${name}"]`);

  it('stand in the row of their source or rule, whichever comes first', async () => {
    const map = mapOf(lists);
    followNotices(map);
    await map.renderContents();
    expect(texts(map.root)).toEqual([]);
    tellNotices(last([REFUSED, DIRECT, DOMAINS]));
    expect(texts(cell(map.root, 'src1', '_state'))).toEqual([[REFUSED_TEXT]]);
    expect(texts(cell(map.root, 'rule1', '_rows'))).toEqual([[DIRECT_TEXT]]);
    expect(texts(cell(map.root, 'rule1', '_lists'))).toEqual([[DOMAINS_TEXT]]);
    expect(texts(map.root)).toHaveLength(3);
    // LuCI draws the list anew after a save: they are there once again, not twice
    await map.renderContents();
    tellNotices(last([REFUSED, DIRECT, DOMAINS]));
    expect(texts(map.root)).toHaveLength(3);
  });

  it('take the word Ready from a source with something left out, and give it back', async () => {
    const map = mapOf(lists);
    followNotices(map);
    await map.renderContents();
    const without = () =>
      map.root
        .querySelectorAll('.pdk-left')
        .map((node) => node.getAttribute('data-name'));
    // only worth knowing: the source is ready all the same
    tellNotices(last([{ ...REFUSED, note: true }]));
    expect(without()).toEqual([]);
    tellNotices(last([REFUSED]));
    expect(without()).toEqual(['_state']);
    tellNotices(last([]));
    expect(without()).toEqual([]);
  });

  it('are at most two in a row, and the rest is counted', async () => {
    const map = mapOf(lists);
    followNotices(map);
    tellNotices(
      last([
        REFUSED,
        { code: 'of_a_newer_router', section: 'src1', count: 1 },
        { ...REFUSED, names: ['B'] },
        { ...REFUSED, names: ['C'] },
        { ...REFUSED, names: ['D'] },
      ]),
    );
    await map.renderContents();
    expect(texts(cell(map.root, 'src1', '_state'))[0].slice(1)).toEqual([
      REFUSED_TEXT.replace('A', 'B'),
      'More in the window: 2',
    ]);
  });

  it('go when what they are of was changed since: staged, or in the page', async () => {
    const map = mapOf(lists);
    followNotices(map);
    tellNotices(last([REFUSED, DIRECT, DOMAINS]));
    await map.renderContents();
    const shown = () => texts(map.root).flat();
    tellStaged([['set', 'src1', 'label', 'x']]);
    expect(shown()).toHaveLength(3);
    tellStaged([['set', 'src1', 'link', ['x']]]);
    expect(shown()).toEqual([DOMAINS_TEXT, DIRECT_TEXT]);
    tellStaged([['set', 'row2', 'source', 'src2']]);
    expect(shown()).toHaveLength(3);
    tellStaged([['set', 'row1', 'source', 'src2']]);
    expect(shown()).toEqual([REFUSED_TEXT, DOMAINS_TEXT]);
    // a row deleted: nobody knows whose it was
    tellStaged([['remove', 'row9']]);
    expect(shown()).toEqual([REFUSED_TEXT, DOMAINS_TEXT]);
    local = { changes: { podkop: { rule1: { user_domains: ['b.c'] } } } };
    tellStaged([]);
    expect(shown()).toEqual([REFUSED_TEXT, DIRECT_TEXT]);
  });
});

describe('the notices of a window', () => {
  it('stand under their field, those without one on top', async () => {
    const map = mapOf(() => [
      field('rule1', 'community_lists'),
      field('rule1', '_servers'),
      field('rule1', 'user_domains', '', { active: false }),
    ]);
    followNotices(map, true);
    tellNotices(
      last([
        DIRECT,
        DOMAINS,
        { code: 'rule_no_list', section: 'rule1', count: 1 },
        REFUSED,
      ]),
    );
    await map.renderContents();
    const under = (map.root as FakeNode).querySelector(
      '[data-name="_servers"] > .cbi-value-field',
    );
    expect(texts(under)).toEqual([[DIRECT_TEXT]]);
    // that of a list not shown in the window now, and that of the rule itself; not that of a source
    expect(map.root.elements[0].attrs.class).toBe('pdk-notices');
    expect(texts(map.root)[0]).toEqual([
      DOMAINS_TEXT,
      'The rule has no list: it takes no traffic.',
    ]);
  });

  it('go when the field is changed', async () => {
    const frame = field('rule1', '_servers');
    const map = mapOf(() => [frame]);
    followNotices(map, true);
    tellNotices(last([DIRECT]));
    await map.renderContents();
    expect(texts(map.root)).toHaveLength(1);
    // a field of a row of the table: the table is changed
    const cell = new FakeNode('select');
    frame.elements[0].appendChild(cell);
    map.root.emit('widget-change', { target: cell });
    expect(texts(map.root)).toEqual([]);
  });

  it('tell what the router says of the links, by name or place, never the link', async () => {
    const good = 'vless://x@192.0.2.1:443';
    let value: string[] = [good, 'vmess://SECRET'];
    const frame = field('src1', 'link');
    instances.get(frame)!.formvalue = () => value;
    const map = mapOf(() => [field('src1', 'type'), frame]);
    refuse = (link) =>
      link === good
        ? { ok: true }
        : {
            ok: false,
            code: 'server_not_in_build',
            args: ['vmess', 'full'],
            error: 'x',
            name: '',
          };
    tellNotices(
      last([
        // the same, of the settings applied, is not told twice
        { ...REFUSED, code: 'server_not_in_build', args: ['vmess', 'full'] },
        {
          code: 'link_part_ignored',
          note: true,
          section: 'src1',
          field: 'link',
          names: ['A'],
          count: 1,
          args: ['mux'],
        },
      ]),
    );
    followNotices(map, true);
    await map.renderContents();
    await settle();
    expect(asked).toEqual([[good, 'vmess://SECRET']]);
    expect(texts(map.root)).toEqual([
      [
        'Left out: #2. This package has no protocol vmess: the package podkop-exp-full has it.',
        'Save is possible all the same: what the router does not take is left out',
        'A: a part of the link is not used: mux.',
      ],
    ]);
    expect(map.root.textContent).not.toContain('SECRET');

    // the link is taken out: the router is asked anew, and nothing of the old value stays
    value = [good];
    map.root.emit('widget-change', { target: frame });
    expect(texts(map.root)).toEqual([]);
    await settle();
    expect(asked[1]).toEqual([good]);
    expect(texts(map.root)).toEqual([]);
  });

  // the cut a source asks for of its servers, left off a ShadowTLS server (plan/exits.go)
  it('stand under the switch of the cut in the window of its source', async () => {
    const cut = field('src1', 'hello_cut', '1');
    const map = mapOf(() => [field('src1', 'link', ['x']), cut]);
    followNotices(map, true);
    await map.renderContents();
    tellNotices(
      last([
        {
          code: 'treatment_left_off',
          section: 'src1',
          field: 'hello_cut',
          names: ['cover'],
          count: 1,
          args: ['whole_hello'],
        },
      ]),
    );
    expect(texts(cut)).toEqual([
      [
        'The treatment is left off for cover: a ShadowTLS server takes the first message only in one piece.',
      ],
    ]);
    expect(texts(map.root)).toHaveLength(1);
  });

  it('take the last answer only, and ask nothing of a field with a wrong text or hidden', async () => {
    const frame = field('src1', 'outbound_json', '{"type":"tor"}');
    const map = mapOf(() => [
      field('src1', 'link', ['x'], { active: false }),
      frame,
    ]);
    refuse = (text) => ({
      ok: false,
      code: 'tor_restricted',
      args: [text],
      error: 'x',
    });
    followNotices(map, true);
    await map.renderContents();
    instances.get(frame)!.formvalue = () => '{"type":"tor","a":1}';
    map.root.emit('widget-change', { target: frame });
    await settle();
    await settle();
    expect(asked).toEqual([['{"type":"tor"}'], ['{"type":"tor","a":1}']]);
    expect(texts(map.root)).toHaveLength(1);
    expect(texts(map.root)[0][0]).toContain('({"type":"tor","a":1})');
    // of an outbound the router names nothing: it is told by the name of its source
    settings.src1.label = 'Onion';
    refuse = () => ({
      ok: false,
      code: 'server_not_in_build',
      args: ['tor', 'full'],
      error: 'x',
    });
    map.root.emit('widget-change', { target: frame });
    await settle();
    expect(texts(map.root)[0][0]).toMatch(/^Left out: Onion\. This package/);
    instances.get(frame)!.isValid = () => false;
    map.root.emit('widget-change', { target: frame });
    await settle();
    expect(asked).toHaveLength(3);
    expect(texts(map.root)).toEqual([]);
  });

  it('do not take an answer that comes after that of a later question', async () => {
    let value = 'vmess://old';
    const frame = field('src1', 'link');
    instances.get(frame)!.formvalue = () => value;
    const map = mapOf(() => [frame]);
    refuse = () => ({
      ok: false,
      code: 'server_not_in_build',
      args: ['vmess', 'full'],
    });
    let answer: () => void = () => {};
    slow = new Promise((resolve) => (answer = resolve));
    followNotices(map, true);
    await map.renderContents();
    slow = undefined;
    value = 'vless://new';
    refuse = () => ({ ok: true });
    map.root.emit('widget-change', { target: frame });
    await settle();
    answer();
    await settle();
    expect(asked).toEqual([['vmess://old'], ['vless://new']]);
    expect(texts(map.root)).toEqual([]);
  });

  it('are not drawn into a window that is closed, and still into the page behind it', async () => {
    const page = mapOf(() => [row('rule1', ['_rows'])]);
    followNotices(page);
    // the page is in the document only when all of it is drawn
    page.root.isConnected = false;
    await page.renderContents();
    const frame = field('rule1', '_servers');
    const map = mapOf(() => [frame]);
    followNotices(map, true);
    await map.renderContents();
    page.root.isConnected = true;
    map.root.isConnected = false;
    // LuCI, asked about a field of a window it has cleared
    vi.stubGlobal('L', {
      dom: {
        findClassInstance: (node: FakeNode) => {
          if (node === frame) throw new TypeError("reading '_class'");
          return null;
        },
      },
    });
    tellNotices(last([DIRECT]));
    expect(texts(map.root)).toEqual([]);
    expect(texts(page.root)).toEqual([[DIRECT_TEXT]]);
  });
});

describe('the list behind the number', () => {
  const place = (section: string, name: string) => ({
    heading: `at ${section}`,
    field: name ? `<${name}>` : '',
    show: vi.fn(),
  });

  it('has what was lost, not what is only worth knowing', () => {
    expect(leftOut(undefined)).toBeUndefined();
    expect(leftOut(last([], 0))).toBeUndefined();
    expect(
      leftOut(
        last([REFUSED, { code: 'dns_row_twice', note: true, count: 1 }], 1),
      ),
    ).toEqual({ count: 1, notices: [REFUSED] });
  });

  it('is by source and rule, a value with its field, and counts what has no text', () => {
    const { problems, more } = leftProblems(
      {
        count: 40,
        notices: [
          REFUSED,
          DIRECT,
          { ...REFUSED, names: ['B'], count: 4 },
          { code: 'of_a_newer_router', section: 'rule1', count: 3 },
          {
            code: 'setting_replaced',
            section: 'settings',
            field: 'dns_server',
            count: 1,
            args: ['default'],
          },
        ],
      },
      place,
    );
    expect(problems.map(({ heading, lines }) => [heading, ...lines])).toEqual([
      [
        'at src1',
        REFUSED_TEXT,
        'Left out: B, …. sing-box does not take it: bad port.',
      ],
      ['at rule1', DIRECT_TEXT],
      [
        'at settings',
        '<_dns_servers>: The value cannot be used here: the default is used.',
      ],
    ]);
    expect(more).toBe(40 - 1 - 1 - 4 - 1);
  });

  it('gives every tab of the settings its own button', () => {
    const shown: string[] = [];
    const TABS: Record<string, string> = {
      dns_rewrite_ttl: 'Settings → Advanced',
      ipv6_routing: 'Settings → Network',
      routing_excluded_ips: 'Settings → Network',
    };
    const replaced = (field: string) => ({
      code: 'setting_replaced',
      section: 'settings',
      field,
      count: 1,
      args: ['default'],
    });
    const { problems } = leftProblems(
      {
        count: 3,
        notices: [
          replaced('ipv6_routing'),
          replaced('dns_rewrite_ttl'),
          replaced('routing_excluded_ips'),
        ],
      },
      (_section, name) => ({
        heading: TABS[name],
        field: name,
        show: () => shown.push(name),
      }),
    );
    problems.forEach(({ show }) => show?.());
    expect(
      problems.map(({ heading, lines }) => [heading, lines.length]),
    ).toEqual([
      ['Settings → Network', 2],
      ['Settings → Advanced', 1],
    ]);
    expect(shown).toEqual(['ipv6_routing', 'dns_rewrite_ttl']);
  });
});

describe('showField', () => {
  it('brings the tab of the field to the front', () => {
    const frame = field('rule1', '_servers');
    const link = new FakeNode('a');
    link.click = vi.fn() as Fn;
    const pane = new FakeNode(
      'div',
      { 'data-tab': 'servers', 'data-tab-title': 'Servers' },
      [frame],
    );
    const root = new FakeNode('div', {}, [
      new FakeNode('ul', {}, [
        new FakeNode('li', { 'data-tab': 'servers' }, [link]),
      ]),
      new FakeNode('div', {}, [pane]),
    ]);
    frame.scrollIntoView = vi.fn();
    showField({ root } as never, '_servers');
    expect(link.click).toHaveBeenCalled();
    expect(frame.scrollIntoView).toHaveBeenCalled();
    showField({ root } as never, 'gone');
    showField(null, '_servers');
  });
});
