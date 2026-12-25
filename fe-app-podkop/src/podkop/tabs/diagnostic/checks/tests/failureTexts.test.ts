import { beforeEach, describe, expect, it, vi } from 'vitest';

type Item = { state: string; key: string };
let items: Item[] = [];
const methods = {
  checkSingBox: vi.fn(),
  checkNftRules: vi.fn(),
};

vi.mock('../../../../methods', () => ({ PodkopShellMethods: methods }));
vi.mock('../updateCheckStore', () => ({
  updateCheckStore: (check: { items: Item[] }) => {
    items = check.items;
  },
}));

const { runSingBoxCheck } = await import('../runSingBoxCheck');
const { runNftCheck } = await import('../runNftCheck');

const singBox = (running: number, listening: number) => ({
  success: true,
  data: {
    sing_box_process_running: running,
    sing_box_ports_listening: listening,
  },
});
const NFT = [
  'table_exist',
  'rules_mangle_exist',
  'rules_mangle_counters',
  'rules_mangle_output_exist',
  'rules_mangle_output_counters',
  'rules_proxy_exist',
  'rules_proxy_counters',
];
const nft = (value: (field: string) => number) => ({
  success: true,
  data: {
    ...Object.fromEntries(NFT.map((field) => [field, value(field)])),
    rules_other_mark_exist: 0,
  },
});

beforeEach(() => {
  items = [];
});

// a line of a check states what was found: "Podkop is running" stood beside a red cross
describe('the lines of a failed check', () => {
  it('of podkop say what is wrong and what to press', async () => {
    methods.checkSingBox.mockResolvedValue(singBox(1, 1));
    await runSingBoxCheck();
    const good = items.map(({ key }) => key);

    methods.checkSingBox.mockResolvedValue(singBox(0, 0));
    await runSingBoxCheck().catch(() => undefined);
    expect(items.map(({ state }) => state)).toEqual(['error', 'error']);
    items.forEach(({ key }) => expect(good).not.toContain(key));
    expect(items[0].key).toContain('press Start podkop');

    // a podkop that runs and has no server yet: Start does not help
    const idle = singBox(0, 0);
    methods.checkSingBox.mockResolvedValue({
      ...idle,
      data: { ...idle.data, sing_box_idle: 1 },
    });
    await runSingBoxCheck().catch(() => undefined);
    expect(items.map(({ state }) => state)).toEqual(['error', 'error']);
    expect(items[0].key).toContain('no rule has a server');
    expect(items[0].key).not.toContain('press Start');

    methods.checkSingBox.mockResolvedValue(singBox(1, 0));
    await runSingBoxCheck();
    expect(items[0].key).toBe(good[0]);
    expect(items[1].key).toContain('press Restart podkop');
  });

  it('of the firewall differ from the lines of a good one, each of them', async () => {
    methods.checkNftRules.mockResolvedValue(nft(() => 1));
    await runNftCheck('');
    const good = items.map(({ key }) => key);
    expect(items.every(({ state }) => state === 'success')).toBe(true);

    methods.checkNftRules.mockResolvedValue(nft(() => 0));
    await runNftCheck('').catch(() => undefined);
    const bad = items.filter(({ state }) => state === 'error');
    expect(bad).toHaveLength(NFT.length);
    bad.forEach(({ key }) => expect(good).not.toContain(key));
    expect(bad[0].key).toContain('start podkop');
  });

  it('of the firewall change one by one', async () => {
    methods.checkNftRules.mockResolvedValue(
      nft((field) => (field === 'rules_mangle_counters' ? 0 : 1)),
    );
    await runNftCheck('');
    const bad = items.filter(({ state }) => state === 'error');
    expect(bad).toHaveLength(1);
    expect(bad[0].key).toContain('open a site of the lists on a device');
  });
});
