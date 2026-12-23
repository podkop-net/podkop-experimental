import { describe, expect, it, vi } from 'vitest';
import { FakeNode, loadView, type FakeOption } from './viewHarness';

// The tab BitTorrent (view/podkop/bittorrent.js): the options of BitTorrent the tab Settings had until
// 0.8.28, with their names and conditions, and the statistics under them.

const SETTINGS = {
  settings: { '.type': 'settings', bittorrent: 'section' },
  main: { '.type': 'section', label: 'Main' },
  off: { '.type': 'section', label: 'Off', enabled: '0' },
};

function open(settings: Parameters<typeof loadView>[1] = SETTINGS) {
  const page = new FakeNode('div');
  const start = vi.fn();
  const view = loadView('bittorrent.js', settings, {
    BitTorrentTab: { initController: start, render: () => page },
  });
  view.exports.createBitTorrentContent(view.section);
  return { ...view, page, start };
}

describe('the tab BitTorrent', () => {
  it('has the options of the settings under their names, then the statistics', () => {
    const { section } = open();
    expect(section.children.map(({ option }) => option)).toEqual([
      'bittorrent',
      'bittorrent_block_scope',
      'bittorrent_section',
      'bittorrent_section_scope',
      'bittorrent_lan_suspect',
      'bittorrent_router_users',
      '_mount_node',
    ]);
    const tab = loadView('settings.js', SETTINGS, {
      BitTorrentTab: undefined,
    });
    tab.exports.createSettingsContent(tab.section, []);
    expect(tab.section.children.length).toBeGreaterThan(10);
    expect(
      tab.section.children.filter(({ option }) =>
        option.startsWith('bittorrent'),
      ),
    ).toEqual([]);
  });

  it('shows and keeps each option as before', () => {
    const { section } = open();
    const of = (name: string) => {
      const { deps, retain, keylist, default: first } = section.lookup(name);
      return { deps, retain, keylist, first };
    };
    expect(of('bittorrent')).toMatchObject({
      deps: undefined,
      keylist: ['off', 'bypass', 'block', 'section'],
      first: 'off',
    });
    expect(of('bittorrent_block_scope')).toMatchObject({
      deps: [{ bittorrent: 'block' }],
      first: 'podkop',
    });
    expect(of('bittorrent_section').deps).toEqual([{ bittorrent: 'section' }]);
    expect(of('bittorrent_section_scope').deps).toEqual([
      { bittorrent: 'section' },
    ]);
    expect(of('bittorrent_lan_suspect').deps).toEqual([
      { bittorrent: 'block', bittorrent_block_scope: 'lan' },
      { bittorrent: 'section', bittorrent_section_scope: 'lan' },
    ]);
    expect(of('bittorrent_router_users')).toMatchObject({
      retain: true,
      deps: [
        { bittorrent: 'bypass' },
        { bittorrent: 'block' },
        { bittorrent: 'section' },
      ],
    });
  });

  it('removes nothing on a save: a hidden option stays in the settings', () => {
    // (LuCI takes out the value of a hidden field unless it is told to retain it)
    const { section } = open();
    const hideable = section.children.filter(({ deps }) => deps?.length);
    expect(hideable.map(({ option }) => option)).toEqual([
      'bittorrent_block_scope',
      'bittorrent_section',
      'bittorrent_section_scope',
      'bittorrent_lan_suspect',
      'bittorrent_router_users',
    ]);
    expect(
      hideable.filter(({ retain }) => !retain).map(({ option }) => option),
    ).toEqual([]);
  });

  it('starts the statistics and draws them', () => {
    const { section, page, start } = open();
    const node = section.lookup('_mount_node') as FakeOption;
    expect(node.rawhtml).toBe(true);
    expect(node.call('cfgvalue', 'settings')).toBe(page);
    expect(start).toHaveBeenCalledOnce();
  });
});
