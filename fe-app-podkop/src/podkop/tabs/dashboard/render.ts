import { renderBitTorrent, renderStatus } from './partials';

export function render() {
  return E(
    'div',
    {
      id: 'dashboard-status',
      class: 'pdk_dashboard-page',
    },
    [
      // whether podkop does its work, and the traffic now
      E('div', { id: 'dashboard-status-line' }, [
        renderStatus(undefined, () => {}),
      ]),
      // BitTorrent, while it does not go as the other traffic
      E('div', { id: 'dashboard-bittorrent' }, renderBitTorrent(undefined)),
      // the rules, each a block: folded, two lines; the servers inside
      E('div', { id: 'dashboard-rules' }, [
        E('div', {
          class: 'pdk_dashboard-page__rule skeleton',
          style: 'height: 60px',
        }),
      ]),
      // the treatments stored for servers that are not in use now
      E('div', { id: 'dashboard-stale-cures' }),
    ],
  );
}
