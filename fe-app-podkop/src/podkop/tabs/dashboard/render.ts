import { renderBitTorrent, renderSections, renderStatus } from './partials';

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
      // All outbounds
      E(
        'div',
        { id: 'dashboard-sections-grid' },
        renderSections({
          loading: true,
          failed: false,
          section: {
            code: '',
            displayName: '',
            outbounds: [],
            withTagSelect: false,
          },
          onTestLatency: () => {},
          onChooseOutbound: () => {},
          latencyFetching: false,
        }),
      ),
    ],
  );
}
