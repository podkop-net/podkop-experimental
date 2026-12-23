import { renderBitTorrent } from './renderBitTorrent';

// the statistics under the settings of the tab (the view bittorrent.js)
export function render() {
  return E('div', { id: 'podkop-bittorrent' }, [
    renderBitTorrent({ loading: true, failed: false }),
  ]);
}
