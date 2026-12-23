import type { Podkop } from '../../../types';
import { prettyBytes } from '../../../../helpers/prettyBytes';
import type { IRenderSystemInfoRow } from '../partials/renderSystemInfo';

// statsRows are the rows of the system information of what podkop did since it started; none while it
// does not run
export function statsRows(stats?: Podkop.Stats): IRenderSystemInfoRow[] {
  if (!stats?.running) return [];
  return [
    { key: _('Memory Usage'), value: prettyBytes(stats.memory) },
    { key: _('Active Connections'), value: String(stats.connections) },
    {
      key: _('Traffic Total'),
      value: `${_('Downlink')} ${prettyBytes(stats.down)}, ${_('Uplink')} ${prettyBytes(stats.up)}`,
    },
  ];
}
