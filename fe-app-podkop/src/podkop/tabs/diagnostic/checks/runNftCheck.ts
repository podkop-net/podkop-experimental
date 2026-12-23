import { DIAGNOSTICS_CHECKS_MAP } from './contstants';
import { PodkopShellMethods } from '../../../methods';
import { updateCheckStore } from './updateCheckStore';
import { getMeta } from '../helpers/getMeta';

export async function runNftCheck(label: string) {
  const { order, title, code } = DIAGNOSTICS_CHECKS_MAP.NFT;

  updateCheckStore({
    order,
    code,
    title,
    description: _('Checking, please wait'),
    state: 'loading',
    items: [],
  });

  const nftablesChecks = await PodkopShellMethods.checkNftRules(label);

  if (!nftablesChecks.success) {
    updateCheckStore({
      order,
      code,
      title,
      description: _('Cannot receive checks result'),
      state: 'error',
      items: [],
    });

    throw new Error('Nftables checks failed');
  }

  const data = nftablesChecks.data;

  const allGood =
    Boolean(data.table_exist) &&
    Boolean(data.rules_mangle_exist) &&
    Boolean(data.rules_mangle_counters) &&
    Boolean(data.rules_mangle_output_exist) &&
    Boolean(data.rules_mangle_output_counters) &&
    Boolean(data.rules_proxy_exist) &&
    Boolean(data.rules_proxy_counters) &&
    !data.rules_other_mark_exist;

  const atLeastOneGood =
    Boolean(data.table_exist) ||
    Boolean(data.rules_mangle_exist) ||
    Boolean(data.rules_mangle_counters) ||
    Boolean(data.rules_mangle_output_exist) ||
    Boolean(data.rules_mangle_output_counters) ||
    Boolean(data.rules_proxy_exist) ||
    Boolean(data.rules_proxy_counters) ||
    !data.rules_other_mark_exist;

  const { state, description } = getMeta({ atLeastOneGood, allGood });

  updateCheckStore({
    order,
    code,
    title,
    description,
    state,
    items: [
      {
        state: data.table_exist ? 'success' : 'error',
        key: data.table_exist
          ? _('Table exists')
          : _(
              'The firewall table of podkop is missing: start podkop, or restart it if it runs',
            ),
        value: '',
      },
      {
        state: data.rules_mangle_exist ? 'success' : 'error',
        key: data.rules_mangle_exist
          ? _('Rules mangle exist')
          : _('No rules that mark the traffic of the devices'),
        value: '',
      },
      {
        state: data.rules_mangle_counters ? 'success' : 'error',
        key: data.rules_mangle_counters
          ? _('Rules mangle counters')
          : _(
              'The rules for the devices counted no packets: open a site of the lists on a device of the network',
            ),
        value: '',
      },
      {
        state: data.rules_mangle_output_exist ? 'success' : 'error',
        key: data.rules_mangle_output_exist
          ? _('Rules mangle output exist')
          : _('No rules that mark the traffic of the router itself'),
        value: '',
      },
      {
        state: data.rules_mangle_output_counters ? 'success' : 'error',
        key: data.rules_mangle_output_counters
          ? _('Rules mangle output counters')
          : _(
              'The rules for the traffic of the router itself counted no packets',
            ),
        value: '',
      },
      {
        state: data.rules_proxy_exist ? 'success' : 'error',
        key: data.rules_proxy_exist
          ? _('Rules proxy exist')
          : _('No rules that hand the marked traffic to podkop'),
        value: '',
      },
      {
        state: data.rules_proxy_counters ? 'success' : 'error',
        key: data.rules_proxy_counters
          ? _('Rules proxy counters')
          : _('The rules that hand the traffic to podkop counted no packets'),
        value: '',
      },
      {
        state: !data.rules_other_mark_exist ? 'success' : 'warning',
        key: !data.rules_other_mark_exist
          ? _('No other marking rules found')
          : _('Additional marking rules found'),
        value: '',
      },
    ],
  });

  if (!atLeastOneGood) {
    throw new Error('Nftables checks failed');
  }
}
