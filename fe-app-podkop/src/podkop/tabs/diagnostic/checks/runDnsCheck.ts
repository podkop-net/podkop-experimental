import { insertIf } from '../../../../helpers';
import { DIAGNOSTICS_CHECKS_MAP } from './contstants';
import { PodkopShellMethods } from '../../../methods';
import { IDiagnosticsChecksItem } from '../../../services';
import { Podkop } from '../../../types';
import { updateCheckStore } from './updateCheckStore';
import { getMeta } from '../helpers/getMeta';

// the name of a server of the list: its address and type, or the provider's servers
function serverName(server: Podkop.DnsCheckServer): string {
  if (server.type !== 'provider') return `${server.server} [${server.type}]`;
  return server.providers?.length
    ? _("The provider's DNS: %s").format(server.providers.join(', '))
    : _("The provider's DNS: the router knows none now");
}

// a server that replies with a refusal is there, but each query skips it: a warning
function serverItem(
  server: Podkop.DnsCheckServer,
  key: string,
): IDiagnosticsChecksItem {
  if (server.status)
    return { state: 'success', key, value: serverName(server) };
  if (!server.refusal)
    return { state: 'error', key, value: serverName(server) };
  return {
    state: 'warning',
    key,
    value: `${serverName(server)} — ${_('replies %s').format(server.refusal)}`,
  };
}

// The line of the one server as before the list, or a line of each server in its order, the
// first telling how they are asked.
export function dnsServerItems(
  servers: Podkop.DnsCheckServer[],
  mode: string | undefined,
): IDiagnosticsChecksItem[] {
  if (servers.length === 1) {
    return [serverItem(servers[0], _('Main DNS'))];
  }
  const asked =
    mode === 'fastest' ? _('the fastest first') : _('in their order');
  return servers.map((server, index) =>
    serverItem(
      server,
      index === 0
        ? _('DNS %d of %d, %s').format(index + 1, servers.length, asked)
        : _('DNS %d').format(index + 1),
    ),
  );
}

// The servers that look up the names of the DNS servers given by name, in the order they are
// asked, with what each did, and a line of each name that got no address. Nothing when every
// DNS server is given by address. A server of them that does not answer is no error while
// the names are found: the next one is asked.
export function bootstrapItems(
  servers: Podkop.DnsCheckServer[],
  names: Podkop.DnsCheckName[],
  resolved: boolean,
): IDiagnosticsChecksItem[] {
  if (servers.length === 0) {
    return [];
  }
  const sources = servers.map((server) => {
    if (server.status) return serverName(server);
    const note = server.refusal
      ? _('replies %s').format(server.refusal)
      : _('no reply');
    return `${serverName(server)} (${note})`;
  });
  const unresolved = names.filter((name) => !name.addresses?.length);
  return [
    {
      state: resolved ? 'success' : 'error',
      key: _('Names of the DNS servers are looked up at'),
      value: sources.join(', '),
    },
    ...unresolved.map<IDiagnosticsChecksItem>((name) => ({
      state: 'error',
      key: name.name,
      value:
        name.by >= 0 && servers[name.by]
          ? _('no address: %s replies %s').format(
              serverName(servers[name.by]),
              name.refusal ?? '',
            )
          : _('no server gave its address'),
    })),
  ];
}

export async function runDnsCheck() {
  const { order, title, code } = DIAGNOSTICS_CHECKS_MAP.DNS;

  updateCheckStore({
    order,
    code,
    title,
    description: _('Checking, please wait'),
    state: 'loading',
    items: [],
  });

  const dnsChecks = await PodkopShellMethods.checkDNSAvailable();

  if (!dnsChecks.success) {
    updateCheckStore({
      order,
      code,
      title,
      description: _('Cannot receive checks result'),
      state: 'error',
      items: [],
    });

    throw new Error('DNS checks failed');
  }

  const data = dnsChecks.data;
  const servers: Podkop.DnsCheckServer[] = data.dns_servers?.length
    ? data.dns_servers
    : [
        {
          type: data.dns_type,
          server: data.dns_server,
          status: data.dns_status,
        },
      ];

  // packages that write podkop's DNS settings to flash: a warning, podkop does nothing about it
  const writers = data.dhcp_writers ?? [];

  // the servers that look up the names of DNS servers: none when no DNS server is given by name
  const bootstrap = data.bootstrap_servers ?? [];

  // a server of the list that does not answer leaves the others: a warning
  const allGood =
    Boolean(data.dns_on_router) &&
    Boolean(data.dhcp_config_status) &&
    Boolean(data.bootstrap_dns_status) &&
    servers.every((server) => Boolean(server.status)) &&
    writers.length === 0;

  const atLeastOneGood =
    Boolean(data.dns_on_router) ||
    Boolean(data.dhcp_config_status) ||
    (bootstrap.length > 0 && Boolean(data.bootstrap_dns_status)) ||
    Boolean(data.dns_status);

  const { state, description } = getMeta({ atLeastOneGood, allGood });

  updateCheckStore({
    order,
    code,
    title,
    description,
    state,
    items: [
      ...bootstrapItems(
        bootstrap,
        data.bootstrap_names ?? [],
        Boolean(data.bootstrap_dns_status),
      ),
      ...dnsServerItems(servers, data.dns_mode),
      {
        state: data.dns_on_router ? 'success' : 'error',
        key: _('DNS on router'),
        value: '',
      },
      {
        state: data.dhcp_config_status ? 'success' : 'error',
        key: _('DHCP has DNS server'),
        value: '',
      },
      ...insertIf<IDiagnosticsChecksItem>(writers.length > 0, [
        {
          state: 'warning',
          key: _('Packages that change the DHCP settings: %s').format(
            writers.join(', '),
          ),
          value: _(
            "They save podkop's DNS settings to flash; a router that starts without podkop then has no DNS on its network",
          ),
        },
      ]),
    ],
  });

  if (!atLeastOneGood) {
    throw new Error('DNS checks failed');
  }
}
