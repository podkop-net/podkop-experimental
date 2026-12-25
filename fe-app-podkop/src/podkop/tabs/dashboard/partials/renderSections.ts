import { Podkop } from '../../../types';
import type { IDetectWidget } from '../../../services';
import {
  CHECK_QUEUE_LIMIT,
  batchProgress,
  problemServers,
  tileChip,
} from '../helpers/detectWidget';
import type { OldTest } from '../helpers/testAge';
import { carriesRule, inUseText, opensWindow } from '../helpers/serverView';
import { cureBadge, throughName } from '../helpers/verdictText';

// what the detector adds to the tiles of a section
export interface ISectionChecks {
  detect: IDetectWidget;
  onCheckProblems: (section: Podkop.OutboundGroup) => void;
  onCancelChecks: () => void;
}

interface IRenderSectionsProps {
  loading: boolean;
  failed: boolean;
  section: Podkop.OutboundGroup;
  onTestLatency: () => void;
  // the window of a server: the only thing a tap on a tile does
  onOpenServer: (tag: string) => void;
  latencyFetching: boolean;
  // the servers whose last test tells nothing of now, by their tags
  old?: Record<string, OldTest>;
  checks?: ISectionChecks;
}

function renderFailedState() {
  return E(
    'div',
    {
      class: 'pdk_dashboard-page__outbound-section centered',
    },
    [E('span', {}, [_('The servers could not be read')])],
  );
}

function renderLoadingState() {
  return E('div', {
    class: 'pdk_dashboard-page__outbound-section skeleton',
    style: 'height: 127px',
  });
}

export function renderDefaultState({
  section,
  onOpenServer,
  onTestLatency,
  latencyFetching,
  old = {},
  checks,
}: IRenderSectionsProps) {
  function renderOutbound(outbound: Podkop.Outbound) {
    const oldTest = old[outbound.code];
    function getLatencyClass() {
      if (oldTest) {
        return 'pdk_dashboard-page__outbound-grid__item__latency--old';
      }

      if (!outbound.latency) {
        return 'pdk_dashboard-page__outbound-grid__item__latency--empty';
      }

      if (outbound.latency < 800) {
        return 'pdk_dashboard-page__outbound-grid__item__latency--green';
      }

      if (outbound.latency < 1500) {
        return 'pdk_dashboard-page__outbound-grid__item__latency--yellow';
      }

      return 'pdk_dashboard-page__outbound-grid__item__latency--red';
    }

    // what the detector has found of the server, or that its check is under way: a word, the window of
    // the server tells the rest
    function renderChip() {
      const chip = checks && tileChip(outbound.code, checks.detect);
      if (!chip) return [];
      return [
        E('div', { class: 'pdk_dashboard-page__outbound-grid__item__check' }, [
          E(
            'span',
            {
              class: `pdk_dashboard-page__outbound-grid__item__block pdk_dashboard-page__outbound-grid__item__block--${chip.tone}`,
            },
            [chip.label],
          ),
        ]),
      ];
    }

    // the treatment set on the server
    function renderCureBadge() {
      if (!outbound.cure) return [];
      return [
        E('div', { class: 'pdk_dashboard-page__outbound-grid__item__cure' }, [
          cureBadge(
            outbound.cure,
            throughName(outbound.cure.through, checks?.detect.servers ?? {}),
          ),
        ]),
      ];
    }

    // The whole tile opens the window of its server, and does nothing else: a server is chosen by a
    // button of that window. The name is a real button for the keyboard and for a screen reader; a press
    // of it comes to the tile once, as a tap beside it does.
    const opens = opensWindow(outbound);
    const inUse = inUseText(section, outbound);
    const classes = [
      'pdk_dashboard-page__outbound-grid__item',
      ...(carriesRule(section, outbound)
        ? ['pdk_dashboard-page__outbound-grid__item--active']
        : []),
      ...(outbound.pick
        ? ['pdk_dashboard-page__outbound-grid__item--pick']
        : []),
      ...(opens ? ['pdk_dashboard-page__outbound-grid__item--opens'] : []),
    ];
    return E(
      'div',
      {
        class: classes.join(' '),
        'data-tag': outbound.code,
        title:
          [
            outbound.pick ? _('Chosen inside the fallback') : '',
            outbound.balanced
              ? _('In the balance: %d devices').format(outbound.devices ?? 0)
              : '',
            outbound.lossTitle ?? '',
          ]
            .filter(Boolean)
            .join('\n') || null,
        ...(opens ? { click: () => onOpenServer(outbound.code) } : {}),
      },
      [
        opens
          ? E(
              'button',
              {
                class: 'pdk_dashboard-page__outbound-grid__item__name',
                type: 'button',
                'aria-haspopup': 'dialog',
              },
              [outbound.displayName],
            )
          : E('b', {}, [outbound.displayName]),
        E('div', { class: 'pdk_dashboard-page__outbound-grid__item__footer' }, [
          E('div', { class: 'pdk_dashboard-page__outbound-grid__item__type' }, [
            outbound.type,
          ]),
          E('div', { class: getLatencyClass(), title: oldTest?.text ?? null }, [
            outbound.latency ? `${outbound.latency}ms` : 'N/A',
            ...(outbound.loss
              ? [
                  ' · ',
                  E(
                    'span',
                    {
                      class: [
                        'pdk_dashboard-page__outbound-grid__item__loss',
                        `pdk_dashboard-page__outbound-grid__item__loss--${outbound.lossTone ?? 'ok'}`,
                        ...(outbound.lossPreliminary
                          ? [
                              'pdk_dashboard-page__outbound-grid__item__loss--preliminary',
                            ]
                          : []),
                      ].join(' '),
                    },
                    [
                      outbound.lossPreliminary
                        ? `~${outbound.loss}`
                        : outbound.loss,
                    ],
                  ),
                ]
              : []),
            ...(outbound.balanced ? [` · ⇄${outbound.devices ?? 0}`] : []),
            ...(oldTest
              ? [
                  E(
                    'div',
                    { class: 'pdk_dashboard-page__outbound-grid__item__ago' },
                    [oldTest.ago],
                  ),
                ]
              : []),
          ]),
        ]),
        ...(inUse
          ? [
              E(
                'div',
                { class: 'pdk_dashboard-page__outbound-grid__item__in-use' },
                [inUse],
              ),
            ]
          : []),
        ...renderChip(),
        ...renderCureBadge(),
      ],
    );
  }

  // The check of the problem servers of a section: its button, or its progress and the way to
  // stop it. Coming back to the tab, or from another browser, the progress of a check is not known
  // here, only how many servers of this section wait for their turn.
  function renderChecks() {
    if (!checks) return [];
    const { detect, onCheckProblems, onCancelChecks } = checks;
    const queuedHere = section.outbounds.filter((outbound) =>
      detect.queued.includes(outbound.code),
    ).length;
    let progress = '';
    if (detect.batch?.section === section.code) {
      const { done, total } = batchProgress(detect);
      const found = detect.batch.found;
      progress = found
        ? _('%d of %d, first %d of %d').format(
            done,
            total,
            CHECK_QUEUE_LIMIT,
            found,
          )
        : _('%d of %d').format(done, total);
    } else if (!detect.batch && queuedHere) {
      progress = _('Queued: %d').format(queuedHere);
    }
    if (progress) {
      return [
        E(
          'span',
          {
            class: 'dashboard-sections-grid-item-check-progress',
            'aria-live': 'polite',
          },
          [progress],
        ),
        E(
          'button',
          {
            class: 'cbi-button dashboard-sections-grid-item-check-cancel',
            click: () => onCancelChecks(),
          },
          _('Cancel'),
        ),
      ];
    }
    if (!problemServers(section, detect).length) return [];
    return [
      E(
        'button',
        {
          class: 'cbi-button dashboard-sections-grid-item-check-problems',
          disabled: detect.batch ? 'disabled' : null,
          // the progress takes the place of the button in the section it belongs to
          title: detect.batch ? _('Another section is being checked.') : null,
          click: () => onCheckProblems(section),
        },
        _('Check problem servers'),
      ),
    ];
  }

  // What the figures of loss and balance on the tiles are: a title does not show on a phone
  function renderLegend() {
    const loss = section.outbounds.some((outbound) => outbound.loss);
    const preliminary = section.outbounds.some(
      (outbound) => outbound.lossPreliminary,
    );
    const balance = section.outbounds.some((outbound) => outbound.balanced);
    if (!loss && !balance) return [];
    const parts: string[] = [];
    if (loss) parts.push(_('%: the loss its checks counted'));
    if (preliminary) parts.push(_('~: too few checks yet'));
    if (balance) parts.push(_('⇄N: devices in the balance on the server'));
    return [
      E('div', { class: 'pdk_dashboard-page__outbound-section__legend' }, [
        parts.join(' · '),
      ]),
    ];
  }

  // The tiles in the order the rule takes them. With fallbacks each tier is set apart by the tint
  // under its tiles, two in turn, and its name over its first tile; the grid stays as it is.
  function renderGrid() {
    const tiers = section.tiers ?? [];
    if (tiers.length < 2) {
      return section.outbounds.map((outbound) => renderOutbound(outbound));
    }
    return section.outbounds.map((outbound, index) => {
      const tier = outbound.tier ?? 0;
      const first = index === 0 || section.outbounds[index - 1].tier !== tier;
      return E(
        'div',
        {
          class: `pdk_dashboard-page__outbound-grid__cell pdk_dashboard-page__outbound-grid__cell--tint-${tier % 2}`,
        },
        [
          ...(first
            ? [
                E(
                  'div',
                  {
                    class: 'pdk_dashboard-page__outbound-grid__tier',
                    title: tiers[tier] ?? '',
                  },
                  [tiers[tier] ?? ''],
                ),
              ]
            : []),
          renderOutbound(outbound),
        ],
      );
    });
  }

  return E(
    'div',
    {
      class: 'pdk_dashboard-page__outbound-section',
      'data-section': section.code,
    },
    [
      E('div', { class: 'pdk_dashboard-page__outbound-section__actions' }, [
        ...renderChecks(),
        latencyFetching
          ? E('div', {
              class: 'skeleton',
              style: 'width: 99px; height: 28px',
            })
          : E(
              'button',
              {
                class: 'cbi-button dashboard-sections-grid-item-test-latency',
                click: () => onTestLatency(),
              },
              _('Test latency'),
            ),
      ]),
      E(
        'div',
        {
          class: `pdk_dashboard-page__outbound-grid${(section.tiers?.length ?? 0) > 1 ? ' pdk_dashboard-page__outbound-grid--tiers' : ''}`,
        },
        renderGrid(),
      ),
      ...renderLegend(),
    ],
  );
}

export function renderSections(props: IRenderSectionsProps) {
  if (props.failed) {
    return renderFailedState();
  }

  if (props.loading) {
    return renderLoadingState();
  }

  return renderDefaultState(props);
}
