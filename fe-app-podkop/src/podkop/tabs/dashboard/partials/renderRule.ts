import type { RuleBlock } from '../helpers/ruleBlock';

interface IRenderRuleProps {
  block: RuleBlock;
  // its servers are unfolded, and what is drawn of them
  open: boolean;
  servers?: Node;
  onFold: (rule: string) => void;
  onAutomatic: (rule: string, button: HTMLButtonElement) => void;
}

// renderRule draws the block of a rule: closed, its name, the count of its servers that answer, and
// where its connections go; unfolded, its servers too. The only things a tap does something on in a
// closed block are the buttons, each with its words: none of them chooses a server by hand. The names
// come from links and settings: every text goes in as an array, which LuCI adds as text.
export function renderRule({
  block,
  open,
  servers,
  onFold,
  onAutomatic,
}: IRenderRuleProps) {
  const id = `podkop-rule-${block.rule}`;
  return E(
    'div',
    { class: 'pdk_dashboard-page__rule', 'data-section': block.rule },
    [
      E('div', { class: 'pdk_dashboard-page__rule__head' }, [
        E('div', { class: 'pdk_dashboard-page__rule__name' }, [
          E('b', {}, [block.name]),
          ...(block.devices.length
            ? [
                E('span', { class: 'pdk_dashboard-page__rule__devices' }, [
                  _('Only for: %s').format(block.devices.join(', ')),
                ]),
              ]
            : []),
        ]),
        E('div', { class: 'pdk_dashboard-page__rule__side' }, [
          E('span', { class: 'pdk_dashboard-page__rule__count' }, [
            block.count,
          ]),
          ...(block.servers
            ? [
                E(
                  'button',
                  {
                    class: 'cbi-button pdk_dashboard-page__rule__fold',
                    type: 'button',
                    'aria-expanded': open ? 'true' : 'false',
                    'aria-controls': id,
                    click: () => onFold(block.rule),
                  },
                  [`${_('Servers')} ${open ? '▴' : '▾'}`],
                ),
              ]
            : []),
        ]),
      ]),
      E('div', { class: 'pdk_dashboard-page__rule__way' }, [
        E(
          'span',
          {
            class: block.tone
              ? `pdk_dashboard-page__rule__way--${block.tone}`
              : '',
          },
          [block.way.join(' · ')],
        ),
        ...(block.pinned
          ? [
              E(
                'button',
                {
                  class: 'cbi-button pdk_dashboard-page__rule__automatic',
                  type: 'button',
                  click: (event: Event) =>
                    onAutomatic(
                      block.rule,
                      event.currentTarget as HTMLButtonElement,
                    ),
                },
                [_('Back to automatic choice')],
              ),
            ]
          : []),
      ]),
      ...block.notes.map((note) =>
        E(
          'div',
          {
            class: `pdk_dashboard-page__rule__note pdk_dashboard-page__rule__note--${note.tone}`,
          },
          [...(note.title ? [E('b', {}, [`${note.title}. `])] : []), note.text],
        ),
      ),
      ...(open && servers
        ? [
            E('div', { id, class: 'pdk_dashboard-page__rule__servers' }, [
              servers,
            ]),
          ]
        : []),
    ],
  );
}
