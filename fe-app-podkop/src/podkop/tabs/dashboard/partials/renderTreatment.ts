import type { Podkop } from '../../../types';
import type { ServerView } from '../helpers/serverView';
import {
  cureBadge,
  cureChoice,
  cureHint,
  cureLabel,
  takesWholeHello,
  throughName,
  validMaskName,
  type CureOptionKind,
} from '../helpers/verdictText';
import type { PressGuard } from '../helpers/pressGuard';
import { showToast } from '../../../../helpers/showToast';

export interface TreatmentActions {
  // through is the tag of the server a detour goes through, name what the page calls it
  onApply: (
    server: Podkop.Outbound,
    kind: Podkop.CureKind,
    sni: string,
    through?: { tag: string; name: string },
  ) => void;
  onClear: (server: Podkop.Outbound) => void;
  // the name it finds is put in with setSni
  onSuggestMask: (
    server: Podkop.Outbound,
    button: HTMLButtonElement,
    setSni: (sni: string) => void,
  ) => void;
}

// TreatmentDraft is what the user has set and not applied yet: a verdict that arrives draws the block
// again, and that must not lose it
export interface TreatmentDraft {
  kind?: CureOptionKind;
  sni?: string;
}

// treatmentKey is what the block is drawn from: with the same one it is not drawn again, and keeps what
// the user has chosen and typed in it
export function treatmentKey({ server, verdict, others }: ServerView): string {
  return JSON.stringify([
    server.hash,
    server.via,
    server.cure,
    verdict,
    others.way,
  ]);
}

const block = (children: (Node | string)[]) =>
  E('fieldset', { class: 'pdk-cure' }, [
    E('b', {}, [_('Treatment for this server')]),
    ...children,
  ]);

// renderTreatment is the block "Treatment for this server" of the window of a server, with a button of
// its own: what cureChoice offers for the verdict; the stored one with its removal when it offers none
// (a working treatment leaves nothing to fix), so that it never stays out of reach; else nothing.
export function renderTreatment(
  { server, verdict, others }: ServerView,
  servers: Record<string, Podkop.ServerCure>,
  draft: TreatmentDraft,
  { onApply, onClear, onSuggestMask }: TreatmentActions,
  { guard }: PressGuard,
): Node | undefined {
  const { cure } = server;
  const choice = cureChoice(
    verdict,
    server.via ?? '',
    server.via_interface ?? false,
    !!others.way,
    takesWholeHello(server),
  );
  if (!choice.show) {
    if (!cure) return undefined;
    return block([
      E('p', {}, [cureBadge(cure, throughName(cure.through, servers))]),
      E(
        'button',
        {
          class: 'cbi-button pdk-cure__remove',
          type: 'button',
          click: guard(() => onClear(server)),
        },
        [_('Remove treatment')],
      ),
    ]);
  }

  const way = verdict?.via
    ? { tag: verdict.via, name: verdict.via }
    : others.way;
  const enabled: CureOptionKind[] = [
    'none',
    ...choice.options
      .filter((option) => option.enabled)
      .map((option) => option.kind),
  ];
  const preset =
    [draft.kind, cure?.kind].find((kind) => kind && enabled.includes(kind)) ??
    choice.default ??
    'none';

  const inputs: HTMLInputElement[] = [];
  const row = (
    kind: CureOptionKind,
    label: string,
    allowed: boolean,
    hint?: string,
  ) => {
    const input = E('input', {
      type: 'radio',
      name: 'pdk-cure',
      value: kind,
      disabled: allowed ? null : 'disabled',
      checked: kind === preset ? 'checked' : null,
      change: () => (draft.kind = kind),
    });
    inputs.push(input);
    return E(
      'label',
      {
        class: `pdk-cure__option${allowed ? '' : ' pdk-cure__option--disabled'}`,
      },
      [
        input,
        ' ',
        label,
        ...(hint
          ? [' ', E('span', { class: 'pdk-cure__hint' }, [`(${hint})`])]
          : []),
      ],
    );
  };

  const rows: Node[] = [
    row('none', cureLabel('none'), true),
    ...choice.options.map((option) =>
      row(
        option.kind,
        cureLabel(option.kind, way?.name),
        option.enabled,
        cureHint(option),
      ),
    ),
  ];

  let sniInput: HTMLInputElement | undefined;
  if (choice.mask) {
    const input = E('input', {
      id: 'pdk-cure-sni',
      'data-server': server.code,
      type: 'text',
      value: draft.sni ?? cure?.sni ?? '',
      placeholder: 'packagist.org',
      input: () => (draft.sni = input.value),
    });
    sniInput = input;
    rows.push(
      E('div', { class: 'pdk-cure__sni' }, [
        input,
        E(
          'button',
          {
            class: 'cbi-button pdk-cure__suggest',
            type: 'button',
            click: guard((event: Event) =>
              onSuggestMask(
                server,
                event.currentTarget as HTMLButtonElement,
                (sni) => {
                  draft.sni = sni;
                  // The search takes up to a minute: the block may have been drawn again meanwhile, or
                  // the window be of another server, which the name was not found for.
                  const shown = document.getElementById(input.id);
                  if (shown?.getAttribute('data-server') === server.code)
                    (shown as HTMLInputElement).value = sni;
                },
              ),
            ),
          },
          [_('Find a mask')],
        ),
      ]),
    );
  }

  const apply = () => {
    const picked = inputs.find((input) => input.checked)?.value as
      | CureOptionKind
      | undefined;
    if (!picked || picked === 'none') {
      if (cure) return onClear(server);
      // nothing stored, nothing to clear: no call and no rebuild
      showToast(
        _(
          'Nothing to apply: this server has no treatment, and none is chosen above.',
        ),
        'error',
        5000,
      );
      return;
    }
    if (picked === 'spoof') {
      const sni = (sniInput?.value ?? '').trim().toLowerCase();
      if (!sni) {
        showToast(
          _('Enter a whitelisted name, or press “Find a mask”.'),
          'error',
          5000,
        );
        return;
      }
      if (!validMaskName(sni)) {
        showToast(
          _('“%s” is not a host name, such as packagist.org.').format(sni),
          'error',
          5000,
        );
        return;
      }
      return onApply(server, picked, sni);
    }
    return onApply(server, picked, '', picked === 'detour' ? way : undefined);
  };

  // none of the treatments fits the way to this server, and none is stored: nothing to press
  if (enabled.length === 1 && !cure) return block(rows);
  return block([
    ...rows,
    E(
      'button',
      {
        class: 'cbi-button pdk-cure__apply',
        type: 'button',
        click: guard(apply),
      },
      [_('Apply the treatment')],
    ),
  ]);
}
