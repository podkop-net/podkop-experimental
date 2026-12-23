import type { Podkop } from '../../../types';
import type { KeyedPart } from '../helpers/drawKeyed';
import type { PressGuard } from '../helpers/pressGuard';
import type { ServerView } from '../helpers/serverView';
import {
  renderTreatment,
  treatmentKey,
  type TreatmentActions,
  type TreatmentDraft,
} from './renderTreatment';

export interface ServerWindowActions extends TreatmentActions {
  onCheck: (server: Podkop.Outbound) => void;
  // the rule stays on this server from now on; the rule chooses by itself again
  onChoose: (view: ServerView) => void;
  onAutomatic: (view: ServerView) => void;
}

export interface IRenderServerWindowProps {
  view: ServerView;
  servers: Record<string, Podkop.ServerCure>;
  // what the user has set in the treatment and not applied
  draft: TreatmentDraft;
  // a choice is on its way to podkop
  choosing: boolean;
  guard: PressGuard;
  actions: ServerWindowActions;
}

const paragraph = (text: string) => E('p', {}, [text]);

const renderState = ({ view }: IRenderServerWindowProps) =>
  E('div', {}, view.lines.map(paragraph));

const renderCheck = ({ view, guard, actions }: IRenderServerWindowProps) =>
  E(
    'button',
    {
      class: 'cbi-button pdk-server-window__check',
      type: 'button',
      click: guard.guard(() => actions.onCheck(view.server)),
    },
    [_('Check server')],
  );

// the sentence over the button says what the choice does: the window is the question, a second one does
// not come
function choiceLine({ directly, fallbacks }: ServerView): string {
  if (directly)
    return _(
      'The rule will go directly even if its sites do not open this way. Open connections of the rule will break once.',
    );
  return fallbacks
    ? _(
        'The rule will stay on this server even if it stops answering; fallbacks are not used. Open connections of the rule will break once.',
      )
    : _(
        'The rule will stay on this server even if it stops answering. Open connections of the rule will break once.',
      );
}

// renderChoice is the block of the rule: the choice of this server by hand, or the way back from it
function renderChoice({
  view,
  choosing,
  guard,
  actions,
}: IRenderServerWindowProps) {
  const button = (name: string, label: string, press: () => void) =>
    E(
      'button',
      {
        class: `cbi-button pdk-server-window__${name}`,
        type: 'button',
        disabled: choosing ? 'disabled' : null,
        click: guard.guard(press),
      },
      [label],
    );
  if (view.choice === 'chosen') {
    return E('fieldset', { class: 'pdk-server-window__choice' }, [
      paragraph(
        _('Rule “%s”: this server is chosen by hand.').format(view.ruleName),
      ),
      ...(view.silent
        ? [
            paragraph(
              _(
                'It does not answer now. The rule stays on it because it was chosen by hand.',
              ),
            ),
          ]
        : []),
      button('automatic', _('Back to automatic choice'), () =>
        actions.onAutomatic(view),
      ),
    ]);
  }
  return E('fieldset', { class: 'pdk-server-window__choice' }, [
    E('b', {}, [_('Rule “%s”').format(view.ruleName)]),
    paragraph(choiceLine(view)),
    ...(view.silent && !view.directly
      ? [
          paragraph(
            _(
              "This server does not answer now: the rule's sites will stop opening.",
            ),
          ),
        ]
      : []),
    button(
      'choose',
      view.directly ? _('Only directly') : _('Use only this server'),
      () => actions.onChoose(view),
    ),
  ]);
}

// serverWindowParts are the parts of the window of a server, each drawn again when what it shows
// changes: the state is of now, and what the user has typed in the treatment stays. No part has the
// class right or button-row: Escape presses the first button it finds in one (ui.js, cancelModal), and
// that one is Close. A part with nothing to show is there and empty: with another list all of them are put
// in anew, and that takes the focus out of the window, and the keyboard of a phone from a name being typed.
export function serverWindowParts(
  props: IRenderServerWindowProps,
): KeyedPart[] {
  const { view, servers, draft, choosing, guard, actions } = props;
  const nothing = () => document.createTextNode('');
  return [
    {
      id: 'state',
      key: JSON.stringify(view.lines),
      draw: () => renderState(props),
    },
    {
      id: 'check',
      key: String(view.checkable),
      draw: () => (view.checkable ? renderCheck(props) : nothing()),
    },
    {
      id: 'treatment',
      key: treatmentKey(view),
      draw: () =>
        renderTreatment(view, servers, draft, actions, guard) ?? nothing(),
    },
    {
      id: 'choice',
      key: JSON.stringify([
        view.ruleName,
        view.selector,
        view.choice,
        view.fallbacks,
        view.directly,
        view.silent,
        choosing,
      ]),
      draw: () => (view.choice === 'none' ? nothing() : renderChoice(props)),
    },
  ];
}
