import { createKeyedDrawing } from './helpers/drawKeyed';
import { createPressGuard } from './helpers/pressGuard';
import type { ServerView } from './helpers/serverView';
import {
  serverWindowParts,
  type ServerWindowActions,
} from './partials/renderServerWindow';
import type { TreatmentDraft } from './partials/renderTreatment';
import type { Podkop } from '../../types';

export interface ServerWindowDeps {
  // what is known now of a server of a rule; a text when the rule has it no more
  read: (rule: string, tag: string) => ServerView | string;
  servers: () => Record<string, Podkop.ServerCure>;
  actions: Omit<ServerWindowActions, 'onChoose' | 'onAutomatic'> & {
    // each tells whether it was done: the window closes then, and stays otherwise
    onChoose: (view: ServerView) => Promise<boolean>;
    onAutomatic: (view: ServerView) => Promise<boolean>;
  };
}

const CLOSE = 'pdk-server-window__close';

// the tile of a server of a rule on the page, or rather its button
function buttonOf(rule: string, tag: string): HTMLElement | null {
  const tile = Array.from(document.querySelectorAll('[data-tag]')).find(
    (element) =>
      element.getAttribute('data-tag') === tag &&
      element
        .closest('.pdk_dashboard-page__rule')
        ?.getAttribute('data-section') === rule,
  );
  return tile?.querySelector('button') ?? null;
}

// createServerWindow is the window of a server of a rule: what is known of it, its check, its
// treatment, and the choice of it for the rule. It is the only place where a server is chosen by hand.
// The window lives while it is open: a check started in it shows its result there, and its treatment.
export function createServerWindow({
  read,
  servers,
  actions,
}: ServerWindowDeps) {
  // the server it was last opened for, by the name it had last; body is what it shows now, if it is the
  // window on the page
  let of: { rule: string; tag: string; name: string } | undefined;
  let body: HTMLElement | undefined;
  let draw = createKeyedDrawing();
  let shown = '';
  let draft: TreatmentDraft = {};
  let choosing = false;
  const guard = createPressGuard();

  // LuCI has one window: another one (a question, the log) takes the place of this one, and a closed
  // one stays in the document
  const isOpen = () =>
    !!body?.isConnected &&
    document.body.classList.contains('modal-overlay-active');

  // closed, the focus is on the tile it was opened from
  function close() {
    ui.hideModal();
    if (of) focusOn(buttonOf(of.rule, of.tag));
  }

  async function choose(
    view: ServerView,
    act: (view: ServerView) => Promise<boolean>,
  ) {
    if (choosing) return;
    choosing = true;
    update();
    const from = of;
    const done = await act(view).finally(() => (choosing = false));
    // (meanwhile it may have been closed, or opened for another server)
    if (done && from === of && isOpen()) close();
    else update();
  }

  function parts() {
    const view = of && read(of.rule, of.tag);
    if (!view || typeof view === 'string') {
      return [
        {
          id: 'gone',
          key: view ?? '',
          draw: () => E('p', {}, [view ?? '']),
        },
      ];
    }
    return serverWindowParts({
      view,
      servers: servers(),
      draft,
      choosing,
      guard,
      actions: {
        ...actions,
        onChoose: (chosen) => choose(chosen, actions.onChoose),
        onAutomatic: (chosen) => choose(chosen, actions.onAutomatic),
      },
    });
  }

  // where the buttons are on the screen
  const places = () =>
    Array.from(body?.querySelectorAll('button') ?? [])
      .map((button) => {
        const { top, left } = button.getBoundingClientRect();
        return `${button.className} ${Math.round(top)} ${Math.round(left)}`;
      })
      .join();

  // update draws what has changed. When a button has moved with it, another one may be under the finger,
  // and they start nothing for a moment again. The focus goes back to the control it was on: outside of
  // the window Escape does nothing.
  function update() {
    if (!body || !isOpen()) return;
    const next = parts();
    const keys = JSON.stringify(next.map(({ id, key }) => [id, key]));
    if (keys === shown) return;
    shown = keys;
    const before = places();
    const focused = document.activeElement;
    const inside = !!focused && body.contains(focused);
    const same = (element: Element) =>
      element.className === focused?.className &&
      element.getAttribute('value') === focused.getAttribute('value');
    draw(body, next);
    if (places() !== before) guard.arm();
    if (!inside || focused.isConnected) return;
    const again = Array.from(
      body.querySelectorAll<HTMLElement>('button, input'),
    ).find((element) => same(element) && !element.hasAttribute('disabled'));
    focusOn(again ?? closeButton());
  }

  const closeButton = () =>
    document.querySelector<HTMLElement>(`#modal_overlay .${CLOSE}`);
  // (a tall window on a phone would scroll to its end, past the name and the state)
  const focusOn = (element: HTMLElement | null) =>
    element?.focus({ preventScroll: true });

  // The page behind the window is not for the keyboard while it is open: after its last control comes the
  // first one, as Escape works only from inside. LuCI does not keep the focus in its windows.
  function keepInside(event: KeyboardEvent) {
    if (event.key !== 'Tab') return;
    const controls = Array.from(
      (event.currentTarget as Element).querySelectorAll<HTMLInputElement>(
        'button, input',
      ),
    ).filter(
      ({ disabled, type, checked }) =>
        !disabled && (type !== 'radio' || checked),
    );
    const last = controls.length - 1;
    const end = event.shiftKey ? 0 : last;
    if (document.activeElement !== controls[end]) return;
    event.preventDefault();
    controls[last - end].focus();
  }

  // (also when the rule does not have the server any more: a question that took the place of the window
  // waits for it to come back, and would stay on the page for good)
  function show() {
    if (!of) return;
    const view = read(of.rule, of.tag);
    if (typeof view !== 'string') of.name = view.server.displayName;
    draw = createKeyedDrawing();
    shown = '';
    body = E('div');
    // a title that is not in an array goes in as HTML, and the name may come from a subscription
    ui.showModal(
      [of.name],
      [
        E('div', { class: 'pdk-server-window', keydown: keepInside }, [
          body,
          E('div', { class: 'right' }, [
            E(
              'button',
              { class: `cbi-button ${CLOSE}`, type: 'button', click: close },
              [_('Close')],
            ),
          ]),
        ]),
      ],
    );
    update();
    guard.arm();
    focusOn(closeButton());
  }

  return {
    open(rule: string, tag: string) {
      of = { rule, tag, name: tag };
      draft = {};
      show();
    },
    // the window as it was, after a question that took its place
    reopen: show,
    isOpen,
    update,
    close,
  };
}
