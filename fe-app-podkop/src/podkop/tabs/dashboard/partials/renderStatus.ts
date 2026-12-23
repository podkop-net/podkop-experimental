import { renderCircleAlertIcon24 } from '../../../../icons/renderCircleAlertIcon24';
import { renderCircleCheckIcon24 } from '../../../../icons/renderCircleCheckIcon24';
import { renderCircleXIcon24 } from '../../../../icons/renderCircleXIcon24';
import { renderTriangleAlertIcon24 } from '../../../../icons/renderTriangleAlertIcon24';
import { renderLoaderCircleIcon24 } from '../../../../icons/renderLoaderCircleIcon24';
import { prettyBytes } from '../../../../helpers/prettyBytes';
import type { StatusButton, StatusView } from '../helpers/statusLine';

const icon = ({ tone, kind }: StatusView) => {
  switch (tone) {
    case 'success':
      return renderCircleCheckIcon24();
    case 'notice':
      // something is awaited, but for a page without a server
      return kind === 'empty'
        ? renderCircleAlertIcon24()
        : renderLoaderCircleIcon24();
    case 'warning':
      return renderTriangleAlertIcon24();
    case 'error':
      return renderCircleXIcon24();
  }
};

function buttonText(name: StatusButton): string {
  switch (name) {
    case 'again':
      return _('Try again');
    case 'start':
      return _('Start podkop');
    case 'log':
      return _('Show the log');
    case 'settings':
      return _('Open the settings');
    case 'servers':
      return _('Add a server');
    case 'rules':
      return _('Open the rules');
    case 'network':
      return _('Network interfaces');
    case 'update':
      return _('Update the subscriptions');
    case 'automatic':
      return _('Back to automatic choice');
    case 'bittorrent':
      return _('BitTorrent');
    case 'diagnostics':
      return _('Diagnostics');
  }
}

export interface Rates {
  up: number;
  down: number;
}

// renderRates is the traffic now at the right end of the line; nothing before the second answer of
// the backend, or while podkop does not run
export function renderRates(rates?: Rates) {
  if (!rates) return [];
  const line = (key: string, value: number) =>
    E('div', {}, [`${key}: ${prettyBytes(value)}/s`]);
  return [line(_('Downlink'), rates.down), line(_('Uplink'), rates.up)];
}

// renderStatus draws the line; press is called with the name of a button and the button itself.
export function renderStatus(
  view: StatusView | undefined,
  press: (name: StatusButton, button: HTMLButtonElement) => void,
  rates?: Rates,
) {
  if (!view) {
    return E('div', {
      id: 'podkop-status',
      class: 'pdk_dashboard-page__status skeleton',
      style: 'min-height: 60px',
    });
  }
  return E(
    'div',
    {
      id: 'podkop-status',
      class: `pdk_dashboard-page__status pdk_dashboard-page__status--${view.tone}`,
      role: 'status',
      'data-kind': view.kind,
    },
    [
      E('div', { class: 'pdk_dashboard-page__status__icon' }, [icon(view)]),
      E('div', { class: 'pdk_dashboard-page__status__text' }, [
        E('b', {}, [view.title]),
        ...(view.text ? [E('div', {}, [view.text])] : []),
        ...view.notes.map((note) =>
          E(
            'div',
            {
              class: `pdk_dashboard-page__status__note${note.warning ? ' pdk_dashboard-page__status__note--warning' : ''}`,
              title: note.title ?? null,
            },
            [note.text],
          ),
        ),
        ...(view.buttons.length
          ? [
              E(
                'div',
                { class: 'pdk_dashboard-page__status__buttons' },
                view.buttons.map((name) =>
                  E(
                    'button',
                    {
                      class: 'cbi-button pdk_dashboard-page__status__button',
                      type: 'button',
                      'data-button': name,
                      click: (event: Event) =>
                        press(name, event.currentTarget as HTMLButtonElement),
                    },
                    [buttonText(name)],
                  ),
                ),
              ),
            ]
          : []),
      ]),
      E(
        'div',
        {
          id: 'podkop-status-rates',
          class: 'pdk_dashboard-page__status__rates',
        },
        renderRates(rates),
      ),
    ],
  );
}
