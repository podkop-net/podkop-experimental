import { GlobalStyles } from '../styles';

export function injectGlobalStyles() {
  // the theme by its folder (/luci-static/argon), for the rules that are of one theme only
  document.documentElement.setAttribute(
    'data-pdk-theme',
    String(L.env.media ?? '')
      .split('/')
      .pop() ?? '',
  );
  document.head.insertAdjacentHTML(
    'beforeend',
    `
        <style>
          ${GlobalStyles}
        </style>
    `,
  );
}
