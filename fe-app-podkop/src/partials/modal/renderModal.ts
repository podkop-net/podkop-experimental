import { renderButton } from '../button/renderButton';
import { copyToClipboard } from '../../helpers/copyToClipboard';
import { downloadAsTxt } from '../../helpers/downloadAsTxt';

// The text may change after the modal is shown (the global check fills in the outbounds tested
// after its report): Download and Copy take the text shown then.
export function renderModal(text: string, name: string) {
  const renderedCode = E('code', {}, [text]);
  const shown = () => renderedCode.textContent ?? text;
  return E(
    'div',
    { class: 'pdk-partial-modal__body' },
    E('div', {}, [
      E('pre', { class: 'pdk-partial-modal__content' }, renderedCode),

      E('div', { class: 'pdk-partial-modal__footer' }, [
        renderButton({
          classNames: ['cbi-button-apply'],
          text: _('Download'),
          onClick: () => downloadAsTxt(shown(), name),
        }),
        renderButton({
          classNames: ['cbi-button-apply'],
          text: _('Copy'),
          onClick: () =>
            copyToClipboard(` \`\`\`${name} \n ${shown()}  \n \`\`\``),
        }),
        renderButton({
          classNames: ['cbi-button-remove'],
          text: _('Close'),
          onClick: ui.hideModal,
        }),
      ]),
    ]),
  );
}
