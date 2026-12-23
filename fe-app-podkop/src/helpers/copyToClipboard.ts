import { showToast } from './showToast';

// copyToClipboard tells that the text was copied only when the browser says so: execCommand answers
// false when it refused, and does not throw. Who trusted the message pasted an old clipboard.
export function copyToClipboard(text: string) {
  const textarea = document.createElement('textarea');
  textarea.value = text;
  document.body.appendChild(textarea);
  textarea.select();
  let copied = false;
  try {
    copied = document.execCommand('copy');
  } catch (err) {
    console.error('copyToClipboard - e', err);
  }
  document.body.removeChild(textarea);
  if (copied) {
    showToast(_('Successfully copied!'), 'success');
  } else {
    showToast(
      _(
        'Not copied: the browser refused. Select the text and copy it by hand.',
      ),
      'error',
      5000,
    );
  }
}
