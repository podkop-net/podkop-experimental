// The chapter of our guide for what does not work, in the language of the page
export function troubleshootingUrl(): string {
  const guide =
    'https://github.com/podkop-net/podkop-experimental/blob/main/docs/';

  return document.documentElement.lang.startsWith('ru')
    ? guide + 'GUIDE.ru.md#если-что-то-не-работает'
    : guide + 'GUIDE.md#when-something-does-not-work';
}
