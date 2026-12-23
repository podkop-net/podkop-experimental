import { readFileSync } from 'fs';
import { join } from 'path';
import { afterEach, describe, expect, it, vi } from 'vitest';
import { troubleshootingUrl } from '../helpers/troubleshootingUrl';

const DOCS = join(__dirname, '..', '..', '..', '..', '..', '..', 'docs');
const GUIDE =
  'https://github.com/podkop-net/podkop-experimental/blob/main/docs/';

describe('troubleshootingUrl', () => {
  afterEach(() => vi.unstubAllGlobals());

  it.each([
    ['ru', 'GUIDE.ru.md'],
    ['en', 'GUIDE.md'],
    ['de', 'GUIDE.md'],
    ['', 'GUIDE.md'],
  ])(
    'is a chapter of our guide in the language of the page (%s)',
    (lang, file) => {
      vi.stubGlobal('document', { documentElement: { lang } });
      const [url, chapter] = troubleshootingUrl().split('#');
      expect(url).toBe(GUIDE + file);
      // the name GitHub gives a heading: small letters, a - for a space
      const headings = [
        ...readFileSync(join(DOCS, file), 'utf8').matchAll(/^#+ (.+)$/gm),
      ].map(([, text]) => text.toLowerCase().replace(/ /g, '-'));
      expect(headings).toContain(chapter);
    },
  );
});
