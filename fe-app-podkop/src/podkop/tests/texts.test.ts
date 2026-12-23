import { readFileSync } from 'fs';
import { join } from 'path';
import { describe, expect, it } from 'vitest';

// The texts of the page as its catalogue has them: the English one and the Russian one of each.
const catalogue = readFileSync(
  join(__dirname, '..', '..', '..', 'locales', 'podkop.ru.po'),
  'utf8',
);
const texts = [...catalogue.matchAll(/^msgid "(.+)"\nmsgstr "(.*)"$/gm)].map(
  ([, english, russian]) => ({ english, russian }),
);

// texts that wait for a decision about their setting
const PENDING = ['The processor of this router has no AES instructions'];

describe('the texts of the page', () => {
  it('are read from the catalogue', () => {
    expect(texts.length).toBeGreaterThan(800);
  });

  // a description says what to choose; how it works is told by the guide. Nine of them had 383 to
  // 628 characters in 0.8.28, most of them on how podkop works inside
  it('fit a description: at most 380 characters in English, 420 in Russian', () => {
    const long = texts.filter(
      ({ english, russian }) =>
        (english.length > 380 || russian.length > 420) &&
        !PENDING.some((start) => english.startsWith(start)),
    );
    expect(long.map(({ english }) => english.slice(0, 60))).toEqual([]);
  });

  it('tell a user of the DHCP setting what to do with the DNS of the network', () => {
    const dhcp = texts.find(({ english }) => english.includes('dnsmasq alone'));
    expect(dhcp?.english).toContain('127.0.0.42');
    expect(dhcp?.russian).toContain('127.0.0.42');
  });
});
