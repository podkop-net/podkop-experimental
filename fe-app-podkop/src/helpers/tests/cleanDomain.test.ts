import { readFileSync } from 'fs';
import { join } from 'path';
import { describe, expect, it } from 'vitest';
import { cleanDomain, cleanDomainText } from '../cleanDomain';
import { parseValueList } from '../parseValueList';
import { validateDomain } from '../../validators/validateDomain';

// The page cleans a domain as the backend does (model.CleanDomain): the cases are those of the
// backend's own test, so that the two cannot drift apart.
function backendCases(): [string, string][] {
  const text = readFileSync(
    join(__dirname, '../../../../src/backend/model/names_test.go'),
    'utf8',
  );
  const table = text.slice(text.indexOf('func TestCleanDomain'));
  return [
    ...table
      .slice(0, table.indexOf('\n}\n'))
      .matchAll(/^\t\t("(?:[^"\\]|\\.)*"):\s+("(?:[^"\\]|\\.)*"),$/gm),
  ].map((match) => [JSON.parse(match[1]), JSON.parse(match[2])]);
}

describe('cleanDomain', () => {
  it('finds the cases of the backend', () => {
    expect(backendCases().length).toBeGreaterThan(12);
  });

  it.each(backendCases())(
    'makes of %j what the backend does',
    (text, clean) => {
      expect(cleanDomain(text)).toBe(clean);
    },
  );

  it.each([
    ['Example.COM', true],
    ['https://www.YouTube.com/watch?v=1', true],
    ['*.example.com', true],
    ['example.com:443', true],
    ['https://1.2.3.4/x', false],
    ['vless://u@a.example:443', false],
    ['bad!name.com', false],
    ['NET', false],
  ])('lets the field take %s: %s', (text, valid) => {
    expect(validateDomain(cleanDomain(text), true).valid).toBe(valid);
  });
});

describe('a text list of domains', () => {
  it('is cleaned item by item, with its lines, commas and comments left', () => {
    expect(
      cleanDomainText(
        'https://Example.com/a, B.example\n// Social: https://X.com/\n\tvk.com\tOK.ru // Mine\nbad!Name',
      ),
    ).toBe(
      'example.com, b.example\n// Social: https://X.com/\n vk.com ok.ru // Mine\nbad!Name',
    );
  });

  it('stays as it is when it is clean', () => {
    const text = 'a.example, b.example\r\n\n// c\n.net';
    expect(cleanDomainText(text)).toBe(text);
  });

  it('is read without its comments, an address with its two slashes is none', () => {
    expect(
      parseValueList('https://a.example/x b.example // c.example\n//d.example'),
    ).toEqual(['https://a.example/x', 'b.example']);
  });
});
