import { afterEach, describe, expect, it, vi } from 'vitest';
import { copyToClipboard } from '../copyToClipboard';
import { showToast } from '../showToast';

vi.mock('../showToast', () => ({ showToast: vi.fn() }));

function copyWith(execCommand: () => boolean) {
  const body = { appendChild: vi.fn(), removeChild: vi.fn() };
  vi.stubGlobal('document', {
    createElement: () => ({ value: '', select: () => {} }),
    body,
    execCommand,
  });
  copyToClipboard('the report');
  expect(body.removeChild).toHaveBeenCalledOnce();
  return vi.mocked(showToast).mock.lastCall!;
}

describe('copyToClipboard', () => {
  afterEach(() => vi.unstubAllGlobals());

  it('says that it copied when the browser did', () => {
    expect(copyWith(() => true)).toEqual(['Successfully copied!', 'success']);
  });

  it('says that it did not when the browser refused, with or without an error', () => {
    vi.spyOn(console, 'error').mockImplementation(() => {});
    const refusals = [
      () => false,
      () => {
        throw new Error('denied');
      },
    ];
    for (const refuse of refusals) {
      const [text, type] = copyWith(refuse);
      expect(text).toContain('Not copied');
      expect(type).toBe('error');
    }
  });
});
