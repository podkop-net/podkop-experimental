import { describe, expect, it } from 'vitest';
import { choiceProblem } from '../helpers/choice';

describe('choiceProblem', () => {
  it('has nothing to say of a choice that was made', () => {
    expect(
      choiceProblem({ success: true, data: { success: true } }),
    ).toBeUndefined();
  });

  it('reads the refusal in the answer: the command itself went well', () => {
    expect(
      choiceProblem({
        success: true,
        data: { success: false, error: 'proxy_not_found' },
      }),
    ).toBe(
      'This server is no longer in the rule: its list has changed. Nothing was changed.',
    );
    expect(
      choiceProblem({
        success: true,
        data: { success: false, error: 'group_not_found' },
      }),
    ).toBe('The rule is not running now. Nothing was changed.');
  });

  it('does not say that nothing was changed when it does not know', () => {
    for (const reply of [
      { success: true as const, data: { success: false } },
      { success: false as const, error: 'XHR request timed out' },
    ])
      expect(choiceProblem(reply)).toBe(
        'Podkop did not answer. See in the row of the rule which server it uses.',
      );
  });

  it('tells an account that may only look', () => {
    expect(
      choiceProblem({
        success: false,
        error: 'RPC call to file/exec failed with error -32002: Access denied',
      }),
    ).toBe('Your account may view this page but may not change a server.');
  });
});
