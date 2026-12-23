import type { Podkop } from '../../../types';

export const serverGone = () =>
  _('This server is no longer in the rule: its list has changed.');

export const ruleNotRunning = () => _('The rule is not running now.');

// choiceProblem is what to tell when a server was not chosen for a rule (clash_api set_group_proxy);
// nothing when it was. A refusal is an answer of the command too: only its field success tells.
export function choiceProblem(
  reply: Podkop.MethodResponse<Podkop.ChoiceReply>,
): string | undefined {
  if (reply.success && reply.data?.success) return undefined;
  const error = reply.success ? reply.data?.error : reply.error;
  switch (error) {
    case 'proxy_not_found':
      return `${serverGone()} ${_('Nothing was changed.')}`;
    case 'group_not_found':
      return `${ruleNotRunning()} ${_('Nothing was changed.')}`;
  }
  // the words of rpc.js for a call the session may not make, and the status of ubus for the same
  if (/-32002\b|rpc error 6\b/.test(error ?? ''))
    return _('Your account may view this page but may not change a server.');
  return _(
    'Podkop did not answer. See in the row of the rule which server it uses.',
  );
}
