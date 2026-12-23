// What the backend says of settings it refused or could apply only in part, without the words the page
// has said itself. The step around sing-box that failed (surround, putBack and writeFiles of the
// supervisor) is told in the language of the page, the cause as the system gave it.
export function backendReason(message: string): string {
  const reason = message
    .replace(/^the settings cannot be used(, nothing is changed)?: /, '')
    .replace(/^sing-box runs the settings, but /, '')
    .replace(/; it is tried again by itself$/, '');
  const step =
    /^podkop could not (set up the firewall|put the firewall table back|update the firewall sets|set up the routing|put the routing back|point the DNS of the LAN at the backend|write the rule-set file):? (.*)$/s.exec(
      reason,
    );
  switch (step?.[1]) {
    case 'set up the firewall':
    case 'put the firewall table back':
    case 'update the firewall sets':
      return _('The firewall is not set up: %s').format(step[2]);
    case 'write the rule-set file':
      return _('The names of the rules are not up to date: %s').format(step[2]);
    case 'set up the routing':
    case 'put the routing back':
      return _('The routing is not set up: %s').format(step[2]);
    case 'point the DNS of the LAN at the backend':
      return _('The DNS of the LAN does not ask podkop: %s').format(step[2]);
  }
  return reason;
}
