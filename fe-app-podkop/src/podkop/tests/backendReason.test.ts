import { describe, expect, it } from 'vitest';
import { backendReason } from '../backendReason';

const inPart = (reason: string) =>
  backendReason(
    `sing-box runs the settings, but podkop could not ${reason}; it is tried again by itself`,
  );

describe('backendReason', () => {
  // the steps of supervisor.surround
  it('tells what could not be set up around sing-box in the words of the page', () => {
    expect(inPart('set up the firewall: netlink: no space')).toBe(
      'The firewall is not set up: netlink: no space',
    );
    expect(inPart('set up the routing: x')).toBe(
      'The routing is not set up: x',
    );
    expect(inPart('point the DNS of the LAN at the backend: x')).toBe(
      'The DNS of the LAN does not ask podkop: x',
    );
  });

  // the steps of the regular check (supervisor.putBack), and the files sing-box reads the names from
  it('tells the same of what the regular check could not put back', () => {
    expect(inPart('put the firewall table back: x')).toBe(
      'The firewall is not set up: x',
    );
    expect(inPart('update the firewall sets: x')).toBe(
      'The firewall is not set up: x',
    );
    expect(inPart('put the routing back: x')).toBe(
      'The routing is not set up: x',
    );
    expect(
      inPart('write the rule-set file /tmp/a.json: no space left on device'),
    ).toBe(
      'The names of the rules are not up to date: /tmp/a.json: no space left on device',
    );
  });

  it('leaves any other reason as the backend gave it', () => {
    expect(
      backendReason('the settings cannot be used, nothing is changed: a: b'),
    ).toBe('a: b');
    expect(inPart('do another thing')).toBe(
      'podkop could not do another thing',
    );
  });
});
