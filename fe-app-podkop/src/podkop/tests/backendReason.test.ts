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

  it('leaves any other reason as the backend gave it', () => {
    expect(
      backendReason('the settings cannot be used, nothing is changed: a: b'),
    ).toBe('a: b');
    expect(inPart('do another thing')).toBe(
      'podkop could not do another thing',
    );
  });
});
