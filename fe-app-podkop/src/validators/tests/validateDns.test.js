import { describe, expect, it } from 'vitest';
import { validateDNS } from '../validateDns.js';
import { invalidIPs, validIPs } from './validateIp.test';
import { invalidDomains, validDomains } from './validateDomain.test';

export const additionalValidDns = [
  ['Google DNS (port 53)', '8.8.8.8:53'],
  ['Google DNS (port 5353)', '8.8.8.8:5353'],
  ['Cloudflare DNS (port 853)', '1.1.1.1:853'],
  ['Cloudflare domain (port 853)', 'cloudflare-dns.com:853'],
  ['DoH IP', '1.1.1.1/dns-query'],
  ['DoH IP with port 443', '1.1.1.1:443/dns-query'],
  ['DoH domain', 'cloudflare-dns.com/dns-query'],
  ['DoH domain with port 443', 'cloudflare-dns.com:443/dns-query'],
];

// a port the backend does not take is an error at the field, with the words for it
const invalidPorts = [
  ['IPv4', '1.1.1.1:99999'],
  ['IPv4, one too many', '1.1.1.1:65536'],
  ['IPv4, port 0', '1.1.1.1:0'],
  ['IPv4, a very long port', '1.1.1.1:530000000000000000000000'],
  ['a name', 'dns.example.com:70000'],
  ['a name, port 0', 'dns.example.com:0'],
  ['IPv6 in brackets', '[2001:4860:4860::8888]:99999'],
  ['IPv6 in brackets, six digits', '[2001:4860:4860::8888]:853000'],
  ['IPv6 in brackets, port 0', '[::1]:0'],
  ['DoH of an address', '1.1.1.1:99999/dns-query'],
  ['DoH of a name', 'dns.example.com:99999/dns-query'],
  ['DoH of IPv6', '[2001:4860:4860::8888]:99999/dns-query'],
];

const validPorts = [
  ['the last port', '1.1.1.1:65535'],
  ['the first port', 'dns.example.com:1'],
  ['the last port of IPv6', '[2001:4860:4860::8888]:65535'],
  ['the last port of DoH', 'dns.example.com:65535/dns-query'],
  ['zeros in front', '1.1.1.1:0053'],
];

const validDns = [
  ...validPorts,
  ...validIPs,
  ...validDomains,
  ...additionalValidDns,
];

const invalidDns = [...invalidIPs, ...invalidDomains];

describe('validateDns', () => {
  describe.each(invalidPorts)('Port of %s', (_desc, address) => {
    it(`is refused in "${address}"`, () => {
      expect(validateDNS(address)).toEqual({
        valid: false,
        message: 'The port must be a number from 1 to 65535',
      });
    });
  });

  describe.each(validDns)('Valid dns: %s', (_desc, domain) => {
    it(`returns valid=true for "${domain}"`, () => {
      const res = validateDNS(domain);
      expect(res.valid).toBe(true);
    });
  });

  describe.each(invalidDns)('Invalid dns: %s', (_desc, domain) => {
    it(`returns valid=false for "${domain}"`, () => {
      const res = validateDNS(domain);
      expect(res.valid).toBe(false);
    });
  });
});
