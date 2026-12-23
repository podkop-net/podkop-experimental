import { validateDomain } from './validateDomain';
import { isIPv6, validateIPV4 } from './validateIp';
import { ValidationResult } from './types';

function invalidDNS(): ValidationResult {
  return {
    valid: false,
    message: _(
      'Invalid DNS server format. Examples: 8.8.8.8, [2001:4860:4860::8888]:853, dns.example.com or dns.example.com/nicedns for DoH',
    ),
  };
}

function invalidPort(): ValidationResult {
  return {
    valid: false,
    message: _('The port must be a number from 1 to 65535'),
  };
}

const isPort = (text: string) => Number(text) >= 1 && Number(text) <= 65535;

export function validateDNS(value: string): ValidationResult {
  if (!value) {
    return { valid: false, message: _('DNS server address cannot be empty') };
  }

  // IPv6: in brackets, with a port and a path or without ("[2001:db8::1]:853"), or bare
  // without a port ("2001:db8::1")
  const bracketed = value.match(/^\[([^\]]*)\](?::(\d+))?(\/.*)?$/);
  if (bracketed) {
    if (!isIPv6(bracketed[1])) return invalidDNS();
    return bracketed[2] === undefined || isPort(bracketed[2])
      ? { valid: true, message: _('Valid') }
      : invalidPort();
  }
  if (isIPv6(value.split('/')[0])) {
    return { valid: true, message: _('Valid') };
  }

  const port = value.match(/^[^/]*?:(\d+)(?=\/|$)/);
  const cleanedValueWithoutPort = value.replace(/:(\d+)(?=\/|$)/, '');
  const cleanedIpWithoutPath = cleanedValueWithoutPort.split('/')[0];

  if (
    validateIPV4(cleanedIpWithoutPath).valid ||
    validateDomain(cleanedValueWithoutPort).valid
  ) {
    return port && !isPort(port[1])
      ? invalidPort()
      : { valid: true, message: _('Valid') };
  }

  return invalidDNS();
}
