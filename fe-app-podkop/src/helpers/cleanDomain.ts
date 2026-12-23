import { validateIPV4, validateIPV6 } from '../validators/validateIp';
import { commentStart } from './parseValueList';

// the schemes of an address copied from a browser; what has another one (a proxy link) is no domain
const SCHEMES = ['http', 'https', 'ws', 'wss', 'ftp'];

// cleanDomain makes a domain of what people type and paste for one, as the backend does
// (model.CleanDomain): in lower case, without the scheme, the port and the path of an address copied
// from a browser, without "*." in front and the dot at the end. Anything else comes back as it was, a
// proxy link and an IP address with a path or a mask among it: the check of the field refuses it.
export function cleanDomain(text: string): string {
  let host = text.toLowerCase();
  const scheme = host.indexOf('://');
  if (scheme >= 0) {
    if (!SCHEMES.includes(host.slice(0, scheme))) return text;
    host = host.slice(scheme + 3).split(/[/?#]/)[0];
    host = host.slice(host.lastIndexOf('@') + 1);
  } else {
    host = host.split(/[/?#]/)[0];
  }
  host = host
    .replace(/^([^:]*):\d+$/, '$1')
    .replace(/^\*\./, '')
    .replace(/\.$/, '');
  if (
    !host ||
    (host !== text && (validateIPV4(host).valid || validateIPV6(host).valid))
  ) {
    return text;
  }
  // a single word is a whole top level domain where it is a name of the list: only one written so
  if (!host.includes('.') && !text.startsWith('*.')) return text;
  return host;
}

// cleanDomainText cleans the domains of a text list and leaves the rest of it: the commas, the lines and
// the comments. A tab or another blank between two of them becomes a space, which the backend takes.
export function cleanDomainText(text: string): string {
  return text
    .split('\n')
    .map((line) => {
      const comment = commentStart(line);
      return (
        line
          .slice(0, comment)
          .replace(/[^\S\r ]/g, ' ')
          .replace(/[^,\s]+/g, cleanDomain) + line.slice(comment)
      );
    })
    .join('\n');
}
