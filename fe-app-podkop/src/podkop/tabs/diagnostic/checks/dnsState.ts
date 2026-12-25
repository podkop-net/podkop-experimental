export interface DnsStateSentence {
  state: 'warning' | 'error';
  text: string;
}

// The closing line of the DNS card by the word of the backend (dns_state): what the lines above it
// come to and what to do. The backend alone decides the state (diag.DNSState); its global check has
// the same sentences (ctl: dnsStateTexts), and a test there holds these to them. A warning is a state
// in which names are looked up. Nothing when all is well ('well'), when podkop does not run (''), and
// with a backend that does not tell a state (0.8.29 and earlier).
export function dnsStateSentence(
  state: string | undefined,
): DnsStateSentence | undefined {
  switch (state) {
    case 'next_server':
      return {
        state: 'warning',
        text: _(
          'Names are looked up. When a DNS server gives no answer, podkop asks the next one of the list. There is nothing to do now; if a server stays silent for days, take it out of the list (Settings → DNS).',
        ),
      };
    case 'provider':
      return {
        state: 'warning',
        text: _(
          'None of your DNS servers answers. Podkop asks the DNS of your internet provider until one of them is back: sites open, and the provider sees their names. The provider may block this kind of DNS: try another server or another type (DoH, DoT or UDP).',
        ),
      };
    case 'late':
      return {
        state: 'warning',
        text: _(
          'None of your DNS servers answered in time, but names are looked up: the servers are slow, or questions get lost on the way. If this stays, try another server.',
        ),
      };
    case 'past_podkop':
      return {
        state: 'error',
        text: _(
          "None of your DNS servers answers podkop, and the router's own DNS does not ask podkop: it looks names up elsewhere, so the sites of the lists open past podkop. Try another server or another type (DoH, DoT or UDP). If you set up the DNS of the router yourself (Dont Touch My DHCP!), give it 127.0.0.42 as its only upstream server; otherwise restart podkop.",
        ),
      };
    case 'silent':
      return {
        state: 'error',
        text: _(
          'No DNS server looks up names for this router, not even the one of your internet provider. Sites outside the lists do not open. Check the internet connection of the router first; if that works, try another server or another type (DoH, DoT or UDP).',
        ),
      };
    case 'no_fallback':
      return {
        state: 'error',
        text: _(
          'None of your DNS servers looks up names, and podkop does not ask the DNS of your internet provider in this case. Sites outside the lists do not open. Check the internet connection of the router and, for a server of your own, that it runs. Then try another server or another type (DoH, DoT or UDP).',
        ),
      };
    case 'router':
      return {
        state: 'error',
        text: _(
          "A DNS server answers this router, but the router's own DNS does not. Run the check once more; if this stays, restart podkop. If that does not help, attach the global check to an issue.",
        ),
      };
    default:
      return undefined;
  }
}

// whether names are looked up in this state: a silent server is no failure then
export function dnsLooksUp(state: string | undefined): boolean {
  return state === 'well' || dnsStateSentence(state)?.state === 'warning';
}
