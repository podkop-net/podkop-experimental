# User guide

[Русский](GUIDE.ru.md)

The page is in LuCI under **Services → Podkop**. It has six tabs: Servers, Rules, Settings,
BitTorrent, Diagnostics and Dashboard. Changes take effect after **Save & Apply**. **Save** alone, in a
window or at the bottom of the page, only keeps them: the bar above the tabs then reads "Changes saved
but not applied". After Save & Apply the bar tells what the router did with them:

- "Applied 12:03: …": the new settings run.
- "Applied in part 12:03, podkop tries again by itself. …": sing-box runs the new settings, but something
  around it (the firewall, the routes, the DNS of the LAN) could not be set up, or the file of a list could
  not be written because `/tmp` is full. The bar says the same later, when podkop finds that one of these is
  gone and cannot put it back.
- "Not applied 12:03: …": the reason follows, and the settings of before stay in use.

Most fields have a hint under them; this guide covers what the hints do not.

- [First start](#first-start)
- [Servers](#servers)
  - [The protocols of podkop-exp-full](#the-protocols-of-podkop-exp-full)
- [Rules](#rules)
  - [What the server checks cost](#what-the-server-checks-cost)
  - [A rule for some devices](#a-rule-for-some-devices)
  - [Mixed proxy](#mixed-proxy)
- [Settings](#settings)
- [What was left out](#what-was-left-out)
- [BitTorrent](#bittorrent)
- [IPv6](#ipv6)
- [Other DNS records](#other-dns-records)
- [Two uplinks with mwan3](#two-uplinks-with-mwan3)
- [Dashboard](#dashboard)
  - [A server chosen by hand](#a-server-chosen-by-hand)
  - [A server that does not work](#a-server-that-does-not-work)
- [Diagnostics](#diagnostics)
- [When something does not work](#when-something-does-not-work)
  - [The address of a server is blocked](#the-address-of-a-server-is-blocked)
  - [A line with a small MTU](#a-line-with-a-small-mtu)
- [Upgrade](#upgrade)
- [Remove podkop-exp completely](#remove-podkop-exp-completely)
- [Command line](#command-line)

## First start

1. **Servers** tab: paste a subscription address or a server link into the empty source `src1`.
   The type of the source is recognized from the text.
2. Press **Save & Apply**. The rule `main` (the community lists Russia inside, Discord and
   Telegram) already takes its servers from `src1`.
3. Open **Dashboard**. Its first line says whether podkop works, and the block of the rule names the
   server the rule uses.

Until a source is filled in, podkop changes nothing on the router.

## Servers

A source is one of:

- a **subscription**: the address of a provider. **Download the list** shows its servers before you save.
  After Save & Apply the router downloads the list itself and keeps it, so the rules also work
  at a start without the network. The window of a subscription shows its state, the provider's
  traffic and end date, and has **Update now** and buttons to copy the links;
- one or more **server links** (`vless://`, `ss://`, `trojan://`, `hy2://` …; see the
  [examples](../String-example.md));
- an **Outbound JSON** of sing-box;
- an **interface**: a tunnel set up on the router (WireGuard, AmneziaWG …), a modem or a second WAN.
  The file of a WireGuard or AmneziaWG connection is not a link: make an interface of it first (LuCI,
  Network → Interfaces).

**Ask as** of a subscription: some providers give the servers only to the apps they name, and send
podkop a web page or notes like "open this link in the app". Choose such an app and press **Download the list**:
Happ and INCY may get links or Xray JSON, sing-box (SFA) gets sing-box JSON. podkop reads all three
and takes only the servers: the provider's rules, DNS, balancers and groups are not used, and a
server the provider connects through another one (a chain) gets a note and is connected directly.
With Remnawave-like panels prefer Happ or INCY to sing-box when both work: the panels' sing-box
configuration leaves out settings their Xray configuration has (for example, a pinned certificate
becomes "not verified", and the HTTP header of TCP and some Host headers are lost), and podkop notes
this on the servers. The window tells which format came; a link podkop made from the JSON may read
differently in other apps, as its **Copy** button says. **Another User-Agent** takes the name of
another app, as the provider names it (often the name alone, without a version): it is the name of
an app, not a secret, and the global check shows it. The window says so when the provider sends the
chosen app a web page, notes, links encrypted for Happ (`happ://crypt…`, only Happ reads them) or
Clash YAML, which podkop does not read; a list in use stays in use.

The router still sends its own device identifier (HWID), whatever it asks as, so it takes its own
place among the subscription's devices: the HWID and the other device headers, the client's
address (`X-Forwarded-For` …) and the headers of the connection cannot be set. **Extra headers**
(`Name: value`, one a line) are for a key the provider asks for: the global check shows their
names only, and they go to the host of the subscription address only, not to another host it
redirects to.

If the window says the provider sent Clash YAML, or JSON that is not a configuration of Xray or
sing-box, look at the end of the subscription address: remove an ending such as `/clash`,
`/clash-meta`, `/mihomo`, `/stash` or `/outline`. Remnawave and Marzban usually send links to the
address without it; in 3x-ui take the `sub` address.

The order of the sources (drag ☰) changes nothing but the view. **Do not use for downloading
lists and subscriptions** keeps a source out of downloads. Use it for a subscription with little
traffic, or a tunnel into a closed network.

### The protocols of podkop-exp-full

podkop-exp-full can use more kinds of servers than podkop-exp. Not all of them suit a filtered line,
where the provider looks for proxies and blocks them. Some carry no UDP, which calls, games and
HTTP/3 need.

| Protocol | On a filtered line | UDP |
|---|---|---|
| AnyTLS | no report of a block is known to us | yes |
| NaiveProxy | no report of a block is known to us | no (see below) |
| Hysteria (1) | only where the provider lets QUIC through; Hysteria2 looks more like a browser there | yes |
| VMess | does not suit it: a filter can recognise it, with TLS too | yes |
| ShadowTLS with Shadowsocks | does not suit it: a filter can tell it from the site it imitates | no (see below) |
| Snell | does not suit it: a filter can recognise it | yes |
| SSH | does not suit it: it says openly that it is SSH | no |
| Tor | does not suit it: the addresses of its servers are public | no |

The middle column rests on public reports up to December 2026 and on the code. We have no long test of
these protocols on a filtered line; in a short one, VMess without TLS stopped on one line and worked on
another. If you can choose, take VLESS with REALITY for such a line: both
packages have it.

**ShadowTLS never works alone.** It is only a cover for another protocol, usually Shadowsocks. Make
two sources: the ShadowTLS server as an outbound JSON, and the Shadowsocks server as a link with the
address and the port of the ShadowTLS server. In the rule, add the Shadowsocks source and choose the
ShadowTLS source in its column **Through**. A row with the ShadowTLS source itself takes no server, and
the page says so.

**What carries no UDP:** SSH, Tor, NaiveProxy and ShadowTLS, and an HTTP proxy in both packages.

- When no server of a rule carries UDP, its UDP goes to a fallback that does. With the fallback
  **Directly** it leaves from your own address, although the sites of the rule open through the
  server. Without a fallback, or with **Block**, it is refused: the sites open, calls do not work.
- To keep calls and games in the proxy, add a server that carries UDP to the rule. To hide your
  address, take **Directly** out of its fallbacks. **Disable QUIC** in the settings helps with HTTP/3
  only.
- Shadowsocks through ShadowTLS carries UDP when **UDP over TCP** is on in the Shadowsocks source and
  the server supports it (sing-box does). Without it, UDP is lost while the rule uses this server,
  even if the rule has other servers. NaiveProxy needs `uot=1` in the link or `"udp_over_tcp": true` in
  an outbound JSON, and a server that supports it.
- The dashboard has a line at each rule whose UDP does not go through its servers, and so has the global
  check.

**Tor needs the program `tor`** on the router (`opkg install tor` or `apk add tor`, then restart podkop);
podkop starts it. A bridge (obfs4) is one more program, and it would run as root. podkop starts none until
you turn on Settings → Advanced → **Let a Tor server start other programs**. The same goes for `extra_args`, an
`executable_path` to a program of another name, and a `torrc` with a control port or a log file. Without the
switch such a source has no server, the page says why, and everything else works. Turn it on only when you
trust every outbound JSON with Tor you have. Servers of a subscription never get this permission.

**NaiveProxy and memory.** All downloads through one server share one connection, and each brings some data
before anybody reads it. podkop limits that by the free memory: 8 to 64 MB with less than 512 MB free. When
paused downloads (a video on pause) fill it, the one that has waited longest is closed so that the others go
on; a player asks for the rest again. Each server has a limit of its own, and several NaiveProxy servers at once
can take the sum. `insecure-concurrency` is 4 at most.

**NaiveProxy over HTTP/2 or over QUIC.** A link that begins with `naive+https://` goes over HTTP/2, one with
`naive+quic://` over QUIC (in an outbound JSON: `"quic": true`), if the server has it. On a router with a Filogic
820 and a line of 100 Mbit/s HTTP/2 filled only 86 % of the line downwards in our test, with 0.8.28's engine as
well; QUIC filled the whole line. QUIC works only where the provider lets it through, and not on a line of 1280 bytes
([small MTU](#a-line-with-a-small-mtu)).

**SSH: put the key of the server into the JSON** as `host_key`. Without it podkop takes any server that
answers, and whoever stands on the way gets the password. The page marks such a source, and the log has the
line to add.

**AnyTLS** gives up a connection that gets no answer within three seconds. On a line with a long delay and
much loss some connections fail for that.

Snell can encrypt with AES only. It is a poor choice for a router whose processor has no AES
instructions (MT7621 and other MIPS).

## Rules

A rule says which sites go through which servers. When a site is in several rules, the upper rule
wins; drag ☰ to change the order. The window of a rule has five tabs:

- **Main**: the lists of the rule. They can be community lists, your own domains and subnets (a
  **Dynamic List** or a **Text List**) and lists by link. Subnets may be IPv6 (see [IPv6](#ipv6)). A
  domain may be pasted as an address: podkop takes off `https://`, the port, the path, `*.` and a dot at the end. A
  program that asks for `example.com.` with such a dot goes by the rule of `example.com`.
- **Servers**: one or more rows. A row is a source with optional filters. **Name contains** and
  **Name does not contain** match the start of a word, so `NL` finds `NL-1` and `Amsterdam NL` but
  not `RU2NL`. The **Protocols** column keeps only the servers of the chosen protocols (an interface
  has none and is always taken); with podkop-exp-full it also offers VMess, Hysteria (1), AnyTLS
  and, where the package has NaiveProxy, Naive. The **Through** column connects to the row's servers via another
  source. A row can also be **Directly** (an exclusion) or **Block**, but only as the one row. With
  one row **Directly** and no fallback, the rule's sites go directly. With fallbacks, the rule goes
  directly while the server check passes directly, and through its fallbacks when it fails: for
  the white lists of a mobile operator, say. Give such a rule a check URL of its own (the field below
  the rows), a page of one of its sites: a common check URL may still answer directly when the rule's
  sites no longer do. Next to servers a row **Directly** is left out: it would win every check against
  them. **Block** works only as the one row of a rule without fallbacks. Below the rows are the server
  choice and the check URLs of the rule.
- **Fallback**: the rows used when no server of the rule answers. With **Block** as a fallback, the
  rule goes back to its servers soon after the network returns. **Fallback choice** tells how they
  are used. **In order** (the default) takes a row only while nothing before it answers.
  **Fastest**, **Fastest, avoiding loss** and **Balance between the best** choose among the servers
  of all the rows together, as the server choice below does; **Directly** or **Block** then comes
  last, wherever its row is.
- **Devices**: **Only for devices** limits the rule to some devices: see
  [A rule for some devices](#a-rule-for-some-devices). **Fully Routed IPs** are devices whose whole IPv4
  traffic goes by this rule; they are IPv4 addresses.
  What goes to the router itself never goes by a rule: its page, and its port forwards opened by its public
  address (NAT loopback), work from a device routed whole. A redirect of the firewall to another address does
  not apply to such a device.
  An address of the router itself in the field takes what the router sends from that address. A program
  sends from it when it is bound to it: `bind` in ZeroTier's local.conf, `local` in OpenVPN, curl
  `--interface ADDRESS`. For ZeroTier, for example, give the router an address of its own (an interface with a
  static address on the loopback), bind ZeroTier to it and put it in the field. The router's ordinary
  traffic leaves from the address of the interface it goes out of (the WAN's) and does not go by the field,
  even when a subnet of the field holds that address. The exception is an interface without an address of its
  own (a WireGuard tunnel with no address, say): what the router sends into it leaves from the WAN's address,
  and with the WAN's subnet in the field it goes by the rule. Keep the WAN's subnet out of the field on such a
  router.
  The names such a device asks for go to the DNS servers of the settings, as for every device, unless a list has
  them. If those servers hide a site, it does not open on this device either.
- **Extra**: the rule's mixed proxy (SOCKS5 and HTTP on a port of the router, see
  [Mixed proxy](#mixed-proxy)) and **Resolve real IP for routing**.

Server choice:

| Mode | How the server is chosen | Cost |
|---|---|---|
| Fastest | the lowest median delay of the server checks; it switches only to a server faster by the tolerance (Settings) | the checks only ([what they cost](#what-the-server-checks-cost)) |
| Fastest, avoiding loss | the delay weighed by the loss that downloads of 256 KB count, through the server in use and the three next best | about 50 MB a day per rule at the default 30 minutes |
| Balance between the best | devices are spread over the best servers and keep theirs; a server with high loss gets no devices | about 60 MB a day per rule (five servers checked) |

In **Balance between the best** a device keeps its server while it is in use and for five minutes after that, its TCP
and its UDP alike. Later it can get another one, when others have become better, and then a site that ties a login to
an address may ask to sign in again. An address counts as a device: one with IPv4 and IPv6 can use two servers and is
two in the number on the tile. From 0.8.25 to 0.8.29 all devices used one server in this mode; 0.8.30 repairs that.

Loss is checked only while the servers are in use: that of the fallbacks only after the rule has
switched to them, and that of a rule without traffic not at all.

**Server check URLs of this rule** (tab Servers) is for a rule whose sites a server may fail to
reach while it answers the common check: a local bypass tool, a server that one service blocks.
With URLs there, the servers of the rule are checked with them in place of the URLs of the
settings, and apart from the same servers in other rules: a server that fails this rule's URLs is
left by this rule and stays in use in the others. The best URL is a page of one of the rule's own
sites that answers quickly. Left empty, the rule is checked as every other.

UDP is watched apart from TCP. When packets sent through the server in use get no answers (QUIC,
calls, games), podkop asks 77.88.8.8, 1.1.1.1 and 8.8.8.8 a DNS question over UDP through that server.
If none answers, the rule's UDP goes through another server whose UDP works, while TCP stays where
it is; the server is asked again from time to time and takes UDP back when it answers. In
**Balance between the best** the UDP of the devices of that server goes through another server of the balance.

### What the server checks cost

While a rule is in use, podkop tests each of its servers once a minute, those of its fallbacks too.
At this default **one server costs about 30 MB of traffic a day** (measured: 26 to 49 MB, by the
protocol). Ten servers cost about 300 MB, fifty about 1.5 GB. On a mobile line with a data cap that
is money. On a line of 128 kbit/s the checks of fifty servers took all of it in our test.

The checks of a rule stop when it has no open connection and has had no new one for half an hour. At
home that is rare. A rule with one server link and no fallback has nothing to choose from, so it has
no regular check. Only an open dashboard has its server tested, once an interval.

To pay less:

- **Take fewer servers into the rule.** The filters **Name contains** and **Protocols** do that.
- **Check less often.** Settings → Checks → **Server check interval** → **Every 5 minutes** costs a fifth,
  about 6 MB a day for a server.

A longer interval has a price: podkop learns later what has changed.

| | Every minute | Every 5 minutes |
|---|---|---|
| The delay of a server is the median of | the last 5 minutes | the last 25 minutes |
| A server that was down is tried again after | 8 minutes at most | 40 minutes at most |

So a server that has become faster is found later, and so is one that works again. A server in use
that stops answering is noticed sooner, from your own traffic.

On a very slow line (64 kbit/s in our test) working servers can fail the **Download Check**, because
64 KB do not arrive in time. The rule then goes to its fallback. On such a line, do not take
**Directly** as the fallback of a rule that must not show your address.

### A rule for some devices

**Only for devices** (tab Devices) makes a rule take the traffic of the devices listed there, IPv4 or
IPv6 addresses and subnets, and of no other. The other devices are not taken by it: they go on to
the rules below, and directly when no rule takes them.

Example: YouTube through the servers on the TV only, blocked on the other devices.

1. Rule "TV": the community list YouTube, **Only for devices**: the TV's address, your servers.
2. Below it, rule "No YouTube": the community list YouTube, the server row **Block**.

The order matters: a rule above that takes the same list for every device takes the TV too. The
Lists column of the grid tells it on the row of "TV" ("… is in the rule … above already"). In the
right order the row of "No YouTube" says "… is in the rule … above, for its devices only": that is
as it should be, the other devices still reach it.

- The field goes by address: a device that takes another's address is that device for the rule.
  It is no lock.
- Give the device a fixed address first, a static lease (a static DHCP address): with a new
  address it is another device for the rule. A phone or a laptop with a private (rotating) Wi-Fi
  address gets a new MAC address, and with it a new lease: turn that off for your network on the
  device.
- The DNS answers are the same for every device: the router's DNS cannot tell them apart. The
  other devices also get FakeIP addresses for the names of the list, and no IPv6 address for them
  (with **IPv4 and IPv6** in the DNS answers they lose IPv6 for those names). podkop sends their
  connections out directly through sing-box, which opens them anew from the router: they are not
  offloaded, **Disable QUIC** applies to them for those names, and per-device firewall rules
  (time limits), pbr or mwan3 rules by source address, SQM per IP and nlbwmon no longer see them
  as that device's traffic. Their IPv6 connections to the IPv6 subnets of the list leave from the
  router's IPv6 address, not the device's.
- The **Fully Routed IPs** of such a rule must be among its devices; the page refuses others. The
  **Fully Routed IPs** of every rule and the **Routing Excluded IPs** come before it: a device
  routed whole by another rule, or excluded, is not taken by it (the grid tells it). Not so for
  the rules at the top whose servers are only **Directly** or only **Block**, above every other
  rule that is on: they go first, so such a rule takes its devices for its lists even when
  another rule routes them whole or they are excluded.
- IPv6: a device's IPv6 addresses change (privacy addresses), so an IPv6 address in the field
  works only for a fixed one. It matters only with **IPv6 traffic: Through podkop** and IPv6
  subnets in the lists; the names of the lists always go over IPv4. A unique local address
  (`fd…`) is a device's source to the internet only when it has no global IPv6 address and the
  router translates its IPv6 (NAT66); a link-local one (`fe80::…`) never is, and the page refuses it.
- The mixed proxy of the rule stays open to every device of the LAN. The BitTorrent modes do not
  see the field (see [BitTorrent](#bittorrent)).
- The router's own traffic is normally not taken: its source is the router's WAN address. It is
  taken when that address is among the devices: a router behind another router whose WAN address
  lies in a listed subnet; for IPv6, a router whose WAN has no IPv6 address of its own sends from
  its LAN address, which a listed LAN subnet (`/64`) holds.
- A change of the field restarts sing-box, as a change of a rule's lists does: open connections
  are dropped.
- An older version of podkop does not know the field: the rule there takes every device.
- Which rules take a device that cannot open the page (a TV): `podkop device 192.168.1.50` on the
  router lists them in their order. The global check names the devices of each such rule (the
  IPv4 ones; the IPv6 ones are counted), and under **This device** tells whether the IPv4 address
  of the device that runs it is among them.

### Mixed proxy

A rule can open a proxy on the router: SOCKS5 and HTTP on one port of the LAN address
(**Extra → Enable Mixed Proxy**). What an app sends there goes through the servers of the rule.

**User name and password.** Without them, every device that reaches the port can use it, a
program on a device of your LAN included. With both set, an app must sign in: SOCKS5 with the
user name and password, HTTP with Basic authentication. SOCKS4 has no password and is refused
then. **Generate** fills in a random password of 16 letters and digits (and the user name
`podkop` when there is none); a password typed by hand needs at least 8 characters. Both empty
is the proxy without a login, as before 0.8.21.

- The login travels unencrypted, like the app's traffic to the router. It keeps strangers and
  programs of your LAN off the port; it does not make a port forwarded from the internet safe.
  To use the proxy from outside, connect to the router over a VPN (WireGuard).
- The port must be free. When another program of the router has it, podkop leaves the proxy out, says so at the
  rule, and makes it within half a minute after the port is free.
- In a proxy address the login is written `socks5h://user:password@192.168.1.1:2080` or
  `http://user:password@192.168.1.1:2080`. A sign of the password other than letters, digits and
  `-._~` is written as `%` and its code (`@` is `%40`); generated passwords have none.
- Browsers have no fields for a SOCKS5 login (Chrome cannot use one at all): set the browser to
  the HTTP proxy at the same address and port, and it asks for the login.
- The login stays in the settings while the proxy is off. The global check, `show_config` and
  `show_sing_box_config` mask it; the global check tells for each proxy whether it listens and
  whether it asks for a login.
- A wrong password typed in an app is written by sing-box as it came to the system log
  (`logread`) and to YACD's log; podkop's log (**View logs**, `podkop check_logs`) hides it.

## Settings

The tab has four inner tabs.

| Tab | Field | What it sets |
|---|---|---|
| DNS | DNS servers | the servers asked for every name whose traffic goes directly, one of the lists too when its rule goes **Directly**, and for the names of a rule with **Resolve real IP for routing**: rows of DoH, DoT, UDP or **The provider's DNS**, asked **In their order** or **The fastest first** (an IPv6 server as `[2001:4860:4860::8888]:853`). A server given by name has its address looked up at the servers of the list given by address (DoH and DoT first, then UDP), then at the provider's DNS, then at 77.88.8.8 (another address: the option `bootstrap_dns_server` in `/etc/config/podkop`); when every server is given by address, nothing is looked up |
| DNS | Addresses in DNS answers | for names outside the lists: **Prefer IPv4** (an IPv6 address only for a name without IPv4), **IPv4 only**, or **IPv4 and IPv6**. See [IPv6](#ipv6) |
| DNS | Other DNS records of the names of the lists | what a question for a record other than an address (MX, TXT, SRV, NS, CNAME and so on) gets for a name of the lists: **No record**, **From the DNS servers above**, or **From a DNS server asked through the servers of the name's rule**. See [Other DNS records](#other-dns-records) |
| DNS | Dont Touch My DHCP! | podkop leaves dnsmasq alone, and you send the DNS of the network to 127.0.0.42 yourself |
| Network | Source Network Interface, Output Network Interface | the LAN interface podkop serves, and an output interface for its own connections |
| Network | Routing Excluded IPs | devices that go past podkop |
| Network | IPv6 traffic | **Past podkop** or **Through podkop**. See [IPv6](#ipv6) |
| Network | Disable QUIC, Exclude NTP | QUIC refused, so that browsers use TCP; the time protocol kept out of the servers |
| Checks | Server check interval, URLs, tolerance; Download Check | how the servers of every rule are tested. See [What the server checks cost](#what-the-server-checks-cost) |
| Checks | Encryption of connections to servers | shown only on a router whose processor has no AES instructions. See below |
| Checks | Public lists of masks | where "Find a mask" takes the names of whitelisted sites |
| Advanced | List Update Frequency, Log Level, Cache File Path, DNS Rewrite TTL | the lists of the rules; the log; where podkop keeps the lists, the FakeIP addresses and the servers you chose by hand; how long a device remembers a FakeIP address |
| Advanced | YACD | the YACD dashboard: on or off, the interfaces it opens from, its key, without which no page gets its data |
| Advanced | Previous mode of Hysteria2 | for the case that Hysteria2 misbehaves after the update to 0.8.30. See below |
| Advanced | Let a Tor server start other programs | only in podkop-exp-full. See [its protocols](#the-protocols-of-podkop-exp-full) |

**Encryption of connections to servers.** Processors without AES instructions (MT7621 and other MIPS,
32-bit ARM, a few 64-bit ARM such as the Raspberry Pi 4) spend much less time on ChaCha20 than on AES.

- **ChaCha20 (default)**: podkop asks each server for ChaCha20 first; the server decides. Links with the
  fingerprints safari, ios, qq, android and 360 connect with the fingerprint of Chrome, because those
  ask for AES on every device.
- **AES (as a desktop browser)**: every link keeps its own fingerprint, and AES goes first, as on a
  computer. Choose it when a server with one of those five fingerprints does not answer on this router.

**The TLS hello.** A connection to a server with TLS or REALITY begins with a hello that looks like
that of a browser: the fingerprint of the link. When a server does not answer it, podkop tries others,
for example the same without the large X25519MLKEM768 key, or that of firefox. With the fingerprints
safari and randomized the one without the large key goes first. podkop remembers the first that passes
and looks again once a day. This is always on. A `utls_fallback 'disabled'` left in the settings by an
older version has no effect, and the log says so.

**Previous mode of Hysteria2.** Since 0.8.30 one worker of sing-box handles the data of a Hysteria2 connection,
where several handed it on to each other. On a slow router (MT7621) downloads are about twice as fast for that, and
on every router we measured the processor has less to do; the figures are in the
[changelog](../CHANGELOG.md). You need not configure anything: links, subscriptions and JSON
have the new mode after the update. Turn the switch on when Hysteria2 servers stop, stall or get slower after the
update to 0.8.30 and other servers do not.

- It works from Save & Apply on, for all Hysteria2 servers. What is open goes on as it began until it ends.
- If it helps, please write to us which router and which line you have. If it does not, turn it off again: the cause
  is another one.
- A Hysteria2 server that connects through another server (**Through**) has the previous mode in any case. Through an
  interface it has the new one. Hysteria (1) and TUIC have no such mode.
- An **Outbound JSON** that sets `io_mode` itself keeps its value, whatever the switch says. So `"io_mode": "off"`
  in it gives the previous mode to this server alone. Take `io_mode` out again before you go back to 0.8.29 or older:
  they do not know it and do not take the server.

**Networks podkop does not serve.** The router's DNS answers every network it serves, a guest
network too, and gives the names of the lists FakeIP addresses there as well. Such an address
leads nowhere by itself, so podkop sends what a device of a network that is not among its
interfaces opens to it out directly, through sing-box from the router, as it went without podkop.
It does so only for a network whose firewall zone may go out to the internet: a forwarding from
its zone to the zone of the WAN (or of another uplink that has a default route) in Network →
Firewall. A network whose zone has no such forwarding (an isolated network, one let out only into
a VPN zone, the network of a second uplink) is left to its zone: podkop opens no way out for it,
and its devices do not reach the names of the lists, as before 0.8.25. A change of the zones or
of the forwardings counts after the firewall is reloaded. Two limits: a network held to a VPN by
pbr (policy routing by source address) and not by a zone still goes out directly for those names;
and the connections that go out so are opened anew by the router, so they are not offloaded and
rules by source address (pbr, mwan3, SQM per IP, nlbwmon) do not see them as that device's.

## What was left out

One thing podkop cannot use does not stop the rest. A broken link, a server whose protocol this package
does not have, a mistyped domain, a row of a rule that finds no server: podkop leaves it out and runs with
everything else, after a reboot too.

A DNS server that is the router's own address (UDP, port 53) is left out too: the router's DNS asks podkop, and a
question would go round without end. So is one whose address has a port outside 1-65535. When no server of the
list is left, podkop asks those of the provider.

**Where you see it:**

- The bar above the tabs says "Left out or changed: 3" after Save & Apply, and "Left out of the settings in
  use, or changed: 3" when you open the page later. **Show** lists what it was and why, by source and rule,
  with a button that opens the place. **Dismiss** takes the bar away until something else is left out.
- The same words stand at the source, the rule or the field itself. In the window of a source podkop checks
  the links or the outbound JSON as you type. You can save all the same: only what it does not take is left
  out.
- The global check and the log have them too.

**A rule that loses all its servers this way** goes through its fallbacks. Without fallbacks its connections
are refused, they do not go past your servers. Only with the fallback **Directly** do they leave from your own
address.

**A rule whose sources are all deleted or empty is another case:** without a fallback it does nothing, and its
sites open directly, from your own address. The dashboard says "does nothing yet: no row of it names a source with
servers". Choose another source in the rule before you delete the last one it has.

**What is still refused as a whole,** for example: a DNS server without an address or of an unknown type, a
tolerance of the checks or a port of a mixed proxy that is no number, two mixed proxies on one port,
outbound JSON that connect through each other in a circle. The bar then says "Not applied" with the reason,
and the settings of before stay in use. After a reboot podkop does not start with such settings, and the
sites of the lists open directly.

## BitTorrent

The tab **BitTorrent** says what happens to the traffic of torrent clients.

| Mode | What it does |
|---|---|
| As the other traffic | nothing special: the rules decide, as for any program |
| Past podkop | torrents go straight to the internet, not through your servers (the exceptions are below), and the router can offload them |
| Block | dropped |
| Through the servers of a rule | sent to the servers of the rule you choose, for example ones without a data cap |

For **Block** and **Through the servers of a rule** you choose where they act: **Only what podkop takes**
(the devices routed whole and the addresses of the lists) or **On the whole LAN**.

A client is told by the first packets of the DHT, of uTP and of trackers, by the BitTorrent
handshake, by the peers a tracker or the DHT named, and, for an encrypted connection, by the shape
of its handshake.

Two more fields:

- **Find clients that hide** (for the whole LAN, off by default). A client set up without DHT, uTP
  and peer exchange, with encryption required, shows the router no sign. With this on, a device
  that opens connections to many new addresses on uncommon ports at once has its new connections
  checked. When three of them turn out to be BitTorrent, the device is treated as running a client
  and the connections it opened earlier are closed. Connections under the check go through
  sing-box and are not offloaded.
- **Torrent clients on the router itself.** The detector sees the devices of the LAN, not the
  router's own programs. Name the user the client runs as (`transmission` and `aria2` in OpenWrt's
  packages) and all the traffic of that user follows the mode. A client that speaks SOCKS5
  (qBittorrent, Deluge) can instead be pointed at the [mixed proxy](#mixed-proxy) of a rule,
  with its user name and password when the proxy has a login (qBittorrent: *Authentication*;
  Deluge: the type *Socks5 Auth*): what it sends there goes through that rule's servers,
  whatever the BitTorrent mode. Transmission and aria2 have no proxy setting for peers.

**Statistics** at the end of the tab shows the traffic of BitTorrent clients (not with "As the other
traffic", when nothing is counted): by kind (DHT and trackers, uTP, TCP, incoming) and by the way it went,
with what the devices sent and received, the connections, and a total. The router counts IPv4 with packet
headers, so the numbers are a little over the client's own. Connections from outside (a port forward) are
counted when the client listens on the port its DHT or uTP uses. With hardware offloading on a chip that
does not report bytes per connection, offloaded connections may show their first packets only.
**Count again** starts the counts from zero, without a restart of podkop.

What it cannot do:

- **IPv6** is not looked at.
- **A client that never connects again.** An encrypted connection is recognised only after it is
  open; podkop then closes it so that the client opens it again, the right way. rTorrent and aria2
  with encryption required rarely do: in "Past podkop" and "Through the servers of a rule" such
  connections stay on the route they had, for peers that no tracker or DHT answer named.
- **A small download** from a client that hides is not found on the whole LAN: three encrypted
  handshakes must complete, and most addresses a tracker names do not answer. In our tests a
  tracker's answer of 50 peers was enough, one of 20 or fewer was not.
- **A client that hides and has an open port** (a port forward, UPnP): what it opens itself is
  blocked, but connections that peers open to it from outside are not.
- **Programs that look alike.** An I2P router is taken for BitTorrent. A proxy client whose
  connections look random from the first byte (shadowsocks-rust, V2Ray's VMess) is taken for a
  torrent client when it keeps connections to three or more servers on uncommon ports; on a device
  that also runs a torrent client, one such connection is enough.
- **Flow offloading.** A connection the router offloaded passes no rule. Podkop decides by the
  first packet wherever it can. On the whole LAN, a client whose only sign is in the data of a TCP
  connection (a plain-HTTP tracker, a plaintext handshake) is not told with offloading on, unless
  "Find clients that hide" catches it. That setting was tested with software offloading only, not
  with hardware offloading or on real routers yet.
- **A client on the router that runs as root**, and programs behind an interface that is not chosen in
  **Source Network Interface**, are not seen. With **Block**, the web interface of a client on the router
  answers only to the private addresses of the LAN.
- **The first announce** to an HTTP tracker of your lists, and every announce to an HTTPS tracker,
  go by the rules, like any site.
- **Only for devices** of a rule is not seen: **Block** and **Through the servers of a rule** act on
  the addresses of the lists for every device.

## IPv6

podkop gives the names of the lists FakeIP addresses of IPv4, in every mode: a device reaches
such a site over IPv4 through the rule's server, and the server resolves the name itself, in
IPv4 or IPv6. What the settings change is the rest:

- **Addresses in DNS answers** is what the devices and the router get for names outside the lists.
  With **IPv4 and IPv6**, a device with IPv6 usually picks IPv6 for such sites; they go past podkop
  as their IPv4 does.
- **IPv6 traffic, Through podkop** sends IPv6 to the IPv6 subnets of the lists (Telegram, for
  example, has IPv6 data centres; an app may connect to them without asking the DNS) by their rules,
  as IPv4. The servers of such a rule need IPv6: a server without it fails those connections, and
  the log of podkop says so. **Past podkop** leaves IPv6 alone, as before 0.8.20.

What it does not do: devices routed whole (Fully Routed IPs) are routed by their IPv4 only; the
BitTorrent setting looks at IPv4 only; FakeIP has no IPv6 addresses, so a device with IPv6 only
gets no address for a name of a list. A router whose provider gives IPv6 in relay mode passes the
provider's DNS server on to the devices: they then ask it, not podkop, and the global check warns
of it (give them the router's DNS server in the DHCP settings of the LAN).

## Other DNS records

A name of the lists gets a FakeIP address from podkop, and the server of its rule finds the real
address. A device may also ask for other records of such a name: MX and TXT (mail), SRV (SIP and
XMPP apps, some games), NS, CNAME and so on. The setting **Other DNS records of the names of the
lists** says what such a question gets:

- **No record** (the default): an empty answer at once, and the question does not leave the
  router. An app that asked for SRV then usually goes on with the address of the name and its
  usual port.
- **From the DNS servers above:** the DNS servers of the settings answer, as they do for a name
  outside the lists. The question leaves the router the way theirs do: with a UDP server in clear
  text, so the provider sees the name.
- **From a DNS server asked through the servers of the name's rule:** one DNS server of your choice
  (DoH, DoT or UDP, by its address or by its name) is asked through the server the rule uses now.
  The question goes the way the traffic of the name goes, and the answer is the one seen from
  there. While the rule is on a fallback row, the question goes as that row says: with **Directly**
  straight from the router to that DNS server. So it goes too while a rule whose row is
  **Directly** and which has fallbacks goes directly. A rule that only goes directly (the one row
  **Directly**, no fallbacks) asks the DNS servers above, and one with **Block** answers with no
  record. A name in the lists of several rules is
  asked through the first of them, for every device (the DNS does not see which device asks, so
  **Only for devices** of a rule does not count here). While the rule has no server that works,
  such a question gets an error (SERVFAIL), not an empty answer. UDP needs servers that carry UDP;
  DoH and DoT work through any server.

HTTPS and SVCB records are refused for every name in every mode: they bring the keys of an
encrypted ClientHello (ECH), which is blocked for most users, and SVCB is also how a device finds
an encrypted DNS server to ask in place of the router.

## Two uplinks with mwan3

mwan3 is the OpenWrt package for two internet lines: one as a backup for the other, or both at once.
podkop works with it, but **mwan3's default rules have to be changed**.

**Why.** mwan3 keeps everything that one device sends to port 443 on one line. The router makes all
connections to your servers itself, so for mwan3 they come from one device. When that line dies,
servers on port 443 stay dead until it is back, and so do DNS servers over HTTPS. The fault is absent
after a reboot of the router and comes back when mwan3 is restarted or its settings are saved. So a
test after a reboot can mislead you.

**Before you start.** The commands are for the default settings file of mwan3. The main line is called
`wan` and the second one `wanb`. Each has its own metric in the network settings, and `wanb` is in the
firewall zone of `wan`. The commands are for IPv4. Keep a copy of the file first:

```sh
[ -e /root/mwan3.before ] || cp /etc/config/mwan3 /root/mwan3.before
```

The two setups below do not undo each other. Put the copy back before you change from one to the other,
or when you want mwan3 as it was:

```sh
cp /root/mwan3.before /etc/config/mwan3
/etc/init.d/mwan3 restart
```

We tested all this on a virtual machine with OpenWrt 25.12 and mwan3 2.12.0, not on a router.

### A backup line

`wanb` is used only while `wan` does not work:

```sh
uci set mwan3.wanb.enabled='1'
uci set mwan3.https.use_policy='wan_wanb'
uci set mwan3.default_rule_v4.use_policy='wan_wanb'
uci set mwan3.https.sticky='0'
uci -q delete mwan3.wan.flush_conntrack
uci add_list mwan3.wan.flush_conntrack='ifup'
uci add_list mwan3.wan.flush_conntrack='connected'
uci add_list mwan3.wan.flush_conntrack='disconnected'
uci commit mwan3
/etc/init.d/mwan3 restart
```

- `sticky='0'` lets port 443 go over to the backup line. Most servers then answer 1 to 5 seconds after
  mwan3 has noticed the failure. It costs nothing here.
- `flush_conntrack` ends the old connections when the main line fails and when it is back. Without it
  a gRPC server hangs until the main line is back, and XHTTP and Hysteria2 servers stay on the backup
  line afterwards, which is often the one you pay for by the gigabyte.
- **The price:** downloads that are open when the main line comes back break off once, on all devices.
- A gRPC server still needs about 2 minutes more than the others.

### Both lines at once

```sh
uci set mwan3.wanb.enabled='1'
uci set mwan3.https.src_iface='lan'
uci commit mwan3
/etc/init.d/mwan3 restart
```

- podkop's connections to the servers are then spread over both lines, about half on each. A gRPC or
  Hysteria2 server uses one line at a time, so a rule with one such server gains no speed.
- When a line dies, servers on port 443 answer about a second after mwan3 has noticed it.
- What a device sends to port 443 without podkop stays on one line, as before, because some sites do
  not like a visitor with two addresses. If that line dies, this traffic waits for it. After a reboot
  of the router mwan3 no longer keeps a device on one line, until you run `/etc/init.d/mwan3 restart`
  with both lines up.
- If such traffic must survive a dead line too, use `uci set mwan3.https.sticky='0'` in place of the
  line with `src_iface`. A site may then see a device under two addresses.

**If the only server of a rule is gRPC**, that rule is dead for as long as the line is. These lines
help, run after the ones above:

```sh
uci -q delete mwan3.wan.flush_conntrack
uci -q delete mwan3.wanb.flush_conntrack
uci add_list mwan3.wan.flush_conntrack='disconnected'
uci add_list mwan3.wanb.flush_conntrack='disconnected'
uci commit mwan3
/etc/init.d/mwan3 restart
```

The price is high: at each failure nearly all open downloads in the house break off, also those on the
line that works. A rule with several servers or a fallback does not need this.

### How soon a failure is noticed

- **The router sees it itself** (the cable is out, say): the servers answer again within 4 seconds.
- **The line is dead behind the modem:** mwan3 needs about 2 minutes to notice it. These values make
  it 40 seconds, but a poor line may then pass for a dead one now and then: we did not test that. With
  both lines at once, set them for `wanb` too.

  ```sh
  uci set mwan3.wan.timeout='2'
  uci set mwan3.wan.interval='5'
  uci set mwan3.wan.down='3'
  uci set mwan3.wan.up='8'
  uci commit mwan3
  /etc/init.d/mwan3 restart
  ```

- **A line with a static address:** OpenWrt does not notice that its cable is out, so this takes 2
  minutes as well. This helps (the same for `wanb`, if it has a static address):

  ```sh
  uci set network.wan.force_link='0'
  uci commit network
  /etc/init.d/network reload
  ```

## Dashboard

The first line says whether podkop works ("podkop works, no rule reports a failure") or what is wrong,
with a button for the next step. Below it each rule that is on has a closed block: how many of its
servers answer and which way its traffic goes now. When no server answers and the fallback **Directly** is in
use, it says that the connections of the rule go directly. **Servers ▾** opens the list of the servers; the
browser remembers which blocks you left open.

- The servers are shown as tiles, in tiers: the fastest, then fallback 1, fallback 2 … The tile of the
  server the rule uses says "in use"; with **Balance between the best** the tile of each server with a device does.
- A tile shows the delay, the median of the last checks. With a loss mode it also shows the loss (`~`
  while the checks are few) and the devices in the balance (`⇄N`).
- **A grey number is old.** Nobody tests this server now, and the tile says how long ago the last test
  was ("12 min ago"). That is no fault: podkop does not test the servers of a rule that nothing has used
  for half an hour, of a rule kept on one server by hand, and of a rule with one server. While the
  dashboard is open, the server in use of such a rule is tested once an interval.
- **Test latency** tests the servers of the rule now, and their numbers are of now again. For a rule of
  several servers this is a round of the server check, as the rule's own rounds go (each server with the
  URL of the round, the next one when that does not answer). A rule of one server has it tested with the
  first server check URL, then the next one. When the router has no internet connection, the page says so
  and the old numbers stay.
- **A tap on a tile opens the window of the server**: its state, **Check server**, a treatment when there
  is one, and the choice by hand.

### A server chosen by hand

**Use only this server** in the window of a server keeps the rule on it. The open connections of the rule
break once, and the applications open them again through this server.

The rule then stays there **also when the server stops answering**: neither its other servers nor its
fallbacks are used, and its sites do not open. The dashboard tells that on the rule and in its first line.
**Back to automatic choice**, there or in the window of the server, lets the rule choose by itself again.

The choice survives a restart, and a reboot too unless the cache file is in RAM (Settings → Advanced →
**Cache File Path**). A row **Directly** or **Block** among the fallbacks cannot be chosen by hand, and a
rule with one server has nothing to choose from.

### A server that does not work

It gets a mark with the cause: no answer, freeze, limit, no path, refused and others. **Check server** in
its window, or **Check problem servers** above the tiles, probes it and names the kind of block. For a
server in use it asks first, because new connections through it may hang for a couple of minutes. When
what the check finds does not agree with the last number, the delay is tested right after it: a server
that died does not keep its old number.

The window can offer a **Treatment for this server**:

| Verdict | Treatment |
|---|---|
| limit (connections cut after about 16–20 KB) | a mask: a forged TLS hello of a whitelisted site goes first. **Find a mask** looks for a name that works on this server |
| freeze | the TLS hello is split into two records, and the fingerprint stays |
| no TLS (the hello gets no answer) | the TLS hello cut into small records, unless the check found that a cut one gets no answer either, or the hello is cut already; or connecting through another server of yours that works, marked "not tried yet" |
| no path | the hello cut first, when the hello was what got no answer and a cut one gets through; connecting through the server the check reached it through |

A treatment belongs to the server and survives a rename. Its tile has a mark, and **Remove treatment**
in the window takes it off. While the window offers treatments to choose from, take **No treatment** there and
press **Apply the treatment**. Once a treatment is applied or removed, the server is checked again on its own
and its tile shows the outcome. A server connected through another server is the exception: the check
cannot reach it apart from that server, so its tile keeps the verdict that led to the treatment, the direct
way is not tried again, and a relay that stops answering takes it down with no mark of its own. Remove the
treatment to see whether the server works directly again.

A source can cut the hello of all its servers (Servers → a source → **Cut the TLS hello of its servers**).
Turn it on when **Check server** says of them that cutting the hello helps. The cut acts only on a server
reached directly, and never on ShadowTLS, whose server needs the hello in one piece.

## Diagnostics

- **Run Diagnostic** checks DNS, sing-box, the firewall rules, FakeIP and the servers that the
  rules use now, each with the first server check URL, the next one when that does not answer.
  Without a proxy it asks all the server check URLs at once and shows their median; a URL that
  does not answer is named (the provider may block it). The global check does the same.
  Two yellow answers are no fault of a server: "not tested: the router has no internet connection now",
  and "no answer yet, the test is not finished. Run the checks again in half a minute".
- **DNS checks** closes with one sentence when something is wrong: whether names are looked up, and what to do.
  Yellow means that sites open: a server of your list is silent and the next one answers, or none of them
  answers and podkop asks the DNS of your internet provider until one is back (the option `dns_fallback` with the
  value 0 in `/etc/config/podkop` turns that off, after a restart of podkop). A server that takes 2 seconds or
  longer to answer is yellow as well. Red means that sites outside the lists do not open, or that they open past
  podkop: none of your servers answers it, and the DNS of the router asks somebody else. A server that podkop cannot
  ask at all, for example with a wrong port, is always red.
  **DNS on router** asks for a name made up for the check, twelve random letters under `example.com`, so that
  no DNS server can answer from its memory; that there is no such name is a good answer. The operator of your
  DNS server sees these names. When none of your servers answers and the router looks up names all the same, the
  router is asked for a name under `fakeipchecker.podkop.net` too: only podkop answers it with an address of its own.
- **FakeIP checks** says why the DNS of this browser does not come to podkop. It names the device that asks and the
  DNS server it asks, and the firewall rule that takes the questions. That device need not be yours: a DNS filter of
  your home (AdGuard Home, Pi-hole) asks for all the devices behind it, and needs the address of the router as its
  only upstream server. A filter that runs on the router itself needs `127.0.0.42` as its only upstream server. When
  no question came to the router at all, the router cannot tell more: the browser has a secure DNS of its own, the
  device asks a DNS server of your home that asks somebody else, or you opened the page from outside, over Tailscale
  or another VPN. The last says nothing about the devices at home.
- **Get global check** puts everything into one report, with keys and passwords masked. This is
  the report to attach to an issue. It takes 12 seconds or more; when you open another tab or a window
  meanwhile, the report waits until you are back on this tab with no window open. The addresses of the
  LAN are not masked: the settings in it show the devices of the rules, IPv6 ones too.
- **View logs** and **Show sing-box config** show the log and the configuration that runs. The times of
  the log are those of the router's time zone.
- **Memory Usage** is the memory of the whole podkop process, **Active Connections** and **Traffic Total**
  are what goes through it.
- Restart, stop, start, and autostart on or off.

## When something does not work

1. **Dashboard**: its first line says what is wrong, the block of a rule why its traffic goes the way it
   does. A bar above the tabs that says "Left out of the settings in use, or changed" names what podkop
   could not use: see [What was left out](#what-was-left-out).
2. Diagnostics → **Run Diagnostic**. A failed line says what fails and what to do. **Get global check**
   also covers the router's clock, whether dnsmasq runs with the settings written for it, the server
   choice and BitTorrent.
3. A server with a mark on the dashboard: tap it, press **Check server**, then take the treatment it
   offers.
4. A subscription does not come: its window tells which ways were tried and why each failed. For
   the lists, `podkop list_status` shows the last error of each.
5. A rule for some devices does not take a device: `podkop device <its address>` on the router
   lists the rules that take it, in their order; on the device itself, **This device** of the
   global check tells whether its IPv4 address is among the rule's devices.
6. Still not working: open an [issue](https://github.com/podkop-net/podkop-experimental/issues)
   with the global check and what you did. The log is `logread -e podkop`.
7. BitTorrent goes the wrong way: run `podkop bittorrent_record 10 --reset`, start the download,
   and attach the file it names after 10 minutes. It holds counts only: no addresses or names.

### The address of a server is blocked

Since August 2026 there are reports that whole server addresses can no longer be reached from Russia.
No setting of podkop opens such an address again. The server needs a new address, or you reach it
through another server (the column **Through** of a rule).

How the addresses are found is not known. One suspicion is that apps report the address you come from.
If that is so, two things help:

- **Different addresses for the entry and the exit.** The entry is the address your router connects to.
  The exit is the address the sites see. When both are the same, every app and every site you open
  through the server learns the address that has to be blocked. When they differ, it learns only the
  exit, and your router does not connect to that one. If the server is your own, send its traffic out
  from a second address, or through a second server. If you have a subscription, ask the provider. To
  check: open a site that shows your address through the rule, and compare it with the address of the
  server.
- **Fewer apps that see the exit.** A phone in **Fully Routed IPs** sends everything through the
  server, so every app on it can learn the exit address. With lists alone only their sites see it. The
  lists of whole networks (Cloudflare, CloudFront and others) hold very many sites, so choose them
  only when you need them.

And put several servers into a rule: when one is gone, the rule goes on with another.

### A line with a small MTU

The MTU is the size of the largest packet a line carries: 1500 bytes on most lines, less on some
mobile lines and tunnels. Usually the devices learn it by themselves. If they do not, large packets
are lost.

**How it looks:** many sites do not open or stop halfway, **also those that go without podkop**. The
check of podkop's servers says that they give no answer or are blocked, although small requests
pass.

**Find the size.** On a computer in your network, first `ping 77.88.8.8`. If that is answered, send a
large packet that may not be split:

| | |
|---|---|
| Windows | `ping -f -l 1472 77.88.8.8` |
| Linux | `ping -M do -s 1472 77.88.8.8` |
| macOS | `ping -D -s 1472 77.88.8.8` |

An answer means that the line carries 1500 bytes and the fault is elsewhere. A message that the packet
needs to be fragmented or is too long is not an answer, even when the router sends it. No answer: make
the number smaller until there is one. The largest number that is answered, plus 28, is the MTU: 1392
gives 1420. With PPPoE the usual MTU is 1492: 1472 gets no answer and 1464 gets one, and that is no
fault.

**Set it on the router,** in LuCI under Network → Interfaces:

- PPPoE: **Edit** at the WAN interface → **Advanced Settings** → **Override MTU**;
- other lines: tab **Devices** → **Configure…** at the device of the WAN → **MTU**.

Save, apply, and restart podkop (tab Diagnostics). In our test (1420 bytes, no PPPoE) all servers and
the sites without podkop worked again after that.

- **A line of 1280 bytes** (a tunnel within a tunnel, say): Hysteria2 and NaiveProxy over QUIC do not
  connect there, also with the right MTU. Take a server that works over TCP, such as VLESS.
- **If you cannot set the MTU:** at 1420 bytes Hysteria2 worked without it.
- **A WireGuard or AmneziaWG interface as a source** has an MTU of its own. If its test fails, the
  global check names the value to set.

## Upgrade

Run the install command of the [README](../README.md#install) again. It shows the release it
installs and the version installed now, and says so when there is nothing to do. Then clear the
browser's cache before opening the page (or open it in a private window): the browser may keep
the page of the release before. A page of 0.8.23 or newer says so in a bar above the tabs ("This
page (version …) is older than the backend (version …)"): press **Reload without the cache** there.
When the bar says that the page is newer, podkop was not started again after the upgrade (restart it
on the Diagnostics tab), or the browser keeps the page from before a downgrade.

- `--release 0.8.19` at the end of the command installs that release, an older one too (0.8.8 or
  newer). Your settings stay in the format of podkop-exp; an older release does not know the options
  added after it.
- **With opkg (OpenWrt 24.10) all sites open directly for some seconds during the update,** those of a rule with
  **Block** too. It was 2.7 to 5.3 s in containers (x86-64), and a slow router needs longer: opkg stops podkop
  before it unpacks the new files. The router's answers of these seconds live for 10 s, not for minutes. (Not so when
  another program writes options for dnsmasq by a script, `conf-script`, or when you gave dnsmasq a folder of your own,
  `confdir`: then they live for as long as the site allows, and the log says so.) A browser can keep such an address for
  about a minute, and an open connection for some minutes, even after the page is closed: close the whole browser and
  open it again, and the site goes by its rule. With apk (OpenWrt 25.12) the update is a restart of podkop. For that
  moment (less than 2 s on x86 machines, 3 to 7 s on an emulated router with a slow processor) the sites a rule knows
  by name do not open; what a rule catches by address (its subnets, the devices in its **Fully Routed IPs**) goes
  directly, as at every restart. This is true for an update *from* 0.8.30 or newer: an older podkop, stopped for the
  update, still lets all sites open directly with apk too, and a device may keep an address for as long as the site
  allows (minutes).
- **Before you go back to 0.8.28 or older,** repair or remove the links, outbound JSON and DNS servers that podkop
  [left out](#what-was-left-out), and shorten a **Server check interval** of more than 30 minutes (`45m`, say; only
  the settings file can have one). An older release refuses all the settings because of one broken link or such an
  interval: podkop does not run, and the sites of all rules open directly.
- What an update changes on a router, and what may need you, is at the top of the release in the
  [changelog](../CHANGELOG.md).
- When GitHub refuses ("GitHub refused the request": its API allows 60 requests an hour from one
  address), download the packages on a computer and use `--from`, as the README
  [says](../README.md#install-without-githubs-api).

## Remove podkop-exp completely

To go back to podkop 0.7 instead, follow the [README](../README.md#back-to-podkop).

1. **Remove the packages.** Leave out `luci-i18n-podkop-exp-ru` if you did not install the Russian
   translation. With podkop-exp-full, write `podkop-exp-full` in place of the last `podkop-exp`.

   ```sh
   opkg remove luci-i18n-podkop-exp-ru luci-app-podkop-exp podkop-exp   # OpenWrt 24.10
   apk del luci-i18n-podkop-exp-ru luci-app-podkop-exp podkop-exp       # OpenWrt 25.12
   ```

   This stops podkop and takes away its firewall rules and routes. The router uses its own DNS again,
   and all sites open directly. The saved lists of your subscriptions go too.

2. **Delete the settings and the cache.** They stay on purpose, for a new install. The settings hold
   the links to your servers.

   ```sh
   rm -rf /etc/config/podkop /etc/config/podkop-opkg /etc/config/podkop.* /etc/podkop /usr/share/podkop
   ```

3. **Only if you had turned on "Dont Touch My DHCP!"** and had entered `127.0.0.42` as the DNS server
   yourself: take it out again. Otherwise no name resolves in your network any more.

   ```sh
   uci del_list dhcp.@dnsmasq[0].server='127.0.0.42'
   uci -q delete dhcp.@dnsmasq[0].noresolv
   uci commit dhcp
   /etc/init.d/dnsmasq restart
   ```

4. **If you like, remove two kernel modules** the installer has added. Skip this if another proxy
   program is on the router: it may need them.

   ```sh
   opkg remove kmod-nft-tproxy kmod-nf-conntrack-netlink   # OpenWrt 24.10
   apk del kmod-nft-tproxy kmod-nf-conntrack-netlink       # OpenWrt 25.12
   ```

5. **Reboot the router.** That clears what is left in its memory.

The router may still be on the list of devices at your subscription's provider. Delete it there if you
need the place.

## Command line

| Command | What it does |
|---|---|
| `podkop global_check` | the global check |
| `podkop check_logs` | the log of the backend and of sing-box |
| `podkop show_config`, `podkop show_sing_box_config` | the settings and the running sing-box configuration, secrets masked |
| `podkop reload` | apply the settings again and tell the result |
| `podkop device <address>` | the rules that take the traffic of the device of that address, in their order |
| `podkop list_update` | download every list now |
| `podkop subscription_update [name]` | download a subscription (or all) now |
| `podkop bittorrent_stats` | the BitTorrent statistics as JSON |
| `podkop bittorrent_reset` | start the BitTorrent statistics again |
| `podkop bittorrent_record [minutes] [--reset]` | a report of BitTorrent for a test: a sample every 10 s (default 10 minutes), no addresses |
| `service podkop restart` | restart the service |

`podkop` without arguments lists every command.
