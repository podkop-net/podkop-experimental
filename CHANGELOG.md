# Changelog

[Русский](CHANGELOG.ru.md)

What changed in each release of podkop-exp, newest first. The engine is the sing-box build
[podkop-engine](https://github.com/podkop-net/podkop-engine) the release has inside. The full
notes, with the measurements and the limits, are on the
[releases page](https://github.com/podkop-net/podkop-experimental/releases).

## 0.8.30 — not released

**Why to update: servers cost the router less work, Hysteria2 most of all, and the server choice "Balance between the
best" works again.** On a slow router (MT7621) Hysteria2 downloads twice as fast. "Balance between the best" sent all
devices through one and the same server from 0.8.25 to 0.8.29, which need not have been the fastest one, and when that
server failed, all devices moved at once. On a router with only one processor several uploads at once can be slower
than before (see below). The settings stay, and there is nothing to configure.

Engine r36 (sing-box 1.14.12; 0.8.29 had r35 with 1.14.11). Two things come with sing-box 1.14.12, and most people will
not notice them:
- **A name with a dot at its end** (`example.com.`, as some programs write it) goes by your rules like the name without
  the dot, also when the device did not ask the router's DNS for it.
- **YACD opens as before, by its key.** For the live data of a dashboard, too, sing-box now keeps to a list of allowed web
  pages, if it has one. podkop has no such list and needs none: without the key no page gets anything.

The speeds and times on the three routers below were measured on 30 December 2026 with the engine of this release
(sing-box 1.14.12). The uploads a site refuses, the XHTTP upload behind a download and most of what is said of a router
with one processor were measured on 1.14.12 too, the rest before that step, on 1.14.11.

**Hysteria2 has a new mode, and every Hysteria2 server uses it after the update,** from a link, a subscription or a
JSON: one worker of sing-box does what several did, each waking the next. Measured with the engine by itself on three
routers, in turns with the engine of 0.8.29, over test servers on the internet: two runs of a good hour on the MT7621,
one run of an hour on each of the other two; each figure comes from 14 to 17 pairs of measurements on the first and from
8 to 10 on the others.
- **MT7621** (Beeline SmartBox TURBO+): a download runs at 8.2 MB/s instead of 3.9 and takes a fifth of the processor
  time for a megabyte. An upload runs at 5.7 MB/s instead of 3.6. With a download and an upload at once it is 4.5 MB/s
  down and 3.5 up instead of 3.2 and 0.8, and a small request beside them is answered after 43 ms instead of 73. A call
  beside four downloads and other UDP traffic was hardly possible before, with 44 % of its packets lost and 1.7 s there
  and back; now it loses none and needs 37 ms.
- **Filogic 830** (GL.iNet MT6000, a line of 500 Mbit/s): half the processor time for a megabyte of a download, and it
  runs at 64 MB/s instead of 54. An upload beside a download runs at 33.5 MB/s instead of 16.2, the download at 46
  instead of 41. A call beside them, which lost 13 % of its packets, loses none. **A little slower there:** a small
  request beside a single upload is answered after 29 ms instead of 24, while the upload runs 23 % faster.
- **Filogic 820** (Routerich AX3000, a line of 100 Mbit/s): the line is the limit, so a download is as fast as before,
  for 14 % less processor time. A small request beside an upload is answered after 61 ms instead of 97. With a download
  and an upload at once it takes 28 % less processor time, and the upload runs at 11.4 MB/s instead of 10.3. **Some
  answers come later there** while uploads and downloads fill the line together: beside four of each a small request is
  answered after 100 ms instead of 86, and beside one of each the packets of a call need 89 ms instead of 79 (nine of
  ten: up to 105 instead of 86). The uploads run 18 % faster then, so the line is fuller.
- A Hysteria2 server that is connected **through** another server works as before. Through an interface it has the new
  mode.
- **If Hysteria2 misbehaves after the update,** turn on Settings → Advanced → **Previous mode of Hysteria2** and tell
  us. It works from Save & Apply on; downloads that are open go on. 0.8.29 and older do not know the setting: if you go
  back to them, it stays in the file and does nothing.

**REALITY, Vision, WebSocket and XHTTP take less processor time too.** Measured in the same runs, for a megabyte of one
download (for Vision, of a site over HTTPS), against 0.8.29:
- MT7621: REALITY 40 % less, Vision 36 %, WebSocket 49 %, XHTTP 56 %. One upload takes 30 to 39 % less.
- Filogic 820: REALITY 17 % less, Vision 20 %, WebSocket 15 %, XHTTP 39 %.
- Filogic 830: REALITY 12 % less, WebSocket 28 %, XHTTP 44 %; Vision shows no sure difference.
- With four REALITY downloads at once the gain is smaller: 29 % on the MT7621, 11 % on the 820, 5 % on the 830.
- On the MT7621 uploads are faster too: by 24 % over XHTTP, by 6 % over REALITY and WebSocket. The speed of downloads
  varies too much there and on the 830 to tell; on the 820 the line is the limit.
- **An upload over XHTTP that begins right behind a full download** from a server that is far away (55 to 90 ms there
  and back) gets going about 0.7 s later than before. After a pause of one second it gets going about 0.7 s sooner. This
  was measured on a test machine with a line of 100 Mbit/s.
- These figures include newer code for the cipher on routers with an MT7621. The cipher alone is 8.6 % faster there; by
  calculation this is about 1 to 3 % of the processor time of a whole transfer.

**When a site refuses an upload, its answer now arrives.** If a file is too large or a login is missing, a site answers
while your device is still sending. Through servers of Hysteria2 and TUIC, of VLESS over QUIC and of Hysteria 1 (podkop-exp-full)
the connection was often closed before that answer had come, and you saw a broken connection instead of the reason. In
containers with a Hysteria2 server 900 of 3,840 such answers were lost with the engine of 0.8.29, and none of 7,680 now. If the site
closes the connection right behind its answer, up to 12 % of these answers are still lost; it was up to 36 %. A long answer
(100,000 bytes) is always cut then, as before.
**What is worse:** if the site has answered, a program that only sends and never reads the answer learns up to 30 s later than
before that the site takes nothing more, and not at all if it has sent everything by then. If no answer came, it gets an error
at once, as before.

**On a router with one processor** a small request waits less behind a running transfer. On two emulated ones (MIPS 24Kc) nine
of ten requests beside REALITY transfers at full speed were answered within 4 to 74 ms instead of 12 to 126 (the engine by
itself, without podkop).
**What is worse there:** several uploads at once over REALITY and WebSocket can be slower. With podkop as a whole on an
emulated MIPS router (virtual machine, OpenWrt 24.10) four uploads at once took 15 % more processor time than with 0.8.29 and
ran 13 % slower; over XHTTP they were as before. With one upload at a time the middle values were worse too, 6 to 10 % more
processor time and 5 to 9 % less speed, but the measurements vary too much to be sure. Earlier the engine had been measured by
itself, on another emulated MIPS machine and over a line with a delay; there uploads took less processor time. Why the two
measurements differ we do not know yet.
While podkop reads a long list, one single upload over REALITY is about 5 % slower than with 0.8.29. With the previous mode of
Hysteria2, half of the small requests beside a download are then answered after about 110 ms instead of 80. And when somebody
opens pages during four downloads, half of the small requests are answered after 207 ms instead of 122, while the downloads run
2.7 times as fast. Hysteria2 in its new mode was faster than before on an emulated MIPS router while one transfer ran; with four
uploads at once there was no sure difference. On fast machines with one processor some things are worse: on ARM64 with a line of
2 Gbit/s one Hysteria2 download ran at 105 MB/s instead of 114, and beside four downloads half of the small requests were
answered after 117 ms instead of 67 (the server was the limit there); in the previous mode of Hysteria2 both were as before. On
x86-64 with a full processor half of the small requests beside four downloads were answered after 81 ms instead of 71, and nine
of ten as soon as before; there the previous mode has this too, so switching back does not help. At full speed an upload takes
up to 14 % more processor time on such fast machines, at the same speed: over REALITY and XHTTP on x86-64 and ARM64, over Vision
and WebSocket on x86-64. A REALITY upload limited to 3 MB/s takes about 17 % more (x86-64). No real router with one processor
has run it yet.

**Repaired in sing-box:**
- **A site through a server with Vision could fail to load** or show "bad record MAC". It was one in 256 of the connections
  whose data had been cut in an unlucky place.
- **A server could crash podkop** by asking for a new TLS handshake, and all connections broke. It had to be a server with
  TLS 1.2 and a link with the fingerprint of a browser; REALITY was not concerned. We know of no server that does this.
- **Calls, games and DNS lose fewer packets while another device sends fast.** All devices share one buffer for UDP. It held
  39 packets of 1200 bytes and now holds 460 (measured on a virtual machine with OpenWrt).
- **Many small uploads in a row** through Hysteria2 and TUIC no longer drop to a fraction of their speed for seconds after one
  lost packet. For Hysteria2 this is about servers without a set speed, for TUIC about those with `bbr`.

**Three more things that can be worse:**
- **If an nginx in front of your server forwards TLS by the server's name** (`ssl_preread`), a program that closes its sending
  side before its download is complete loses the rest of it. Most programs do not do that. `proxy_half_close on` in that
  nginx cures it, and so does the fingerprint `firefox`. With REALITY nothing changes: there such a program loses the rest in
  every version.
- **If your line suddenly becomes much slower right after a row of small uploads,** for example with a change to a second
  provider or to LTE, uploads through these Hysteria2 and TUIC servers lose more packets for two seconds: 38 % instead of 10 %
  in a model of a line that becomes four times slower. No router has run this.
- **On x86-64 podkop can hold more memory for some minutes after very fast Hysteria2 downloads:** 27 MB instead of 13, two to
  four minutes after transfers with four Hysteria2 downloads at once at 157 to 192 MB/s (two virtual machines, eight
  measurements with each version). In the one run that was watched for longer, it was free again after about six minutes.
  The previous mode of Hysteria2 did not show this, and on an emulated MIPS router there was no difference.

The details are in
[podkop-engine's changelog](https://github.com/podkop-net/podkop-engine/blob/main/CHANGELOG.md).

In the mode **Balance between the best**:
- **Each device has a server of its own again** and keeps it while it is in use, for TCP and UDP alike. In containers
  with three servers, 24 devices were spread 8, 9 and 7, and when one server stopped, only its 7 devices moved; with
  the engine of 0.8.29 all 24 were on one server.
- **After the update some devices change their server, once:** about half of them with two servers, about two of three
  with three. A device that was silent for five minutes can get another server later too, when others have become
  better. A site that ties a login to an address may then ask to sign in again.
- **Servers whose names differ only at the end** (NL-1, NL-2, NL-3) get even shares of the devices. By the formula of
  the releases before 0.8.25 one of these three had half of them.
- **Calls, games and QUIC no longer stay on a server that passes TCP only.** When podkop's check finds such a server,
  the UDP of its devices goes through another server of the balance, and their TCP stays where it is. The check starts
  when a device opens a new UDP connection and gets no answer: a call that is cut in the middle is not noticed until
  then. In containers, where each device opened a new connection every second, UDP worked again 11 to 26 s after it
  was cut.
- The number of devices on the tile of a server (`⇄N`) counts addresses: a device with IPv4 and IPv6 is two. Each
  server with a device now has the frame and the words "in use", not only one of the balance.

The modes **Fastest** and **Fastest, avoiding loss** work as before.

Restart, update and DNS:
- **A restart of podkop no longer gives devices the real addresses of the sites in your rules.** For a short time (0.6
  to 1 s on virtual x86-64 machines, 8 to 12 s on an emulated router with a slow MIPS processor) the router answered with
  them, and a device kept such an address for minutes and went past podkop. Now a page waits instead: 0.3 to 1.6 s on
  the x86-64 machines, 3 to 7 s on the slow router. If podkop does not come back within 15 seconds, the router's own
  DNS answers again.
- **After a crash podkop is started again after 1 second,** not after 5. A slow router then needs some seconds more
  until podkop runs.
- **Pages open at once after Save & Apply.** A question asked while sing-box starts is asked again after 0.1 s.
  Before, a page could wait for up to 2 s. On a slow router it can still wait: 1 to 2 s on the emulated one, and 7 s
  with long lists, as before.
- **While opkg updates podkop (OpenWrt 24.10), the real addresses the router gives out live for 10 seconds,** not for
  minutes. A browser can keep one for about a minute. This works from the next update on: during the update to 0.8.30
  the old version is still the one that stops, and a device may keep a real address for minutes, on OpenWrt 25.12 (apk)
  too.
- **If dnsmasq was stopped, podkop starts it again after about 15 seconds,** not after up to 5 minutes. It does so once
  in 5 minutes at most, as before.

Settings page:
- **"Edit" and "Add" open the window of a rule or a server again (issue #14).** Since 0.8.29 it could stay shut, with
  a script error in the browser's console. This happened when **Source Network Interface** or **YACD Network
  Interfaces** had two or more interfaces, for example the LAN and a guest network, and the page listed them in
  another order than the saved one; switching the guest network on or off was enough. It also happened while a change
  in a field for interfaces was not saved yet. "Delete" did nothing then, for the same reason. If podkop's page is open
  during the update, load it again afterwards (F5).

Diagnostics:
- **The DNS card says what the lines come to.** When something is wrong, it closes with one sentence: whether names are
  looked up, and what to do. A silent DNS server is yellow while podkop asks the next one or the DNS of your provider,
  and red when sites outside the lists do not open or everything opens past podkop. The global check says the same.
- **"DNS on router" asks for a new made-up name each time** and waits up to 7 seconds. Before, it could be green from a
  cache while no server answered, and red at the first check after a start while podkop was passing a silent server.
- **A browser that does not use podkop's DNS gets one line with the reason** instead of two red ones: which device asks
  which DNS server, the firewall rule that takes its questions, or that no question came. The line says what to do,
  also for AdGuard Home or Pi-hole at home or on the router. For such a browser the check takes about 8 seconds instead
  of 3.
- When podkop runs but has nothing to route yet, because no rule has a server for example, the checks say that. Before,
  they told you to press **Start podkop**, which changed nothing.
- A DNS server whose port is not a number from 1 to 65535 is shown as such.
- The global check no longer blames the rule "Intercept DNS" when the questions reach the router's own DNS.

## 0.8.29 — 2026-12-24

**Why to update: a leak is closed that 0.8.28 and every release before it have.** VLESS with Vision, Shadowsocks
2022, multiplex with `padding` and, in podkop-exp-full, VMess sent the server old memory of sing-box as their
padding, and in it pieces of other connections, also of those that go through another server or directly. The
operator of a server could read them; nobody on the way could. It concerns you if you use a free or shared server
beside one of your own. In containers with two VLESS servers, 231 of 800 blocks of padding held a piece of a page
opened over plain HTTP through the other server; now none does. What a site sends over HTTPS stays encrypted in such
a piece too, but the name of the site can be in it. There is nothing to configure.

**After the update from 0.8.28.** The settings stay, and on most routers there is nothing to do but to
clear the browser's cache of the page. What you may notice, and what may need you:

- **A Tor server with a bridge (obfs4) stops until you permit it:** Settings → Advanced → **Let a Tor server
  start other programs**. The same goes for `extra_args`, for a program of another name and for a `torrc`
  with a control port or a log file. Such options ran any program as root. Until then the source has no
  server; a rule with the fallback **Directly** goes directly.
- **A bar above the tabs may say "Left out of the settings in use, or changed".** Apart from Tor, podkop could
  not use these things before either, and told it in the log only. **Show** names them.
- **More sites may go by your rules:** a domain with capitals or pasted as an address with its path was left
  out, and only the log said so. It works now.
- **On a router without AES instructions** (MT7621 and other MIPS, 32-bit ARM) every server is asked for
  ChaCha20 first, and links with the fingerprints safari, ios, qq, android and 360 connect with that of
  Chrome. If such a server stops answering, choose **AES (as a desktop browser)** in Settings → Checks →
  **Encryption of connections to servers**. Of the choices of 0.8.28 AES stays;
  the others are the default now.
- **The setting of the uTLS fallback is gone:** the search for a TLS hello a server answers is always on.
  An old `utls_fallback 'disabled'` has no effect, and the log says so. After the update podkop searches once
  more for each server, so its first connection may take a little longer.
- **Memory Usage shows more:** it counts the whole process now, not a part of it (29 MiB where 0.8.28 showed
  7, in a container). It is on the tab Diagnostics. The times of the log are in the router's time zone.
- **Things have moved:** BitTorrent and its statistics to a tab of their own; Settings into the tabs DNS,
  Network, Checks and Advanced; in the window of a rule the server choice to **Servers** and the devices to
  **Devices**. A tap on a server opens its window and no longer pins it.
- **During the update itself all sites open directly for some seconds.** On OpenWrt 24.10 (opkg) it was 2.7 to 5.3 s
  in containers (x86-64), and a slow router needs longer: opkg stops podkop before it unpacks the new files. It was so
  with 0.8.28 too. On OpenWrt 25.12 (apk) it takes about as long as a restart of podkop.

Engine r35 (sing-box 1.14.11; 0.8.28 had r34 with 1.14.10). Through the engine, besides the leak:
- The TLS hello goes out as the browser of the fingerprint sends it, with the X25519MLKEM768 key share; the
  one without it comes second. A REALITY server on Xray 26.9.8 or newer takes the first one. An old server
  (25.4.30 and older) may refuse it once and is remembered. Each new connection sends about 1.2 kB more and
  costs about 15 % more CPU time (3.50 to 3.85 ms in place of 3.10 to 3.20, on an ARM server). With the
  fingerprints safari and randomized, and with a random that has drawn Safari, the hello without the key share
  still goes first, and a connection costs what it did in 0.8.28: on one line the full hello of Safari froze the
  server.
- ChaCha20 first on a CPU without AES holds for Firefox's fingerprint, for REALITY in every case and for SSH.
- **The rule of the name a device asked for counts,** also when its connection then shows another name, as that of
  a proxy program or a Telegram proxy on the device can. Such a connection went out directly, past your servers, when
  no rule had the shown name. The order of the rules decides as before.
- **A damaged file no longer does lasting harm.** A damaged `cache.db` could keep sing-box from starting; now it is
  replaced: the lists are downloaded again, and a server chosen by hand has to be chosen again. A damaged copy of a
  binary list (`.srs`) is noticed and downloaded again; the names it had lost went directly until the list changed at
  its source. While its source cannot be reached, such a list is empty.
- A list that once came wrong (an old copy, a page of the provider in its place) could stay until it changed at its
  source, after a restart too. Now the next download of the right list replaces it.
- A broken answer of a DNS over HTTPS server no longer ends sing-box or fills the memory.
- A server with podkop's own address (`127.0.0.1:1602`) in a subscription just does not work. Before, sing-box
  connected to itself without end: more than 12 thousand open files and 120 MB of memory within 2 s.

Only in podkop-exp-full:
- VMess: calls and games that use several addresses at once work with Xray and sing-box servers.
- NaiveProxy takes memory by what is free. On a virtual machine with 256 MB three paused downloads took
  146 MB and nothing else got through; now they take 17 MB and the rest works. One download costs 5 to 19 %
  more CPU a GB there.
- SSH leaves a server that has fallen silent after 30 s, before after about 16 minutes (containers).
- AnyTLS: a hostile server could end the whole engine by the padding it asks for; it no longer can.
- Tor: sing-box no longer waits for tor at its start, and starts it again when it ends.

The details are in
[podkop-engine's changelog](https://github.com/podkop-net/podkop-engine/blob/main/CHANGELOG.md).

- **One broken server no longer stops everything:** a link with a typo, an outbound JSON with an error or a
  server this package has no protocol for refused all the settings, and after a reboot podkop did not start. Now
  it is left out, everything else runs, and the page says at the source, the rule or the field what is missing
  and why. A rule that loses its servers this way goes through its fallbacks or refuses its connections; it does
  not go out directly unless its fallback is **Directly**. As before, a rule without fallbacks whose sources are
  all deleted or empty does nothing, and its sites open directly. 0.8.28 still refuses everything: before you go
  back to it, repair or remove such a link or outbound JSON. It also refuses everything for a **Server check
  interval** of more than 30 minutes, `45m` say, which only the settings file can have: write a shorter one first.
- **The router's own address as a DNS server is left out.** Such a row (UDP, port 53: `192.168.1.1`, `127.0.0.1`)
  sent every question round between dnsmasq and podkop: no new name was resolved in the whole network, and the
  dashboard stayed green. The other servers of the list are asked, or those of the provider when it has no other.
  AdGuard Home on another port of the router works as before, and so does **Dont Touch My DHCP!**.
- **A DNS server with a port that is none**, `1.1.1.1:99999` or `:0`, is an error at the field now. The page took
  it. With a number above 65535 podkop refused all settings with a message of the JSON reader and did not start after
  a reboot; port 0 was a server that never answers. In settings written by hand only this server is left out, the
  page names its row, and the rest runs.
- **A mixed proxy whose port another program has** no longer stops podkop. One such port (80 of the router's web
  page, 22 of ssh, that of a program installed later) kept podkop from starting after a reboot, and the sites of
  all rules opened directly. Now only this proxy is left out, the page says so at the rule, and podkop makes the
  proxy within half a minute after the port is free. That starts sing-box anew, so open connections break once.
- **The dashboard begins with one line** that says whether podkop works, or what is wrong and what to press.
  Each rule is a closed block with the way its traffic goes; **Servers ▾** opens its servers.
- **Old numbers are grey:** the tile says how long ago the last test was. **Test latency** renews the numbers of
  the whole rule. **Check server** tests the delay again when its result does not fit the number, so a dead
  server no longer keeps its old one.
- **While the dashboard is open it also tests the server of a rule nobody uses.** Before each such test podkop looks
  whether the provider's line carries anything. When it does not, nothing is tested, the rule keeps its server and
  its last results, and the first line of the dashboard says that the line is out. One case remains: only the way
  to the servers is lost (1.1.1.1 or 8.8.8.8 still take a connection), or neither address has answered since podkop
  started. If the fallback of the rule is **Block**, its first connection in about the first minute after the return
  can be refused then; the next one, some seconds later, gets through.
- **A window for each server:** its state, the check, the treatment, and **Use only this server**. A rule
  kept on one server by hand stays there also when the server dies. The dashboard now says so and offers
  **Back to automatic choice**.
- **UDP that goes past the servers is told:** when no server of a rule carries UDP (SSH, Tor, HTTP) and its
  fallback is **Directly**, calls and games leave from your own address. The dashboard and the global check
  have a line for it. The dashboard also says so when no server answers at all and the connections go directly.
- **A LAN that podkop does not hear is told:** after the LAN has moved to another interface (VLAN filtering makes
  `br-lan` into `br-lan.1`) podkop gets none of its connections, and every site opens directly. The first line of
  the dashboard says so when no source interface has an address any more, and leads to **Source Network
  Interface**; before it said that podkop works.
- **The page open twice**, on a phone and a computer: a new rule or source no longer takes the name of one that
  the other page has applied since: the two could become one. The dashboard shows the rules the other page has
  applied. The report of the global check waits until the window you have opened meanwhile is closed; it used to
  take its place, and what was typed there was lost.
- **Delete pressed twice** deletes one rule, source or DNS server. The next one moves under the finger, and the
  second press deleted it too. A second after the removal the button works again.
- **The name of a server in the title of a window is only text.** The title took a name with HTML in it for HTML,
  so a link or an outbound JSON made for it could run a script in the page when its source was opened.
- **A window that is not saved says why:** the field, its tab and the reason. **Dismiss** leaves nothing behind.
  A file of WireGuard or a key of AmneziaVPN pasted as a link is told as what it is.
- **A save no longer deletes hidden options:** 0.8.28 deleted, for example, the list of domains in the other
  form, or the addresses of the lists of masks. A DNS server typed in Settings is not lost when a window opens.
- **Source Network Interface offers the LAN also when its firewall zone has masquerading.** `br-lan` was missing
  in the list, and a value already set was shown as absent, though podkop worked with it. A LAN that has a
  gateway of its own or takes its address by DHCP is still shown so: it looks like a WAN.
- **A new rule below another one with the same list** is told, with a button that puts it above.
- **"Applied in part"** is a result of its own: the new settings run, but the firewall, the routes or the DNS
  could not be set up, or the file of a list could not be written because `/tmp` is full. podkop tries again by
  itself; 0.8.28 said "Applied", and only its log told the fault.
- **ShadowTLS as a server by itself** is told: it needs another protocol connected through it. The cut of the
  hello is not used on it, because it breaks it.
- **SSH without `host_key`** is marked: anyone on the way can pose as the server.
- **Checks:** the UDP test asks 77.88.8.8 too, for servers inside Russia. "No internet" is said only after your
  other servers were asked. The cut of the TLS hello is not offered for a server whose hello is cut already.
  NaiveProxy over QUIC is checked over QUIC. A DNS server that is silent is told from a wrong name. An interval
  above 30 minutes no longer keeps sing-box from starting.
- **Check server** and **Find a mask** no longer freeze a server that works when its link has the fingerprint
  safari: they send the hello of Chrome in its place, as **Check server** did for ios, qq, edge and random. On some
  lines a burst of Safari's full hellos shut the server off for everybody at home for one to six minutes.
- **A subscription made to take all memory** (a server whose options are nested hundreds of levels deep) no
  longer ends podkop again and again: that server is left out, the others work.
- **podkop's own list files, deleted by something else** from `/var/run/podkop`, are written again with the next
  change of the settings. Until now that change sent all rules out directly for a minute or longer.
- **The clock without NTP** is set from the DoH servers of your list, and from 1.1.1.1 when there is none.
- **Diagnostics no longer calls a DNS server silent for one lost packet:** a plain server (UDP) is asked again
  after 1 s, as sing-box itself does. On a line that loses 5 % of the packets each way a server that works was
  red in about every tenth check.
- **install.sh** takes podkop-exp-full when your settings need it, tells in the last lines whether podkop runs
  with your settings, and keeps its output in `/tmp/podkop-install.log`.
- **A power cut right after an update** no longer leaves a broken program or an empty page: OpenWrt 24.10 kept the
  new files in the memory for up to 30 s, and now they are written before the installation ends.
- **The guide** has new chapters: what was left out, a blocked server address, a line with a small MTU, two
  uplinks with mwan3, what the server checks cost, the protocols of podkop-exp-full, and how to remove
  podkop-exp completely.

## 0.8.28 — 2026-12-21

Engine r34 (sing-box 1.14.10; 0.8.27 had r33 with 1.14.9). Through the engine:
- The uTLS fingerprints send the hellos of the browsers of December 2026: `chrome` is Chrome 155
  (what Chrome 155 to 159 send), `firefox` is Firefox 162, the new `edge159` is Edge 159, and
  Chrome's order of the extensions is drawn as Chrome draws it. Behind the Russian DPI, bursts
  of 20 and 50 connections with the hello of Chrome 133 (r33's `chrome`) froze the servers on
  three of four lines in 23 of 23 bursts; the new hellos froze them in none of 105.
- On a router without AES instructions (MIPS such as the MT7621, 32-bit ARM) REALITY now offers
  ChaCha20-Poly1305 first too, as TLS already did, because podkop-exp turns the fingerprint
  fallback on: for a REALITY server of Xray-core 25.4.30 or older, which refuses ChaCha20, the
  fallback ends on a hello with AES first. ChaCha20 and Poly1305 are also faster on 32-bit MIPS
  (the assembly of Go CL 585755 on mipsel). On an MT7621 against 0.8.27, on the same servers:
  REALITY without flow 1.84 → 2.60–3.99 MB/s down at 70–75 % less engine CPU a GB, Hysteria2
  1.85 → 3.17 MB/s down at 29–52 % less; Vision changed little. ARM and x86 are unchanged.
- A rule's UDP flow through a server whose UDP stops while its TCP works is moved: a WireGuard
  or AmneziaWG flow kept open by its keepalive stayed on such a server (430 s on a VM with r33)
  and moves to the next choice at the verdict of the UDP test (26 s after the cut).
- A test by hand of a server takes the `http://` check URL of the rule it is in, not the
  engine's default (see the rule of one server below).
The details are in
[podkop-engine's changelog](https://github.com/podkop-net/podkop-engine/blob/main/CHANGELOG.md).

- **A second package, podkop-exp-full:** the same podkop-exp whose engine also has the
  outbounds a link or an outbound JSON may name although podkop writes none of them itself:
  VMess, ShadowTLS, AnyTLS, Snell, SSH, Tor, Hysteria (version 1), and NaiveProxy on the 17
  architectures where podkop-engine-full has it (x86_64, i386, aarch64, ARMv7 with VFPv3 or
  VFPv4, mipsel 24kc and 74kc, riscv64, loongarch64). It costs flash and RAM: the package of
  x86_64 is 10.9 → 17.1 MB (installed 28.6 → 42.3 MB), that of mipsel_24kc 9.8 → 16.8 MB
  (installed 30.4 → 51.0 MB). `install.sh --full` installs it in place of podkop-exp, and
  `--slim` goes back; the free flash is checked before anything is removed, the settings stay
  and the subscriptions are set aside during the swap. With podkop-exp, a link or an outbound
  JSON of such a protocol is named in the check and the message says that podkop-exp-full has
  it (for NaiveProxy only on those architectures). The protocol field of a row offers what the
  engine of the package has. A Tor outbound JSON needs the program `tor`: without it the source
  gets no server and a warning, where the engine would not start at all.
- **Fully Routed IPs take the router's own programs too (chat 1834180):** a program of the
  router bound to an address of the field (ZeroTier's `bind` to an address of its own on the
  loopback) went by the rule only to the destinations of the rule's lists. Now its TCP and UDP
  from that address go by the rule, as the traffic of a device of the network does. What
  leaves from an address of the interface it goes out of is kept out: with 10.0.0.0/8 in the
  field and a provider's 10.x address on the WAN, the router's ordinary traffic stays direct. The
  exception is what the router sends into an interface without an address of its own (a WireGuard
  tunnel with no address): it leaves from the WAN's address, and with the WAN's subnet in the field
  it goes by the rule (on a VM, its requests through such a tunnel went through the rule's server).
  The 0.7 shell behaved as 0.8.27. On a VM: with 0.8.27, 108 packets of ZeroTier went direct;
  with 0.8.28 none did, and its 29 sessions went through the rule's server.
- **A rule of one server with check URLs of its own checks its server with them:** such a rule
  had no URL test, so nothing checked the server with the rule's URLs and a test by hand went
  to the default URL. It now keeps a URL test of its one server, which goes by the fastest (no
  loss or balance probes of a single server), and a choice the dashboard kept from 0.8.27 does
  not hold it off. A rule of one server without check URLs of its own is as before.
- **Tests by hand of the other servers take the check URLs of the settings:** when the first
  URL test of the configuration was a rule's own, the tests by hand of every other server went
  with that rule's URLs. URL tests are now matched by their tag.
- **Page:** the setting of the cipher order says what each choice does with REALITY ("ChaCha20
  first, for REALITY with the fallback" by default, "ChaCha20 first always"), and the
  description of Fully Routed IPs says which router addresses take its programs.

## 0.8.27 — 2026-12-16

Engine r33 (sing-box 1.14.9, as in 0.8.26). Through the engine: a new connection to a server
costs less CPU, because the TLS ClientHello no longer does public-key work that was thrown away
(the hello on the wire keeps its form; on a Filogic 820 that work was 1.2 ms of the 15.3 ms the
engine spends on one REALITY connection), and the log text of a DNS answer is built only when the
line is logged (a cached answer of five records took 5.75 µs and takes 0.70 µs on an arm64
server). The details are in
[podkop-engine's changelog](https://github.com/podkop-net/podkop-engine/blob/main/CHANGELOG.md).

- **A lasting connection follows the rule to its fallbacks and back, whatever the row is
  (issue #10):** when the servers of a rule stop answering and the rule goes to its fallbacks, the
  connections that have received nothing since are closed and made again through the new choice.
  This was done for proxy servers only. With Directly, an interface or a row of several servers a
  tunnel's UDP flow (WireGuard, AmneziaWG), kept open by its keepalive, stayed on the dead way for
  hours. And nothing moved back: what had gone to a fallback stayed there after the servers
  returned. Now it is the same for every kind of row, for TCP and UDP, and when the rule returns
  from its fallbacks (or from one fallback to a better one), what is still open through the worse
  ones is closed at the end of the next round of checks. Only the connections of this rule are
  closed. On a VM with checks every 30 s both flows moved to the fallback 24–26 s after the main
  way was cut and back 42–45 s after it was freed, for each kind of row; with 0.8.26 the flows
  through Directly and an interface stayed on the dead way, and none came back from a fallback.
  A TCP connection that is moved is made anew once.
- **The names of DNS servers are resolved without a setting of their own:** the field "Bootstrap
  DNS server" is gone from the page. A DNS server given by name (a DoH or DoT row such as
  `dns.google`) has its address looked up at the servers of the list given by address, DoH and
  DoT first, then UDP; then at the provider's DNS; then at 77.88.8.8 (another address: the option
  `bootstrap_dns_server` in `/etc/config/podkop`, which keeps the value it had; a value that is
  not an address gives way to 77.88.8.8, with a line in the log). 0.8.26 asked the address of the
  field, 77.88.8.8 unless changed, and the provider's DNS only behind it. When every server is
  given by address, as in the default settings, nothing is looked up. A source that gives no
  answer makes way after 1.5–1.8 s; the sources left are then asked together and the first reply
  is taken. The diagnostics and the global check ask the same sources in the same order and tell
  whose reply is taken for each name. Checked on a stand of DNS servers that go silent, lie or
  answer late (an OpenWrt container on arm64, not a router): 17 of 17 cases as designed, the
  healthy lists answer in 16–22 ms as before.
- **A DNS server whose own name is answered NXDOMAIN no longer takes DNS from the devices:** when
  the lookup of a DoH or DoT server's name was answered NXDOMAIN (a filtering resolver that blocks
  the names of public DoH servers does that), every question of every device was answered
  NXDOMAIN for as long as it lasted, and neither the next server of the list nor the provider's
  DNS was asked. Now such a server has failed like one that does not connect, and the next server
  of the list or the provider's DNS answers. On the same stand, with a source that answers
  NXDOMAIN for the server's name, 6 of 6 questions of a device were answered by the next server of
  the list or by the provider's DNS; with 0.8.26, where 77.88.8.8 answered so, none of 6.
- **The global check with a large blocking list (chat):** with adblock-fast blocking 467 000 names
  the global check ended in "Operation timed out". The check read dnsmasq's files whole, several
  times, and its time grew with the square of the list. On an x86 VM with 256 MB the check of
  0.8.26 took 22 s at 200 000 names (the page waits 19 s), and at 467 000 the kernel killed it for
  memory; now it takes 1.2 s at both sizes, and its heap stays at 3–4 MB.
- **A warning about packages that save podkop's DNS settings to flash:** podkop keeps its change
  of dnsmasq's settings in RAM (since 0.8.25). adblock-fast, adblock and pbr save the DHCP
  settings whenever these have changes, and podkop's change is written to flash with their own.
  podkop's next stop takes it out again, but a router that starts without podkop before that has
  no DNS on its network. podkop does not prevent this: the diagnostics and the global check name
  such packages (enabled at boot and switched on in their own settings) with a warning. There is
  no warning with "Dont Touch My DHCP!", where podkop changes nothing there.

## 0.8.26 — 2026-12-14

Engine r32 (sing-box 1.14.9). Through the engine: the upstream fixes of 1.14.8 and 1.14.9 (the
sniffing of UDP and QUIC bounded, the HTTP/2 and gRPC lite transports no longer leak a goroutine on
a failed dial, the TLS fragment after a HelloRetryRequest), and the program is 1.2–1.4 MB smaller
(about 0.5 MB compressed, as in the package): the engine leaves out code podkop never configures,
such as D-Bus, kernel TLS and the port mapping of a Hysteria2 realm. The details are in
[podkop-engine's changelog](https://github.com/podkop-net/podkop-engine/blob/main/CHANGELOG.md).

- **Big-endian MIPS routers no longer spin at rest (issue #8):** podkop is built with Go 1.26.12
  (0.8.25: 1.26.9). On big-endian MIPS (ath79, such as the QCA95xx and AR71xx routers, lantiq,
  realtek) Go 1.26.9 turned every wait on a timer into a spin (golang/go#82147): an emulated
  big-endian OpenWrt with 0.8.25 used 24–30% of its CPU at rest, and the same 0.8.25 built with
  Go 1.26.12 used 0.5–1.3%; a report gave 18% of a real QCA9533. Little-endian MIPS (mipsel, such
  as the MT7621), ARM and x86 were not affected.
- **Less CPU at rest:** the engine's memory guard of 0.8.25 read the memory every second. Now it
  reads it every 10 s once no connection has carried a byte, and none has come, for 10 s, and the
  first byte or connection wakes it at once. At rest on an emulated mipsel router podkop used
  0.37% of a core and made 846 system calls a minute, against 0.83% and 5379 with 0.8.25's guard;
  on the emulated big-endian router 0.16–0.67% and 859 against 0.56–0.95% and 6702. Paused
  downloads that fill the memory after a rest are still seen within 1–2 s. Memory that something
  else takes while every connection is quiet is seen up to 10 s later.
- **A rule that is off no longer routes its devices through the engine (chat):** the devices
  "routed whole" of a rule that is off, or that has no server yet, were still marked by the
  firewall, as 0.8.20 did, and their traffic went through sing-box only to leave directly: off the
  router's flow offload, every packet through its CPU. Such a rule now marks nothing. A rule
  whose servers come later is marked then: every apply rebuilds the firewall.

## 0.8.25 — 2026-12-10

Engine r31 (sing-box 1.14.7). Through the engine alone: Hysteria2, TUIC and XHTTP over HTTP/3 no
longer stop for every device when a few downloads are paused; the URL test leaves a server that
freezes connections after some 16 KB, one that is throttled, and one whose line went down; a DNS
question that cannot be resolved is answered at once, so dnsmasq no longer runs out of its places
during an outage; when the memory runs short the engine closes the connections idle longest
instead of being killed; a list that failed to download is tried again after 5 s, up to every
30 minutes, and at once when the network changes; a long download through the server in use no
longer makes the group switch within its first 5 minutes. The details are in
[podkop-engine's changelog](https://github.com/podkop-net/podkop-engine/blob/main/CHANGELOG.md).

- **dnsmasq's settings are no longer written for podkop:** podkop points dnsmasq at itself with a
  change kept in RAM (`/tmp/.uci`) that is never committed. `/etc/config/dhcp` keeps your own
  settings, and LuCI's DHCP page shows them. podkop's own stop no longer writes an empty dhcp file
  on a full flash (0.8.24 did, and after a reboot the LAN had no DNS and no DHCP): what it gives
  back is written whole or not at all, and on a full flash it stays in RAM until there is room.
  A power cut leaves nothing to give back. A take-over that 0.8.24 wrote into the file is taken
  out at the first stop. Installing a package that brings settings of its own (any luci-* or
  dnsmasq package) commits the staged change through OpenWrt's install script; podkop's next stop
  or reboot cleans it. Another program's `uci commit dhcp` on a full flash can still empty the
  file, as it can without podkop.
  dnsmasq now keeps 1000 questions waiting while it asks podkop (150 before: right after a
  restart at 40 questions a second only 16 of 30 were answered); a smaller number of your own is
  kept and given back. A dnsmasq that does not run while it is pointed at podkop is started again:
  procd gives it up when it keeps failing at its start (with `/tmp` full at a restart of podkop it
  cannot write its settings), and one stopped by hand is started too; one disabled in its settings
  (`option disabled '1'`) is left alone. On a VM it ran again 17 s after `/tmp` was freed, and
  5 minutes after a stop by hand; while it keeps failing, podkop tries once in 5 minutes.
- **Routing and the firewall table come back by themselves:** a firewall restart (by hand, by a
  script, by an upgrade of firewall4) deleted podkop's table, and the lists' sites failed until
  the next ifup or a restart of podkop. Now the table is put back within a second of each
  firewall start (an fw4 include, `/usr/share/podkop/fw4-include.sh`), and every 30 s podkop
  checks its table, its routing rules and routes and dnsmasq's settings and puts back what is
  gone. The check costs under a millisecond on an x86 router and 6.5 to 38 ms on an emulated MIPS 24Kc.
  Removing the package, or going back to an older release with opkg, removes the include.
- **Other DNS records of the names of the lists:** FakeIP answers address questions (A, AAAA)
  only. MX, TXT, SRV and the other types of a listed name failed; now they go by the new setting
  *Other DNS records of the names of the lists*: an empty answer (the default), the DNS servers of
  the settings, or one DNS server asked through the servers of the name's rule. SVCB is refused
  for every name, as HTTPS already was (the same record in its general form).
- **The router's answers to connections from outside are no longer intercepted:** with a rule
  whose subnet list holds the address of someone who opened LuCI, ssh or a VPN server of the
  router from the WAN, the router's IPv4 answers went to sing-box and the connection timed out.
  IPv6 has worked so since 0.8.20.
- **Nothing to the router itself goes through the proxy, IPv4 too:** a device routed whole sent
  even what it addressed to the router's public address through the server, so the router's page
  and port forwards opened by that address (NAT loopback) failed for it; a list whose subnets held
  the router's address did the same for everyone. A redirect of fw4 to another address still does
  not apply to a device routed whole (the guide says so).
- **fw4's SYN-flood limit no longer throttles podkop:** the connections podkop takes are input to
  the kernel, and fw4 counted every new one against its limit of 25 a second (on a VM with 50
  connections at a time, 440 of 744 SYNs were dropped). podkop's connections are accepted before
  the limit and before the zones.
- **Guest networks reach the lists' sites:** dnsmasq gives FakeIP answers to every network it
  serves, so a device of a network that is not a source got an address nothing took. Such
  traffic now goes out directly by the name the address stands for, as without podkop, for a
  network whose firewall zone forwards to the WAN (or another uplink). A network whose zone does
  not (an isolated network, one let out only into a VPN zone) is left to its zone, as before; a
  change of the zones counts after a firewall reload. A network held to a VPN by pbr rather than
  by a zone still goes out directly for those names.
- **What podkop takes while its engine restarts is refused at once:** between two sing-box runs
  (an apply that needs a new one, a crash until procd starts podkop again) the connections podkop
  marked were delivered to the router itself, where they waited without an answer (on a VM a
  connection to port 22 of a FakeIP address timed out) or could meet a service of the router that
  listens on all addresses. They are refused now (a TCP reset, an ICMP port unreachable), and the
  application tries again.
- **"Directly" with fallbacks (chat):** a rule whose only server row is Directly and which has
  fallbacks goes directly while that works and through the fallbacks when it does not (on a VM:
  through the subscription 13 s after the direct way was cut, directly again 2 s after it came
  back, with checks every 30 s). Before, the Directly row was left out and such a rule always went
  through the fallbacks. Give such a rule a check URL of its own: a common one may still answer
  directly when the rule's sites no longer do. Directly next to real servers stays left out.
- **Check URLs of a rule's own (new):** Rules → a rule → *Server check URLs of this rule*. A server
  that answers the common check URLs but does not reach the sites of a rule (a local bypass tool
  whose strategy stopped working for them) was never left; with the rule's own URLs it is. Test
  latency on the dashboard checks such a rule's servers with its own URLs too.
- **UDP is judged apart from TCP:** a server whose TCP works and whose UDP does not get through
  (a Shadowsocks server behind a TCP-only firewall, a proxy with its UDP relay off) no longer
  carries the rule's QUIC, calls and games while another server's UDP gets through.
- **A server chosen by hand takes the open connections:** a choice on the dashboard (or in YACD)
  now closes the connections of the rule, and the applications open them again through the
  chosen server. Before, a stream opened earlier kept running through the old one.
- **The cipher order on routers without AES:** on a CPU without the AES instructions (MT7621 and
  other MIPS, 32-bit ARM) the chrome and edge fingerprints offer ChaCha20 first to TLS servers, as
  the browser does there; REALITY keeps the usual order, since the REALITY of Xray 25.4.30 and
  older refuses such a connection. Settings → *Cipher order of the Chrome fingerprints* (shown on such routers only) keeps
  the desktop order, or takes ChaCha20 first for REALITY servers that are newer.
- **The hello-cut check, after the reports on 0.8.24:** a cut try that got no TCP connection was
  counted as "the cut does not help" without having tried it; now the window says the cut could
  not be tried and to check again in 3 minutes. When the first cut hello gets no answer and time
  is left, the check tries the cut once more (on the blocking ISPs measured in November, 4 of 112
  first tries failed and all 4 second tries passed). The log names what each try met.
- **A throttled server is told:** the check of a server reads r31's download test: a download
  that comes whole but slower than 20 KiB/s after its first 20 KiB is "throttle", with its rate.
- **Subscriptions:**
  - a list none of whose servers this build can use (an unknown scheme, a protocol the slim build
    leaves out) no longer replaces a list in use: every rule of the subscription refused its
    connections for up to a day. The page says why the new list was not taken;
  - an apply of a new list that failed is tried again after 1, 2, 4, 8, then every 10 minutes;
    when its new sing-box did not come up and the one before runs again, it waits for the next
    change of a list or of the settings instead (each try stopped the traffic for a moment);
  - a list served as `text/html` is read as a list (it gave "page" and 0 servers);
  - sysupgrade keeps the lists, so a provider reachable only through its own servers still works
    after it (0 servers before);
  - after a power cut, a download that failed before the WAN or the clock was up is tried again
    when they come up, not 10 minutes later; a clock check that failed is run again then too. A
    provider that answered (a refusal, HTTP 429, a page) keeps its pause;
  - a list kept by another sing-box build is checked again at load, and a server this one cannot
    build is left out instead of refusing the whole configuration at every start.
- **A community list gone from allow-domains no longer stops podkop:** a rule naming a list that
  the latest release dropped made the backend refuse all the settings, at the next apply or boot.
  Now the list is taken from the last release that had it, with a warning to choose another; a
  name no release has is left out of its rule with a warning, and the rest runs.
- **Values sing-box refuses no longer stop podkop:** a DNS rewrite TTL such as `60s` or `1.5`, an
  excluded address written by hand, and a mask (a spoof) on a server whose hello has no host name
  made sing-box refuse the whole configuration at every boot. They are read as they can be or left
  out with a warning; *Find a mask* says why it cannot be used on such a server.
- **The cache file:**
  - when engine r31 has to move the cache to RAM (a read-only or full flash, jffs2) or run
    without one, the dashboard's services card and the global check say so;
  - a cache path in RAM in the settings is named on the dashboard, in the global check and under
    the Cache File Path field: after a reboot the lists' names get their real addresses until the
    lists are downloaded again, and the FakeIP addresses and the dashboard's choices are lost.
    podkop 0.8.8–0.8.24 wrote `/var/run/podkop/cache.db` when they converted the settings of
    podkop 0.7, so many routers have it without anyone choosing it: choose Flash to keep them.
    Settings converted from 0.7 from now on get the flash path;
  - a `/tmp` full of data no longer keeps podkop from giving the router back after a crash, nor
    makes it refuse the settings.
- **Issue #6:** with YACD on and no YACD devices (settings converted from podkop 0.7 have none),
  Save & Apply failed on every tab.
- **YACD's guard no longer drops sites on port 9090:** with YACD on, a connection of a device
  outside YACD's interfaces to port 9090 of a site of the lists was dropped as if it asked YACD.
- **"Download the list":** the button of a subscription was "Load", which the Russian LuCI showed
  as «Нагрузка» (luci-base's word for the load of the processor).
- **A correction to 0.8.24's notes:** a server connected through another server by a treatment
  is not checked again on its own: its tile keeps the verdict that led to the treatment. Remove
  the treatment to see whether it works directly again.

## 0.8.24 — 2026-11-29

Engine r30 (sing-box 1.14.6).

- **The hello cut (new):** for a server whose ClientHello the network drops whole (the verdict "no
  TLS"/hellodrop on the dashboard), the verdict window offers "Cut the TLS hello into small
  records": the hello goes in TLS records of 11 to 23 bytes, written in two TCP pieces, as Xray's
  finalmask cuts it. Where two ISPs dropped the hello of some servers, this form passed 165 of 168
  times; record_fragment passed none there. A source has the same as an option (Servers → a source
  → Cut the TLS hello of its servers), for a subscription whose links cannot be edited: its
  servers with TLS over TCP get it, except one with a finalmask of its own or a treatment chosen
  on the dashboard. Only for a server reached directly: through another source, an interface too,
  the engine has no dialer of the server's own to cut with.
- **The check of a server tries the cut:** when a server's hello gets no answer, "Check server"
  tries it once more cut and says whether that got through. The window offers the cut when it did
  (also when your other servers get no answer from the server either), and not when it did not.
  When another server of yours reaches the server (the verdict "no path"), the window offers the
  cut first and connecting through that server second; 0.8.23 offered only the latter there, so
  on a router with other working servers the cut was hardly ever offered.
- **The tile shows the server as it works after a treatment:** once a treatment is applied or
  removed, the server is checked again on its own, and its tile shows the outcome within seconds.
  Before, the verdict that led to the treatment stayed (a red "no TLS" next to "bypass: hello cut")
  until traffic went through the server, which a rule that does not use it never sends.
- **Two masks of a provider's Xray configuration in Xray's order:** the masks of a server and of
  the dialer it goes through (`dialerProxy`) are read in the order Xray applies them, the order
  engine r30 reads a list in; with engine r29 a list of two masks (tlshello, then 1-1) sent the hello
  whole, and behind a block of whole hellos the server failed with "no TLS".
- **The global check always gives its report:** with dead servers or the provider cut off it ended
  with "Failed to execute!" once it ran past the 19 s the page waits. Now the report comes within
  14 s of the start of the check: an outbound not tested by then is shown as "⏳ not tested in
  time", its test goes on in the background, and its line is filled in on the page when it ends
  (the dashboard shows its delay too). When the check fails all the same, the message says why
  (what the program printed, or that the page stopped waiting).
- **Test latency of an interface works again:** a rule whose server is an interface source (WARP,
  AmneziaWG and other tunnels) got no delay from the dashboard's Test latency since 0.8.21, and
  its tile stayed at N/A; in a rule with other servers too, the interface was left out of the
  test. A rule with one server and no fallback is still not tested in the background: it has
  nothing to choose from, so its tile shows a delay only after Test latency, the diagnostics or
  the global check.
- **Community lists from allow-domains' latest release:** the backend asks GitHub for the lists of
  the latest release of [allow-domains](https://github.com/itdoginfo/allow-domains) (its `.srs`
  files) when it has none kept, at the lists' update interval (a day by default) and with
  `podkop list_update` (directly, or through the way the lists themselves came last: no idle rule
  is woken for it; after a failure, an hour later, or within minutes while settings wait for a list), and keeps them in `/usr/share/podkop/community_lists.json`; the rule's
  Community Lists offers them. A list the release adds is offered by its name and can be chosen
  with any other, Russia inside too, with no new podkop; the lists the page knows keep their names
  and rules (one regional list, the lists Russia inside holds). Google Meet is among the built-in
  names now. Until the release was asked for once, the built-in names are offered. Settings that
  name a list neither built in nor of the release are refused as before; when a later release has
  it, they are applied again.

## 0.8.23 — 2026-11-25

Engine r29. In the server choices that count loss (avoiding loss, balance) the loss checks run only
while the servers are in use; an idle fallback downloads nothing for them (r28: 2 to 3 MB an hour for
each rule at the defaults). A group that comes into use starts with checks of 1 MB, so loss decides
in seconds after a switch instead of hours, and a group that was idle checks its servers at its
first connection again (the check was skipped until an interval later, in 0.8.22 as well). A balance not in use keeps one choice and stops
rechecking its servers each round. An HTTP proxy connection kept alive across a restart no longer
answers one "502 Bad Gateway".

- **The choice among the fallbacks (new):** Rules → a rule → Fallback → Fallback choice. **In order**
  (the default, as before) uses a row only while nothing before it answers. **Fastest**, **Fastest,
  avoiding loss** and **Balance between the best** choose among the servers of all the rows
  together; Directly or Block then comes last, wherever its row is. While the servers of the rule
  answer, the loss of the fallbacks is not checked. The dashboard shows the fallbacks as one tier
  named by the choice; the global check tells what loss and balance have counted.
- **Protocols of the rows (new):** a row of Servers or Fallback takes only the servers of the chosen
  protocols (VLESS, Trojan, Shadowsocks, Hysteria2, TUIC, SOCKS, HTTP), with the words of its names as before. Links and JSON count as their protocol; an
  interface has none and is always taken. The list in the window counts what is chosen. A name that
  is no protocol warns in the log and takes nothing.
- **The Servers list shows the traffic of a subscription without a limit** ("1.2 GB, no limit").
  Subscriptions with a limit were already shown.
- **A bar when the page and the backend are of different versions (new):** after an update the
  browser may keep the old page. The bar says which is older and reloads the page past the cache
  (Ctrl+F5 does not do it in Chrome). It is not shown when the versions are the same or not known.
- **Settings are written safely:** the backend replaces `/etc/config/podkop` as a whole, under the
  lock of `uci`. With no room left on the flash, the 0.7 → podkop-exp upgrade could leave an empty
  settings file (`uci commit` does that on a full flash); now the file stays as it was, and the
  conversion runs when there is room. The copy of the old settings is made whole or not at all; when
  it cannot be made, nothing else is changed. `option x` without a value no longer makes the backend
  refuse the file.
- `podkop migrate` does what the upgrade script did with the settings, in the same order and under
  the same conditions. Checked on 940 settings files against 0.8.22 on OpenWrt 23.05, 24.10 and 25.12:
  910 the same on each, the same 30 differ in corners (files LuCI cannot read, an owner or a
  symlink kept as it was, changes not yet committed).
- Fixed: `podkop subscription_update` before the settings could be read ended the backend; "update
  all" without a subscription could stop it for good when the caller was gone; the user of a torrent
  client on the router that went away was not noticed until a network event.
- For developers: the commands of the backend are one table the help, the dispatch, the methods on
  ubus and the page's `run` are made from; `run` asks the backend without its socket. The
  supervisor has its subscriptions, its BitTorrent and its block detector as parts of their own. The
  recordings of 0.8.22 hold byte for byte but for the intended changes.

## 0.8.22 — 2026-11-24

Engine r28, as 0.8.21.

- **Saved, applied, and what came of it (new):** a bar above the tabs. When changes are saved but
  not applied (the Save of a window or of the page keeps them only), it reads "Changes saved but not
  applied: N" with Save & Apply, Show and Revert. After Save & Apply it reads what the router did:
  "Applied 12:03: sing-box runs the new configuration", or "Not applied" with the reason, for
  example two mixed proxies on the same port. `podkop get_status` gives the same: whether the
  backend runs, since when, and what the last start or change of the settings came to.
- **The way back to podkop 0.7 works again:** the copy of the settings kept for it
  (`/etc/config/podkop.pre-0.8.8`) was taken after the upgrade had changed them, and podkop 0.7 put
  back from it routed nothing (no `config_path`). The copy is now the file as it was. Checked on
  OpenWrt 24.10 and 25.12: 0.7.24 → podkop-exp → 0.7.24 routes again. The copies kept by earlier
  releases stay wrong: after putting one back, run `uci set
  podkop.settings.config_path=/etc/sing-box/config.json; uci set
  podkop.settings.cache_path=/tmp/sing-box/cache.db; uci commit podkop` before installing podkop.
- **An interface source offers the tunnel of any program:** the tun of a VK TURN client such as
  CSQTT, or of a VPN client, was left out of the list unless its name began with tun, wg, ovpn…; any
  tunnel the router has now is offered, whatever its name. The list is read again each time the
  window opens, and a tunnel that is not up has to be typed by name, as the field says now. The same
  goes for the output interface in Settings.
- The community list Block is called Block in Russian too (it was "Блокировать", the action).
- **Subscriptions:** the page waiting for the download of a subscription that was removed or given
  another address meanwhile is answered at once (it waited up to 170 s). **Update now** runs inside
  the backend instead of starting a program for each click. Subscriptions due at the same time start
  in the order of their names.
- **`podkop device`** reads the rules the planner itself makes instead of a copy of their order. It
  tells a router without IPv6 (the IPv6 of a device then goes past podkop), says the reason when the
  settings cannot be used, and says that from an IPv6 address a rule of lists takes the connections
  to the IPv6 subnets of its lists only (the names of the lists get FakeIP IPv4 addresses).
- The log says that a subscription asked differently is downloaded again in 10 to 25 s (it said
  10 s), or as soon as the download under way ends; the line of a configuration names the LAN it
  takes when no source interface is set (br-lan). The installer counts every feed the router reads
  (it said "0 of them" for feeds outside distfeeds). `show_sing_box_version` is in the help.
- For developers: the tests run on every push and pull request (with nftables and iproute2 for the
  firewall's, the race detector on every package that starts goroutines, ShellCheck of every
  script). New tests record byte for byte what the planner builds (649 sets of settings, 597 of them
  0.7's after conversion), the nftables table and the routes in the kernel, the supervisor's course
  in 17 scenarios and the answers the page reads, and hold the ways into sing-box, the imports
  between the packages and the lists of commands. Under them the inner structure was reworked with no
  change to what they record: one tail for the applies, one exit for a downloaded list, the hooks of
  the BitTorrent module and the version of sing-box passed in instead of set globally, one intent of
  the router for the planner and the firewall, the types of the socket's answers below it, the
  helpers in one place each.

## 0.8.21 — 2026-11-22

Engine r28. A server whose link pins its certificate (`pcs`, `pinSHA256`) or names others to
verify it by (`vcn`) is now checked as Xray checks it; r27 checked it against the system roots
only, and a server with a certificate of its own failed. The hello cut a link sets (`fm`) is
applied, and Hysteria 2 links with port hopping (`udphop`) or gecko are read.

- **A rule for chosen devices (new): "Only for devices"** on the Main tab of a rule, IPv4 or IPv6
  addresses and subnets. The rule then takes the traffic of these devices only, and the rest of its
  conditions stay as they are: any of its lists. The other devices go on to the rules below, and
  directly when none takes them. For example, YouTube through the servers on the TV only, with a
  rule with Block below it for the other devices. The DNS answers stay the same for every device;
  the rule's mixed proxy is not limited by the field, and the router's own traffic is normally not
  taken. The page offers the devices the router knows; `podkop device <address>` lists the rules
  that take a device. Fully Routed IPs that sing-box cannot read are left out with a warning
  instead of refusing the whole configuration.
- **A login for the mixed proxy of a rule (new):** a user name and a password on the Extra tab, for
  SOCKS5 and HTTP; **Generate** fills in a random password. Without them the proxy stays open to
  every device that reaches its port, as before. The global check, `show_config`,
  `show_sing_box_config` and podkop's log hide the login; the global check tells for each proxy
  whether it listens and whether it asks for a login.
- **Ask as and extra headers of a subscription (new):** some providers give the servers only to
  the apps they name and send podkop a web page or notes. **Ask as** chooses the app the
  subscription is asked as: podkop (as before), Happ, INCY, sing-box (SFA) or another User-Agent
  typed by hand. **Load** shows what the provider sends to it.
- **Servers from Xray JSON and sing-box JSON (new):** podkop now reads the servers of a
  subscription that comes as Xray configurations (what Remnawave and other panels may send to Happ
  and INCY) or as a sing-box configuration (what they send to SFA), whatever it was asked as. Only
  the servers are taken: the provider's rules, DNS, balancers and groups are not used. A server the
  provider connects through another one is connected directly, with a note. Settings that sing-box
  cannot use are named in the server's notes. The window and the global check say which form was
  read.
  - The links of these servers are made by podkop and may read differently in other apps.
  - Clash YAML is still not read, nor are links encrypted for Happ (`happ://crypt…`); the window
    says so.
  - The router still sends its own device identifier (HWID) and device headers, which cannot be
    set here, nor can the client's address or the headers of the connection. The values of the
    extra headers are hidden in the global check and the log; on a redirect to another host they
    are not sent. A pasted `incy://import/…` link gives its address.
- **Test latency** no longer asks only www.gstatic.com: one server is tested with the first server
  check URL of the settings, and with the next one when it does not answer; a rule of several
  servers runs a round of its own server check. The direct line of the global check and of
  Diagnostics asks all the check URLs at once and names the ones that do not answer.
- **Diagnostics, the version:** "Outdated" no longer shows right after an upgrade. The release
  GitHub names is kept for the version of the page that asked, and the versions are compared in
  order: **Latest**, **Update available: vX** or **Test build**.
- **Install script:** every question comes before the first change, so "Nothing was changed" is
  true when you answer no; the question names the packages it removes and why, and says that your
  podkop settings stay. New options: `-y` (yes to the questions), `--release X.Y.Z` (that release,
  an older one too, 0.8.8 or newer), `--from DIR` (package files downloaded on a computer, when
  GitHub's API refuses: it allows 60 requests an hour from one address). GitHub's refusals are told
  apart; a download fails with a hint when api.github.com resolves to podkop's FakeIP.
- **Fixed:** a final answer of the provider on the direct way (such as a 404) no longer counts as a
  failure of that way, which made the next download of the subscription start two ways at once.
  Turning a rule's mixed proxy off no longer clears its port.
- **Downgrade to 0.8.20:** it ignores the new options. The mixed proxy with a login is then open
  to every device that reaches its port, a rule "Only for devices" takes every device, the
  subscription is asked as podkop, without its headers, and the servers of Xray JSON or sing-box
  JSON are not read; the global check and `show_config` of 0.8.20 print the login and the headers
  unmasked. `install.sh --release` says so before it
  installs an older release.

## 0.8.20 — 2026-11-19

Engine r27, as in 0.8.19.

- **IPv6 through podkop: the setting "IPv6 traffic".** **Past podkop** (the default, as before)
  or **Through podkop**: IPv6 to the IPv6 subnets of the lists (your subnet lists, lists by link,
  community lists that have IPv6) goes by their rules as IPv4 does, from the devices of the LAN
  and from the router itself. The names of the lists are not affected: they get FakeIP IPv4
  addresses, and the server resolves them in either family. A rule needs a server with IPv6 for
  its IPv6 subnets. Devices routed whole are routed by IPv4 only. A router without IPv6 (no
  `::1`) ignores the setting and says so in the log.
- **The setting "Addresses in DNS answers"**, for names outside the lists: **Prefer IPv4** (the
  default, as since 0.8.4: an IPv6 address only for a name without IPv4), **IPv4 only** (as podkop
  0.7) or **IPv4 and IPv6** (the device chooses). The names of the lists get a FakeIP IPv4 address
  in every mode, never an IPv6 one.
- **IPv6 addresses are taken** in your subnet lists (dropped before), DNS servers and the
  bootstrap server (`[2001:4860:4860::8888]:853`, or bare without a port) and Routing Excluded IPs.
  Proxy links with `[IPv6]:port` were taken already.
- **Global check:** a section on IPv6 (the router's IPv6, the two settings, the inbound and the
  routing of IPv6, a DHCP section that relays the provider's IPv6 DNS server to the devices), and
  the chains of other programs that write the conntrack mark.
- **Fixed: Tailscale with the BitTorrent setting.** With Tailscale 1.96 or newer (OpenWrt 25.12
  ships 1.104) and BitTorrent set to anything but "As the other traffic", UDP through podkop (QUIC,
  calls, games) lost most of its packets: Tailscale copies one byte of a connection's conntrack mark
  into the packet mark, writing the whole mark, and podkop kept its BitTorrent bits in that byte.
  They are elsewhere now. On the stand with Tailscale's rules: 1 of 12 UDP datagrams came back
  through the proxy with 0.8.19, 12 of 12 now.
- **Fixed: the routing mark of an interface source** (for pbr): the connections of such a source to
  the subnets of the lists came back into podkop, since the source's mark takes the place of
  podkop's own. They go out now; a mark with podkop's bits (0x100000, 0x400000) is refused.
- **Fixed: the dashboard took part of the page's width.** In most themes (Bootstrap, OpenWrt2020,
  Argon, Aurora and others built the same way) the dashboard of 0.8.19 was as wide as its content,
  not as the page: with short server names it took two thirds to three quarters of a desktop
  screen, its right side empty. It now takes the whole width in every theme, and so does the
  diagnostics tab (narrow on a tablet the same way, in earlier versions too).
- **Install script** (already on the site since 0.8.19 came out): the output of every command is
  shown as it comes, with download progress; a silent command gets a "still waiting" line every
  30 s and, after a minute, what to check. `--no-ru` installs without the Russian translation and
  without the question, `--ru` with it.

## 0.8.19 — 2026-11-19

Engine r27.

- **Dashboard on phones and in other themes.** The BitTorrent card was a table that did not fit: on
  a phone its last column (sent) was out of sight, and in the themes Aurora and Argon it widened
  the whole dashboard past the screen. Its rows now wrap: where it is narrow, the numbers go under
  the name. "Sent" comes first, and there is a total. The grids of the dashboard follow its own
  width, not the window's. Checked in Bootstrap, Material, OpenWrt2020, Argon and Aurora, from 360
  to 1280 px.
- **BitTorrent statistics for a client that seeds.** Connections from outside (a port forward,
  UPnP) were counted only when the client answered with a plaintext handshake: encrypted ones
  never, and with flow offloading none. They are counted from their first packet now; on the stand
  the card matched the capture for plain, encrypted and uTP connections, with software flow
  offloading on and off. After a
  restart of podkop, connections already open count from then on, not with their whole life.
- **BitTorrent, clients that hide (new, off by default):** "Find clients that hide", for Block and
  "Through the servers of a rule" on the whole LAN. A client with no DHT, uTP and peer exchange and
  with encryption required went through the block of the whole LAN untouched. A device that opens
  connections to many new addresses on uncommon ports at once now has its connections checked;
  after three confirmed handshakes it is treated as a client and its earlier connections are
  closed. On the stand (containers) clients set up this way downloaded nothing under Block; aria2
  also with software flow offloading. Hardware offloading and real routers were not tested. Not
  found: a download whose tracker names about 20 peers or fewer, and connections that peers open
  to such a client from outside. An I2P router is taken for BitTorrent.
- **BitTorrent, a client on the router itself (new):** "Torrent clients on the router itself"
  names the user the client runs as (`transmission`, `aria2`); all the traffic of that user
  follows the mode. Before, the modes did not reach the router's own programs.
- **BitTorrent, fixes from the review of 0.8.9–0.8.18:**
  - with BitTorrent on and 5 to 7 groups of ports in the lists, the firewall table failed to load
    ("no buffer space available");
  - in Block, a device not seen before with a client set up by hand passed 2–3 MB before it was
    told: it is judged at its third handshake at once;
  - a tracker's answer that named a site's address on port 443 sent the devices' HTTPS to it past
    the proxy, or dropped it in Block: a peer on such a port is taken by its handshake only;
  - 3 of 65536 DNS queries looked like a uTP connect and made their device a client;
  - SIP over TCP and PostgreSQL without TLS on a device running a client were taken for
    BitTorrent;
  - a seeding client's announces to an HTTP tracker went through the rule's server; the peers of
    an announce to a known tracker are now learned from its reply;
  - the detector's sets have sizes (about 9 MB of kernel memory at most, 30–45 MB before); a full
    set is told on the dashboard and in the global check; packets with made-up source addresses no
    longer make devices.
- **A rule chosen for BitTorrent that is switched off or deleted:** BitTorrent then goes as the
  other traffic, and only the log said so. The selector marks such a rule, the field warns, and
  the dashboard card says why.
- **"Find a mask" and the block detector:** an answer of any length no longer fills memory; a
  failed search no longer stays "running".
- **Guide:** a BitTorrent chapter, with what it cannot do.

## 0.8.18 — 2026-11-17

Engine r27.

- **BitTorrent, clients set up by hand** (uTP off, encryption required, no DHT, an HTTPS
  tracker): their connections to peers in your lists went through the rule's server in "Past
  podkop". Fixed in three places:
  - the encrypted handshake is confirmed even when the client sends its third message late, as
    Transmission and qBittorrent do;
  - a connection opened before podkop knew the device runs a client is checked as well, and is
    taken as BitTorrent once it knows;
  - three confirmed handshakes with different peers are enough to tell such a device.
- **BitTorrent, trackers:** an HTTP tracker on an uncommon port is BitTorrent from the device's next
  announce on, as UDP trackers are. A connection to the router's own address is never taken for
  a peer.
- **BitTorrent statistics:** connections podkop does not handle are no longer shown as "through
  sing-box". The dashboard tells checks with no answer from the other side, and has **Reset**.
  The global check warns when the DHT and the UDP trackers get no answer at all.
- **For testers:** `podkop bittorrent_record [minutes] --reset` writes a report of the router, CPU,
  memory and BitTorrent traffic with no addresses in it. The debug log gives the reason of every
  check. A restart of podkop keeps the devices, peers and trackers it knew.
- **Issue form:** fields for the global check and the BitTorrent report.

## 0.8.17 — 2026-11-17

Engine r27.

- **BitTorrent, rebuilt.** The router decides about a client's connection by its first packet.
  What it cannot tell goes through podkop's own module in sing-box: the module learns the peers
  from the answers of trackers and the DHT before the client gets them, and it checks connections to
  uncommon ports by the encrypted BitTorrent handshake. With "Past podkop" in our tests, aria2,
  Transmission and rTorrent went 99.9–100 % straight to their peers (0.8.16: aria2 2.4 %,
  rTorrent 0 %).
- **BitTorrent, Block:** connections of other programs are no longer cut by the look of their first
  data. 0.8.16 cut Shadowsocks 2022, VMess, obfs4 and others.
- **BitTorrent, through a rule:** can also apply to the whole LAN (the new field "Whose BitTorrent
  goes through the rule").
- **BitTorrent statistics** on the Dashboard and in the Global check: traffic by kind (DHT, uTP,
  TCP, incoming) and by the way it went. The router's own counters are read every 5 s.
  `podkop bittorrent_stats` gives the same as JSON.
- **Limits:** IPv4 only. aria2 makes a closed encrypted connection again without encryption; with
  "Past podkop" the provider then sees plain BitTorrent.

## 0.8.16 — 2026-11-15

Engine r27.

- **BitTorrent:** a new setting for the BitTorrent traffic that podkop would take: "Past podkop",
  "Block" (only what podkop takes, or the whole LAN) or "Through the servers of a rule". New
  dependency: `kmod-nf-conntrack-netlink`.
- **Server choice:** "Fastest, avoiding loss" and "Balance between the best" count the loss of
  Hysteria2 and TUIC servers by the packets of their QUIC connection. Before, these servers were
  chosen by their delay alone.
- **Fixed:** port forwarding to a device in Fully Routed IPs.

## 0.8.15 — 2026-11-14

Engine r26.

- **Downloads:** when lists and subscriptions do not come directly, they come through the servers
  of the rules. The way that worked last time is tried first, and at most three ways run at once.
  In our tests a list came in 12 s; 0.8.14 had not got it after 180 s.
- **Servers:** a source can be kept out of downloads ("Do not use for downloading lists and
  subscriptions").
- **Treatments against a block:** a mask in a server's own link no longer stops the settings from
  applying, and a treatment no longer goes through a server that is itself connected through
  another one.
- **Block detector:** finds a Shadowsocks limit also when the cut falls inside an encrypted chunk.
- **Engine r26:** hysteria2 uses 34 % less CPU per gigabyte on routers without AES (MT7621); DNS
  uses less CPU per query.

## 0.8.14 — 2026-11-12

Engine r25.

- **Treatments:** "Find a mask" also tries names from public whitelists. Their addresses are in
  Settings ("Addresses of the lists of masks").
- **Lists:** they download by themselves, directly and then through the servers of the first three
  rules. The setting "Download Lists via Proxy/VPN" is gone.
- **Dashboard:** "Test latency" shows its result next to the median.
- **Fixed:** "Connect through <server>" through a server of the same subscription. A mask is no
  longer offered for a server without TLS.
- **Engine r25:** after one server of a DNS group times out, the group asks the rest at once.

## 0.8.13 — 2026-11-12

Engine r24.

- **Treatments against a block, per server.** The check window offers a treatment that fits the
  verdict: a mask of a whitelisted site for "limit", a split ClientHello for "freeze", "Connect
  through <server>" for "no path from here". A treatment is tied to the server, not to its name,
  and is kept in `/etc/config/podkop` (`cure` sections).
- **Engine r24:** `fragment` and `record_fragment` now work on REALITY (before, they were silently
  ignored).

## 0.8.12 — 2026-11-07

Engine r23 (not published as a podkop-engine release; its changes are in r24).

- **Recovery:** the separate guard service is gone. procd restarts a backend that crashed. From the
  fourth crash in a row, the router gets its own DNS back and the backend is tried again after 1,
  2, 4 … 60 minutes.
- **dnsmasq:** forwardings for single domains (for Tailscale, `/ts.net/100.100.100.100`) are kept.
  The global check warns when a forwarded domain is also in podkop's lists.
- **Subscriptions:** a provider that does not answer is reported in one line.

## 0.8.11 — 2026-11-06

Engine r23 (not published as a podkop-engine release; its changes are in r24).

- **Server choice of a rule** ("Extra" tab): "Fastest"; "Fastest, avoiding loss" (small
  downloads through the servers measure their loss); "Balance between the best" (devices are
  spread over the best servers). The loss is shown on the dashboard. The global check has a
  "Server choice" section.
- **Subscriptions:** "Update now". The update interval a provider asks for applies at once.
- **Names:** the log, YACD and the global check show the names of servers and rules instead of
  src1/src2.

## 0.8.10 — 2026-11-04

Engine r22 (not published as a podkop-engine release; its changes are in r24).

- **DNS after a reboot:** dnsmasq is set to ask podkop before it starts. If dnsmasq runs with
  settings other than the ones written for it, it is restarted.
- **Server check:** five default URLs in turn, one round a minute. The delay is the median over a
  full cycle, so one stray test does not switch the server. This makes about 3 times more check
  traffic (around 24 MB a day per active server).
- **Servers tab:** sources are reordered by dragging. The window of a subscription can copy the
  links of its servers.

## 0.8.9 — 2026-11-03

Engine r21.

- **Block detector:** a server that does not work gets a chip with the cause ("no answer",
  "freeze", "limit", "no path", "refused" …). "Check server" names the kind of block. The detector
  only shows; it changes no route.
- **Dashboard:** the servers of a rule are shown in tiers (fastest, fallback 1, fallback 2 …).
  "Back to automatic choice" removes a pin.
- **DNS:** several servers (DoH, DoT, UDP, the provider's DNS), asked in their order or fastest
  first. A server that goes silent is set aside.
- **Diagnostics:** only the server each rule uses is tested (0.3 s instead of 12 s in our tests).
- **Fixed:** XHTTP links with JSON in `extra`; ws and httpupgrade hanging on a silent server.

## 0.8.8 — 2026-10-30

Engine r20.

- **Servers apart from rules.** The "Servers" tab holds sources: subscriptions, links, outbound
  JSON, interfaces. In the "Rules" tab, a rule takes servers from sources, filtered by words in
  their names, optionally "Through" another source. Groups are gone.
- **Fallback:** rows in order (another source, "Directly", "Block") for when no server of the rule
  answers.
- **Server check:** one check for all rules, at most 4 tests at once on the router.
- **Upgrade:** the settings of podkop 0.7 and of podkop-exp up to 0.8.7 are converted. The old file
  stays as `/etc/config/podkop.pre-0.8.8`.

## 0.8.7 — 2026-10-29

Engine r19.

- **Subscriptions without cut connections:** a change of a subscription no longer restarts
  sing-box. A replaced server is closed when no connection uses it, and at the latest a day later.
- **Subscription downloads:** a slow way gets a second way beside it. "Load" waits up to a minute
  and shows each way. Errors are clear. The provider's traffic, end date and notices are shown.
- **Fixed:** a placeholder list (every server 0.0.0.0) no longer replaces the working one.

## 0.8.6 — 2026-10-28

Engine r18.

- **Fixed** in the subscriptions and groups of 0.8.5: the page did not open on OpenWrt 25.12 with
  a group and no subscription; entries could not be added on a fresh install; a subscription added
  after Load is downloaded again 10 s later (it waited up to 12 hours). Removing the package also removes the subscription lists.

## 0.8.5 — 2026-10-27

Engine r18.

- **Subscriptions and groups.** The router downloads a subscription itself, directly or through
  its own servers. The device identifier (HWID) comes from the router's hardware. The list is kept
  on the router, so rules work at a start without the network.
- **Lists:** their content lives in files beside cache.db. Big lists are updated one at a time.
- **Clock:** when the router's time is wrong, podkop helps NTP and checks the time over HTTPS.
- **Global check:** suggests an MTU for a VPN section whose check fails.

## 0.8.4 — 2026-10-25

Engine r17.

- **uTLS fallback, on by default:** the fingerprint without X25519MLKEM768 is tried first, then
  firefox, then the fingerprint as it is. The choice is remembered for a server for a day.
- **IPv6-only sites open:** an IPv6 address is given when a name has no IPv4 address.
- **Fixed:** with Tailscale, connections of LAN devices through the proxy no longer hang.

## 0.8.3 — 2026-10-24

Engine r16.

- **Connect through:** a section can connect through another one (a proxy through a proxy, a group
  or a VPN).
- **mwan3:** the DNS fallback asks the provider of every uplink. Connections bound to a WAN work.
  A start that failed is retried.
- **YACD** comes in the package; a button in YACD itself upgrades it.
- **Memory:** a million subnets and 500 thousand domains take 151 MB instead of 251 MB.
- **Installer:** downloads through the GitHub API (OpenWrt's wget hung on github.com links).
- 0.8.2 was withdrawn after about an hour: its form wrongly reported a loop when a VPN section was
  chosen in "Connect through". 0.8.3 fixes it.

## 0.8.1 — 2026-10-23

Engine r15.

- **Page:** the running backend answers its commands, so the page barely loads the router.
- **Proxy links** are checked before a save.
- **sing-box is not bound to an interface:** mwan3 and routes to single hosts work.
- **Interface fields** take a network (wan, lan, guest) or a PPPoE port.
- **YACD** opens only from the chosen devices.

## 0.8.0 — 2026-10-20

Engine r15.

- First release: podkop 0.7.24 with a backend written in Go and sing-box (podkop-engine) inside.
  It uses podkop's settings and LuCI page.
