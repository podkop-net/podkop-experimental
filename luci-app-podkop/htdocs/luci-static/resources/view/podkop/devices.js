"use strict";
"require baseclass";
"require firewall";
"require network";
"require tools.widgets as widgets";

// The lists of devices in the settings, by what each field is for. The backend takes every
// name to the device of layer 3 it stands for (the port of a PPPoE connection to
// pppoe-wan, a logical interface of netifd typed by hand to its device), so a list only
// leaves out what can never work in its field. A device chosen before stays shown, so that
// it can be taken off.
//   lan     where the traffic of the LAN comes in: a device with an IPv4 address, not of
//           the WAN (bridges of the LAN and of the guests, a Wi-Fi network without a bridge,
//           a VLAN, a WireGuard server); podkop takes IPv4 only. A LAN whose firewall zone has
//           masquerading is one too (wanSide)
//   yacd    where YACD is opened from: a device with an address, the WAN's included
//   out     where podkop's own connections go out (the output, a VPN section): the devices
//           of the networks of the WAN and tunnels, whether they have an address now or
//           not (PPPoE that is down, a tunnel not yet up); one without an IPv4 address now
//           is marked so. A tunnel a program makes for itself (a tun of a VK TURN client
//           such as CSQTT, of a VPN client) is there only while it runs, and the list is read
//           again each time the window opens; one that is not up then is typed by name

// protocols of netifd whose interface is a tunnel
const TUNNEL_PROTOCOLS = [
  "wireguard",
  "amneziawg",
  "openvpn",
  "openconnect",
  "vpnc",
  "sstp",
  "l2tp",
  "pptp",
  "gre",
  "gretap",
  "grev6",
  "grev6tap",
  "ipip",
  "ipip6",
  "6in4",
  "6to4",
  "6rd",
  "dslite",
  "vti",
  "vtiv6",
  "xfrm",
  "vxlan",
  "vxlan6",
  "zerotier",
  "tailscale",
];

// the tunnels among them that dial a provider as PPPoE does: a WAN (L2TP) or a VPN
const DIALLED_PROTOCOLS = ["l2tp", "pptp", "sstp"];

// a tunnel without an interface of netifd: the tun of OpenVPN or of another program
const TUNNEL_NAME = /^(tun|tap|wg|awg|ovpn|tailscale|zt)/;

// usableIPv4 tells whether an address of LuCI ("192.168.1.1/24") can be the address of
// traffic: not of the loopback, not link-local (a device gives itself 169.254.x.x when
// DHCP does not answer)
function usableIPv4(address) {
  return !/^(127\.|169\.254\.|0\.)/.test(address);
}

function hasIPv4(device) {
  return device.getIPAddrs().some(usableIPv4);
}

function hasAddress(device) {
  return (
    hasIPv4(device) ||
    device.getIP6Addrs().some((address) => !/^(fe80:|::1\/)/i.test(address))
  );
}

function ofWAN(device, wanNetworks) {
  return device
    .getNetworks()
    .some((network) => wanNetworks.includes(network.getName()));
}

// isLayer3 tells a device of IP packets alone, with no link layer, that is there now: the tun
// of a program, WireGuard, PPP. LuCI's state of the kernel's devices (luci-rpc
// getNetworkDevices) gives such a device the kernel's flags (point-to-point, no ARP) once it
// has an address (all of them false before), and no MAC in any case, while an ethernet, a
// bridge, Wi-Fi and the loopback
// have one; a device only named in the settings has no state at all. LuCI gives the tun of a
// program no link type and calls it "ethernet", whatever its name, when no protocol of netifd
// made it (stand, OpenWrt 24.10.8).
function isLayer3(device) {
  const dev = device.dev || {};
  return (
    Boolean(dev.name) &&
    ((dev.flags || {}).pointtopoint === true || !dev.macaddr)
  );
}

function isTunnel(device) {
  const networks = device.getNetworks();
  return (
    ["wireguard", "tunnel"].includes(device.getType()) ||
    networks.some((network) =>
      TUNNEL_PROTOCOLS.includes(network.getProtocol()),
    ) ||
    (networks.length === 0 && TUNNEL_NAME.test(device.getName())) ||
    isLayer3(device)
  );
}

// leadsOut tells a network of the WAN: it has the default route now, or it would have one if it
// were up: a gateway in its settings, or a protocol that is given its address and the route by
// the other side (DHCP, PPPoE, a modem)
function leadsOut(network) {
  const protocol = network.get("proto") || "none";
  return (
    network.getGatewayAddr() != null ||
    Boolean(network.get("gateway")) ||
    DIALLED_PROTOCOLS.includes(protocol) ||
    !["static", "none", ...TUNNEL_PROTOCOLS].includes(protocol)
  );
}

// wanSide returns the networks of the zones with masquerading that are not of the LAN.
// Masquerading alone does not make a WAN: it can be on for the LAN too, whose device was then
// missing in the list. A zone with a network that leads out is the WAN's with all it has (such
// as the address for the page of a modem behind PPPoE). In any other a network with an address
// set by hand is of the LAN; a tunnel is left out, as it was.
function wanSide(zones, networks) {
  return zones.flatMap((zone) => {
    const own = networks.filter((network) =>
      zone.getNetworks().includes(network.getName()),
    );
    return (
      own.some(leadsOut)
        ? own
        : own.filter((network) => network.get("proto") !== "static")
    ).map((network) => network.getName());
  });
}

const ACCEPTS = {
  // the address set by hand can be that of a tunnel (GRE), which masquerading makes a way out
  lan: (device, wanNetworks, masqueraded) =>
    hasIPv4(device) &&
    !ofWAN(device, wanNetworks) &&
    !(isTunnel(device) && ofWAN(device, masqueraded)),
  yacd: (device) => hasAddress(device),
  out: (device, wanNetworks) => ofWAN(device, wanNetworks) || isTunnel(device),
};

// forRole sets a DeviceSelect up for a field: what it offers, and for "out" the mark of a
// device without an IPv4 address now
function forRole(option, role) {
  option.noaliases = true;
  option.nobridges = false;
  option.noinactive = false;
  option.load = function (section_id) {
    // the devices as they are now, not as the page found them: a tunnel that came up
    // (or was made again under another name) since the page loaded is offered
    const fresh = role === "out" ? network.flushCache() : Promise.resolve();
    return Promise.all([
      firewall.getZones(),
      fresh.then(() =>
        widgets.DeviceSelect.prototype.load.call(this, section_id),
      ),
      network.getNetworks(),
    ]).then(([zones, value, networks]) => {
      const masquerading = zones.filter((zone) => zone.isMasquerade());
      this.masqueraded = masquerading.flatMap((zone) => zone.getNetworks());
      this.wanNetworks =
        role === "lan" ? wanSide(masquerading, networks) : this.masqueraded;
      return value;
    });
  };
  option.filter = function (section_id, value) {
    const device = this.devices.find((dev) => dev.getName() === value);
    return device
      ? ACCEPTS[role](device, this.wanNetworks || [], this.masqueraded || [])
      : false;
  };
  if (role === "out") {
    option.renderWidget = function (section_id, option_index, cfgvalue) {
      const widget = widgets.DeviceSelect.prototype.renderWidget.call(
        this,
        section_id,
        option_index,
        cfgvalue,
      );
      widget.querySelectorAll("li[data-value]").forEach((item) => {
        const device = this.devices.find(
          (dev) => dev.getName() === item.getAttribute("data-value"),
        );
        if (device && !hasIPv4(device)) {
          item.appendChild(
            E("span", { class: "hide-close" }, [
              " — " + _("no IPv4 address now"),
            ]),
          );
        }
      });
      return widget;
    };
  }
  return option;
}

return baseclass.extend({
  forRole,
});
