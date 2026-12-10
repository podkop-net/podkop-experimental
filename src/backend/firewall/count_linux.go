package firewall

import (
	"encoding/binary"
	"errors"
	"slices"
	"strconv"
	"strings"

	E "github.com/sagernet/sing/common/exceptions"

	"golang.org/x/sys/unix"
)

// Fingerprint is what the kernel counts of the table: its use (its chains, sets and other
// objects, anonymous sets of its rules included) and the use of each of its chains (the
// chain's rules, and the jumps to it). The counts change only when a chain, set or rule is
// added or deleted, never with the elements of a set: a Fingerprint read after the table was
// set up (Apply) and one read later tell whether something of the table went (Lost). Count
// reads the two by one netlink socket in two requests, with no rule decoded: measured on the
// router VM of lab/vmc (x86-64 KVM, the table of 20 chains and 122 rules), 0.29 ms of CPU
// against 3.4 ms for reading every rule by the nftables library (lab/v0825/dpcheck,
// notes/2026-12-09-dataplane-check.md).
type Fingerprint struct {
	// Present tells the table is there; the counts are zero when it is not.
	Present bool
	Table   uint32
	Chains  map[string]uint32
}

// Count reads the Fingerprint of the table now; a table that is not there is a Fingerprint
// that is not Present, and no error.
func Count() (Fingerprint, error) {
	fd, err := unix.Socket(unix.AF_NETLINK, unix.SOCK_RAW|unix.SOCK_CLOEXEC, unix.NETLINK_NETFILTER)
	if err != nil {
		return Fingerprint{}, E.Cause(err, "open netlink")
	}
	defer unix.Close(fd)
	err = unix.Bind(fd, &unix.SockaddrNetlink{Family: unix.AF_NETLINK})
	if err == nil {
		err = unix.SetsockoptTimeval(fd, unix.SOL_SOCKET, unix.SO_RCVTIMEO, &unix.Timeval{Sec: countDeadline})
	}
	if err != nil {
		return Fingerprint{}, E.Cause(err, "open netlink")
	}
	var fingerprint Fingerprint
	buffer := make([]byte, countBuffer)
	err = ask(fd, buffer, unix.NFT_MSG_GETTABLE, 0, tableName, func(attributes []byte) {
		eachAttribute(attributes, func(kind uint16, value []byte) {
			if kind == unix.NFTA_TABLE_USE && len(value) == 4 {
				fingerprint.Present, fingerprint.Table = true, binary.BigEndian.Uint32(value)
			}
		})
	})
	if errors.Is(err, unix.ENOENT) {
		return Fingerprint{}, nil
	}
	if err != nil {
		return Fingerprint{}, E.Cause(err, "read the table")
	}
	// the kernel filters a dump of chains by the family only: the chains of every table of
	// inet come (fw4's too), those of the table are kept
	fingerprint.Chains = make(map[string]uint32)
	err = ask(fd, buffer, unix.NFT_MSG_GETCHAIN, unix.NLM_F_DUMP, "", func(attributes []byte) {
		var table, name string
		var use uint32
		eachAttribute(attributes, func(kind uint16, value []byte) {
			switch kind {
			case unix.NFTA_CHAIN_TABLE:
				table = cString(value)
			case unix.NFTA_CHAIN_NAME:
				name = cString(value)
			case unix.NFTA_CHAIN_USE:
				if len(value) == 4 {
					use = binary.BigEndian.Uint32(value)
				}
			}
		})
		if table == tableName {
			fingerprint.Chains[name] = use
		}
	})
	if err != nil {
		return Fingerprint{}, E.Cause(err, "read the chains")
	}
	return fingerprint, nil
}

// Lost tells what of the table set up with the Fingerprint seen is gone in the Fingerprint
// now: the table, a chain, rules of a chain, or a chain or set the use of the table no longer
// counts; empty when nothing went. More than was seen is no loss: what another program added
// to the table does not break what the backend made. Of a seen that is not Present only the
// table itself is looked at.
func (seen Fingerprint) Lost(now Fingerprint) string {
	if !now.Present {
		return "the table"
	}
	if !seen.Present {
		return ""
	}
	var lost []string
	names := make([]string, 0, len(seen.Chains))
	for name := range seen.Chains {
		names = append(names, name)
	}
	slices.Sort(names)
	for _, name := range names {
		use, there := now.Chains[name]
		switch {
		case !there:
			lost = append(lost, "the chain "+name)
		case use < seen.Chains[name]:
			lost = append(lost, "rules of the chain "+name+" ("+strconv.FormatUint(uint64(use), 10)+" of "+strconv.FormatUint(uint64(seen.Chains[name]), 10)+" counted)")
		}
	}
	if len(lost) == 0 && now.Table < seen.Table {
		lost = append(lost, "a set of the table ("+strconv.FormatUint(uint64(now.Table), 10)+" of "+strconv.FormatUint(uint64(seen.Table), 10)+" objects)")
	}
	return strings.Join(lost, ", ")
}

const (
	// countDeadline (seconds) is how long Count waits for an answer of the kernel, which
	// answers these requests at once; untyped, as Timeval.Sec is int32 on 32-bit targets
	countDeadline = 5
	// countBuffer takes a part of a dump whole: the kernel fills a part up to the size the
	// reader asked with before (NLMSG_GOODSIZE at first), never more than 32 KB
	countBuffer = 64 << 10
)

// ask sends a request of nftables of the family inet (for the table name when name is not
// empty) and gives each message of the answer, its attributes, to each: every message of a
// dump until its end, the one of a get. An error the kernel answers is returned as its errno.
func ask(fd int, buffer []byte, message uint16, flags uint16, name string, each func(attributes []byte)) error {
	payload := []byte{unix.NFPROTO_INET, unix.NFNETLINK_V0, 0, 0}
	if name != "" {
		attribute := make([]byte, align(unix.NLA_HDRLEN+len(name)+1))
		binary.NativeEndian.PutUint16(attribute, uint16(unix.NLA_HDRLEN+len(name)+1))
		binary.NativeEndian.PutUint16(attribute[2:], unix.NFTA_TABLE_NAME)
		copy(attribute[unix.NLA_HDRLEN:], name)
		payload = append(payload, attribute...)
	}
	length := unix.NLMSG_HDRLEN + len(payload)
	request := make([]byte, align(length))
	binary.NativeEndian.PutUint32(request, uint32(length))
	binary.NativeEndian.PutUint16(request[4:], unix.NFNL_SUBSYS_NFTABLES<<8|message)
	binary.NativeEndian.PutUint16(request[6:], flags|unix.NLM_F_REQUEST)
	binary.NativeEndian.PutUint32(request[8:], 1)
	copy(request[unix.NLMSG_HDRLEN:], payload)
	err := unix.Sendto(fd, request, 0, &unix.SockaddrNetlink{Family: unix.AF_NETLINK})
	if err != nil {
		return err
	}
	for {
		n, _, received, _, err := unix.Recvmsg(fd, buffer, nil, 0)
		if err != nil {
			return err
		}
		if received&unix.MSG_TRUNC != 0 {
			return errors.New("an answer of the kernel did not fit")
		}
		for at := 0; at+unix.NLMSG_HDRLEN <= n; {
			size := int(binary.NativeEndian.Uint32(buffer[at:]))
			if size < unix.NLMSG_HDRLEN || at+size > n {
				return errors.New("an answer of the kernel is malformed")
			}
			switch binary.NativeEndian.Uint16(buffer[at+4:]) {
			case unix.NLMSG_DONE:
				return nil
			case unix.NLMSG_ERROR:
				if size >= unix.NLMSG_HDRLEN+4 {
					if code := int32(binary.NativeEndian.Uint32(buffer[at+unix.NLMSG_HDRLEN:])); code < 0 {
						return unix.Errno(-code)
					}
				}
				return nil
			default:
				// after the header of netfilter (nfgenmsg)
				if size >= unix.NLMSG_HDRLEN+4 {
					each(buffer[at+unix.NLMSG_HDRLEN+4 : at+size])
				}
				if flags&unix.NLM_F_DUMP == 0 {
					return nil
				}
			}
			at += align(size)
		}
	}
}

func align(n int) int { return (n + 3) &^ 3 }

// attributeType takes the flags NLA_F_NESTED and NLA_F_NET_BYTEORDER off the type of an
// attribute (NLA_TYPE_MASK of the kernel)
const attributeType = 0x3fff

// eachAttribute gives each attribute of data to each, its type without the flags
func eachAttribute(data []byte, each func(kind uint16, value []byte)) {
	for len(data) >= unix.NLA_HDRLEN {
		size := int(binary.NativeEndian.Uint16(data))
		if size < unix.NLA_HDRLEN || size > len(data) {
			return
		}
		each(binary.NativeEndian.Uint16(data[2:])&attributeType, data[unix.NLA_HDRLEN:size])
		data = data[min(align(size), len(data)):]
	}
}

func cString(value []byte) string {
	if end := slices.Index(value, 0); end >= 0 {
		value = value[:end]
	}
	return string(value)
}
