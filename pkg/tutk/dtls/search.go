package dtls

import (
	"bytes"
	"encoding/binary"
	"errors"
	"net"
	"time"

	"github.com/AlexxIT/go2rtc/pkg/tutk"
)

// ErrSearchTimeout means a LAN search found no camera that answered and
// completed the DTLS handshake.
var ErrSearchTimeout = errors.New("dtls: search found no camera")

// searchWindow is how long a search sends its request, and searchGrace how
// long it keeps listening for more candidates once one has answered.
var (
	searchWindow = 5 * time.Second
	searchGrace  = 300 * time.Millisecond
)

// SearchTarget is where a LAN search sends its discovery request, and the
// subnet an answer must come from to count.
type SearchTarget struct {
	Addr *net.UDPAddr // a directed broadcast address; port 0 means 32761
	Net  *net.IPNet   // answers from outside it are dropped
}

// SearchTargets lists the directed broadcast address of each up,
// broadcast-capable IPv4 interface, loopback excluded, with its subnet.
func SearchTargets() ([]SearchTarget, error) {
	ifaces, err := net.Interfaces()
	if err != nil {
		return nil, err
	}
	var targets []SearchTarget
	for _, ifc := range ifaces {
		if ifc.Flags&net.FlagUp == 0 || ifc.Flags&net.FlagBroadcast == 0 || ifc.Flags&net.FlagLoopback != 0 {
			continue
		}
		addrs, err := ifc.Addrs()
		if err != nil {
			continue
		}
		for _, a := range addrs {
			ipn, ok := a.(*net.IPNet)
			if !ok {
				continue
			}
			if t, ok := broadcastTarget(ipn); ok {
				targets = append(targets, t)
			}
		}
	}
	return targets, nil
}

// broadcastTarget is the search target for one IPv4 interface address:
// its directed broadcast address on 32761 and its subnet. /31, /32 and /0
// have no directed broadcast.
func broadcastTarget(ipn *net.IPNet) (SearchTarget, bool) {
	ip := ipn.IP.To4()
	mask := ipn.Mask
	if len(mask) == net.IPv6len {
		mask = mask[12:]
	}
	if ip == nil || len(mask) != net.IPv4len {
		return SearchTarget{}, false
	}
	if ones, _ := mask.Size(); ones == 0 || ones > 30 {
		return SearchTarget{}, false
	}
	bc := make(net.IP, net.IPv4len)
	for i := range bc {
		bc[i] = ip[i] | ^mask[i]
	}
	return SearchTarget{
		Addr: &net.UDPAddr{IP: bc, Port: 32761},
		Net:  &net.IPNet{IP: ip.Mask(mask), Mask: mask},
	}, true
}

// SearchDTLS finds a camera by its UID with an IOTC discovery request sent
// to each target (CC51 is not searched), then connects as DialDTLS does.
// The request leaves the auth key field empty. Every discovery answer from
// inside a target's subnet (naming the UID, if it names one) is only a
// candidate: candidates are dialed in arrival order, again without the
// auth key, and the first whose DTLS handshake succeeds with the PSK from
// enr is the camera. None left is ErrSearchTimeout. Nothing is printed
// about the search, whatever verbose says.
func SearchDTLS(targets []SearchTarget, uid, enr string, verbose bool) (*DTLSConn, error) {
	for _, addr := range search(targets, uid) {
		if c, err := DialDTLS(addr.IP.String(), addr.Port, uid, "", enr, verbose); err == nil {
			return c, nil
		}
	}
	return nil, ErrSearchTimeout
}

// search sends the stage 1 discovery to every target every 100 ms until
// searchWindow ends, or until searchGrace after the first answer, and
// returns the candidates in arrival order.
func search(targets []SearchTarget, uid string) []*net.UDPAddr {
	if len(targets) == 0 {
		return nil
	}
	udp, err := net.ListenUDP("udp4", nil)
	if err != nil {
		return nil
	}
	defer udp.Close()

	req := tutk.TransCodeBlob((&DTLSConn{uid: uid, sid: tutk.GenSessionID()}).msgDisco(1))
	want := make([]byte, 20)
	copy(want, uid)

	var found []*net.UDPAddr
	seen := map[string]bool{}
	buf := make([]byte, 2048)
	deadline := time.Now().Add(searchWindow)
	next := time.Now()
	for now := time.Now(); now.Before(deadline); now = time.Now() {
		if !now.Before(next) {
			for _, t := range targets {
				to := *t.Addr
				if to.Port == 0 {
					to.Port = 32761
				}
				_, _ = udp.WriteToUDP(req, &to)
			}
			next = now.Add(100 * time.Millisecond)
		}
		wait := next
		if deadline.Before(wait) {
			wait = deadline
		}
		_ = udp.SetReadDeadline(wait)
		n, addr, err := udp.ReadFromUDP(buf)
		if err != nil {
			continue
		}
		data := tutk.ReverseTransCodeBlob(buf[:n])
		if len(data) < headerSize || binary.LittleEndian.Uint16(data[8:]) != cmdDiscoRes {
			continue
		}
		// An answer that names a UID must name this one.
		if len(data) >= headerSize+20 {
			if named := data[headerSize : headerSize+20]; !allZero(named) && !bytes.Equal(named, want) {
				continue
			}
		}
		if !inTargets(targets, addr.IP) || seen[addr.String()] {
			continue
		}
		seen[addr.String()] = true
		found = append(found, addr)
		if end := time.Now().Add(searchGrace); len(found) == 1 && end.Before(deadline) {
			deadline = end
		}
	}
	return found
}

func inTargets(targets []SearchTarget, ip net.IP) bool {
	for _, t := range targets {
		if t.Net != nil && t.Net.Contains(ip) {
			return true
		}
	}
	return false
}

func allZero(b []byte) bool {
	for _, v := range b {
		if v != 0 {
			return false
		}
	}
	return true
}
