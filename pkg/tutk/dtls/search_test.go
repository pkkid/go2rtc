package dtls

import (
	"context"
	"encoding/binary"
	"errors"
	"net"
	"sync"
	"testing"
	"time"

	"github.com/AlexxIT/go2rtc/pkg/tutk"
	"github.com/pion/dtls/v3"
	"github.com/stretchr/testify/require"
)

const searchUID = "TESTUID0123456789ABC" // invented

// stubCamera answers IOTC discovery and the session request, then runs a
// DTLS server with the PSK from enr over IOTC data frames, as a DTLS
// firmware camera does. It records the stage 1 requests it saw.
type stubCamera struct {
	conn     *net.UDPConn
	uid      string // the UID its answers name; "" names none
	psk      []byte
	mu       sync.Mutex
	disco    [][]byte      // stage 1 request bodies
	sessions int           // session requests: it was dialed as a candidate
	delay    time.Duration // before its first discovery answer
	done     chan error
}

// newStubCamera listens on a loopback address; it skips the test when the
// system has no such address (127.0.0.2 is not up by default on macOS).
func newStubCamera(t *testing.T, ip, uid, enr string) *stubCamera {
	t.Helper()
	conn, err := net.ListenUDP("udp4", &net.UDPAddr{IP: net.ParseIP(ip)})
	if err != nil {
		t.Skipf("no loopback address %s: %v", ip, err)
	}
	s := &stubCamera{conn: conn, uid: uid, psk: DerivePSK(enr), done: make(chan error, 1)}
	ctx, cancel := context.WithCancel(context.Background())
	t.Cleanup(func() { cancel(); conn.Close() })
	go s.serve(ctx)
	return s
}

func (s *stubCamera) addr() *net.UDPAddr { return s.conn.LocalAddr().(*net.UDPAddr) }

func (s *stubCamera) stage1() [][]byte {
	s.mu.Lock()
	defer s.mu.Unlock()
	return append([][]byte(nil), s.disco...)
}

func (s *stubCamera) serve(ctx context.Context) {
	var peer *net.UDPAddr
	toServer := make(chan []byte, 64)
	started := false
	buf := make([]byte, 2048)
	for {
		n, from, err := s.conn.ReadFromUDP(buf)
		if err != nil {
			return
		}
		data := tutk.ReverseTransCodeBlob(buf[:n])
		if len(data) < headerSize {
			continue
		}
		switch binary.LittleEndian.Uint16(data[8:]) {
		case cmdDiscoReq:
			if len(data) < discoSize || data[headerSize+48] != 1 {
				continue // stage 2 needs no answer
			}
			s.mu.Lock()
			s.disco = append(s.disco, append([]byte(nil), data[headerSize:]...))
			delay := s.delay
			s.delay = 0
			s.mu.Unlock()
			time.Sleep(delay)
			res := make([]byte, discoSize)
			copy(res, data[:headerSize])
			binary.LittleEndian.PutUint16(res[8:], cmdDiscoRes)
			copy(res[headerSize:headerSize+20], s.uid)
			_, _ = s.conn.WriteToUDP(tutk.TransCodeBlob(res), from)
		case cmdSessionReq:
			s.mu.Lock()
			s.sessions++
			s.mu.Unlock()
			res := make([]byte, sessionSize)
			copy(res, data[:headerSize])
			binary.LittleEndian.PutUint16(res[8:], cmdSessionRes)
			_, _ = s.conn.WriteToUDP(tutk.TransCodeBlob(res), from)
			peer = from
			if !started {
				started = true
				go s.handshake(ctx, peer, toServer)
			}
		case cmdDataTX:
			if len(data) > 28 && data[14] == iotcChannelMain {
				select {
				case toServer <- append([]byte(nil), data[28:]...):
				default:
				}
			}
		}
	}
}

// handshake runs the DTLS server side; its frames go back as 0x0408 data.
func (s *stubCamera) handshake(ctx context.Context, peer *net.UDPAddr, in chan []byte) {
	write := func(b []byte, ch uint8) error {
		f := make([]byte, 28+len(b))
		copy(f, "\x04\x02\x1a\x0b")
		binary.LittleEndian.PutUint16(f[4:], uint16(12+len(b)))
		binary.LittleEndian.PutUint16(f[8:], cmdDataRX)
		f[14] = ch
		copy(f[28:], b)
		_, err := s.conn.WriteToUDP(tutk.TransCodeBlob(f), peer)
		return err
	}
	adapter := &channelAdapter{ctx: ctx, addr: peer, writeFn: write, readChan: in}
	srv, err := dtls.Server(adapter, peer, buildDTLSConfig(s.psk, false))
	if err == nil {
		hsCtx, cancel := context.WithTimeout(ctx, 5*time.Second)
		err = srv.HandshakeContext(hsCtx)
		cancel()
		if err == nil {
			go func() { // keep the session open until the test ends
				b := make([]byte, 2048)
				for {
					if _, err := srv.Read(b); err != nil {
						return
					}
				}
			}()
		}
	}
	s.done <- err
}

func target(addr *net.UDPAddr, cidr string) SearchTarget {
	_, n, _ := net.ParseCIDR(cidr)
	return SearchTarget{Addr: addr, Net: n}
}

func shortSearch(t *testing.T) {
	w, g := searchWindow, searchGrace
	searchWindow, searchGrace = 700*time.Millisecond, 200*time.Millisecond
	t.Cleanup(func() { searchWindow, searchGrace = w, g })
}

// A camera answering the search from inside the target's subnet is dialed,
// shakes hands with the PSK from enr, and becomes the connection. Neither
// request carries the auth key.
func TestSearchFindsCamera(t *testing.T) {
	shortSearch(t)
	cam := newStubCamera(t, "127.0.0.2", searchUID, "test-enr")
	c, err := SearchDTLS([]SearchTarget{target(cam.addr(), "127.0.0.0/8")}, searchUID, "test-enr", false)
	require.NoError(t, err)
	defer c.Close()
	require.NoError(t, <-cam.done)
	require.True(t, c.RemoteAddr().IP.Equal(cam.addr().IP))
	require.Equal(t, cam.addr().Port, c.RemoteAddr().Port)

	reqs := cam.stage1()
	require.GreaterOrEqual(t, len(reqs), 2) // the search, then the candidate's own discovery
	for _, body := range reqs {
		require.Equal(t, searchUID, string(body[:len(searchUID)]))
		require.True(t, allZero(body[58:discoBodySize]), "auth key field not empty")
	}
}

// A candidate whose handshake fails (another device, or wrong keys) is
// skipped for the next one.
func TestSearchSkipsFailedHandshake(t *testing.T) {
	shortSearch(t)
	impostor := newStubCamera(t, "127.0.0.3", "", "other-enr")
	cam := newStubCamera(t, "127.0.0.2", "", "test-enr")
	cam.mu.Lock()
	cam.delay = 50 * time.Millisecond // so the impostor is the first candidate
	cam.mu.Unlock()
	targets := []SearchTarget{target(impostor.addr(), "127.0.0.0/8"), target(cam.addr(), "127.0.0.0/8")}
	c, err := SearchDTLS(targets, searchUID, "test-enr", false)
	require.NoError(t, err)
	defer c.Close()
	require.True(t, c.RemoteAddr().IP.Equal(cam.addr().IP))
	require.NoError(t, <-cam.done)
	impostor.mu.Lock() // the first candidate: dialed and refused
	defer impostor.mu.Unlock()
	require.Positive(t, impostor.sessions, "impostor was never tried")
}

// Answers from outside every target's subnet, or naming another UID, are
// not candidates; with none left the search times out.
func TestSearchIgnoresStrangers(t *testing.T) {
	shortSearch(t)
	outside := newStubCamera(t, "127.0.0.2", searchUID, "test-enr")
	other := newStubCamera(t, "127.0.0.3", "OTHERUID000000000000", "test-enr")
	targets := []SearchTarget{target(outside.addr(), "10.0.0.0/8"), target(other.addr(), "127.0.0.3/32")} // 127.0.0.2 is in neither
	start := time.Now()
	_, err := SearchDTLS(targets, searchUID, "test-enr", false)
	require.True(t, errors.Is(err, ErrSearchTimeout), "%v", err)
	require.Less(t, time.Since(start), 3*time.Second)
	require.NotEmpty(t, outside.stage1())
	require.NotEmpty(t, other.stage1())
	require.Empty(t, outside.done)
	require.Empty(t, other.done)
}

func TestSearchNoTargets(t *testing.T) {
	_, err := SearchDTLS(nil, searchUID, "test-enr", false)
	require.ErrorIs(t, err, ErrSearchTimeout)
}

func TestBroadcastTarget(t *testing.T) {
	for _, tc := range []struct{ cidr, bc, net string }{
		{"192.168.1.20/24", "192.168.1.255", "192.168.1.0/24"},
		{"10.1.2.3/8", "10.255.255.255", "10.0.0.0/8"},
		{"172.16.5.9/30", "172.16.5.11", "172.16.5.8/30"},
	} {
		ip, n, _ := net.ParseCIDR(tc.cidr)
		got, ok := broadcastTarget(&net.IPNet{IP: ip, Mask: n.Mask})
		require.True(t, ok, tc.cidr)
		require.Equal(t, tc.bc, got.Addr.IP.String())
		require.Equal(t, 32761, got.Addr.Port)
		require.Equal(t, tc.net, got.Net.String())
	}
	for _, cidr := range []string{"10.0.0.1/31", "10.0.0.1/32", "0.0.0.0/0", "fe80::1/64"} {
		ip, n, _ := net.ParseCIDR(cidr)
		_, ok := broadcastTarget(&net.IPNet{IP: ip, Mask: n.Mask})
		require.False(t, ok, cidr)
	}
}
