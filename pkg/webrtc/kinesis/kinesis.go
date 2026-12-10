// Package kinesis is the viewer side of AWS Kinesis Video Streams WebRTC
// signaling, and of services that speak the same websocket protocol: it
// sends an SDP offer for a peer connection over a pre-signed signaling URL,
// trickles ICE candidates both ways and returns once the peer connection is
// connected. It logs nothing, so a caller decides what of the URL, the
// candidates and the errors may be printed.
package kinesis

import (
	"context"
	"encoding/json"
	"errors"
	"fmt"
	"net/http"
	"sync"

	"github.com/AlexxIT/go2rtc/pkg/core"
	"github.com/AlexxIT/go2rtc/pkg/webrtc"
	"github.com/gorilla/websocket"
	pion "github.com/pion/webrtc/v4"
)

// Request is a message the viewer sends to the signaling channel.
type Request struct {
	Action   string `json:"action"`
	ClientID string `json:"recipientClientId"`
	Payload  []byte `json:"messagePayload"`
}

// Response is a message the signaling channel sends to the viewer.
type Response struct {
	Payload []byte `json:"messagePayload"`
	Type    string `json:"messageType"`
}

// Options are the optional parts of a Dial.
type Options struct {
	// ClientID is the viewer's recipientClientId.
	ClientID string
	// Medias are the offer's media; nil offers recvonly video and audio.
	Medias []*core.Media
	// Offer, when set, builds the SDP_OFFER payload instead of Medias.
	Offer func(conn *webrtc.Conn) (any, error)
	// Dialer opens the websocket; nil uses websocket.DefaultDialer.
	Dialer *websocket.Dialer
	// Header is sent with the websocket upgrade.
	Header http.Header
}

// HandshakeError is a signaling server that answered the websocket upgrade
// with an HTTP status instead of switching protocols (for KVS, 403 for a
// bad or expired signature).
type HandshakeError struct{ StatusCode int }

func (e *HandshakeError) Error() string {
	return fmt.Sprintf("kinesis: signaling refused the connection (HTTP %d)", e.StatusCode)
}

// Dial signals one WebRTC session for pc over the signaling channel at
// rawURL and returns it as a go2rtc producer once pc is connected. The
// websocket is closed before Dial returns. ctx bounds the whole exchange.
// On error pc is closed.
func Dial(ctx context.Context, rawURL string, pc *pion.PeerConnection, opts Options) (*webrtc.Conn, error) {
	dialer := opts.Dialer
	if dialer == nil {
		dialer = websocket.DefaultDialer
	}
	ws, res, err := dialer.DialContext(ctx, rawURL, opts.Header)
	if err != nil {
		_ = pc.Close()
		if res != nil {
			return nil, &HandshakeError{StatusCode: res.StatusCode}
		}
		return nil, err
	}
	defer ws.Close()
	stop := context.AfterFunc(ctx, func() { _ = ws.Close() }) // unblocks the reader
	defer stop()

	var wmu sync.Mutex
	send := func(action string, payload any) error {
		b, err := json.Marshal(payload)
		if err != nil {
			return err
		}
		wmu.Lock()
		defer wmu.Unlock()
		return ws.WriteJSON(&Request{Action: action, ClientID: opts.ClientID, Payload: b})
	}

	offerSent := make(chan struct{}) // no candidate goes out before the offer
	result := make(chan error, 1)    // the first outcome wins
	finish := func(err error) {
		select {
		case result <- err:
		default:
		}
	}

	conn := webrtc.NewConn(pc)
	conn.FormatName = "webrtc/kinesis"
	conn.Mode = core.ModeActiveProducer
	conn.Protocol = "ws"
	conn.Listen(func(msg any) {
		switch msg := msg.(type) {
		case *pion.ICECandidate:
			select {
			case <-offerSent:
			case <-ctx.Done():
				return
			}
			if err := send("ICE_CANDIDATE", msg.ToJSON()); err != nil {
				finish(err)
			}
		case pion.PeerConnectionState:
			switch msg {
			case pion.PeerConnectionStateNew, pion.PeerConnectionStateConnecting:
			case pion.PeerConnectionStateConnected:
				finish(nil)
			default:
				finish(errors.New("kinesis: peer connection " + msg.String()))
			}
		}
	})

	fail := func(err error) (*webrtc.Conn, error) {
		_ = conn.Close()
		return nil, err
	}

	var payload any
	if opts.Offer != nil {
		if payload, err = opts.Offer(conn); err != nil {
			return fail(err)
		}
	} else {
		medias := opts.Medias
		if medias == nil {
			medias = []*core.Media{
				{Kind: core.KindVideo, Direction: core.DirectionRecvonly},
				{Kind: core.KindAudio, Direction: core.DirectionRecvonly},
			}
		}
		offer, err := conn.CreateOffer(medias)
		if err != nil {
			return fail(err)
		}
		payload = pion.SessionDescription{Type: pion.SDPTypeOffer, SDP: offer}
	}
	if err = send("SDP_OFFER", payload); err != nil {
		return fail(err)
	}
	close(offerSent)

	go func() {
		// A master may trickle candidates before its answer; Pion takes
		// them only after the remote description, so hold them until then.
		var answered bool
		var early []string
		for {
			_, b, err := ws.ReadMessage()
			if err != nil {
				finish(err)
				return
			}
			var res Response
			if json.Unmarshal(b, &res) != nil {
				continue // some services send messages that are not JSON
			}
			switch res.Type {
			case "SDP_ANSWER":
				var sd pion.SessionDescription
				if err = json.Unmarshal(res.Payload, &sd); err == nil {
					err = conn.SetAnswer(sd.SDP)
				}
				if err == nil {
					answered = true
					for _, c := range early {
						if err = conn.AddCandidate(c); err != nil {
							break
						}
					}
					early = nil
				}
			case "ICE_CANDIDATE":
				var ci pion.ICECandidateInit
				if err = json.Unmarshal(res.Payload, &ci); err == nil {
					if answered {
						err = conn.AddCandidate(ci.Candidate)
					} else {
						early = append(early, ci.Candidate)
					}
				}
			}
			if err != nil {
				finish(err)
				return
			}
		}
	}()

	select {
	case err = <-result:
	case <-ctx.Done():
	}
	if ctx.Err() != nil {
		err = ctx.Err()
	}
	if err != nil {
		return fail(err)
	}
	return conn, nil
}
