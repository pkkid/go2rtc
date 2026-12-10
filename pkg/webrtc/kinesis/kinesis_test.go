package kinesis

import (
	"context"
	"encoding/json"
	"errors"
	"net/http"
	"net/http/httptest"
	"strings"
	"testing"
	"time"

	"github.com/AlexxIT/go2rtc/pkg/webrtc"
	"github.com/gorilla/websocket"
	pion "github.com/pion/webrtc/v4"
	"github.com/stretchr/testify/require"
)

func loopbackAPI(t *testing.T) *pion.API {
	api, err := webrtc.NewServerAPI("", "", &webrtc.Filters{
		Loopback: true, IPs: []string{"127.0.0.1"}, Networks: []string{"udp4"},
	})
	require.NoError(t, err)
	return api
}

// master is an in-test signaling channel with a pion peer behind it that
// answers the viewer's offer and trickles its candidates back.
func master(t *testing.T, api *pion.API) *httptest.Server { return masterWith(t, api, false) }

// masterWith's candidatesFirst sends every candidate before the answer,
// as some masters do.
func masterWith(t *testing.T, api *pion.API, candidatesFirst bool) *httptest.Server {
	up := websocket.Upgrader{}
	srv := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		ws, err := up.Upgrade(w, r, nil)
		if err != nil {
			return
		}
		defer ws.Close()
		pc, err := api.NewPeerConnection(pion.Configuration{})
		if err != nil {
			return
		}
		defer pc.Close()
		out := make(chan Response, 16)
		pc.OnICECandidate(func(c *pion.ICECandidate) {
			if c != nil {
				b, _ := json.Marshal(c.ToJSON())
				out <- Response{Type: "ICE_CANDIDATE", Payload: b}
			}
		})
		go func() {
			for res := range out {
				_ = ws.WriteJSON(res)
			}
		}()
		for {
			var req Request
			if ws.ReadJSON(&req) != nil {
				return
			}
			require.Equal(t, "viewer-1", req.ClientID)
			switch req.Action {
			case "SDP_OFFER":
				var sd pion.SessionDescription
				require.NoError(t, json.Unmarshal(req.Payload, &sd))
				require.NoError(t, pc.SetRemoteDescription(sd))
				answer, err := pc.CreateAnswer(nil)
				require.NoError(t, err)
				b, _ := json.Marshal(answer)
				if candidatesFirst {
					gathered := pion.GatheringCompletePromise(pc)
					require.NoError(t, pc.SetLocalDescription(answer))
					<-gathered
					out <- Response{Type: "SDP_ANSWER", Payload: b}
				} else {
					out <- Response{Type: "SDP_ANSWER", Payload: b}
					require.NoError(t, pc.SetLocalDescription(answer))
				}
			case "ICE_CANDIDATE":
				var ci pion.ICECandidateInit
				require.NoError(t, json.Unmarshal(req.Payload, &ci))
				_ = pc.AddICECandidate(ci)
			}
		}
	}))
	t.Cleanup(srv.Close)
	return srv
}

func wsURL(srv *httptest.Server) string { return "ws" + strings.TrimPrefix(srv.URL, "http") }

func TestDialConnects(t *testing.T) {
	api := loopbackAPI(t)
	srv := master(t, api)
	pc, err := api.NewPeerConnection(pion.Configuration{})
	require.NoError(t, err)
	ctx, cancel := context.WithTimeout(context.Background(), 10*time.Second)
	defer cancel()
	conn, err := Dial(ctx, wsURL(srv), pc, Options{ClientID: "viewer-1"})
	require.NoError(t, err)
	defer conn.Close()
	require.Equal(t, pion.PeerConnectionStateConnected, pc.ConnectionState())
	require.NotEmpty(t, conn.GetMedias())
}

func TestDialCandidatesBeforeAnswer(t *testing.T) {
	api := loopbackAPI(t)
	srv := masterWith(t, api, true)
	pc, err := api.NewPeerConnection(pion.Configuration{})
	require.NoError(t, err)
	ctx, cancel := context.WithTimeout(context.Background(), 10*time.Second)
	defer cancel()
	conn, err := Dial(ctx, wsURL(srv), pc, Options{ClientID: "viewer-1"})
	require.NoError(t, err)
	defer conn.Close()
	require.Equal(t, pion.PeerConnectionStateConnected, pc.ConnectionState())
}

func TestDialRefused(t *testing.T) {
	srv := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		http.Error(w, "forbidden", http.StatusForbidden)
	}))
	defer srv.Close()
	pc, err := loopbackAPI(t).NewPeerConnection(pion.Configuration{})
	require.NoError(t, err)
	_, err = Dial(context.Background(), wsURL(srv), pc, Options{})
	var he *HandshakeError
	require.True(t, errors.As(err, &he))
	require.Equal(t, http.StatusForbidden, he.StatusCode)
	require.Equal(t, pion.PeerConnectionStateClosed, pc.ConnectionState())
}

func TestDialTimeout(t *testing.T) {
	up := websocket.Upgrader{}
	srv := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		ws, err := up.Upgrade(w, r, nil)
		if err != nil {
			return
		}
		defer ws.Close()
		for { // reads the offer, never answers
			if _, _, err := ws.ReadMessage(); err != nil {
				return
			}
		}
	}))
	defer srv.Close()
	pc, err := loopbackAPI(t).NewPeerConnection(pion.Configuration{})
	require.NoError(t, err)
	ctx, cancel := context.WithTimeout(context.Background(), 300*time.Millisecond)
	defer cancel()
	_, err = Dial(ctx, wsURL(srv), pc, Options{})
	require.ErrorIs(t, err, context.DeadlineExceeded)
}
