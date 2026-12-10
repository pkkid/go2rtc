package wyze

import (
	"io"
	"os"
	"testing"
	"time"

	"github.com/AlexxIT/go2rtc/pkg/tutk/dtls"
	"github.com/stretchr/testify/require"
)

// A search with no targets never falls back to dialing the URL's host, and
// prints nothing even when the URL asks for verbose output.
func TestDialSearchNoTargets(t *testing.T) {
	r, w, err := os.Pipe()
	require.NoError(t, err)
	old := os.Stdout
	os.Stdout = w
	start := time.Now()
	_, err = DialSearch("wyze://192.0.2.7?uid=TESTUID0123456789ABC&enr=test-enr&mac=D03F27A1B2C3&dtls=true&verbose=true", nil)
	os.Stdout = old
	require.NoError(t, w.Close())
	out, _ := io.ReadAll(r)

	require.ErrorIs(t, err, dtls.ErrSearchTimeout)
	require.Less(t, time.Since(start), time.Second) // no discovery was run
	require.Empty(t, string(out))
}
