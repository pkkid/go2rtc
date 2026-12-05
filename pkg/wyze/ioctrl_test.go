package wyze

import "testing"

func TestWriteIOCtrlWithoutConnection(t *testing.T) {
	if err := new(Client).WriteIOCtrl([]byte("HL")); err == nil {
		t.Fatal("expected connection error")
	}
}
