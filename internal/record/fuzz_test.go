package record

import (
	"testing"

	ft "github.com/grunclepug/crashcart/internal/frametest"
)

// FuzzHeaders finds the headers of any frame, without going past its end.
func FuzzHeaders(f *testing.F) {
	for _, b := range [][]byte{chat(7), ft.Tagged(7, chat(7)), ft.RouterAdvert(), ft.Asks(), ft.BPDU()} {
		f.Add(b)
	}
	f.Fuzz(func(t *testing.T, b []byte) {
		if n, whole := headers(b); n > len(b) || whole && n != len(b) {
			t.Errorf("%d of %d, %v", n, len(b), whole)
		}
	})
}
