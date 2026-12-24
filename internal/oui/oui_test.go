package oui

import (
	"strings"
	"testing"

	"github.com/grunclepug/crashcart/internal/frame"
)

func TestFind(t *testing.T) {
	const list = `# comment

OUI:0050C2*
 ID_OUI_FROM_DATABASE=IEEE Registration Authority

OUI:0050C2123*
 ID_OUI_FROM_DATABASE=Small Maker

OUI:B827EB*
 ID_OUI_FROM_DATABASE=Raspberry Pi Foundation
`
	for want, m := range map[string]frame.MAC{
		"IEEE Registration Authority": {0x00, 0x50, 0xc2, 0x99, 0x99, 0x99},
		"Small Maker":                 {0x00, 0x50, 0xc2, 0x12, 0x3f, 0x01},
		"Raspberry Pi Foundation":     {0xb8, 0x27, 0xeb, 1, 2, 3},
		"":                            {0x00, 0x11, 0x22, 1, 2, 3},
	} {
		if got := find(strings.NewReader(list), m); got != want {
			t.Errorf("%v: got %q, want %q", m, got, want)
		}
	}
	if got := Vendor(frame.MAC{2, 0, 0, 0, 0, 1}); got != "private address" {
		t.Errorf("local address: %q", got)
	}
}
