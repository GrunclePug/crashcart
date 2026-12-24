package netboot

import (
	"net/http"
	"time"

	"github.com/grunclepug/rig/selfupdate"
)

// stallTime is how long a connection may bring nothing. Tests shorten it.
var stallTime = 30 * time.Second

// NewClient returns a client that gives a connection up when it stalls. It
// doesn't use HTTP/2, which would send the next try over the same dead one.
func NewClient() *http.Client {
	t := http.DefaultTransport.(*http.Transport).Clone()
	t.Protocols = new(http.Protocols)
	t.Protocols.SetHTTP1(true)
	if t.TLSClientConfig != nil { // Clone's offers the server HTTP/2 all the same
		t.TLSClientConfig.NextProtos = []string{"http/1.1"}
	}
	return &http.Client{Transport: selfupdate.GiveUpStalled(t, stallTime)}
}
