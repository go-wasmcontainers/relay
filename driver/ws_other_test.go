// SPDX-License-Identifier: BSD-3-Clause

//go:build !js

package driver

import (
	"net/http"
	"net/http/cookiejar"
	"testing"
	"time"
)

// Only CheckRedirect differs from the caller's client.
func TestDialOptionsKeepsTheCallersClient(t *testing.T) {
	jar, err := cookiejar.New(nil)
	if err != nil {
		t.Fatal(err)
	}
	tr := &http.Transport{}
	hc := &http.Client{Transport: tr, Jar: jar, Timeout: time.Minute}
	c := dialOptions(hc, nil).HTTPClient
	if c.Transport != tr || c.Jar != jar || c.Timeout != time.Minute {
		t.Errorf("Transport %v, Jar %v, Timeout %v", c.Transport, c.Jar, c.Timeout)
	}
	if c.CheckRedirect == nil || hc.CheckRedirect != nil {
		t.Error("CheckRedirect belongs on the copy only")
	}
}
