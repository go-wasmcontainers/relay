// SPDX-License-Identifier: BSD-3-Clause

package driver

import (
	"bytes"
	"runtime"
	"slices"
	"strings"
	"testing"
	"time"
)

// goroutine is the header of the calling goroutine's stack: "goroutine N".
func goroutine() string {
	b := make([]byte, 64)
	id, _, _ := bytes.Cut(b[:runtime.Stack(b, false)], []byte(" ["))
	return string(id)
}

// alive counts those of ids that are still running.
func alive(ids []string) (n int) {
	b := make([]byte, 1<<22)
	all := string(b[:runtime.Stack(b, true)])
	for _, id := range ids {
		if strings.Contains(all, id+" [") {
			n++
		}
	}
	return n
}

func wantAlive(t *testing.T, ids []string, want int) {
	t.Helper()
	for end := time.Now().Add(10 * time.Second); alive(ids) != want; time.Sleep(time.Millisecond) {
		if time.Now().After(end) {
			t.Fatalf("%d goroutines left, want %d", alive(ids), want)
		}
	}
}

// After any number of messages at once, one goroutine stays for the next one:
// it runs it, and ends with the session.
func TestOneGoroutineStaysForTheNextMessage(t *testing.T) {
	t.Parallel()
	s := &Session{done: make(chan struct{}), jobs: make(chan func()), parked: make(chan struct{}, 1)}
	const n = 16
	ran, release := make(chan string, n), make(chan struct{})
	for range n {
		s.spawn(func() {
			ran <- goroutine()
			<-release
		})
	}
	var ids []string
	for range n {
		ids = append(ids, <-ran)
	}
	close(release)
	wantAlive(t, ids, 1)

	// The one that stays takes the next job once it waits for it.
	for end := time.Now().Add(10 * time.Second); ; time.Sleep(time.Millisecond) {
		s.spawn(func() { ran <- goroutine() })
		id := <-ran
		if slices.Contains(ids, id) {
			break
		}
		if time.Now().After(end) {
			t.Fatal("the goroutine that stayed was given no job")
		}
	}

	close(s.done)
	wantAlive(t, ids, 0)
}
