// SPDX-License-Identifier: BSD-3-Clause

package relay_test

import (
	"strings"
	"testing"

	v1 "github.com/go-wasmcontainers/relay/gen/relayv1"
	"github.com/go-wasmcontainers/relay/relay"
)

// No join mints a label shaped like a session id: not from a name that is
// digits, not from the digit prefix, not from the -2, -3 de-duplication of "S".
// Every label stays unique, a DNS label (lower-case letters, digits, hyphens,
// at most 63 bytes, no hyphen at either end) and resolves to its member.
func TestGeneratedLabelsAreNeverIDShaped(t *testing.T) {
	e := newEnv(t, v1.Template_TEMPLATE_ISOLATED, relay.Limits{})
	names := []string{"3", "20231234", "s-12", "s-3", "S", "S", "S", "S", "S", "S", "S", "S", "S", "S", "s3", "S", "Ann"}
	seen := map[string]string{}
	for _, name := range names {
		j, err := e.r.Join(e.class.JoinCode, name, nil)
		if err != nil {
			t.Fatalf("Join(%q): %v", name, err)
		}
		l := j.Session.Label
		d, ok := strings.CutPrefix(l, "s-")
		if ok && d != "" && strings.Trim(d, "0123456789") == "" {
			t.Errorf("Join(%q) minted the id-shaped label %q", name, l)
		}
		if prev, dup := seen[l]; dup {
			t.Errorf("label %q given twice (%s and %s)", l, prev, j.Session.Id)
		}
		seen[l] = j.Session.Id
		if l == "" || len(l) > 63 || strings.Trim(l, "abcdefghijklmnopqrstuvwxyz0123456789-") != "" || l[0] == '-' || l[len(l)-1] == '-' {
			t.Errorf("Join(%q): label %q is not a DNS label", name, l)
		}
		if got, err := e.r.SessionOf(e.class.Id, l); err != nil || got != j.Session.Id {
			t.Errorf("SessionOf(%q) = %q, %v; want %s", l, got, err, j.Session.Id)
		}
	}
}

// "port set <id>/web" is session <id>'s container, even when another member's
// stored label equals that id; once the session is gone it is not found and
// changes nothing; the label's owner stays reachable by their own id.
func TestPortSetByIDShapedSessionNeverReadsALabel(t *testing.T) {
	e := newEnv(t, v1.Template_TEMPLATE_ISOLATED, relay.Limits{})
	a, _ := e.r.Join(e.class.JoinCode, "Ann", nil)
	b, _ := e.r.Join(e.class.JoinCode, "Bob", nil)
	idA, idB := a.Session.Id, b.Session.Id
	e.r.SetLabelForTest(e.class.Id, idB, idA) // Bob's stored label reads as Ann's id
	e.r.AddPortForTest(e.class.Id, "p-a", idA, "web", 1)
	e.r.AddPortForTest(e.class.Id, "p-b", idB, "web", 1)
	on := true
	if _, err := e.r.UpdatePort(e.class.Id, idA+"/web", nil, false, &on); err != nil {
		t.Fatal(err)
	}
	if !e.r.PortSecurityForTest(e.class.Id, "p-a") || e.r.PortSecurityForTest(e.class.Id, "p-b") {
		t.Fatalf("port set %s/web changed: ann %v, bob %v", idA, e.r.PortSecurityForTest(e.class.Id, "p-a"), e.r.PortSecurityForTest(e.class.Id, "p-b"))
	}
	if err := e.r.KickSession(e.class.Id, idA); err != nil {
		t.Fatal(err)
	}
	e.r.AddPortForTest(e.class.Id, "p-a", "", "web", 1) // nothing of Ann's is left to reach
	if _, err := e.r.UpdatePort(e.class.Id, idA+"/web", nil, false, &on); relay.ErrKind(err) != relay.KindNotFound {
		t.Fatalf("port set on a gone session: %v, want not found", err)
	}
	if e.r.PortSecurityForTest(e.class.Id, "p-b") {
		t.Fatal("port set on a gone session changed another member's container")
	}
	if _, err := e.r.UpdatePort(e.class.Id, idB+"/web", nil, false, &on); err != nil {
		t.Fatal(err)
	}
	if !e.r.PortSecurityForTest(e.class.Id, "p-b") {
		t.Fatal("Bob is not reachable by his own id")
	}
}

// A name lookup is guest input and goes by label alone (ids are not DNS names):
// a stored id-shaped label resolves to its own member, a new label resolves too.
func TestDNSLookupGoesByLabel(t *testing.T) {
	e := newEnv(t, v1.Template_TEMPLATE_ISOLATED, relay.Limits{})
	a, _ := e.r.Join(e.class.JoinCode, "Ann", nil)
	b, _ := e.r.Join(e.class.JoinCode, "Bob", nil)
	s1, _ := e.r.Join(e.class.JoinCode, "S", nil)
	e.r.SetLabelForTest(e.class.Id, b.Session.Id, a.Session.Id)
	e.r.AddPortForTest(e.class.Id, "p-a", a.Session.Id, "web", 1)
	e.r.AddPortForTest(e.class.Id, "p-b", b.Session.Id, "web", 2)
	e.r.AddPortForTest(e.class.Id, "p-s", s1.Session.Id, "web", 3)
	ann := e.r.ResolveForTest(e.class.Id, a.Session.Id, "web.ann")
	old := e.r.ResolveForTest(e.class.Id, a.Session.Id, "web."+a.Session.Id) // Bob's stored label
	fresh := e.r.ResolveForTest(e.class.Id, a.Session.Id, "web.s")
	if len(ann) != 1 || len(old) != 1 || len(fresh) != 1 || ann[0] == old[0] || ann[0] == fresh[0] || old[0] == fresh[0] {
		t.Fatalf("ann %v, old label %v, new label %v: want three different single answers", ann, old, fresh)
	}
}

// Every name port list prints for a port, given back to port set, changes
// exactly that port, with stored labels that read like session ids: s-A held
// by member B while session s-A exists, and after it has left, and one that
// is no session's id. The dotted DNS name is read by label, as it was printed.
func TestPortNamesPrintedByListPortsRoundTrip(t *testing.T) {
	e := newEnv(t, v1.Template_TEMPLATE_ISOLATED, relay.Limits{})
	a, _ := e.r.Join(e.class.JoinCode, "Ann", nil)
	b, _ := e.r.Join(e.class.JoinCode, "Bob", nil)
	c, _ := e.r.Join(e.class.JoinCode, "Cy", nil)
	e.r.SetLabelForTest(e.class.Id, b.Session.Id, a.Session.Id)
	e.r.SetLabelForTest(e.class.Id, c.Session.Id, "s-20231234")
	e.r.AddPortForTest(e.class.Id, "p-a", a.Session.Id, "web", 1)
	e.r.AddPortForTest(e.class.Id, "p-b", b.Session.Id, "web", 2)
	e.r.AddPortForTest(e.class.Id, "p-c", c.Session.Id, "web", 3)
	round := func(when string, owners ...string) {
		t.Helper()
		ports, err := e.r.ListPorts(e.class.Id, "")
		if err != nil {
			t.Fatal(err)
		}
		on, off := true, false
		for _, p := range ports {
			for _, name := range []string{p.Id, p.DnsName} {
				if _, err := e.r.UpdatePort(e.class.Id, name, nil, false, &on); err != nil {
					t.Fatalf("%s: port set %q: %v", when, name, err)
				}
				for _, id := range owners {
					if got, want := e.r.PortSecurityForTest(e.class.Id, id), id == p.Id; got != want {
						t.Errorf("%s: port set %q (port %s): %s is %v, want %v", when, name, p.Id, id, got, want)
					}
				}
				for _, id := range owners {
					if _, err := e.r.UpdatePort(e.class.Id, id, nil, false, &off); err != nil {
						t.Fatal(err)
					}
				}
			}
		}
	}
	round("session s-A present", "p-a", "p-b", "p-c")
	if err := e.r.KickSession(e.class.Id, a.Session.Id); err != nil {
		t.Fatal(err)
	}
	round("session s-A gone", "p-b", "p-c")
}

// "s-N/<container>" names that session's container only: with two containers
// in one session, the other one is never changed, whatever the listing order,
// and an unknown container is refused.
func TestPortSetByIDNamesOnlyTheNamedContainer(t *testing.T) {
	for _, order := range [][2]string{{"web", "db"}, {"db", "web"}} {
		for round := 0; round < 8; round++ {
			e := newEnv(t, v1.Template_TEMPLATE_ISOLATED, relay.Limits{})
			a, _ := e.r.Join(e.class.JoinCode, "Ann", nil)
			id := a.Session.Id
			e.r.AddPortForTest(e.class.Id, "p-first", id, order[0], 1)
			e.r.AddPortForTest(e.class.Id, "p-second", id, order[1], 2)
			on := true
			for _, ctr := range order {
				want, other := "p-first", "p-second"
				if ctr == order[1] {
					want, other = other, want
				}
				if _, err := e.r.UpdatePort(e.class.Id, id+"/"+ctr, nil, false, &on); err != nil {
					t.Fatal(err)
				}
				if !e.r.PortSecurityForTest(e.class.Id, want) || e.r.PortSecurityForTest(e.class.Id, other) {
					t.Fatalf("order %v: port set %s/%s: %s is %v, %s is %v", order, id, ctr, want,
						e.r.PortSecurityForTest(e.class.Id, want), other, e.r.PortSecurityForTest(e.class.Id, other))
				}
				off := false
				if _, err := e.r.UpdatePort(e.class.Id, id+"/"+ctr, nil, false, &off); err != nil {
					t.Fatal(err)
				}
			}
			if _, err := e.r.UpdatePort(e.class.Id, id+"/nope", nil, false, &on); relay.ErrKind(err) != relay.KindNotFound {
				t.Fatalf("unknown container: %v, want not found", err)
			}
			if e.r.PortSecurityForTest(e.class.Id, "p-first") || e.r.PortSecurityForTest(e.class.Id, "p-second") {
				t.Fatal("an unknown container changed a port")
			}
		}
	}
}

// A port left behind by a session that is gone is not reachable by that
// session's id, even though its stored session still reads as the id.
func TestPortSetByIDNeedsTheSessionToExist(t *testing.T) {
	e := newEnv(t, v1.Template_TEMPLATE_ISOLATED, relay.Limits{})
	a, _ := e.r.Join(e.class.JoinCode, "Ann", nil)
	idA := a.Session.Id
	if err := e.r.KickSession(e.class.Id, idA); err != nil {
		t.Fatal(err)
	}
	e.r.AddPortForTest(e.class.Id, "p-orphan", idA, "web", 1)
	on := true
	if _, err := e.r.UpdatePort(e.class.Id, idA+"/web", nil, false, &on); relay.ErrKind(err) != relay.KindNotFound {
		t.Fatalf("port set on a gone session's leftover port: %v, want not found", err)
	}
	if e.r.PortSecurityForTest(e.class.Id, "p-orphan") {
		t.Fatal("the leftover port was changed")
	}
}
