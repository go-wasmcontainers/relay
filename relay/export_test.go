// SPDX-License-Identifier: BSD-3-Clause

package relay

// SetLabelForTest overwrites a session's stored label, as a store written
// before addSession stopped minting id-shaped labels would hold it.
func (r *Relay) SetLabelForTest(classID, sessionID, label string) {
	r.mu.Lock()
	defer r.mu.Unlock()
	r.classes[classID].s.Sessions[sessionID].Label = label
}

// AddPortForTest stores a port of a session, as an attached one would be.
func (r *Relay) AddPortForTest(classID, id, sessionID, container string, host int) {
	r.mu.Lock()
	defer r.mu.Unlock()
	c := r.classes[classID]
	c.s.Ports[id] = &sPort{ID: id, Session: sessionID, Container: container, Host: host}
}

// PortSecurityForTest reads a stored port's port-security flag.
func (r *Relay) PortSecurityForTest(classID, id string) bool {
	r.mu.Lock()
	defer r.mu.Unlock()
	return r.classes[classID].s.Ports[id].PortSecurity
}

// ResolveForTest answers a name lookup made by a session, as its connection would.
func (r *Relay) ResolveForTest(classID, fromSession, name string) []string {
	r.mu.Lock()
	defer r.mu.Unlock()
	c := r.classes[classID]
	var out []string
	for _, a := range c.resolve(c.s.Sessions[fromSession], name) {
		out = append(out, a.String())
	}
	return out
}
