// SPDX-License-Identifier: BSD-3-Clause

package relay

import "testing"

// The class-DNS folds are ASCII-only, the same function as egress.Normalize:
// U+212A KELVIN SIGN must not become "k" (strings.ToLower would), or a name
// that is not the class's would be answered as, or kept off the outside as, one.
func TestIsClassNameFoldsASCIIOnly(t *testing.T) {
	c := &class{s: &sClass{DNSDomain: "kube"}}
	for name, want := range map[string]bool{
		"web.alice.kube":        true,
		"WEB.Alice.KUBE":        true, // ASCII upper case
		"web.alice.kube.":       true, // a resolver's rooted spelling
		"web.alice.\u212Aube":   false,
		"web.alice.\u212AUBE.":  false,
		"web.alice.example.org": false,
		"kube":                  false, // the domain itself has no leading dot
	} {
		if got := c.isClassName(name); got != want {
			t.Errorf("isClassName(%q) = %v, want %v", name, got, want)
		}
	}
}
