package tour

import (
	"os"
	"strings"
	"testing"
)

// TestRefuseStepLimitNamesNoAcceptedEd25519OnlyFixture holds the limit line
// of the "Watch it refuse" step to the fixtures: no fixture that declares
// atcVersion 1.1 and carries Ed25519 signatures only is pinned ACCEPT, since
// both reference verifiers reject such a credential for declaring no
// ML-DSA-65 entry, so the line says the verifiers reject one and does not
// say the suite still accepts any.
func TestRefuseStepLimitNamesNoAcceptedEd25519OnlyFixture(t *testing.T) {
	fsys := os.DirFS("..")
	n, err := ed25519OnlyAccepts(fsys)
	if err != nil {
		t.Fatal(err)
	}
	if n != 0 {
		t.Fatalf("%d v1.1 fixtures signed with Ed25519 only are pinned ACCEPT, want 0", n)
	}
	e := &Env{}
	e.SetFS(fsys)
	limit, err := stepRefuse().Limit(e)
	if err != nil {
		t.Fatal(err)
	}
	if !strings.Contains(limit, "reject a v1.1 credential signed with Ed25519 only") || strings.Contains(limit, "still accepts") {
		t.Errorf("limit line = %q, want it to say the verifiers reject a v1.1 credential signed with Ed25519 only", limit)
	}
}
