// SPDX-License-Identifier: Apache-2.0

package atxconformance_test

import (
	"bytes"
	"io/fs"
	"os"
	"path/filepath"
	"testing"

	atxconformance "github.com/opena2a-standards/atx-conformance"
)

// fixturesOnDisk returns the bytes of each fixtures/*.json file in the
// folder, under the path the embedded set gives it, fixtures/<name>. The
// tests of this package take their list of fixtures from it, so adding a
// fixture needs no change here.
func fixturesOnDisk(t *testing.T) map[string][]byte {
	t.Helper()
	paths, err := filepath.Glob(filepath.Join("fixtures", "*.json"))
	if err != nil {
		t.Fatal(err)
	}
	if len(paths) == 0 {
		t.Fatal("no fixtures found on disk; refusing to pass vacuously")
	}
	files := make(map[string][]byte, len(paths))
	for _, p := range paths {
		data, err := os.ReadFile(p) //nolint:gosec // G304: p is a path listed from fixtures/ above
		if err != nil {
			t.Fatal(err)
		}
		files[filepath.ToSlash(p)] = data
	}
	return files
}

// embeddedFixtures returns the bytes of every file Fixtures holds, whatever
// its folder or extension, under its path.
func embeddedFixtures(t *testing.T) map[string][]byte {
	t.Helper()
	files := map[string][]byte{}
	err := fs.WalkDir(atxconformance.Fixtures, ".", func(p string, d fs.DirEntry, err error) error {
		if err != nil || d.IsDir() {
			return err
		}
		data, err := fs.ReadFile(atxconformance.Fixtures, p)
		files[p] = data
		return err
	})
	if err != nil {
		t.Fatalf("cannot walk the embedded fixtures: %v", err)
	}
	if len(files) == 0 {
		t.Fatal("Fixtures holds no file; refusing to pass vacuously")
	}
	return files
}

// TestFixturesHoldsTheNamesInTheFolder holds the names in Fixtures to those
// of fixtures/*.json on disk, in both directions.
func TestFixturesHoldsTheNamesInTheFolder(t *testing.T) {
	disk, embedded := fixturesOnDisk(t), embeddedFixtures(t)
	for name := range disk {
		if _, ok := embedded[name]; !ok {
			t.Errorf("%s is on disk and not in Fixtures", name)
		}
	}
	for name := range embedded {
		if _, ok := disk[name]; !ok {
			t.Errorf("Fixtures holds %s, which is not a fixtures/*.json file on disk", name)
		}
	}
}

// TestFixturesHoldsTheBytesOnDisk holds each embedded fixture to the bytes
// of the file of that name on disk.
func TestFixturesHoldsTheBytesOnDisk(t *testing.T) {
	embedded := embeddedFixtures(t)
	for name, want := range fixturesOnDisk(t) {
		got, ok := embedded[name]
		if !ok {
			t.Errorf("%s is on disk and not in Fixtures, so its bytes cannot be compared", name)
			continue
		}
		if !bytes.Equal(got, want) {
			t.Errorf("%s in Fixtures (%d bytes) differs from the file on disk (%d bytes)", name, len(got), len(want))
		}
	}
}
