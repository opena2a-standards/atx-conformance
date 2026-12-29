package main

import (
	"bytes"
	"encoding/json"
	"io/fs"
	"math"
	"math/big"
	"os"
	"path/filepath"
	"strings"
	"testing"

	"github.com/opena2a-standards/atx-conformance/verifiers/go/verifier"
)

// TestLongTrustScoreNativeSignaturesVerify holds the command to the
// trustScore the long-literal fixture writes: 875, 899 zeros, 1 and e-901,
// whose value is 87.5 and 10^-901 more. The fixture is the v1.1 hybrid
// baseline with that one member written long, both signatures byte for byte,
// so the command reads 87.5, computes the baseline's native bytes, and both
// native signatures verify over them. The command read the member with
// encoding/json's float64 decode, which built with go1.22.12 or go1.26.3
// reads the literal as 8.75e-102: the native bytes held 0.000000 and neither
// signature verified. atx-conformance#402.
func TestLongTrustScoreNativeSignaturesVerify(t *testing.T) {
	f, err := readFixture(fixturePath(longTrustScore))
	if err != nil {
		t.Fatal(err)
	}
	want := "875" + strings.Repeat("0", 899) + "1e-901"
	if literal, _ := f.members["trustScore"].(json.Number); string(literal) != want {
		t.Fatalf("%s writes trustScore as %.40s (%d bytes), want 875, 899 zeros, 1 and e-901", longTrustScore, literal, len(literal))
	}
	if math.Float64bits(f.native.TrustScore) != math.Float64bits(87.5) {
		t.Errorf("%s: trustScore read as %.6f, want 87.500000", longTrustScore, f.native.TrustScore)
	}
	native, err := nativeSignedBytes(&f.native)
	if err != nil {
		t.Fatal(err)
	}
	if !bytes.Contains(native, []byte(`"trustScore":"87.500000"`)) {
		t.Errorf("%s: the native bytes do not hold trustScore as 87.500000", longTrustScore)
	}
	const baseline = "v1_1-baseline-valid-hybrid.json"
	base, err := readFixture(fixturePath(baseline))
	if err != nil {
		t.Fatal(err)
	}
	baseNative, err := nativeSignedBytes(&base.native)
	if err != nil {
		t.Fatal(err)
	}
	if !bytes.Equal(native, baseNative) {
		t.Errorf("%s: the native bytes differ from those of %s", longTrustScore, baseline)
	}
	var algorithms []string
	for i, sig := range f.native.Signatures {
		algorithms = append(algorithms, sig.Algorithm)
		if !f.nativeSignatureVerifies(sig, native) {
			t.Errorf("%s: native signature %d (%s) does not verify", longTrustScore, i, sig.Algorithm)
		}
	}
	if strings.Join(algorithms, " ") != "Ed25519 ML-DSA-65" {
		t.Errorf("%s: native signatures %v, want one Ed25519 and one ML-DSA-65", longTrustScore, algorithms)
	}
}

// TestTrustScoreReadAsTheReferenceVerifierReadsIt holds the trustScore the
// command reads to the one readTrustScore of the Go reference verifier
// reads for the same bytes, whatever Go release builds the two. Each row
// writes one literal as the trustScore of a copy of the v1.0 and of the v1.1
// baseline.
//
// Where the row names a value, the command reads that float64, bit for bit,
// and the native bytes hold it with six fractional digits. The copy is
// signed over those bytes, and the reference verifier, which computes its
// own from what readTrustScore reads, verifies the signature: the two read
// the same trustScore. A copy signed instead over the bytes of read, what a
// reader that keeps the first 800 digits of the literal makes of it, is one
// whose signature neither verifies.
//
// Where the row names no value, readTrustScore refuses the literal as
// outside the float64 range, so the verifier rejects the copy as
// PARSE_ERROR in encoding/json's words for 1e400, and the command exits 1
// in the words it had for such a number before it read trustScore this way.
func TestTrustScoreReadAsTheReferenceVerifierReadsIt(t *testing.T) {
	zeros := func(n int) string { return strings.Repeat("0", n) }
	// edge is the largest float64 and half a unit in its last place,
	// 2^1024 - 2^970, which rounds to infinity; one less rounds to the
	// largest float64, 2^1024 - 2^971.
	edge := new(big.Int).Sub(new(big.Int).Lsh(big.NewInt(1), 1024), new(big.Int).Lsh(big.NewInt(1), 970))
	belowEdge := new(big.Int).Sub(edge, big.NewInt(1)).String()
	largest := new(big.Int).Sub(new(big.Int).Lsh(big.NewInt(1), 1024), new(big.Int).Lsh(big.NewInt(1), 971)).String()
	if len(edge.String()) != 309 || len(belowEdge) != 309 {
		t.Fatalf("2^1024 - 2^970 has %d digits, want 309", len(edge.String()))
	}
	value := func(f float64) *float64 { return &f }
	rows := []struct {
		name    string
		literal string
		want    *float64 // nil: outside the float64 range
		signed  string   // want with six fractional digits
		read    string   // what a reader that keeps 800 digits reads, when that is another number
	}{
		{"short", "87.5", value(87.5), "87.500000", ""},
		{"short, another value", "12.25", value(12.25), "12.250000", ""},
		{"903 digits, as the fixture writes it", "875" + zeros(899) + "1e-901", value(87.5), "87.500000", "8.75e-102"},
		{"901 digits before an exponent, another value", "4" + zeros(900) + "e-899", value(40), "40.000000", "4e-100"},
		{"1002 digits after the decimal point", "62.5" + zeros(1000) + "1", value(62.5), "62.500000", ""},
		{"an exponent", "8.75e1", value(87.5), "87.500000", ""},
		{"an upper-case exponent with a sign", "1225E-2", value(12.25), "12.250000", ""},
		{"a negative exponent below six digits", "1e-7", value(1e-7), "0.000000", ""},
		{"negative zero", "-0", value(math.Copysign(0, -1)), "-0.000000", ""},
		{"just inside the float64 range", belowEdge, value(math.MaxFloat64), largest + ".000000", ""},
		{"just inside the float64 range, written long", belowEdge + zeros(1000) + "e-1000", value(math.MaxFloat64), largest + ".000000", "1.7976931348623157e-201"},
		{"just outside the float64 range", edge.String(), nil, "", ""},
		{"just outside the float64 range, written long", edge.String() + zeros(1000) + "e-1000", nil, "", ""},
	}
	for _, name := range []string{"baseline-valid.json", "v1_1-ed25519-only.json"} {
		for _, row := range rows {
			label := name + ", trustScore " + row.name
			write := func(atx map[string]any) { atx["trustScore"] = json.Number(row.literal) }

			if row.want == nil {
				file, atxRaw, state := alteredFixture(t, name, write)
				outcome := verifier.VerifyCredential(atxRaw, state)
				reason := "json: cannot unmarshal number " + row.literal + " into Go struct field atx.trustScore of type float64"
				if outcome.Verdict != "REJECT" || outcome.RejectCategory != "PARSE_ERROR" || outcome.Reason != reason {
					t.Errorf("%s: the reference verifier gives %s %s, %.200q; want REJECT PARSE_ERROR for a number outside the float64 range", label, outcome.Verdict, outcome.RejectCategory, outcome.Reason)
				}
				want := "atx-export: " + file + ": atx cannot be canonicalized (RFC 8785): trustScore holds the number " + row.literal + ", which is outside the IEEE 754 double range\n"
				if code, out, errOut := export("--form", "vc", file); code != exitInput || out != "" || errOut != want {
					t.Errorf("%s: exit %d, %d bytes written, stderr %.300q; want exit %d and stderr %.300q", label, code, len(out), errOut, exitInput, want)
				}
				continue
			}

			file, atxRaw, state := signedAlteredFixture(t, name, write)
			f, err := readFixture(file)
			if err != nil {
				t.Errorf("%s: %v", label, err)
				continue
			}
			if math.Float64bits(f.native.TrustScore) != math.Float64bits(*row.want) {
				t.Errorf("%s: read as %b (%.6f), want %b (%.6f)", label, f.native.TrustScore, f.native.TrustScore, *row.want, *row.want)
			}
			native, err := nativeSignedBytes(&f.native)
			if err != nil {
				t.Errorf("%s: %v", label, err)
				continue
			}
			held := `"trustScore":"` + row.signed + `"`
			if f.native.ATCVersion == atcVersion {
				held = "|" + row.signed + "|"
			}
			if !bytes.Contains(native, []byte(held)) {
				t.Errorf("%s: the native bytes do not hold %.60s", label, held)
			}
			if outcome := verifier.VerifyCredential(atxRaw, state); !signaturesAccepted(outcome) {
				t.Errorf("%s: the reference verifier does not verify a signature made over the bytes the command computes (%s %s, %.200q): the two read another trustScore", label, outcome.Verdict, outcome.RejectCategory, outcome.Reason)
			}

			if row.read == "" {
				continue
			}
			// The control: signed over what a reader that keeps 800 digits
			// reads, the copy carries a signature that covers another
			// trustScore than the one it writes.
			file, atxRaw, state = signedAsReadFixture(t, name,
				func(atx map[string]any) { atx["trustScore"] = json.Number(row.read) }, write)
			if outcome := verifier.VerifyCredential(atxRaw, state); outcome.Verdict != "REJECT" || outcome.RejectCategory != "SIGNATURE_INVALID" {
				t.Errorf("%s, signed over trustScore %s: the reference verifier gives %s %s, want REJECT SIGNATURE_INVALID", label, row.read, outcome.Verdict, outcome.RejectCategory)
			}
			if f, err = readFixture(file); err != nil {
				t.Errorf("%s, signed over trustScore %s: %v", label, row.read, err)
				continue
			}
			if native, err = nativeSignedBytes(&f.native); err != nil {
				t.Errorf("%s, signed over trustScore %s: %v", label, row.read, err)
				continue
			}
			for i, sig := range f.native.Signatures {
				if f.nativeSignatureVerifies(sig, native) {
					t.Errorf("%s, signed over trustScore %s: native signature %d verifies over the native bytes", label, row.read, i)
				}
			}
		}
	}
}

// TestTrustScoreThatIsNoNumber holds the command to what it did with a
// trustScore that is not a JSON number before it read the member from its
// digits as written. One written as a string, a boolean, an array or an
// object is refused by the typed decode, exit status 1, in encoding/json's
// words, and the reference verifier rejects the copy as PARSE_ERROR. A
// malformed number is not JSON: the fixture cannot be read, exit status 1,
// and the reference verifier rejects the credential as PARSE_ERROR. A
// trustScore that is null, or absent, is read as zero, as readTrustScore
// reads it: the reference verifier verifies a signature made over the bytes
// the command computes, which hold 0.000000.
func TestTrustScoreThatIsNoNumber(t *testing.T) {
	const name = "v1_1-ed25519-only.json"
	for _, row := range []struct {
		written string
		value   any
		kind    string
	}{
		{`"87.5"`, "87.5", "string"},
		{`true`, true, "bool"},
		{`[87.5]`, []any{json.Number("87.5")}, "array"},
		{`{"value":87.5}`, map[string]any{"value": json.Number("87.5")}, "object"},
	} {
		file, atxRaw, state := alteredFixture(t, name, func(atx map[string]any) { atx["trustScore"] = row.value })
		if outcome := verifier.VerifyCredential(atxRaw, state); outcome.Verdict != "REJECT" || outcome.RejectCategory != "PARSE_ERROR" {
			t.Errorf("trustScore %s: the reference verifier gives %s %s, want REJECT PARSE_ERROR", row.written, outcome.Verdict, outcome.RejectCategory)
		}
		want := "atx-export: " + file + ": atx: json: cannot unmarshal " + row.kind + " into Go struct field ATX.trustScore of type float64\n"
		if code, out, errOut := export("--form", "vc", file); code != exitInput || out != "" || errOut != want {
			t.Errorf("trustScore %s: exit %d, %d bytes written, stderr %q; want exit %d and stderr %q", row.written, code, len(out), errOut, exitInput, want)
		}
	}

	// A malformed number, written into the text of a copy in place of 87.5.
	const member = `"trustScore":87.5`
	for _, malformed := range []string{"87.", ".5", "087.5", "+87.5", "87.5e", "8_7.5", "0x57"} {
		file, _, state := alteredFixture(t, name, func(map[string]any) {})
		text, err := fs.ReadFile(os.DirFS(filepath.Dir(file)), filepath.Base(file))
		if err != nil {
			t.Fatal(err)
		}
		if bytes.Count(text, []byte(member)) != 1 {
			t.Fatalf("the copy of %s does not write %s once", name, member)
		}
		text = bytes.Replace(text, []byte(member), []byte(`"trustScore":`+malformed), 1)
		if err := os.WriteFile(file, text, 0o600); err != nil {
			t.Fatal(err)
		}
		atxRaw := []byte(`{"trustScore":` + malformed + `}`)
		if outcome := verifier.VerifyCredential(atxRaw, state); outcome.Verdict != "REJECT" || outcome.RejectCategory != "PARSE_ERROR" {
			t.Errorf("trustScore %s: the reference verifier gives %s %s, want REJECT PARSE_ERROR", malformed, outcome.Verdict, outcome.RejectCategory)
		}
		want := "atx-export: " + file + ": not a fixture: invalid character "
		if code, out, errOut := export("--form", "vc", file); code != exitInput || out != "" || !strings.HasPrefix(errOut, want) {
			t.Errorf("trustScore %s: exit %d, %d bytes written, stderr %q; want exit %d and stderr that opens with %q", malformed, code, len(out), errOut, exitInput, want)
		}
	}

	for label, alter := range map[string]func(atx map[string]any){
		"null":   func(atx map[string]any) { atx["trustScore"] = nil },
		"absent": func(atx map[string]any) { delete(atx, "trustScore") },
	} {
		file, atxRaw, state := signedAlteredFixture(t, name, alter)
		f, err := readFixture(file)
		if err != nil {
			t.Errorf("trustScore %s: %v", label, err)
			continue
		}
		if math.Float64bits(f.native.TrustScore) != 0 {
			t.Errorf("trustScore %s: read as %b, want 0", label, f.native.TrustScore)
		}
		native, err := nativeSignedBytes(&f.native)
		if err != nil {
			t.Errorf("trustScore %s: %v", label, err)
			continue
		}
		if !bytes.Contains(native, []byte(`"trustScore":"0.000000"`)) {
			t.Errorf("trustScore %s: the native bytes do not hold trustScore as 0.000000", label)
		}
		if outcome := verifier.VerifyCredential(atxRaw, state); !signaturesAccepted(outcome) {
			t.Errorf("trustScore %s: the reference verifier does not verify a signature made over the bytes the command computes (%s %s, %.200q)", label, outcome.Verdict, outcome.RejectCategory, outcome.Reason)
		}
	}
}
