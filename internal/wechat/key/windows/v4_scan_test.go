package windows

import (
	"strings"
	"testing"
)

func TestParseHexLiterals(t *testing.T) {
	key := strings.Repeat("ab", 32)
	salt := strings.Repeat("cd", 16)
	img := strings.Repeat("ef", 16)

	data := []byte("noise x'" + key + salt + "' middle X'" + key + "' end x'" + img + "'")

	candidates := ParseHexLiterals(data)
	if len(candidates) != 3 {
		t.Fatalf("candidates = %d, want 3: %#v", len(candidates), candidates)
	}
	if candidates[0].KeyHex != key || candidates[0].SaltHex != salt {
		t.Fatalf("first candidate = %#v", candidates[0])
	}
	if candidates[1].KeyHex != key || candidates[1].SaltHex != "" {
		t.Fatalf("second candidate = %#v", candidates[1])
	}
	if candidates[2].ImgHex != img {
		t.Fatalf("third candidate = %#v", candidates[2])
	}
}

func TestParseHexLiteralsRejectsInvalid(t *testing.T) {
	data := []byte("x'zzzz' x'abc' x'" + strings.Repeat("a", 63) + "'")
	if candidates := ParseHexLiterals(data); len(candidates) != 0 {
		t.Fatalf("candidates = %#v, want none", candidates)
	}
}

func TestDecodeConfigCipherBlob(t *testing.T) {
	key := strings.Repeat("12", 32)
	salt := strings.Repeat("34", 16)
	literal := "prefix x'" + key + salt + "' suffix"

	blob := xorRepeat([]byte(literal), configCipherMask)
	candidates := DecodeConfigCipherBlob(blob)
	if len(candidates) != 1 {
		t.Fatalf("candidates = %d, want 1: %#v", len(candidates), candidates)
	}
	if candidates[0].KeyHex != key || candidates[0].SaltHex != salt {
		t.Fatalf("candidate = %#v", candidates[0])
	}
}

func TestDecodeConfigCipherBlobLimits(t *testing.T) {
	if candidates := DecodeConfigCipherBlob(nil); candidates != nil {
		t.Fatalf("nil blob = %#v", candidates)
	}
	if candidates := DecodeConfigCipherBlob(make([]byte, 2048)); candidates != nil {
		t.Fatalf("oversized blob = %#v", candidates)
	}
}

func TestKeyMemoryCutoffReached(t *testing.T) {
	cases := []struct {
		version string
		want    bool
	}{
		{"", false},
		{"4.0.3.36", false},
		{"4.0.3.39", true},
		{"4.0.3.39-beta", true},
		{"4.2.0.13", true},
		{"3.9.12.55", false},
		{"unknown", false},
	}
	for _, tc := range cases {
		if got := keyMemoryCutoffReached(tc.version); got != tc.want {
			t.Errorf("keyMemoryCutoffReached(%q) = %v, want %v", tc.version, got, tc.want)
		}
	}
}

func TestProbableKeyBytes(t *testing.T) {
	if probableKeyBytes(make([]byte, 32)) {
		t.Fatal("all-zero bytes should be rejected")
	}
	if probableKeyBytes([]byte(strings.Repeat("\x00", 31) + "\x01")) {
		t.Fatal("low-entropy bytes should be rejected")
	}
	key := []byte("0123456789abcdef0123456789abcdef")
	if !probableKeyBytes(key) {
		t.Fatal("normal key should be accepted")
	}
}
