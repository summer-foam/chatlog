package wechat

import "testing"

func TestKeyMayNoLongerBeInMemory(t *testing.T) {
	cases := []struct {
		platform string
		version  string
		want     bool
	}{
		{"windows", "", false},
		{"windows", "3.9.12.55", false},
		{"windows", "4.0.0.26", false},
		{"windows", "4.0.3.36", false},
		{"windows", "4.0.3.39", true},
		{"windows", "4.0.6.33", true},
		{"windows", "4.1.2.17", true},
		{"windows", "4.2.0.13", true},
		{"windows", "4.0.3.39-beta", true},
		{"darwin", "4.0.3.80", false},
		{"darwin", "4.0.3.88", true},
		{"darwin", "4.1.2.17", true},
		{"unknown", "4.2.0.13", false},
		{"windows", "unknown", false},
	}

	for _, tc := range cases {
		if got := keyMayNoLongerBeInMemory(tc.platform, tc.version); got != tc.want {
			t.Errorf("keyMayNoLongerBeInMemory(%q, %q) = %v, want %v", tc.platform, tc.version, got, tc.want)
		}
	}
}
