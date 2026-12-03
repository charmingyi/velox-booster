package updater

import "testing"

func TestCompareSemver(t *testing.T) {
	cases := []struct {
		a, b string
		want int
	}{
		{"v1.0.2", "v1.0.1", 1},
		{"v1.1.0", "v1.0.9", 1},
		{"v2.0.0", "v1.9.9", 1},
		{"v1.0.1", "v1.0.1", 0},
		{"v1.0.0", "v1.0.1", -1},
		{"1.2.3-beta", "v1.2.3", 0},
	}
	for _, tc := range cases {
		if got := CompareSemver(tc.a, tc.b); got != tc.want {
			t.Fatalf("CompareSemver(%q, %q) = %d, want %d", tc.a, tc.b, got, tc.want)
		}
	}
}

func TestFindChecksumForAsset(t *testing.T) {
	sums := "aaa111  VeloxBooster-v1.0.2-windows-amd64-lite.zip\nbbb222  VeloxBooster-v1.0.2-windows-amd64-portable.zip\n"
	if got := findChecksumForAsset(sums, "VeloxBooster-v1.0.2-windows-amd64-lite.zip"); got != "aaa111" {
		t.Fatalf("got %q want aaa111", got)
	}
}
