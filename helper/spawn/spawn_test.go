package spawn

import "testing"

func TestQuoteWindowsArg(t *testing.T) {
	cases := []struct {
		in   string
		want string
	}{
		{"", `""`},
		{"plain", "plain"},
		{`C:\Program Files\App\`, `"C:\Program Files\App\\"`},
		{`a "b" c`, `"a \"b\" c"`},
		{`a \"b\" c`, `"a \\\"b\\\" c"`},
	}
	for _, tc := range cases {
		if got := quoteWindowsArg(tc.in); got != tc.want {
			t.Fatalf("quoteWindowsArg(%q) = %q, want %q", tc.in, got, tc.want)
		}
	}
}
