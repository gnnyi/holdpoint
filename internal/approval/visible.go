package approval

import (
	"fmt"
	"strings"
	"unicode"
)

// Visible escapes characters that change how text looks without being seen,
// such as right-to-left overrides and zero-width spaces. The person must
// approve what is really there.
func Visible(s string) string {
	var b strings.Builder
	for _, r := range s {
		if r == '\n' || r == ' ' || (unicode.IsPrint(r) && r != '\u3164' && r != '\u2800') {
			b.WriteRune(r)
		} else {
			fmt.Fprintf(&b, "\\u{%04x}", r)
		}
	}
	return b.String()
}
