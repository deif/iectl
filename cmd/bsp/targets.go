package bsp

import (
	"fmt"
	"net/netip"
	"strconv"
	"strings"
)

// expandTargets splits whitespace-separated entries and expands IPv4 last-octet
// ranges such as "172.29.3.11-13" into individual addresses.
func expandTargets(in []string) ([]string, error) {
	var out []string
	for _, entry := range in {
		for _, f := range strings.Fields(entry) {
			exp, err := expandRange(f)
			if err != nil {
				return nil, err
			}
			out = append(out, exp...)
		}
	}
	return out, nil
}

func expandRange(s string) ([]string, error) {
	i := strings.LastIndex(s, "-")
	if i < 0 {
		return []string{s}, nil
	}

	base, endStr := s[:i], s[i+1:]
	end, err := strconv.Atoi(endStr)
	if err != nil {
		// not a numeric suffix, e.g. a hostname containing a dash
		return []string{s}, nil
	}

	j := strings.LastIndex(base, ".")
	if j < 0 {
		return []string{s}, nil
	}
	prefix := base[:j+1]
	start, err := strconv.Atoi(base[j+1:])
	if err != nil {
		return []string{s}, nil
	}
	if _, err := netip.ParseAddr(prefix + "0"); err != nil || !netip.MustParseAddr(prefix+"0").Is4() {
		return []string{s}, nil
	}

	if start > end || end > 255 {
		return nil, fmt.Errorf("invalid target range %q", s)
	}

	out := make([]string, 0, end-start+1)
	for n := start; n <= end; n++ {
		out = append(out, prefix+strconv.Itoa(n))
	}
	return out, nil
}
