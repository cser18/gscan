package fingerprint

import (
	"bufio"
	"fmt"
	"os"
	"strings"
)

type Fingerprint struct {
	Name  string
	Rules []Rule
}

func Load(path string) ([]Fingerprint, error) {
	f, err := os.Open(path)
	if err != nil {
		return nil, err
	}
	defer f.Close()

	groups := map[string][]string{}
	order := make([]string, 0)
	var current string

	s := bufio.NewScanner(f)
	for s.Scan() {
		line := strings.TrimSpace(s.Text())
		if line == "" || strings.HasPrefix(line, "#") {
			continue
		}
		if strings.HasSuffix(line, ":") && !strings.HasPrefix(line, "-") {
			current = strings.TrimSuffix(line, ":")
			if _, ok := groups[current]; !ok {
				groups[current] = nil
				order = append(order, current)
			}
			continue
		}
		if strings.HasPrefix(line, "-") {
			if current == "" {
				return nil, fmt.Errorf("rule defined before fingerprint name")
			}
			expr := strings.TrimSpace(strings.TrimPrefix(line, "-"))
			expr = strings.Trim(expr, "\"'")
			groups[current] = append(groups[current], expr)
		}
	}
	if err := s.Err(); err != nil {
		return nil, err
	}

	fps := make([]Fingerprint, 0, len(groups))
	for _, name := range order {
		exprs := groups[name]
		fp := Fingerprint{Name: name}
		for _, expr := range exprs {
			r, err := ParseRule(expr)
			if err != nil {
				return nil, fmt.Errorf("fingerprint %s parse failed: %w", name, err)
			}
			fp.Rules = append(fp.Rules, r)
		}
		fps = append(fps, fp)
	}
	return fps, nil
}
