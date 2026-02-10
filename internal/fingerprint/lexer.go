package fingerprint

import (
	"fmt"
	"unicode"
)

type tokenType int

const (
	tokIdent tokenType = iota
	tokOp
	tokString
	tokAnd
	tokOr
	tokNot
	tokLParen
	tokRParen
	tokEOF
)

type token struct {
	typ tokenType
	val string
}

func lex(s string) ([]token, error) {
	out := make([]token, 0)
	for i := 0; i < len(s); {
		ch := s[i]
		if unicode.IsSpace(rune(ch)) {
			i++
			continue
		}
		switch ch {
		case '(':
			out = append(out, token{typ: tokLParen, val: "("})
			i++
		case ')':
			out = append(out, token{typ: tokRParen, val: ")"})
			i++
		case '!':
			if i+1 < len(s) && s[i+1] == '=' {
				out = append(out, token{typ: tokOp, val: "!="})
				i += 2
			} else {
				out = append(out, token{typ: tokNot, val: "!"})
				i++
			}
		case '&':
			if i+1 < len(s) && s[i+1] == '&' {
				out = append(out, token{typ: tokAnd, val: "&&"})
				i += 2
			} else {
				return nil, fmt.Errorf("invalid token near &")
			}
		case '|':
			if i+1 < len(s) && s[i+1] == '|' {
				out = append(out, token{typ: tokOr, val: "||"})
				i += 2
			} else {
				return nil, fmt.Errorf("invalid token near |")
			}
		case '>':
			if i+1 < len(s) && s[i+1] == '=' {
				out = append(out, token{typ: tokOp, val: ">="})
				i += 2
			} else {
				out = append(out, token{typ: tokOp, val: ">"})
				i++
			}
		case '<':
			if i+1 < len(s) && s[i+1] == '=' {
				out = append(out, token{typ: tokOp, val: "<="})
				i += 2
			} else {
				out = append(out, token{typ: tokOp, val: "<"})
				i++
			}
		case '=':
			if i+1 < len(s) && s[i+1] == '=' {
				out = append(out, token{typ: tokOp, val: "=="})
				i += 2
			} else {
				out = append(out, token{typ: tokOp, val: "="})
				i++
			}
		case '~':
			if i+1 < len(s) && s[i+1] == '=' {
				out = append(out, token{typ: tokOp, val: "~="})
				i += 2
			} else {
				return nil, fmt.Errorf("invalid operator ~")
			}
		case '"':
			j := i + 1
			for j < len(s) && s[j] != '"' {
				j++
			}
			if j >= len(s) {
				return nil, fmt.Errorf("unterminated string")
			}
			out = append(out, token{typ: tokString, val: s[i+1 : j]})
			i = j + 1
		default:
			if unicode.IsLetter(rune(ch)) || ch == '_' {
				j := i + 1
				for j < len(s) {
					r := rune(s[j])
					if unicode.IsLetter(r) || unicode.IsDigit(r) || s[j] == '_' {
						j++
						continue
					}
					break
				}
				out = append(out, token{typ: tokIdent, val: s[i:j]})
				i = j
			} else {
				return nil, fmt.Errorf("invalid character %q", ch)
			}
		}
	}
	out = append(out, token{typ: tokEOF})
	return out, nil
}
