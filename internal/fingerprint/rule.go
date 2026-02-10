package fingerprint

import (
	"fmt"
	"regexp"
	"strconv"
	"strings"
)

type Context struct {
	Header      string
	Body        string
	Server      string
	Title       string
	Cert        string
	Port        int
	Protocol    string
	Paths       []string
	BodyHash    string
	IconHash    string
	Status      int
	ContentType string
	Banner      string
}

type node interface {
	Eval(ctx Context) bool
}

type condNode struct {
	field string
	op    string
	value string
}

type andNode struct{ left, right node }
type orNode struct{ left, right node }
type notNode struct{ inner node }

func (n condNode) Eval(ctx Context) bool {
	field := strings.ToLower(n.field)
	raw := n.value
	s := strings.ToLower(raw)

	textOp := func(target string) bool {
		t := strings.ToLower(target)
		switch n.op {
		case "=":
			return strings.Contains(t, s)
		case "!=":
			return !strings.Contains(t, s)
		case "==":
			return t == s
		case "~=":
			re, err := regexp.Compile(raw)
			if err != nil {
				return false
			}
			return re.MatchString(target)
		default:
			return false
		}
	}

	numOp := func(v int) bool {
		num, err := strconv.Atoi(strings.TrimSpace(raw))
		if err != nil {
			return false
		}
		switch n.op {
		case "=", "==":
			return v == num
		case "!=":
			return v != num
		case ">=":
			return v >= num
		case "<=":
			return v <= num
		case ">":
			return v > num
		case "<":
			return v < num
		default:
			return false
		}
	}

	switch field {
	case "header":
		return textOp(ctx.Header)
	case "body":
		return textOp(ctx.Body)
	case "server":
		return textOp(ctx.Server)
	case "title":
		return textOp(ctx.Title)
	case "cert":
		return textOp(ctx.Cert)
	case "port":
		return numOp(ctx.Port)
	case "protocol":
		return textOp(ctx.Protocol)
	case "path":
		combined := strings.Join(ctx.Paths, "\n")
		return textOp(combined)
	case "body_hash":
		return textOp(ctx.BodyHash)
	case "icon_hash":
		return textOp(ctx.IconHash)
	case "status":
		return numOp(ctx.Status)
	case "content_type":
		return textOp(ctx.ContentType)
	case "banner":
		return textOp(ctx.Banner)
	default:
		return false
	}
}

func (n andNode) Eval(ctx Context) bool { return n.left.Eval(ctx) && n.right.Eval(ctx) }
func (n orNode) Eval(ctx Context) bool  { return n.left.Eval(ctx) || n.right.Eval(ctx) }
func (n notNode) Eval(ctx Context) bool { return !n.inner.Eval(ctx) }

type Rule struct {
	Raw  string
	root node
}

func (r Rule) Match(ctx Context) bool {
	if r.root == nil {
		return false
	}
	return r.root.Eval(ctx)
}

func ParseRule(expr string) (Rule, error) {
	p, err := newParser(expr)
	if err != nil {
		return Rule{}, err
	}
	root, err := p.parseExpr()
	if err != nil {
		return Rule{}, err
	}
	if p.peek().typ != tokEOF {
		return Rule{}, fmt.Errorf("unexpected token near %q", p.peek().val)
	}
	return Rule{Raw: expr, root: root}, nil
}
