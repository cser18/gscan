package fingerprint

import "fmt"

type parser struct {
	tokens []token
	idx    int
}

func newParser(expr string) (*parser, error) {
	toks, err := lex(expr)
	if err != nil {
		return nil, err
	}
	return &parser{tokens: toks}, nil
}

func (p *parser) peek() token {
	if p.idx >= len(p.tokens) {
		return token{typ: tokEOF}
	}
	return p.tokens[p.idx]
}

func (p *parser) next() token {
	t := p.peek()
	if p.idx < len(p.tokens) {
		p.idx++
	}
	return t
}

func (p *parser) parseExpr() (node, error) { return p.parseOr() }

func (p *parser) parseOr() (node, error) {
	left, err := p.parseAnd()
	if err != nil {
		return nil, err
	}
	for p.peek().typ == tokOr {
		p.next()
		right, err := p.parseAnd()
		if err != nil {
			return nil, err
		}
		left = orNode{left: left, right: right}
	}
	return left, nil
}

func (p *parser) parseAnd() (node, error) {
	left, err := p.parseUnary()
	if err != nil {
		return nil, err
	}
	for p.peek().typ == tokAnd {
		p.next()
		right, err := p.parseUnary()
		if err != nil {
			return nil, err
		}
		left = andNode{left: left, right: right}
	}
	return left, nil
}

func (p *parser) parseUnary() (node, error) {
	if p.peek().typ == tokNot {
		p.next()
		n, err := p.parseUnary()
		if err != nil {
			return nil, err
		}
		return notNode{inner: n}, nil
	}
	return p.parsePrimary()
}

func (p *parser) parsePrimary() (node, error) {
	if p.peek().typ == tokLParen {
		p.next()
		n, err := p.parseExpr()
		if err != nil {
			return nil, err
		}
		if p.peek().typ != tokRParen {
			return nil, fmt.Errorf("missing )")
		}
		p.next()
		return n, nil
	}
	return p.parseCond()
}

func (p *parser) parseCond() (node, error) {
	f := p.next()
	if f.typ != tokIdent {
		return nil, fmt.Errorf("expected field")
	}
	op := p.next()
	if op.typ != tokOp {
		return nil, fmt.Errorf("expected operator after %s", f.val)
	}
	v := p.next()
	if v.typ != tokString {
		return nil, fmt.Errorf("expected quoted value after %s", op.val)
	}
	return condNode{field: f.val, op: op.val, value: v.val}, nil
}
