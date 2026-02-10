package fingerprint

import "testing"

func TestRuleBooleanExpression(t *testing.T) {
	r, err := ParseRule(`body="abc" && (title~="admin" || status="200") && !server="iis"`)
	if err != nil {
		t.Fatalf("parse failed: %v", err)
	}
	ctx := Context{Body: "xabcx", Title: "admin panel", Status: 200, Server: "nginx"}
	if !r.Match(ctx) {
		t.Fatalf("expected expression to match")
	}
}

func TestRulePortAndHash(t *testing.T) {
	r, err := ParseRule(`port>="443" && body_hash="123" && icon_hash!="999"`)
	if err != nil {
		t.Fatalf("parse failed: %v", err)
	}
	ctx := Context{Port: 443, BodyHash: "123", IconHash: "123"}
	if !r.Match(ctx) {
		t.Fatalf("expected expression to match")
	}
}
