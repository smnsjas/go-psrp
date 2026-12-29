package main

import (
	"github.com/smnsjas/go-psrpcore/serialization"
	"testing"
)

func TestFormatExtendedMembers(t *testing.T) {
	obj := &serialization.PSObject{Properties: map[string]any{"A": 1, "B": 2}, Members: map[string]any{"B": 3}}
	obj.Members["Self"] = obj
	if got := formatObject(obj); got != "A=1 B=3 Self=<reference>" {
		t.Fatalf("formatted object: %q", got)
	}
}
