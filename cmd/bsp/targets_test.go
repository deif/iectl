package bsp

import (
	"reflect"
	"testing"
)

func TestExpandTargets(t *testing.T) {
	got, err := expandTargets([]string{"172.29.3.11 172.29.3.12", "10.0.0.1-3", "my-host", "a-b.local"})
	if err != nil {
		t.Fatal(err)
	}
	want := []string{"172.29.3.11", "172.29.3.12", "10.0.0.1", "10.0.0.2", "10.0.0.3", "my-host", "a-b.local"}
	if !reflect.DeepEqual(got, want) {
		t.Fatalf("got %v, want %v", got, want)
	}

	if _, err := expandTargets([]string{"10.0.0.5-3"}); err == nil {
		t.Fatal("expected error for reversed range")
	}
}
