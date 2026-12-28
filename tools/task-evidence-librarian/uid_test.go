package main

import (
	"math"
	"testing"
)

func TestUIDOf_Positive_RootAndServiceIDsFit(t *testing.T) {
	for _, uid := range []int{0, 1000} {
		got, ok := uidOf(uid)
		if !ok || got != uint32(uid) {
			t.Fatalf("uidOf(%d) = %d, %v; want %d, true", uid, got, ok, uid)
		}
	}
}

func TestUIDOf_Negative_MissingIDIsRefused(t *testing.T) {
	if got, ok := uidOf(-1); ok || got != 0 {
		t.Fatalf("uidOf(-1) = %d, %v; want 0, false (Windows has no effective user id)", got, ok)
	}
}

func TestUIDOf_Boundary_LargestAndBeyond(t *testing.T) {
	if got, ok := uidOf(math.MaxUint32); !ok || got != math.MaxUint32 {
		t.Fatalf("uidOf(MaxUint32) = %d, %v; want MaxUint32, true", got, ok)
	}
	if math.MaxInt > math.MaxUint32 {
		if _, ok := uidOf(math.MaxUint32 + 1); ok {
			t.Fatal("uidOf(MaxUint32+1) fits; want refused instead of wrapping to 0")
		}
	}
}
