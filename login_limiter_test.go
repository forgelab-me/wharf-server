package main

import (
	"strings"
	"testing"
)

// Somebody who keeps guessing stays held back, however long they keep at it.
func TestLoginLimiterStaysLocked(t *testing.T) {
	l := &loginLimiter{byKey: map[string]*loginAttempts{}}
	for i := 1; i <= 200; i++ {
		l.recordFailure("alice")
		if i <= loginFreeAttempts {
			continue
		}
		if locked, wait := l.check("alice"); !locked || wait > loginLockoutCap {
			t.Fatalf("after %d failures: locked=%v for %v", i, locked, wait)
		}
	}
}

// What an unauthenticated caller types costs the same memory whatever its length.
func TestLoginLimiterKeepsNoUsername(t *testing.T) {
	l := &loginLimiter{byKey: map[string]*loginAttempts{}}
	long := strings.Repeat("a", 60000)
	for i := 0; i < loginFreeAttempts+1; i++ {
		l.recordFailure(long)
	}
	for k := range l.byKey {
		if len(k) > 64 {
			t.Errorf("the limiter keeps %d bytes for one username", len(k))
		}
	}
	if locked, _ := l.check(long); !locked {
		t.Error("a long username is no longer limited")
	}
	l.clear(long)
	if locked, _ := l.check(long); locked || len(l.byKey) != 0 {
		t.Error("clear did not forget the account")
	}
}
