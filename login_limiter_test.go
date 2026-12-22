package main

import "testing"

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
