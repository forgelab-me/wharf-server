package main

import (
	"testing"
	"time"
)

func at(t *testing.T, zone, s string) time.Time {
	t.Helper()
	loc, err := time.LoadLocation(zone)
	if err != nil {
		t.Fatal(err)
	}
	v, err := time.ParseInLocation("2006-01-02 15:04", s, loc)
	if err != nil {
		t.Fatal(err)
	}
	return v
}

func TestUpdateWindowOpen(t *testing.T) {
	// 2026-12-05 is a Saturday, 2026-12-06 a Sunday, 2026-12-07 a Monday
	cases := []struct {
		name, spec, now string
		want            bool
	}{
		{"no window never restricts", "", "2026-12-07 12:00", true},
		{"inside a plain range", "02:00-05:00", "2026-12-07 03:30", true},
		{"start is inside", "02:00-05:00", "2026-12-07 02:00", true},
		{"end is outside", "02:00-05:00", "2026-12-07 05:00", false},
		{"before the range", "02:00-05:00", "2026-12-07 01:59", false},
		{"midday", "02:00-05:00", "2026-12-07 12:00", false},
		{"crossing midnight, evening side", "22:00-04:00", "2026-12-07 23:00", true},
		{"crossing midnight, morning side", "22:00-04:00", "2026-12-08 03:59", true},
		{"crossing midnight, outside", "22:00-04:00", "2026-12-08 04:00", false},
		{"day list, right day", "sat,sun 02:00-05:00", "2026-12-05 03:00", true},
		{"day list, wrong day", "sat,sun 02:00-05:00", "2026-12-07 03:00", false},
		{"day range", "mon-fri 02:00-05:00", "2026-12-07 03:00", true},
		{"day range excludes the weekend", "mon-fri 02:00-05:00", "2026-12-05 03:00", false},
		{"a range may wrap the week", "fri-mon 02:00-05:00", "2026-12-06 03:00", true},
		{"the day is the one the window starts on", "sat 22:00-04:00", "2026-12-06 02:00", true},
		{"...and not the one it ends on", "sun 22:00-04:00", "2026-12-06 02:00", false},
		{"names are case-insensitive", "SAT,Sun 02:00-05:00", "2026-12-06 03:00", true},
		{"full day names", "saturday 02:00-05:00", "2026-12-05 03:00", true},
	}
	for _, c := range cases {
		t.Run(c.name, func(t *testing.T) {
			now, err := time.ParseInLocation("2006-01-02 15:04", c.now, time.UTC)
			if err != nil {
				t.Fatal(err)
			}
			got, err := updateWindowOpen(c.spec, now)
			if err != nil {
				t.Fatalf("%q: %v", c.spec, err)
			}
			if got != c.want {
				t.Errorf("%q at %s: open = %v, want %v", c.spec, c.now, got, c.want)
			}
		})
	}
}

func TestUpdateWindowZone(t *testing.T) {
	// 03:00 in Paris on 2026-12-07 (UTC+1) is 02:00 UTC
	spec := "02:30-04:00 Europe/Paris"
	inParis := at(t, "Europe/Paris", "2026-12-07 03:00")
	if ok, err := updateWindowOpen(spec, inParis); err != nil || !ok {
		t.Errorf("03:00 Paris should be inside %q: %v %v", spec, ok, err)
	}
	// the same instant read in UTC is 02:00: still the same moment, same answer
	if ok, _ := updateWindowOpen(spec, inParis.UTC()); !ok {
		t.Error("the zone of the window decides, not the zone of the clock that is asked")
	}
	if ok, _ := updateWindowOpen(spec, at(t, "Europe/Paris", "2026-12-07 05:00")); ok {
		t.Error("05:00 Paris is outside")
	}
}

func TestUpdateWindowRejectsWhatItCannotRead(t *testing.T) {
	for _, spec := range []string{
		"banana",
		"02:00",
		"02:00-",
		"25:00-26:00",
		"02:00-02:00",
		"funday 02:00-05:00",
		"mon 02:00-05:00 Nowhere/Land",
		"mon tue 02:00-05:00",
		"02:00-05:00 Europe/Paris extra",
		"mon-xyz 02:00-05:00",
	} {
		if _, err := parseUpdateWindow(spec); err == nil {
			t.Errorf("%q should be refused", spec)
		}
	}
	// an unreadable window that got stored anyway is closed, never open
	if ok, err := updateWindowOpen("banana", time.Now()); ok || err == nil {
		t.Errorf("an unreadable window must be closed and say why: %v %v", ok, err)
	}
}
