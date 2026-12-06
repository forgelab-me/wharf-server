// Apply window of an image policy: the hours during which an "auto" policy
// may redeploy a stack on its own. Cf. ARCHITECTURE.md, "Mises à jour plus
// sûres". A window is a *range* of the day, not an instant, so it is not a
// cron expression: `02:00-05:00`, `sat,sun 22:00-04:00`, or with a zone,
// `mon-fri 01:30-04:00 Europe/Paris`.
package main

import (
	"fmt"
	"strings"
	"time"
	// Alpine has no zoneinfo files: without this, a named zone in a window
	// would fail to load on the published image.
	_ "time/tzdata"
)

// updateWindow is a parsed window.
type updateWindow struct {
	days       [7]bool // indexed by time.Weekday
	start, end int     // minutes since midnight; start > end crosses midnight
	loc        *time.Location
}

var weekdayByName = map[string]time.Weekday{
	"sun": time.Sunday, "mon": time.Monday, "tue": time.Tuesday, "wed": time.Wednesday,
	"thu": time.Thursday, "fri": time.Friday, "sat": time.Saturday,
}

func parseWeekday(s string) (time.Weekday, bool) {
	s = strings.ToLower(strings.TrimSpace(s))
	if len(s) < 3 {
		return 0, false
	}
	d, ok := weekdayByName[s[:3]]
	if !ok {
		return 0, false
	}
	// "monday" is fine, "mondial" is not
	full := map[string]bool{"sun": true, "mon": true, "tue": true, "wed": true, "thu": true, "fri": true, "sat": true,
		"sunday": true, "monday": true, "tuesday": true, "wednesday": true, "thursday": true, "friday": true, "saturday": true,
		"tues": true, "weds": true, "thur": true, "thurs": true}
	if !full[s] {
		return 0, false
	}
	return d, true
}

// parseDays reads "mon,wed", "mon-fri" or "fri-mon" (a range may wrap the week).
func parseDays(s string, into *[7]bool) error {
	for _, part := range strings.Split(s, ",") {
		if from, to, isRange := strings.Cut(part, "-"); isRange {
			a, okA := parseWeekday(from)
			b, okB := parseWeekday(to)
			if !okA || !okB {
				return fmt.Errorf("unknown day in %q", part)
			}
			for d := a; ; d = (d + 1) % 7 {
				into[d] = true
				if d == b {
					break
				}
			}
			continue
		}
		d, ok := parseWeekday(part)
		if !ok {
			return fmt.Errorf("unknown day %q", part)
		}
		into[d] = true
	}
	return nil
}

func parseClock(s string) (int, error) {
	t, err := time.Parse("15:04", s)
	if err != nil {
		return 0, fmt.Errorf("%q is not a time of day (HH:MM)", s)
	}
	return t.Hour()*60 + t.Minute(), nil
}

// parseUpdateWindow reads `[days ]HH:MM-HH:MM[ zone]`. An empty spec is no
// window at all and is the caller's business, not an error here.
func parseUpdateWindow(spec string) (updateWindow, error) {
	var w updateWindow
	fields := strings.Fields(spec)
	rangeAt := -1
	for i, f := range fields {
		if strings.Contains(f, ":") {
			rangeAt = i
			break
		}
	}
	if rangeAt < 0 {
		return w, fmt.Errorf("expected HH:MM-HH:MM, got %q", spec)
	}
	if rangeAt > 1 || len(fields)-rangeAt > 2 {
		return w, fmt.Errorf("expected [days ]HH:MM-HH:MM[ zone], got %q", spec)
	}

	if rangeAt == 1 {
		if err := parseDays(fields[0], &w.days); err != nil {
			return w, err
		}
	} else {
		for i := range w.days {
			w.days[i] = true
		}
	}

	from, to, ok := strings.Cut(fields[rangeAt], "-")
	if !ok {
		return w, fmt.Errorf("expected HH:MM-HH:MM, got %q", fields[rangeAt])
	}
	var err error
	if w.start, err = parseClock(from); err != nil {
		return w, err
	}
	if w.end, err = parseClock(to); err != nil {
		return w, err
	}
	if w.start == w.end {
		return w, fmt.Errorf("a window cannot start and end at the same time")
	}

	if len(fields)-rangeAt == 2 {
		if w.loc, err = time.LoadLocation(fields[rangeAt+1]); err != nil {
			return w, fmt.Errorf("unknown time zone %q", fields[rangeAt+1])
		}
	}
	return w, nil
}

// open reports whether now falls inside the window. A window that crosses
// midnight belongs to the day it starts on: `sat 22:00-04:00` is open until
// 04:00 on Sunday morning.
func (w updateWindow) open(now time.Time) bool {
	if w.loc != nil {
		now = now.In(w.loc)
	}
	minute := now.Hour()*60 + now.Minute()
	today := now.Weekday()
	if w.start < w.end {
		return w.days[today] && minute >= w.start && minute < w.end
	}
	yesterday := (today + 6) % 7
	return (w.days[today] && minute >= w.start) || (w.days[yesterday] && minute < w.end)
}

// updateWindowOpen is what the poller asks: an empty window never restricts.
// A window that cannot be read is closed: it is validated before it is stored,
// so reaching here means something wrote it by another way, and applying an
// update outside what someone meant is the one thing a window must not do.
func updateWindowOpen(spec string, now time.Time) (bool, error) {
	if strings.TrimSpace(spec) == "" {
		return true, nil
	}
	w, err := parseUpdateWindow(spec)
	if err != nil {
		return false, err
	}
	return w.open(now), nil
}

// describeUpdateWindow is the window as the stack page shows it.
func describeUpdateWindow(spec string) string {
	spec = strings.Join(strings.Fields(spec), " ")
	if spec == "" {
		return "any time"
	}
	return spec
}
