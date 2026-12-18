package main

import "testing"

func TestDriverLabelShowsWhatALocalVolumeIsMadeOf(t *testing.T) {
	cases := []struct{ driver, fsType, want string }{
		{"local", "cifs", "local (cifs)"},
		{"local", "bind", "local (bind)"},
		{"local", "", "local"},
		{"nfs-plugin", "cifs", "nfs-plugin"},
		{"", "", ""},
	}
	for _, c := range cases {
		if got := driverLabel(c.driver, c.fsType); got != c.want {
			t.Errorf("driverLabel(%q, %q) = %q, want %q", c.driver, c.fsType, got, c.want)
		}
	}
}
