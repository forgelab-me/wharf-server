package main

import (
	"strings"
	"testing"
)

func TestVolumeDetailMasksThePasswordOfTheDriverOptions(t *testing.T) {
	raw := `[{"Name":"versitygw_data","Driver":"local","Options":{"type":"cifs","device":"//192.168.1.231/s3",` +
		`"o":"addr=192.168.1.231,username=me,password=s3cr3t,vers=3.0,uid=0"}}]`
	info := parseVolumeInspect(raw)
	opts := map[string]string{}
	for _, kv := range info.Options {
		opts[kv.Key] = kv.Value
	}
	if strings.Contains(opts["o"], "s3cr3t") {
		t.Fatalf("the password must not be shown: %q", opts["o"])
	}
	if want := "addr=192.168.1.231,username=me,password=••••••••,vers=3.0,uid=0"; opts["o"] != want {
		t.Errorf("o = %q, want %q", opts["o"], want)
	}
	if opts["type"] != "cifs" || opts["device"] != "//192.168.1.231/s3" {
		t.Errorf("the other options stay as they are: %v", opts)
	}
}

func TestMaskVolumeOptions(t *testing.T) {
	cases := [][2]string{
		{"password=x", "password=••••••••"},
		{"PASSWORD=x,rw", "PASSWORD=••••••••,rw"},
		{"username=u,pass=x,rw", "username=u,pass=••••••••,rw"},
		{"pwd=x", "pwd=••••••••"},
		{"username=password-user,rw", "username=password-user,rw"},
		{"bind", "bind"},
		{"", ""},
	}
	for _, c := range cases {
		if got := maskVolumeOptions(map[string]string{"o": c[0]})["o"]; got != c[1] {
			t.Errorf("%q → %q, want %q", c[0], got, c[1])
		}
	}
}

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
