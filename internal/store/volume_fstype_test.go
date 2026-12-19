package store

import "testing"

func TestVolumesKeepTheirFilesystemType(t *testing.T) {
	s := openTest(t)
	h, _, _ := s.UpsertHostByFingerprint("nas", "sha256:1")
	err := s.ReplaceHostVolumes(h.ID, []HostVolume{
		{HostID: h.ID, Name: "versitygw_data", Driver: "local", FSType: "cifs"},
		{HostID: h.ID, Name: "plain", Driver: "local"},
	})
	if err != nil {
		t.Fatal(err)
	}
	vols, err := s.ListHostVolumes()
	if err != nil || len(vols) != 2 {
		t.Fatalf("volumes = %+v %v", vols, err)
	}
	got := map[string]string{}
	for _, v := range vols {
		got[v.Name] = v.FSType
	}
	if got["versitygw_data"] != "cifs" || got["plain"] != "" {
		t.Errorf("fs types = %v", got)
	}
}
