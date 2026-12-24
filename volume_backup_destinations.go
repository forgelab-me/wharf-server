package main

import (
	"context"
	"errors"
	"net/http"
	"strings"
	"time"

	"github.com/forgelab-me/wharf-server/internal/actions"
	"github.com/forgelab-me/wharf-server/internal/store"
)

// Backup destinations: a SMB share or an S3 bucket, set up once and used by any
// number of jobs. Settings → Backup destinations, admin only.

// The rules of a destination are in internal/actions.
const (
	destTypeSMB = actions.DestinationSMB
	destTypeS3  = actions.DestinationS3
)

type (
	s3Fields  = actions.S3Destination
	smbFields = actions.SMBDestination
)

// destinations is the destination operations over this controller.
func (a *app) destinations() actions.Destinations {
	return actions.Destinations{DB: a.store, Keys: a.keys}
}

func s3FieldsFromForm(r *http.Request) s3Fields { return s3FieldsFrom(r.FormValue) }

// s3FieldsFrom reads a bucket's fields by their names, from a form or a body.
func s3FieldsFrom(value func(string) string) s3Fields {
	v := func(k string) string { return strings.TrimSpace(value(k)) }
	return s3Fields{Name: v("name"), Endpoint: strings.TrimRight(v("endpoint"), "/"), Bucket: v("bucket"), Prefix: strings.Trim(v("prefix"), "/"),
		Region: v("region"), AccessKey: v("access_key"), SecretKey: value("secret_key"), CAPEM: v("ca_pem")}
}

// s3Address is what a destination list shows: where the repositories are.
func s3Address(cfg map[string]string) string {
	addr := cfg["endpoint"] + "/" + cfg["bucket"]
	if cfg["prefix"] != "" {
		addr += "/" + cfg["prefix"]
	}
	return addr
}

// destAddress is s3Address or smbAddress, by the destination's type.
func destAddress(d store.BackupDestination) string {
	if d.Type == destTypeS3 {
		return s3Address(d.Config)
	}
	return smbAddress(d.Config)
}

func smbFieldsFromForm(r *http.Request) smbFields { return smbFieldsFrom(r.FormValue) }

// smbFieldsFrom is s3FieldsFrom for a share.
func smbFieldsFrom(value func(string) string) smbFields {
	v := func(k string) string { return strings.TrimSpace(value(k)) }
	return smbFields{Name: v("name"), Server: v("server"), Share: v("share"), Folder: strings.Trim(v("folder"), "/"),
		Version: v("version"), Username: v("username"), Domain: v("domain"), Password: value("password")}
}

func (a *app) volumeBackupDestinationsHandler(w http.ResponseWriter, r *http.Request) {
	dests, err := a.store.ListBackupDestinations()
	if err != nil {
		http.Error(w, err.Error(), http.StatusInternalServerError)
		return
	}
	jobs, _ := a.store.ListBackupJobs()
	type row struct {
		ID, Name, Address, Kind string
		Jobs                    int
	}
	rows := make([]row, 0, len(dests))
	for _, d := range dests {
		n := 0
		for _, j := range jobs {
			if j.DestinationID == d.ID {
				n++
			}
		}
		kind := "SMB " + d.Config["version"]
		if d.Type == destTypeS3 {
			kind = "S3"
		}
		rows = append(rows, row{ID: d.ID, Name: d.Name, Address: destAddress(d), Kind: kind, Jobs: n})
	}
	render(w, r, "layout", "volume_backup_destinations.html", map[string]any{
		"Title": "Backup destinations", "Nav": "backup-destinations", "Rows": rows,
	})
}

func smbAddress(cfg map[string]string) string {
	addr := `\\` + cfg["server"] + `\` + cfg["share"]
	if cfg["subdir"] != "" {
		addr += `\` + strings.ReplaceAll(cfg["subdir"], "/", `\`)
	}
	return addr
}

func (a *app) volumeBackupDestinationFormHandler(w http.ResponseWriter, r *http.Request) {
	data := map[string]any{"Title": "New backup destination", "Nav": "backup-destinations", "Versions": actions.SMBVersions,
		"F": smbFields{Version: "3.0"}, "S3": s3Fields{}, "Type": destTypeSMB}
	if r.URL.Query().Get("type") == destTypeS3 {
		data["Type"] = destTypeS3
	}
	if id := r.PathValue("id"); id != "" {
		d, err := a.store.GetBackupDestination(id)
		if err != nil {
			http.NotFound(w, r)
			return
		}
		cfg := d.Config
		data["Title"], data["Dest"], data["Type"] = d.Name, d, d.Type
		data["F"] = smbFields{Name: d.Name, Server: cfg["server"], Share: cfg["share"], Folder: cfg["subdir"], Version: cfg["version"],
			Username: cfg["username"], Domain: cfg["domain"]}
		data["S3"] = s3Fields{Name: d.Name, Endpoint: cfg["endpoint"], Bucket: cfg["bucket"], Prefix: cfg["prefix"], Region: cfg["region"],
			AccessKey: cfg["access_key"], CAPEM: cfg["ca_pem"]}
		data["Hosts"] = a.backupCapableHosts(d.Type)
		jobs, _ := a.store.ListBackupJobs()
		var users []string
		for _, j := range jobs {
			if j.DestinationID == d.ID {
				users = append(users, j.Name)
			}
		}
		data["Jobs"] = users
	}
	render(w, r, "layout", "volume_backup_destination_form.html", data)
}

type hostChoice struct{ ID, Name string }

// backupCapableHosts are the hosts that are connected and run an agent that can
// back up to a destination of this type.
func (a *app) backupCapableHosts(destType string) []hostChoice {
	hosts, err := a.store.ListHosts()
	if err != nil {
		return nil
	}
	var out []hostChoice
	for _, h := range hosts {
		if destType == destTypeS3 && agentCannotUseS3(h.AgentVersion) {
			continue
		}
		if _, live := a.tunnels.get(h.ID); live && !agentCannotBackUp(h.AgentVersion) {
			out = append(out, hostChoice{ID: h.ID, Name: h.Name})
		}
	}
	return out
}

func (a *app) createVolumeBackupDestinationHandler(w http.ResponseWriter, r *http.Request) {
	// A password or secret key goes to the isolated store and is never shown
	// again; the repository password is generated and shown once.
	var fields actions.DestinationFields
	var detail, back string
	if r.FormValue("type") == destTypeS3 {
		f := s3FieldsFromForm(r)
		fields, detail, back = f, "s3 "+s3Address(f.Config()), "/settings/backup-destinations/new?type=s3"
	} else {
		f := smbFieldsFromForm(r)
		fields, detail, back = f, "smb "+smbAddress(f.Config()), "/settings/backup-destinations/new"
	}
	id, repoPassword, err := a.destinations().Create(fields)
	if err != nil {
		webFail(w, r, back, err)
		return
	}
	name := strings.TrimSpace(r.FormValue("name"))
	a.audit(r, "volume_backup.destination_create", name, detail)

	// The repository password is shown here once, in this response and not in a redirect URL.
	render(w, r, "layout", "volume_backup_repo_password.html", map[string]any{
		"Title": "Repository password", "Nav": "backup-destinations", "Name": name, "ID": id, "RepoPassword": repoPassword, "Fresh": true,
	})
}

func (a *app) updateVolumeBackupDestinationHandler(w http.ResponseWriter, r *http.Request) {
	id := r.PathValue("id")
	d, err := a.destinations().Destination(id)
	if err != nil {
		webFail(w, r, "/settings/backup-destinations", err)
		return
	}
	var fields actions.DestinationFields
	var detail string
	if d.Type == destTypeS3 {
		f := s3FieldsFromForm(r)
		fields, detail = f, "s3 "+s3Address(f.Config())
	} else {
		f := smbFieldsFromForm(r)
		fields, detail = f, "smb "+smbAddress(f.Config())
	}
	if err := a.destinations().Update(id, fields); err != nil {
		webFail(w, r, "/settings/backup-destinations/"+id, err)
		return
	}
	a.audit(r, "volume_backup.destination_update", strings.TrimSpace(r.FormValue("name")), detail)
	redirectWithSavedMessage(w, r, "/settings/backup-destinations", "Destination saved")
}

func (a *app) deleteVolumeBackupDestinationHandler(w http.ResponseWriter, r *http.Request) {
	id := r.PathValue("id")
	d, err := a.destinations().Delete(id)
	if err != nil {
		webFail(w, r, "/settings/backup-destinations/"+id, err)
		return
	}
	a.audit(r, "volume_backup.destination_delete", d.Name, "")
	redirectWithSavedMessage(w, r, "/settings/backup-destinations", "Destination removed. The snapshots already stored there are untouched")
}

// revealVolumeBackupRepoPasswordHandler shows the repository password again: it is
// needed to restore on a machine that is not this controller.
func (a *app) revealVolumeBackupRepoPasswordHandler(w http.ResponseWriter, r *http.Request) {
	id := r.PathValue("id")
	d, err := a.store.GetBackupDestination(id)
	if err != nil {
		http.NotFound(w, r)
		return
	}
	creds, err := a.keys.SecretCredentials(backupCredID(id))
	if err != nil || creds[credRepoPassword] == "" {
		redirectWithError(w, r, "/settings/backup-destinations/"+id, "this destination has no repository password")
		return
	}
	a.audit(r, "volume_backup.repo_password_reveal", d.Name, "")
	render(w, r, "layout", "volume_backup_repo_password.html", map[string]any{
		"Title": "Repository password", "Nav": "backup-destinations", "Name": d.Name, "ID": id, "RepoPassword": creds[credRepoPassword],
	})
}

// testVolumeBackupDestinationHandler mounts the share from one host and says what it found.
func (a *app) testVolumeBackupDestinationHandler(w http.ResponseWriter, r *http.Request) {
	id := r.PathValue("id")
	back := "/settings/backup-destinations/" + id
	hostID := r.FormValue("host_id")
	msg, err := a.testDestination(r.Context(), id, hostID)
	if err != nil {
		redirectWithError(w, r, back, err.Error())
		return
	}
	redirectWithSavedMessage(w, r, back, msg)
}

// s3TestMessage says what a bucket test found. The agent has no write probe for a
// bucket: reaching the repository's config proves the endpoint, TLS, the keys and
// the bucket, and a key that may read but not write is found by the first backup.
func s3TestMessage(a *app, destID, hostID string, res quickTestResult) (string, error) {
	switch {
	case res.Message != "" && !res.Initialized && strings.Contains(res.Message, "not initialized"):
		a.noteRepo(destID, hostID, false)
		return "The bucket is reachable and the keys are accepted. This host has no repository there yet: initialize it from a backup job.", nil
	case res.Message != "":
		return "", errors.New(res.Message)
	case res.Initialized:
		a.noteRepo(destID, hostID, true)
		return "The bucket is reachable, the keys are accepted, and this host's repository is initialized. Write access is confirmed by the first backup.", nil
	}
	return "The bucket is reachable and the keys are accepted.", nil
}

// testDestination returns a sentence on what a host sees of a destination.
func (a *app) testDestination(ctx context.Context, destID, hostID string) (string, error) {
	req, err := a.requestForHost(destID, hostID)
	if err != nil {
		return "", err
	}
	tc, err := a.connectedAgent(hostID, req.Dest.Kind)
	if err != nil {
		return "", err
	}
	ctx, cancel := context.WithTimeout(ctx, backupQuickWait+10*time.Second)
	defer cancel()
	raw, err := tc.backupCommand(ctx, "backup_test", req)
	if err != nil {
		return "", err
	}
	res, err := parseTestResult(raw)
	if err != nil {
		return "", err
	}
	if req.Dest.Kind == destTypeS3 {
		return s3TestMessage(a, destID, hostID, res)
	}
	switch {
	case res.Mounted && res.Writable && res.Initialized:
		a.noteRepo(destID, hostID, true)
	case res.Mounted && res.Writable && strings.Contains(res.Message, "not initialized"):
		a.noteRepo(destID, hostID, false)
	}
	switch {
	case !res.Mounted:
		return "", errors.New("the share could not be used: " + res.Message)
	case res.Message != "" && !res.Initialized && res.Writable && strings.Contains(res.Message, "not initialized"):
		return "The share is reachable and writable. This host has no repository there yet: initialize it from a backup job.", nil
	case res.Message != "":
		return "", errors.New(res.Message)
	case res.Initialized:
		return "The share is reachable and writable, and this host's repository is initialized.", nil
	}
	return "The share is reachable and writable.", nil
}
