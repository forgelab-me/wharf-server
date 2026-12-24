package actions

import (
	"crypto/rand"
	"crypto/x509"
	"encoding/hex"
	"encoding/pem"
	"errors"
	"fmt"
	"regexp"
	"slices"
	"strings"

	"github.com/forgelab-me/wharf-server/internal/store"
)

// Backup destinations: a SMB share or an S3 bucket, set up once and used by any
// number of jobs.

const (
	DestinationSMB = "smb"
	DestinationS3  = "s3"
)

// Names of the secrets kept for a destination.
const (
	BackupCredPrefix  = "backup-dest-"
	CredSMBPassword   = "smb_password"
	CredS3Secret      = "s3_secret_key"
	CredRepoPassword  = "repo_password"
	repoPasswordBytes = 32
)

// S3 values end up in the repository string and in the helper's environment: the
// same rules as the agent applies (agent/backup.go), so a bad value is refused
// here, with a plain message.
var (
	s3EndpointRe = regexp.MustCompile(`^https?://([A-Za-z0-9]([A-Za-z0-9.-]*[A-Za-z0-9])?|\[[0-9A-Fa-f:.]+\])(:[0-9]{1,5})?$`)
	s3BucketRe   = regexp.MustCompile(`^[a-z0-9][a-z0-9.-]{1,61}[a-z0-9]$`)
	s3RegionRe   = regexp.MustCompile(`^[a-z0-9][a-z0-9-]{1,30}$`)
	s3KeyRe      = regexp.MustCompile(`^[\x21-\x7e]{1,256}$`)

	smbServerRe = regexp.MustCompile(`^[A-Za-z0-9]([A-Za-z0-9.-]*[A-Za-z0-9])?$`)
	smbShareRe  = regexp.MustCompile(`^[A-Za-z0-9._$ -]+$`)
	smbFolderRe = regexp.MustCompile(`^[A-Za-z0-9._-]+(/[A-Za-z0-9._-]+)*$`)
	smbDomainRe = regexp.MustCompile(`^[A-Za-z0-9._-]+$`)

	// SMBVersions are the protocol versions a share can be mounted with.
	SMBVersions = []string{"3.0", "3.1.1", "3.02", "2.1", "2.0"}
)

// DestinationFields is what a destination is made of: an SMBDestination or an
// S3Destination.
type DestinationFields interface {
	// Validate checks the fields. needSecret is false for a change that keeps
	// the stored password or secret key.
	Validate(needSecret bool) error
	Config() map[string]string // what is stored in the clear
	kind() string
	label() string
	secret() (key, value string)
}

// S3Destination is a bucket. The secret key is never read back.
type S3Destination struct {
	Name, Endpoint, Bucket, Prefix, Region, AccessKey, SecretKey, CAPEM string
}

func (f S3Destination) kind() string             { return DestinationS3 }
func (f S3Destination) label() string            { return f.Name }
func (f S3Destination) secret() (string, string) { return CredS3Secret, f.SecretKey }

func (f S3Destination) Validate(needSecret bool) error {
	invalid := func(message string) error { return refuse(KindInvalid, message) }
	switch {
	case f.Name == "" || len(f.Name) > 80:
		return invalid("give the destination a name (80 characters at most)")
	case !s3EndpointRe.MatchString(f.Endpoint):
		return invalid("the endpoint must look like https://s3.example.lan or http://192.168.1.20:7070, with no path")
	case !s3BucketRe.MatchString(f.Bucket) || strings.Contains(f.Bucket, ".."):
		return invalid("the bucket name must be 3 to 63 lowercase letters, digits, dots or dashes")
	case f.Prefix != "" && !smbFolderRe.MatchString(f.Prefix):
		return invalid("the prefix must be plain path segments (letters, digits, . _ -), without a space")
	case f.Region != "" && !s3RegionRe.MatchString(f.Region):
		return invalid("the region has characters a region cannot have")
	case !s3KeyRe.MatchString(f.AccessKey):
		return invalid("the access key is required, without spaces or control characters")
	case (needSecret || f.SecretKey != "") && !s3KeyRe.MatchString(f.SecretKey):
		return invalid("the secret key is required, without spaces or control characters")
	}
	for _, seg := range strings.Split(f.Prefix, "/") {
		if seg == "." || seg == ".." {
			return invalid("the prefix must not contain . or .. segments")
		}
	}
	if f.CAPEM != "" {
		if strings.HasPrefix(f.Endpoint, "http://") {
			return invalid("a CA certificate only matters for an https endpoint")
		}
		if err := checkCAPEM(f.CAPEM); err != nil {
			return invalid(err.Error())
		}
	}
	return nil
}

func (f S3Destination) Config() map[string]string {
	cfg := map[string]string{"endpoint": f.Endpoint, "bucket": f.Bucket, "access_key": f.AccessKey}
	if f.Prefix != "" {
		cfg["prefix"] = f.Prefix
	}
	if f.Region != "" {
		cfg["region"] = f.Region
	}
	if f.CAPEM != "" {
		cfg["ca_pem"] = f.CAPEM
	}
	return cfg
}

// checkCAPEM accepts one or more PEM certificates and nothing else: it is handed
// to restic as a file of root certificates.
func checkCAPEM(text string) error {
	if len(text) > 64<<10 {
		return errors.New("the CA certificate is too large")
	}
	rest, n := []byte(text), 0
	for {
		var block *pem.Block
		block, rest = pem.Decode(rest)
		if block == nil {
			break
		}
		if block.Type != "CERTIFICATE" {
			return errors.New("the CA field must hold certificates only (no private key)")
		}
		if _, err := x509.ParseCertificate(block.Bytes); err != nil {
			return errors.New("a certificate in the CA field cannot be read")
		}
		n++
	}
	if n == 0 || len(strings.TrimSpace(string(rest))) != 0 {
		return errors.New("the CA field must be one or more PEM certificates (-----BEGIN CERTIFICATE-----)")
	}
	return nil
}

// SMBDestination is a share. The password is never read back.
type SMBDestination struct {
	Name, Server, Share, Folder, Version, Username, Domain, Password string
}

func (f SMBDestination) kind() string             { return DestinationSMB }
func (f SMBDestination) label() string            { return f.Name }
func (f SMBDestination) secret() (string, string) { return CredSMBPassword, f.Password }

// Validate checks everything that ends up in a mount option or a path: the same
// rules the agent applies, so a bad value is refused here, with a plain message,
// and not only when a backup fails.
func (f SMBDestination) Validate(needPassword bool) error {
	invalid := func(message string) error { return refuse(KindInvalid, message) }
	switch {
	case f.Name == "" || len(f.Name) > 80:
		return invalid("give the destination a name (80 characters at most)")
	case !smbServerRe.MatchString(f.Server):
		return invalid("the server must be a host name or an IP address")
	case !smbShareRe.MatchString(f.Share):
		return invalid("the share name has characters a share cannot have")
	case f.Folder != "" && !smbFolderRe.MatchString(f.Folder):
		return invalid("the folder must be plain path segments (letters, digits, . _ -), without a space")
	case !slices.Contains(SMBVersions, f.Version):
		return invalid("pick an SMB version")
	case f.Domain != "" && !smbDomainRe.MatchString(f.Domain):
		return invalid("the domain has characters a domain cannot have")
	}
	for _, seg := range strings.Split(f.Folder, "/") {
		if seg == "." || seg == ".." {
			return invalid("the folder must not contain . or .. segments")
		}
	}
	if err := checkMountText("the user name", f.Username); err != nil {
		return invalid(err.Error())
	}
	if f.Password != "" || needPassword {
		if err := checkMountText("the password", f.Password); err != nil {
			return invalid(err.Error())
		}
	}
	return nil
}

// checkMountText: a user name or password becomes part of a comma separated option string.
func checkMountText(what, v string) error {
	if v == "" {
		return fmt.Errorf("%s is required", what)
	}
	if strings.ContainsRune(v, ',') {
		return fmt.Errorf("%s cannot contain a comma: it would end the mount options", what)
	}
	for _, r := range v {
		if r < ' ' || r == 0x7f {
			return fmt.Errorf("%s cannot contain control characters", what)
		}
	}
	return nil
}

func (f SMBDestination) Config() map[string]string {
	cfg := map[string]string{"server": f.Server, "share": f.Share, "version": f.Version, "username": f.Username}
	if f.Folder != "" {
		cfg["subdir"] = f.Folder
	}
	if f.Domain != "" {
		cfg["domain"] = f.Domain
	}
	return cfg
}

func randomHex(n int) (string, error) {
	b := make([]byte, n)
	if _, err := rand.Read(b); err != nil {
		return "", err
	}
	return hex.EncodeToString(b), nil
}

// DestinationStore is the part of the store the destination operations use.
type DestinationStore interface {
	GetBackupDestination(id string) (store.BackupDestination, error)
	CreateBackupDestination(d store.BackupDestination) error
	UpdateBackupDestination(id, name string, config map[string]string) error
	DeleteBackupDestination(id string) error
	ClearBackupRepoStates(destID string) error
}

// BackupKeys is the part of the key custodian the destination operations use.
type BackupKeys interface {
	SecretCredentials(connectionID string) (map[string]string, error)
	SetSecretCredentials(connectionID string, creds map[string]string) error
	DeleteSecretCredentials(connectionID string) error
}

// Destinations is what the operations on backup destinations work with.
type Destinations struct {
	DB   DestinationStore
	Keys BackupKeys
}

// Destination is the destination of that id.
func (d Destinations) Destination(id string) (store.BackupDestination, error) {
	dest, err := d.DB.GetBackupDestination(id)
	if errors.Is(err, store.ErrNotFound) {
		return dest, &Error{Kind: KindNotFound, Message: "no such destination", cause: err}
	}
	return dest, err
}

// Create stores a destination and generates the password of its repositories,
// which is returned here for the caller to show, or not.
func (d Destinations) Create(f DestinationFields) (id, repoPassword string, err error) {
	if err := f.Validate(true); err != nil {
		return "", "", err
	}
	if id, err = randomHex(8); err != nil {
		return "", "", err
	}
	if repoPassword, err = randomHex(repoPasswordBytes); err != nil {
		return "", "", err
	}
	key, value := f.secret()
	if err := d.Keys.SetSecretCredentials(BackupCredPrefix+id, map[string]string{key: value, CredRepoPassword: repoPassword}); err != nil {
		return "", "", err
	}
	if err := d.DB.CreateBackupDestination(store.BackupDestination{ID: id, Name: f.label(), Type: f.kind(), Config: f.Config()}); err != nil {
		_ = d.Keys.DeleteSecretCredentials(BackupCredPrefix + id)
		return "", "", &Error{Kind: KindConflict, Message: "could not create the destination (name already taken?)", cause: err}
	}
	return id, repoPassword, nil
}

// Update changes a destination. A blank password or secret key keeps the
// stored one.
func (d Destinations) Update(id string, f DestinationFields) error {
	dest, err := d.Destination(id)
	if err != nil {
		return err
	}
	if dest.Type != f.kind() {
		return refuse(KindInvalid, "the type of a destination cannot be changed")
	}
	if err := f.Validate(false); err != nil {
		return err
	}
	// The name first: a refused change leaves the stored secret as it was.
	if err := d.DB.UpdateBackupDestination(id, f.label(), f.Config()); err != nil {
		return &Error{Kind: KindConflict, Message: "could not save (name already taken?)", cause: err}
	}
	// the repositories may now be elsewhere: what was known of them no longer holds
	_ = d.DB.ClearBackupRepoStates(id)
	key, value := f.secret()
	if value == "" {
		return nil
	}
	creds, err := d.Keys.SecretCredentials(BackupCredPrefix + id)
	if err != nil {
		return err
	}
	if creds == nil {
		creds = map[string]string{}
	}
	creds[key] = value
	return d.Keys.SetSecretCredentials(BackupCredPrefix+id, creds)
}

// Delete forgets a destination that no job writes to. What is stored there
// stays. It returns what was removed.
func (d Destinations) Delete(id string) (store.BackupDestination, error) {
	dest, err := d.Destination(id)
	if err != nil {
		return dest, err
	}
	if err := d.DB.DeleteBackupDestination(id); err != nil {
		return dest, &Error{Kind: KindConflict, Message: err.Error() + ": remove or repoint those jobs first", cause: err}
	}
	_ = d.Keys.DeleteSecretCredentials(BackupCredPrefix + id)
	return dest, nil
}
