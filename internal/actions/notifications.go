package actions

import (
	"slices"
	"strings"

	"github.com/forgelab-me/wharf-server/internal/keys"
)

// NotificationKinds are the webhooks Wharf knows how to speak to.
var NotificationKinds = []string{"slack", "discord", "ntfy", "generic"}

// NotificationKeys is the part of the key custodian the notification operations
// use: the URL grants "post as this bot", so it is kept with the credentials.
type NotificationKeys interface {
	GetNotificationTarget() (keys.NotificationTarget, bool, error)
	SetNotificationTarget(kind, url string) error
	DeleteNotificationTarget() error
}

// Notifications is what the operations on the notification target work with.
type Notifications struct {
	Keys NotificationKeys
}

// SetTarget configures where notifications go. A blank URL keeps the stored one.
func (n Notifications) SetTarget(kind, url string) error {
	if !slices.Contains(NotificationKinds, kind) {
		return refuse(KindInvalid, "invalid kind")
	}
	url = strings.TrimSpace(url)
	if url == "" {
		existing, ok, err := n.Keys.GetNotificationTarget()
		if err != nil {
			return err
		}
		if !ok {
			return refuse(KindInvalid, "a URL is required to configure a target for the first time")
		}
		url = existing.URL
	}
	return n.Keys.SetNotificationTarget(kind, url)
}

// Target is where notifications go now.
func (n Notifications) Target() (keys.NotificationTarget, error) {
	target, ok, err := n.Keys.GetNotificationTarget()
	if err == nil && !ok {
		err = refuse(KindConflict, "configure a target first")
	}
	return target, err
}
