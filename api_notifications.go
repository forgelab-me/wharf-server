package main

// Notifications over the API, for administrators as on the web. The webhook URL
// goes in and never goes out: it grants "post as this bot".

import (
	"net/http"

	"github.com/forgelab-me/wharf-server/internal/store"
)

type apiAlerts struct {
	OOM       bool `json:"oom"`
	Unhealthy bool `json:"unhealthy"`
	CrashLoop bool `json:"crash_loop"`
	Heal      bool `json:"heal"`
}

func (a *app) apiNotificationsHandler(w http.ResponseWriter, r *http.Request) {
	target, configured, err := a.keys.GetNotificationTarget()
	if err != nil {
		apiFailAction(w, err)
		return
	}
	alerts, err := a.store.GetAlertSettings()
	if err != nil {
		apiFailAction(w, err)
		return
	}
	apiWriteJSON(w, http.StatusOK, map[string]any{
		"configured": configured,
		"kind":       target.Kind,
		"alerts":     apiAlerts{OOM: alerts.OOM, Unhealthy: alerts.Unhealthy, CrashLoop: alerts.CrashLoop, Heal: alerts.Heal},
	})
}

func (a *app) apiSetNotificationTargetHandler(w http.ResponseWriter, r *http.Request) {
	var req struct {
		Kind string `json:"kind"`
		URL  string `json:"url"` // left out: the stored one stays
	}
	if !apiDecode(w, r, &req) {
		return
	}
	if err := a.notifications().SetTarget(req.Kind, req.URL); err != nil {
		apiFailAction(w, err)
		return
	}
	a.auditAPI(r, "notifications.configure", req.Kind, "")
	w.WriteHeader(http.StatusNoContent)
}

func (a *app) apiDeleteNotificationTargetHandler(w http.ResponseWriter, r *http.Request) {
	if err := a.keys.DeleteNotificationTarget(); err != nil {
		apiFailAction(w, err)
		return
	}
	a.auditAPI(r, "notifications.remove", "", "")
	w.WriteHeader(http.StatusNoContent)
}

func (a *app) apiTestNotificationHandler(w http.ResponseWriter, r *http.Request) {
	if err := a.testNotification(); err != nil {
		apiFailAction(w, err)
		return
	}
	w.WriteHeader(http.StatusNoContent)
}

// apiSetAlertsHandler replaces the four container alerts together.
func (a *app) apiSetAlertsHandler(w http.ResponseWriter, r *http.Request) {
	var req apiAlerts
	if !apiDecode(w, r, &req) {
		return
	}
	s := store.AlertSettings{OOM: req.OOM, Unhealthy: req.Unhealthy, CrashLoop: req.CrashLoop, Heal: req.Heal}
	if err := a.store.SetAlertSettings(s); err != nil {
		apiFailAction(w, err)
		return
	}
	a.auditAPI(r, "notifications.alerts_change", "", alertDetail(s))
	w.WriteHeader(http.StatusNoContent)
}
