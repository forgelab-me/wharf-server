package main

import (
	"errors"
	"net/http"
	"net/http/httptest"
	"net/url"
	"strings"
	"testing"

	"github.com/forgelab-me/wharf-server/internal/actions"
)

// Every operation words its refusals through these two functions, so each kind
// is pinned here once rather than by every operation's own tests.
func TestEachKindOfRefusalIsWordedForBothDoors(t *testing.T) {
	for _, c := range []struct {
		kind      actions.Kind
		page, api int
		code      string
	}{
		{actions.KindNotFound, http.StatusNotFound, http.StatusNotFound, "not_found"},
		{actions.KindInvalid, http.StatusSeeOther, http.StatusBadRequest, "invalid_request"},
		{actions.KindConflict, http.StatusSeeOther, http.StatusConflict, "conflict"},
		{actions.KindAgentOffline, http.StatusSeeOther, http.StatusServiceUnavailable, "agent_offline"},
		{actions.KindAgentRefused, http.StatusSeeOther, http.StatusBadGateway, "agent_error"},
		{actions.KindAgentFailed, http.StatusSeeOther, http.StatusGatewayTimeout, "agent_error"},
	} {
		err := &actions.Error{Kind: c.kind, Message: "the reason"}

		page := httptest.NewRecorder()
		webFail(page, httptest.NewRequest(http.MethodPost, "/things/1/do", nil), "/things", err)
		if page.Code != c.page {
			t.Errorf("kind %d on a page: %d, want %d", c.kind, page.Code, c.page)
		}
		if loc, _ := url.QueryUnescape(page.Header().Get("Location")); c.page == http.StatusSeeOther && !strings.Contains(loc, "the reason") {
			t.Errorf("kind %d on a page: redirected to %q without the reason", c.kind, loc)
		}

		api := httptest.NewRecorder()
		apiFailAction(api, err)
		if api.Code != c.api || !strings.Contains(api.Body.String(), `"`+c.code+`"`) || !strings.Contains(api.Body.String(), "the reason") {
			t.Errorf("kind %d on the API: %d %s", c.kind, api.Code, api.Body.String())
		}
	}
}

// A fault is not a refusal: what broke goes to the log, not to whoever asked.
func TestAFaultIsNotDescribedToTheCaller(t *testing.T) {
	err := errors.New("database is locked: /data/wharf.db")

	page := httptest.NewRecorder()
	webFail(page, httptest.NewRequest(http.MethodPost, "/things/1/do", nil), "/things", err)
	api := httptest.NewRecorder()
	apiFailAction(api, err)

	for door, w := range map[string]*httptest.ResponseRecorder{"page": page, "API": api} {
		if w.Code != http.StatusInternalServerError || strings.Contains(w.Body.String(), "wharf.db") {
			t.Errorf("%s: %d %s", door, w.Code, w.Body.String())
		}
	}
}
