package main

// Shared Git credentials over the API. The operations are
// actions.GitConnections', as for the web. A private key or a password comes
// in and never goes out.

import (
	"net/http"

	"github.com/forgelab-me/wharf-server/internal/actions"
	"github.com/forgelab-me/wharf-server/internal/store"
)

type apiGitConnection struct {
	ID        string `json:"id"` // what a stack's git_connection_id names
	Name      string `json:"name"`
	AuthKind  string `json:"auth_kind"`
	InUse     bool   `json:"in_use"`
	PublicKey string `json:"public_key,omitempty"` // ssh_key: to add to the repositories
	Username  string `json:"username,omitempty"`   // http_password
}

// toAPIGitConnection reads what the web page of a connection shows.
func (a *app) toAPIGitConnection(c store.GitConnection) (apiGitConnection, error) {
	out := apiGitConnection{ID: c.ID, Name: c.Name, AuthKind: c.AuthKind}
	inUse, err := a.store.GitConnectionInUse(c.ID)
	if err != nil {
		return out, err
	}
	out.InUse = inUse
	if c.AuthKind == "ssh_key" {
		out.PublicKey, err = a.keys.ConnectionSSHPublicKey(c.ID)
		return out, err
	}
	out.Username, _, err = a.keys.ConnectionHTTPCredential(c.ID)
	return out, err
}

// answerGitConnection writes a connection as it now is.
func (a *app) answerGitConnection(w http.ResponseWriter, status int, c store.GitConnection) {
	out, err := a.toAPIGitConnection(c)
	if err != nil {
		apiFailAction(w, err)
		return
	}
	apiWriteJSON(w, status, out)
}

func (a *app) apiGitConnectionsHandler(w http.ResponseWriter, r *http.Request) {
	connections, err := a.store.ListGitConnections()
	if err != nil {
		apiFailAction(w, err)
		return
	}
	out := []apiGitConnection{}
	for _, c := range connections {
		row, err := a.toAPIGitConnection(c)
		if err != nil {
			apiFailAction(w, err)
			return
		}
		out = append(out, row)
	}
	apiWriteJSON(w, http.StatusOK, map[string]any{"connections": out})
}

func (a *app) apiCreateGitConnectionHandler(w http.ResponseWriter, r *http.Request) {
	var req struct {
		Name       string `json:"name"`
		AuthKind   string `json:"auth_kind"`
		PrivateKey string `json:"private_key"`
		Username   string `json:"username"`
		Password   string `json:"password"`
	}
	if !apiDecode(w, r, &req) {
		return
	}
	c, err := a.gitConnections().Create(actions.NewGitConnection{
		Name: req.Name, AuthKind: req.AuthKind, Import: req.PrivateKey != "", PrivateKey: req.PrivateKey,
		Username: req.Username, Password: req.Password,
	})
	if err != nil {
		apiFailAction(w, err)
		return
	}
	a.auditAPI(r, "git_connection.create", c.Name, c.AuthKind)
	a.answerGitConnection(w, http.StatusCreated, c)
}

func (a *app) apiDeleteGitConnectionHandler(w http.ResponseWriter, r *http.Request) {
	c, err := a.gitConnections().Delete(r.PathValue("id"))
	if err != nil {
		apiFailAction(w, err)
		return
	}
	a.auditAPI(r, "git_connection.delete", c.Name, "")
	w.WriteHeader(http.StatusNoContent)
}

func (a *app) apiRenameGitConnectionHandler(w http.ResponseWriter, r *http.Request) {
	var req struct {
		Name string `json:"name"`
	}
	if !apiDecode(w, r, &req) {
		return
	}
	id := r.PathValue("id")
	name, err := a.gitConnections().Rename(id, req.Name)
	if err != nil {
		apiFailAction(w, err)
		return
	}
	a.auditAPI(r, "git_connection.rename", id, name)
	w.WriteHeader(http.StatusNoContent)
}

func (a *app) apiGitConnectionCredentialHandler(w http.ResponseWriter, r *http.Request) {
	var req struct {
		Username string `json:"username"`
		Password string `json:"password"` // left out: the stored one stays
	}
	if !apiDecode(w, r, &req) {
		return
	}
	c, username, err := a.gitConnections().SetCredential(r.PathValue("id"), req.Username, req.Password)
	if err != nil {
		apiFailAction(w, err)
		return
	}
	a.auditAPI(r, "git_connection.update_credential", c.Name, "username "+username)
	w.WriteHeader(http.StatusNoContent)
}

func (a *app) apiRegenerateGitKeyHandler(w http.ResponseWriter, r *http.Request) {
	c, err := a.gitConnections().RegenerateKey(r.PathValue("id"))
	if err != nil {
		apiFailAction(w, err)
		return
	}
	a.auditAPI(r, "git_connection.regenerate_key", c.Name, "")
	a.answerGitConnection(w, http.StatusOK, c)
}
