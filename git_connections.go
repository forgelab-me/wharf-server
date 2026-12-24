// Shared Git credentials (/git-connections) -- an SSH key or HTTP
// username/password several stacks can point at instead of each stack
// generating (and needing its Deploy Key re-pasted for) its own. Cf.
// ARCHITECTURE.md, "Credentials Git (accès aux repos)".
package main

import (
	"net/http"

	"github.com/forgelab-me/wharf-server/internal/actions"
)

func (a *app) gitConnectionsHandler(w http.ResponseWriter, r *http.Request) {
	connections, err := a.store.ListGitConnections()
	if err != nil {
		http.Error(w, err.Error(), http.StatusInternalServerError)
		return
	}
	data := map[string]any{
		"Title":       "Git connections",
		"Nav":         "git-connections",
		"Connections": connections,
	}
	render(w, r, "layout", "git_connections.html", data)
}

func (a *app) gitConnectionViewHandler(w http.ResponseWriter, r *http.Request) {
	id := r.PathValue("id")
	conn, err := a.store.GetGitConnection(id)
	if err != nil {
		http.NotFound(w, r)
		return
	}
	data := map[string]any{
		"Title":      conn.Name,
		"Nav":        "git-connections",
		"Connection": conn,
	}
	if conn.AuthKind == "ssh_key" {
		pub, err := a.keys.ConnectionSSHPublicKey(id)
		if err != nil {
			http.Error(w, err.Error(), http.StatusInternalServerError)
			return
		}
		data["PublicKey"] = pub
	} else {
		// Username isn't secret (unlike the password, never re-fetched
		// here) -- shown so the "replace credential" form can pre-fill it
		// instead of asking the user to remember and retype it.
		username, _, err := a.keys.ConnectionHTTPCredential(id)
		if err == nil {
			data["HTTPUsername"] = username
		}
	}
	inUse, err := a.store.GitConnectionInUse(id)
	if err == nil {
		data["InUse"] = inUse
	}
	render(w, r, "layout", "git_connection_view.html", data)
}

// regenerateGitConnectionKeyHandler serves POST
// /git-connections/{id}/regenerate-key -- the fix for a key that was
// generated in the wrong format (cf. ARCHITECTURE.md: Azure DevOps
// rejects the ed25519 keys Wharf used to generate) or is suspected
// compromised. Always regenerates fresh (RSA-4096, cf.
// GenerateConnectionSSHKeypair) rather than restoring an import -- a
// connection that started as an imported key becomes a generated one
// after this, same as if it were being set up for the first time. The
// old public key stops working the instant this returns; every Git
// host that had it as a Deploy Key needs the new one pasted in too,
// which is why this redirects back to the page that displays it rather
// than anywhere else.
func (a *app) regenerateGitConnectionKeyHandler(w http.ResponseWriter, r *http.Request) {
	id := r.PathValue("id")
	conn, err := a.gitConnections().RegenerateKey(id)
	if err != nil {
		webError(w, r, err)
		return
	}
	a.audit(r, "git_connection.regenerate_key", conn.Name, "")
	redirectWithSavedMessage(w, r, "/git-connections/"+id, "SSH key regenerated")
}

// renameGitConnectionHandler serves POST /git-connections/{id}/rename.
func (a *app) renameGitConnectionHandler(w http.ResponseWriter, r *http.Request) {
	id := r.PathValue("id")
	name, err := a.gitConnections().Rename(id, r.FormValue("name"))
	if err != nil {
		webFail(w, r, "/git-connections/"+id, err)
		return
	}
	a.audit(r, "git_connection.rename", id, name)
	redirectWithSaved(w, r, "/git-connections/"+id)
}

// updateGitConnectionCredentialHandler serves POST
// /git-connections/{id}/credential.
func (a *app) updateGitConnectionCredentialHandler(w http.ResponseWriter, r *http.Request) {
	id := r.PathValue("id")
	conn, username, err := a.gitConnections().SetCredential(id, r.FormValue("username"), r.FormValue("password"))
	if err != nil {
		webFail(w, r, "/git-connections/"+id, err)
		return
	}
	a.audit(r, "git_connection.update_credential", conn.Name, "username "+username)
	redirectWithSaved(w, r, "/git-connections/"+id)
}

// deleteGitConnectionHandler serves POST /git-connections/{id}/delete.
func (a *app) deleteGitConnectionHandler(w http.ResponseWriter, r *http.Request) {
	id := r.PathValue("id")
	conn, err := a.gitConnections().Delete(id)
	if err != nil {
		webFail(w, r, "/git-connections/"+id, err)
		return
	}
	a.audit(r, "git_connection.delete", conn.Name, "")
	redirectWithSavedMessage(w, r, "/git-connections", "Git connection deleted")
}

func (a *app) newGitConnectionFormHandler(w http.ResponseWriter, r *http.Request) {
	render(w, r, "layout", "git_connection_form.html", map[string]any{
		"Title": "New Git connection",
		"Nav":   "git-connections",
	})
}

// createGitConnectionHandler covers the three ways to make a shared
// connection: generate an SSH key, import one, or give a username and password.
func (a *app) createGitConnectionHandler(w http.ResponseWriter, r *http.Request) {
	if err := r.ParseForm(); err != nil {
		http.Error(w, "invalid form: "+err.Error(), http.StatusBadRequest)
		return
	}
	authKind := r.FormValue("auth_kind")
	if authKind != "http_password" {
		authKind = "ssh_key"
	}
	conn, err := a.gitConnections().Create(actions.NewGitConnection{
		Name: r.FormValue("name"), AuthKind: authKind,
		Import: r.FormValue("key_source") == "import", PrivateKey: r.FormValue("private_key"),
		Username: r.FormValue("username"), Password: r.FormValue("password"),
	})
	if err != nil {
		webError(w, r, err)
		return
	}
	a.audit(r, "git_connection.create", conn.Name, conn.AuthKind)
	http.Redirect(w, r, "/git-connections/"+conn.ID, http.StatusSeeOther)
}

// gitConnections is the shared Git credential operations over this controller.
func (a *app) gitConnections() actions.GitConnections {
	return actions.GitConnections{DB: a.store, Keys: a.keys}
}
