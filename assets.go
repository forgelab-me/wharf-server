package main

import (
	"crypto/sha256"
	"encoding/hex"
	"html/template"
)

// styleURL is the stylesheet's address, with a fingerprint of the embedded file. A release
// that changes style.css changes the address, so a browser or a proxy still holding the old
// file (Cloudflare keeps a .css for four hours by default) cannot pair it with the new pages.
var styleURL = func() string {
	css, err := staticFS.ReadFile("web/static/style.css")
	if err != nil {
		panic(err) // the file is embedded: missing only in a broken build
	}
	sum := sha256.Sum256(css)
	return "/static/style.css?v=" + hex.EncodeToString(sum[:4])
}()

var templateFuncs = template.FuncMap{"styleURL": func() string { return styleURL }}
