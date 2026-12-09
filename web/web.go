// Package web embeds the single-page UI.
package web

import (
	"embed"
	"io/fs"
)

//go:embed static
var content embed.FS

// FS returns the UI files rooted at the static directory.
func FS() fs.FS {
	sub, _ := fs.Sub(content, "static")
	return sub
}
