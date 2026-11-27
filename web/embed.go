package web

import (
	"embed"
	"io/fs"
)

//go:embed all:dist
var distFS embed.FS

// GetSubFS returns an fs.FS anchored inside the dist directory.
func GetSubFS() (fs.FS, error) {
	return fs.Sub(distFS, "dist")
}
