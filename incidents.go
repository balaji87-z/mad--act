// Package madact holds the incident files that are built into the tool, so the
// single program can check for known attacks without downloading anything.
package madact

import "embed"

//go:embed incidents/*.yaml
var Incidents embed.FS
