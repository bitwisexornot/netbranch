// embed.go|third_party/adminlte/embed.go|rev 1.0.0

// Package adminlte bundles the locally reviewed styles for Site Manager.
package adminlte

import _ "embed"

// CSS is the static AdminLTE subset. It contains no runtime inputs.
//
//go:embed adminlte.css
var CSS string
