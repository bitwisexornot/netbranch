// install_other.go|client/internal/routemanager/routed/install_other.go|rev 5.0.0
//go:build !linux || android

package routed

func open(string, string) (platform, error) { return nil, ErrUnsupported }
