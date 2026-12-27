// profile_linux.go|client/cmd/mesh-role/profile_linux.go|rev 5.0.1
//go:build linux && !android

package main

import (
	"bytes"
	"encoding/base64"
	"encoding/json"
	"reflect"
	"strings"

	"github.com/pelletier/go-toml/v2"
)

type config struct {
	Contract       string `toml:"contract"`
	Version        int    `toml:"schema_version"`
	Role           string `toml:"role"`
	Network        string `toml:"network_id"`
	Site           string `toml:"site_id"`
	Installation   string `toml:"installation_id"`
	Signer         string `toml:"command_key"`
	Device         string `toml:"device_id,omitempty"`
	Arm            string `toml:"arm,omitempty"`
	ReleaseKey     string `toml:"release_key,omitempty"`
	ContractDigest string `toml:"contract_sha256,omitempty"`
	SchemaDigest   string `toml:"schema_sha256,omitempty"`
}

// Verify exact key spelling in addition to the decoder's type, duplication
// and unknown-key checks. A field belonging to a different role is invalid,
// even when its value is empty.
func parse(raw []byte) (profile, []byte, error) {
	var c config
	var fields map[string]any
	var p profile
	if len(raw) > 4096 || toml.NewDecoder(bytes.NewReader(raw)).DisallowUnknownFields().Decode(&c) != nil || toml.Unmarshal(raw, &fields) != nil {
		return p, nil, errDenied
	}
	typ := reflect.TypeFor[config]()
	for i := range typ.NumField() {
		key, _, _ := strings.Cut(typ.Field(i).Tag.Get("toml"), ",")
		required := i < 7 || kind == mobileClient && key == "device_id" || kind == updater && i >= 8
		if _, ok := fields[key]; ok != required {
			return p, nil, errDenied
		}
		delete(fields, key)
	}
	if len(fields) != 0 {
		return p, nil, errDenied
	}
	signer, e := base64.StdEncoding.Strict().DecodeString(c.Signer)
	if e != nil || base64.StdEncoding.EncodeToString(signer) != c.Signer {
		return p, nil, errDenied
	}
	p = profile{Scope: scope{c.Contract, c.Version, c.Role, c.Network, c.Site, c.Installation}, Signer: signer, Device: c.Device, Arm: c.Arm, ContractDigest: c.ContractDigest, SchemaDigest: c.SchemaDigest}
	if kind == updater {
		p.ReleaseKey, e = base64.StdEncoding.Strict().DecodeString(c.ReleaseKey)
		if e != nil || base64.StdEncoding.EncodeToString(p.ReleaseKey) != c.ReleaseKey {
			return profile{}, nil, errDenied
		}
	}
	if !p.valid() {
		return profile{}, nil, errDenied
	}
	canonical, e := json.Marshal(c)
	return p, canonical, e
}
