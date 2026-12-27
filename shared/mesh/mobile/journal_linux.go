// journal_linux.go|shared/mesh/mobile/journal_linux.go|rev 5.0.1
//go:build linux && !android

package mobile

import (
	"bytes"
	"encoding/json"
	"errors"
	"io"
	"io/fs"
	"os"
	"path/filepath"
	"syscall"
	"time"

	"github.com/bitwisexornot/netbranch/shared/mesh"
)

var ErrJournal = errors.New("device manager requires exclusive, matching private storage")

const (
	snapshot    = "home.json"
	maxSnapshot = 8 << 20
	maxDevices  = 4096
)

// Only control metadata survives a restart. Consent decisions themselves,
// position data, link observations, media and WAVE keys never enter this file.
type homeRecord struct {
	Assignment      State
	Decision, Epoch uint64
	CaptureID       string
	JournalDigest   [32]byte
}

type homeJournal struct {
	Contract          string
	SchemaVersion     int
	NetworkID, HomeID string
	Devices           map[string]homeRecord
}

func (h homeJournal) valid(id string, row homeRecord) bool {
	s := row.Assignment
	a, b := s.Current, s.Next
	if !a.valid() || a.NetworkID != h.NetworkID || a.DeviceID != id || a.HomeID != h.HomeID ||
		s.Revision == 0 || s.Revision < a.Generation || s.Operation != "" && !mesh.ValidID(s.Operation) {
		return false
	}
	if row.Epoch == 0 {
		if row.CaptureID != "" || row.JournalDigest != ([32]byte{}) {
			return false
		}
	} else if row.Decision == 0 || !mesh.ValidID(row.CaptureID) || row.JournalDigest == ([32]byte{}) {
		return false
	}
	switch s.Phase {
	case Active:
		return b == (Attachment{}) && s.Deadline.IsZero() && s.RevokeFloor == a.Generation-1 &&
			(a.Generation == 1 || s.Operation != "")
	case Stopped:
		return b == (Attachment{}) && s.Deadline.IsZero() && s.RevokeFloor >= a.Generation
	case Committed:
		return b == (Attachment{}) && s.Operation != "" && !s.Deadline.IsZero() && !s.Deadline.After(a.Cutoff) &&
			a.Generation > 1 && s.RevokeFloor == a.Generation-1
	case Prepared, Proven, Withdrawn:
		floor := a.Generation - 1
		if s.Phase == Withdrawn {
			floor++
		}
		return s.RevokeFloor == floor && s.Operation != "" && !s.Deadline.IsZero() && !s.Deadline.After(b.Cutoff) &&
			b.valid() && b.DeviceID == id && b.NetworkID == h.NetworkID && b.HomeID == h.HomeID &&
			b.Generation == a.Generation+1 && b.SessionID != a.SessionID && b.ServingID != a.ServingID
	}
	return false
}

func private(info fs.FileInfo) bool {
	st, ok := info.Sys().(*syscall.Stat_t)
	return ok && st.Uid == uint32(os.Geteuid()) && info.Mode().Perm()&0077 == 0 &&
		(info.IsDir() || info.Mode().IsRegular() && st.Nlink == 1)
}

// CreateHome initializes a new, empty 0700 directory. OpenHome deliberately
// cannot reinitialize a lost journal, even on an otherwise empty station.
func CreateHome(path, network, home string, maxAge time.Duration) (*Manager, error) {
	return openHome(path, network, home, maxAge, true)
}

func OpenHome(path, network, home string, maxAge time.Duration) (*Manager, error) {
	return openHome(path, network, home, maxAge, false)
}

func openHome(path, network, home string, maxAge time.Duration, create bool) (*Manager, error) {
	if !filepath.IsAbs(path) || !mesh.ValidID(network) || !mesh.ValidID(home) || network == home ||
		maxAge < Interval || maxAge > time.Minute {
		return nil, ErrJournal
	}
	if resolved, err := filepath.EvalSymlinks(path); err != nil || resolved != path {
		return nil, ErrJournal
	}
	root, err := os.OpenRoot(path)
	if err != nil {
		return nil, ErrJournal
	}
	dir, err := root.Open(".")
	if err != nil {
		root.Close()
		return nil, ErrJournal
	}
	m := &Manager{root: root, lock: dir, maxAge: maxAge, live: make(map[string]*liveDevice)}
	fail := func() (*Manager, error) { m.Close(); return nil, ErrJournal }
	info, err := dir.Stat()
	if err != nil || !info.IsDir() || !private(info) || syscall.Flock(int(dir.Fd()), syscall.LOCK_EX|syscall.LOCK_NB) != nil {
		return fail()
	}
	if create {
		if names, err := dir.Readdirnames(1); len(names) != 0 || !errors.Is(err, io.EOF) {
			return fail()
		}
		m.state = homeJournal{mesh.Contract, mesh.SchemaVersion, network, home, make(map[string]homeRecord)}
		if m.flush() != nil {
			return fail()
		}
		return m, nil
	}
	info, err = root.Lstat(snapshot)
	if err != nil || !info.Mode().IsRegular() || !private(info) || info.Size() > maxSnapshot {
		return fail()
	}
	raw, err := root.ReadFile(snapshot)
	h := &m.state
	if err != nil || json.Unmarshal(raw, h) != nil || h.Contract != mesh.Contract || h.SchemaVersion != mesh.SchemaVersion ||
		h.NetworkID != network || h.HomeID != home || h.Devices == nil || len(h.Devices) > maxDevices {
		return fail()
	}
	if canonical, err := json.Marshal(h); err != nil || !bytes.Equal(raw, canonical) {
		return fail()
	}
	for id, row := range h.Devices {
		if !h.valid(id, row) {
			return fail()
		}
	}
	return m, nil
}

func (m *Manager) flush() error {
	raw, err := json.Marshal(m.state)
	if err != nil || len(raw) > maxSnapshot {
		return ErrJournal
	}
	id, err := mesh.NewID()
	if err != nil {
		return ErrJournal
	}
	tmp := ".pending-" + id
	file, err := m.root.OpenFile(tmp, os.O_WRONLY|os.O_CREATE|os.O_EXCL, 0600)
	if err != nil {
		return ErrJournal
	}
	_, write := file.Write(raw)
	if errors.Join(write, file.Sync(), file.Close()) != nil || m.root.Rename(tmp, snapshot) != nil {
		if cleanupErr := m.root.Remove(tmp); cleanupErr != nil {
			return errors.Join(ErrJournal, cleanupErr)
		}
		return ErrJournal
	}
	if m.lock.Sync() != nil {
		return ErrJournal
	}
	return nil
}

// Caller holds the exclusive lock. A storage error after rename can have
// an uncertain outcome. Fence all live sessions and force verified reopen.
func (m *Manager) save(row homeRecord) error {
	id := row.Assignment.Current.DeviceID
	if !m.state.valid(id, row) {
		return ErrSequence
	}
	m.state.Devices[id] = row
	if err := m.flush(); err != nil {
		if closeErr := m.closeLocked(); closeErr != nil {
			return errors.Join(err, closeErr)
		}
		return err
	}
	return nil
}

func (m *Manager) Close() error {
	m.mu.Lock()
	defer m.mu.Unlock()
	return m.closeLocked()
}

func (m *Manager) closeLocked() error {
	if m.lock == nil {
		return nil
	}
	for id := range m.live {
		m.stop(id)
	}
	err := errors.Join(m.root.Close(), m.lock.Close())
	m.lock = nil
	return err
}
