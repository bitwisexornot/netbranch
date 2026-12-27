// worker_linux_test.go|shared/mesh/maintenance/worker_linux_test.go|rev 5.0.0
//go:build linux && !android

package maintenance

import (
	"bytes"
	"context"
	"errors"
	"io"
	"os"
	"path/filepath"
	"testing"
	"time"
)

// The service adapter records transitions only. No fixture binary is run.
type testHost struct {
	bad      string
	restarts int
}

func (*testHost) Authorize(context.Context, Lease) error { return nil }
func (*testHost) Preflight(context.Context, Target) (Health, error) {
	return Health{AlternateReady: true, WorkloadsQuiesced: true}, nil
}
func (h *testHost) Restart(_ context.Context, role Role) error {
	if role != Coordinator {
		return ErrFence
	}
	h.restarts++
	return nil
}
func (h *testHost) Observe(_ context.Context, _ Target, digest string) (Health, error) {
	if digest == h.bad {
		return Health{}, ErrHealth
	}
	return Health{Management: true, PrivateDNS: true, Routes: true, WAVEIdentity: true, AudioCapacity: true}, nil
}
func (*testHost) Isolate(context.Context, Target) error { return nil }

func TestStagingAndInterruptedActivation(t *testing.T) {
	dir := t.TempDir()
	if err := os.Chmod(dir, 0700); err != nil {
		t.Fatal(err)
	}
	o := offline(t)
	target := Target{id(10), "A"}
	open := func() *Worker {
		w, e := Open(dir, o.p, target)
		if e != nil {
			t.Fatal(e)
		}
		return w
	}
	w := open()
	if _, e := Open(dir, o.p, target); e == nil {
		t.Fatal("competing worker")
	}
	host := new(testHost)
	var first Lease
	for i := 1; i <= 4; i++ {
		now := time.Now().UTC()
		data := []byte{byte(i), 2, 3, 4, 5}
		m := o.manifest(uint64(i), data, now)
		raw := o.sign(t, m)
		short := func(context.Context, string, int64) (io.ReadCloser, error) {
			return io.NopCloser(bytes.NewReader(data[:2])), nil
		}
		if _, e := w.Stage(t.Context(), raw, short); !errors.Is(e, io.ErrUnexpectedEOF) {
			t.Fatal("accepted incomplete file", e)
		}
		fetch := func(_ context.Context, d string, off int64) (io.ReadCloser, error) {
			if off != 2 || d != hash(data) {
				t.Fatal("resume binding")
			}
			return io.NopCloser(bytes.NewReader(data[off:])), nil
		}
		r, e := w.Stage(t.Context(), raw, fetch)
		if e != nil {
			t.Fatal(e)
		}
		l := Lease{id(30), id(50 + i), id(1), r.hash, target, uint64(i), uint64(i), now.Add(time.Minute)}
		switch i {
		case 1:
			first = l
		case 2:
			host.bad = r.hash
		case 3, 4:
			// Persist intent, simulate restart on each side of the pointer swap.
			journal := w.state
			journal.Pending = &l
			journal.Floor = l.Sequence
			if err := w.commit(journal); err != nil {
				t.Fatal(err)
			}
			if i == 4 {
				if e := w.switchTo(r.hash); e != nil {
					t.Fatal(e)
				}
			}
			if e := w.Close(); e != nil {
				t.Fatal(e)
			}
			w = open()
		}
		outcome, e := w.Activate(t.Context(), l, host)
		if e != nil {
			t.Fatal(e)
		}
		if i == 2 {
			if outcome.Outcome != Restored || outcome.InstalledDigest != first.Release || w.state.Floor != 2 {
				t.Fatal("unsafe recovery")
			}
		} else if outcome.Outcome != Installed {
			t.Fatal("expected activation")
		}
		count := host.restarts
		if again, e := w.Activate(t.Context(), l, host); e != nil || again != outcome || host.restarts != count {
			t.Fatal("repeated activation")
		}
		if _, e := w.Stage(t.Context(), raw, fetch); e == nil {
			t.Fatal("accepted lower release sequence")
		}
	}
	if e := w.Close(); e != nil {
		t.Fatal(e)
	}
	w = open()
	if saved, e := w.Result(first); e != nil || saved.Outcome != Installed {
		t.Fatal("lost durable result")
	}
	if e := w.Close(); e != nil {
		t.Fatal(e)
	}
	if _, e := Open(dir, o.p, Target{id(11), "A"}); e == nil {
		t.Fatal("wrong deployment")
	}
}

func TestStagingRefusesForeignState(t *testing.T) {
	dir := t.TempDir()
	if e := os.Chmod(dir, 0700); e != nil {
		t.Fatal(e)
	}
	if err := os.WriteFile(filepath.Join(dir, "existing"), []byte("keep"), 0600); err != nil {
		t.Fatal(err)
	}
	o := offline(t)
	if _, err := Open(dir, o.p, Target{id(10), "A"}); err == nil {
		t.Fatal("accepted foreign state")
	}
	if b, e := os.ReadFile(filepath.Join(dir, "existing")); e != nil || string(b) != "keep" {
		t.Fatal("modified foreign state")
	}
}
