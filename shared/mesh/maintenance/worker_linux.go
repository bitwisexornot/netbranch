// worker_linux.go|shared/mesh/maintenance/worker_linux.go|rev 5.0.1
//go:build linux && !android

package maintenance

import (
	"bytes"
	"context"
	"crypto/sha256"
	"encoding/hex"
	"encoding/json"
	"errors"
	"io"
	"io/fs"
	"os"
	"path/filepath"
	"slices"
	"sync"
	"syscall"
	"time"

	"github.com/bitwisexornot/netbranch/shared/mesh"
)

// Source receives a content digest and byte offset, never a remote URL
// or executable instruction. Implementations must respect context cancellation.
type Source func(ctx context.Context, sha256 string, offset int64) (io.ReadCloser, error)

// Host is the commissioned local service adapter. Authorize must check
// current WAVE approval, site-wide maintenance lock and exact writer fence.
// Restart receives only the fixed role from local policy. It must target the
// installed service, with no interpreter or manifest-controlled arguments.
type Host interface {
	Authorize(context.Context, Lease) error
	Preflight(context.Context, Target) (Health, error)
	Restart(context.Context, Role) error
	Observe(context.Context, Target, string) (Health, error)
	Isolate(context.Context, Target) error
}

type journal struct {
	Contract                                string
	SchemaVersion                           int
	NetworkID                               string
	Role                                    Role
	Target                                  Target
	ContractDigest, SchemaDigest, KeyDigest string
	Floor                                   uint64
	Active                                  string
	Pending                                 *Lease
	Result                                  *Receipt
}

type Worker struct {
	mu     sync.Mutex
	root   *os.Root
	lock   *os.File
	policy Policy
	state  journal
}

func private(info fs.FileInfo) bool {
	stat, ok := info.Sys().(*syscall.Stat_t)
	return ok && stat.Uid == uint32(os.Geteuid()) && info.Mode().Perm()&0077 == 0 &&
		(info.IsDir() || info.Mode().IsRegular() && stat.Nlink == 1)
}

// Open requires a dedicated, pre-created private directory. Its advisory
// lock spans staging and activation and is released by the kernel on exit.
func Open(path string, p Policy, target Target) (*Worker, error) {
	if !filepath.IsAbs(path) || filepath.Clean(path) != path || !p.valid() || !target.valid() {
		return nil, ErrStorage
	}
	canonical, err := filepath.EvalSymlinks(path)
	if err != nil || canonical != path {
		return nil, ErrStorage
	}
	root, err := os.OpenRoot(path)
	if err != nil {
		return nil, ErrStorage
	}
	dir, err := root.Open(".")
	if err != nil {
		root.Close()
		return nil, ErrStorage
	}
	p.Key = slices.Clone(p.Key)
	w := &Worker{root: root, lock: dir, policy: p}
	fail := func() (*Worker, error) { w.Close(); return nil, ErrStorage }
	info, e := dir.Stat()
	if e != nil || !private(info) || !info.IsDir() || syscall.Flock(int(dir.Fd()), syscall.LOCK_EX|syscall.LOCK_NB) != nil {
		return fail()
	}
	initial := journal{Contract: mesh.Contract, SchemaVersion: mesh.SchemaVersion, NetworkID: p.NetworkID, Role: p.Role, Target: target,
		ContractDigest: p.ContractSHA256, SchemaDigest: p.SchemaSHA256, KeyDigest: hash(p.Key)}
	names, e := dir.Readdirnames(1)
	if len(names) == 0 && errors.Is(e, io.EOF) {
		if w.commit(initial) != nil {
			return fail()
		}
	} else {
		raw, e := w.read("worker.json", MaxManifest)
		var state journal
		if e != nil || json.Unmarshal(raw, &state) != nil {
			return fail()
		}
		check, _ := json.Marshal(state)
		if !bytes.Equal(raw, check) || state.Contract != initial.Contract || state.SchemaVersion != initial.SchemaVersion ||
			state.NetworkID != initial.NetworkID || state.Role != initial.Role || state.Target != target ||
			state.ContractDigest != initial.ContractDigest || state.SchemaDigest != initial.SchemaDigest || state.KeyDigest != initial.KeyDigest ||
			state.Active != "" && !digest(state.Active) || state.Pending != nil && (!digest(state.Pending.Release) ||
			state.Pending.Target != target || state.Pending.Sequence != state.Floor || state.Pending.NetworkID != state.NetworkID) {
			return fail()
		}
		w.state = state
	}
	current, e := w.current()
	if e != nil || current != w.state.Active && (w.state.Pending == nil || current != w.state.Pending.Release) {
		return fail()
	}
	return w, nil
}

func (w *Worker) Close() error {
	w.mu.Lock()
	defer w.mu.Unlock()
	if w.lock == nil {
		return nil
	}
	err := errors.Join(w.lock.Close(), w.root.Close())
	w.lock = nil
	return err
}

func (w *Worker) read(name string, limit int64) ([]byte, error) {
	info, e := w.root.Lstat(name)
	if e != nil || !private(info) || !info.Mode().IsRegular() || info.Size() > limit {
		return nil, ErrStorage
	}
	return w.root.ReadFile(name)
}

func (w *Worker) atomic(name string, data []byte) error {
	id, e := mesh.NewID()
	if e != nil {
		return e
	}
	temporary := ".new-" + id
	file, e := w.root.OpenFile(temporary, os.O_WRONLY|os.O_CREATE|os.O_EXCL, 0600)
	if e != nil {
		return e
	}
	_, write := file.Write(data)
	if e = errors.Join(write, file.Sync(), file.Close()); e == nil {
		e = w.root.Rename(temporary, name)
	}
	if e != nil {
		return errors.Join(e, w.root.Remove(temporary))
	}
	return w.lock.Sync()
}

func (w *Worker) commit(state journal) error {
	raw, e := json.Marshal(state)
	if e != nil {
		return e
	}
	if e := w.atomic("worker.json", raw); e != nil {
		return e
	}
	w.state = state
	return nil
}

func (w *Worker) current() (string, error) {
	current, e := w.root.Readlink("current")
	if errors.Is(e, fs.ErrNotExist) {
		return "", nil
	}
	if e != nil || !digest(current) {
		return "", ErrStorage
	}
	return current, nil
}

func (w *Worker) switchTo(hash string) error {
	if !digest(hash) {
		return ErrStorage
	}
	id, e := mesh.NewID()
	if e != nil {
		return e
	}
	tmp := ".link-" + id
	if e := w.root.Symlink(hash, tmp); e != nil {
		return e
	}
	if e := w.root.Rename(tmp, "current"); e != nil {
		return errors.Join(e, w.root.Remove(tmp))
	}
	return w.lock.Sync()
}

func (w *Worker) verifyDir(name string, r Release) error {
	info, e := w.root.Lstat(name)
	if e != nil || !private(info) || !info.IsDir() {
		return ErrStorage
	}
	dir, e := w.root.Open(name)
	if e != nil {
		return e
	}
	names, e := dir.Readdirnames(len(r.manifest.Files) + 2)
	dir.Close()
	if e != nil || len(names) != len(r.manifest.Files)+1 {
		return ErrStorage
	}
	manifest, e := w.read(name+"/release.json", MaxManifest)
	if e != nil || !bytes.Equal(manifest, r.raw) {
		return ErrStorage
	}
	for i, f := range r.manifest.Files {
		file := name + "/" + f.Name
		stat, e := w.root.Lstat(file)
		mode := fs.FileMode(0400)
		if i == 0 {
			mode = 0500
		}
		if e != nil || !private(stat) || !stat.Mode().IsRegular() || stat.Mode().Perm() != mode || stat.Size() != f.Size {
			return ErrStorage
		}
		handle, e := w.root.Open(file)
		if e != nil {
			return e
		}
		sum := sha256.New()
		n, e := io.Copy(sum, io.LimitReader(handle, f.Size+1))
		handle.Close()
		if e != nil || n != f.Size || hex.EncodeToString(sum.Sum(nil)) != f.SHA256 {
			return ErrStorage
		}
	}
	return nil
}

func (w *Worker) load(name string) (Release, error) {
	if !digest(name) {
		return Release{}, ErrStorage
	}
	raw, e := w.read(name+"/release.json", MaxManifest)
	if e != nil || hash(raw) != name {
		return Release{}, ErrStorage
	}
	r, e := w.policy.Verify(raw, 0, time.Now())
	if e != nil {
		return Release{}, e
	}
	return r, w.verifyDir(name, r)
}

// Stage is restartable at the last durable byte. Partial files never become
// selectable until the full signed inventory and every digest verify.
func (w *Worker) Stage(ctx context.Context, raw []byte, fetch Source) (Release, error) {
	w.mu.Lock()
	defer w.mu.Unlock()
	if w.lock == nil || fetch == nil || ctx.Err() != nil || w.state.Pending != nil {
		return Release{}, ErrFence
	}
	release, e := w.policy.Verify(raw, w.state.Floor, time.Now())
	if e != nil {
		return Release{}, e
	}
	if _, e := w.root.Lstat(release.hash); e == nil {
		return w.load(release.hash)
	} else if !errors.Is(e, fs.ErrNotExist) {
		return Release{}, e
	}
	partial := ".partial-" + release.hash
	if e := w.root.Mkdir(partial, 0700); e == nil {
		if e = w.atomic(partial+"/release.json", release.raw); e != nil {
			return Release{}, e
		}
	} else if !errors.Is(e, fs.ErrExist) {
		return Release{}, e
	}
	info, e := w.root.Lstat(partial)
	if e != nil || !private(info) || !info.IsDir() {
		return Release{}, ErrStorage
	}
	saved, e := w.read(partial+"/release.json", MaxManifest)
	if e != nil || !bytes.Equal(saved, release.raw) {
		return Release{}, ErrStorage
	}
	for i, f := range release.manifest.Files {
		if e := w.download(ctx, partial+"/"+f.Name, f, i == 0, fetch); e != nil {
			return Release{}, e
		}
	}
	if e := w.verifyDir(partial, release); e != nil {
		return Release{}, e
	}
	dir, e := w.root.Open(partial)
	if e != nil {
		return Release{}, e
	}
	if e := errors.Join(dir.Sync(), dir.Close()); e != nil {
		return Release{}, e
	}
	if e := w.root.Rename(partial, release.hash); e != nil {
		return Release{}, e
	}
	if e := w.lock.Sync(); e != nil {
		return Release{}, e
	}
	return release, nil
}

func (w *Worker) download(ctx context.Context, path string, f File, executable bool, fetch Source) error {
	var offset int64
	if st, e := w.root.Lstat(path); e == nil {
		if !private(st) || !st.Mode().IsRegular() || st.Size() > f.Size {
			return ErrStorage
		}
		offset = st.Size()
	} else if !errors.Is(e, fs.ErrNotExist) {
		return ErrStorage
	}
	if offset < f.Size {
		var space syscall.Statfs_t
		if e := syscall.Fstatfs(int(w.lock.Fd()), &space); e != nil || space.Bsize <= 0 ||
			uint64(space.Bavail) < uint64(f.Size-offset)/uint64(space.Bsize)+2 {
			return ErrStorage
		}
		rd, e := fetch(ctx, f.SHA256, offset)
		if e != nil {
			return e
		}
		defer rd.Close()
		out, e := w.root.OpenFile(path, os.O_CREATE|os.O_WRONLY|os.O_APPEND|syscall.O_NOFOLLOW, 0600)
		if e != nil {
			return e
		}
		n, e := io.Copy(out, io.LimitReader(rd, f.Size-offset))
		if syncErr := errors.Join(out.Sync(), out.Close()); syncErr != nil {
			return syncErr
		}
		if e != nil || n != f.Size-offset {
			return io.ErrUnexpectedEOF
		}
		if ctx.Err() != nil {
			return ctx.Err()
		}
	}
	mode := fs.FileMode(0400)
	if executable {
		mode = 0500
	}
	return w.root.Chmod(path, mode)
}

// Result reconciles even after a restart or a lost controller connection.
// The operation ID alone is insufficient: the exact target and fence match.
func (w *Worker) Result(l Lease) (Receipt, error) {
	w.mu.Lock()
	defer w.mu.Unlock()
	if w.lock == nil {
		return Receipt{}, ErrFence
	}
	return w.result(l)
}

func (w *Worker) result(l Lease) (Receipt, error) {
	if !mesh.ValidID(l.OperationID) {
		return Receipt{}, ErrFence
	}
	if r := w.state.Result; r != nil && r.Lease == l {
		return *r, nil
	}
	b, e := w.read("receipt-"+l.OperationID, MaxManifest)
	var r Receipt
	if e != nil || json.Unmarshal(b, &r) != nil || r.Lease != l {
		return Receipt{}, ErrFence
	}
	return r, nil
}

func (w *Worker) finish(result Receipt) (Receipt, error) {
	state := w.state
	state.Result = &result
	state.Pending = nil
	if result.Outcome == Installed {
		state.Active = result.InstalledDigest
	}
	if result.Outcome == Isolated {
		current, e := w.current()
		if e != nil {
			return Receipt{}, e
		}
		state.Active = current
	}
	if err := w.commit(state); err != nil {
		return Receipt{}, err
	}
	return result, nil
}

// Activate doubles as recovery: the pending intent permits only the same
// lease, and the observed pointer distinguishes the two sides of the swap.
// The prior application is eligible only under the same trust and schema;
// the sequence floor never follows it backwards.
func (w *Worker) Activate(ctx context.Context, l Lease, host Host) (Receipt, error) {
	w.mu.Lock()
	defer w.mu.Unlock()
	if w.lock == nil || host == nil || l.NetworkID != w.policy.NetworkID || l.Target != w.state.Target {
		return Receipt{}, ErrFence
	}
	if prior, e := w.result(l); e == nil {
		return prior, nil
	}
	if w.state.Pending == nil {
		if !l.valid(time.Now()) || l.Sequence <= w.state.Floor {
			return Receipt{}, ErrFence
		}
		if _, e := w.root.Lstat("receipt-" + l.OperationID); !errors.Is(e, fs.ErrNotExist) {
			return Receipt{}, ErrFence
		}
		if r := w.state.Result; r != nil {
			if r.Lease.OperationID == l.OperationID || r.Outcome == Isolated {
				return Receipt{}, ErrFence
			}
			b, e := json.Marshal(r)
			if e != nil {
				return Receipt{}, e
			}
			if e := w.atomic("receipt-"+r.Lease.OperationID, b); e != nil {
				return Receipt{}, e
			}
		}
		r, e := w.load(l.Release)
		if e != nil || r.Sequence() != l.Sequence {
			return Receipt{}, ErrManifest
		}
		healthy, e := host.Preflight(ctx, l.Target)
		if e != nil || !healthy.AlternateReady || !healthy.WorkloadsQuiesced {
			return Receipt{}, ErrHealth
		}
		if host.Authorize(ctx, l) != nil || !l.valid(time.Now()) {
			return Receipt{}, ErrFence
		}
		state := w.state
		state.Pending = &l
		state.Floor = l.Sequence
		if e := w.commit(state); e != nil {
			return Receipt{}, e
		}
	}
	if *w.state.Pending != l {
		return Receipt{}, ErrFence
	}
	current, e := w.current()
	if e != nil || current != l.Release && current != w.state.Active {
		return Receipt{}, ErrStorage
	}
	r, verify := w.load(l.Release)
	health, preflight := host.Preflight(ctx, l.Target)
	if preflight != nil || !health.AlternateReady || !health.WorkloadsQuiesced {
		return Receipt{}, ErrHealth
	}
	if verify == nil && r.Sequence() == l.Sequence && host.Authorize(ctx, l) == nil && l.valid(time.Now()) {
		if current != l.Release {
			if e := w.switchTo(l.Release); e != nil {
				return Receipt{}, e
			}
		}
		if e := host.Restart(ctx, w.policy.Role); e == nil {
			actual, e := host.Observe(ctx, l.Target, l.Release)
			if e == nil && actual.healthy() && l.valid(time.Now()) && host.Authorize(ctx, l) == nil {
				return w.finish(Receipt{Lease: l, Outcome: Installed, InstalledDigest: l.Release})
			}
		}
	}
	// Recovery never creates fresh authorization, performs a data migration,
	// changes an OS image or promotes a database writer.
	prior := w.state.Active
	if prior != "" {
		if _, err := w.load(prior); err == nil {
			if err := w.switchTo(prior); err != nil {
				return Receipt{}, err
			}
			if err := host.Restart(ctx, w.policy.Role); err == nil {
				actual, e := host.Observe(ctx, l.Target, prior)
				if e == nil && actual.healthy() {
					return w.finish(Receipt{Lease: l, Outcome: Restored, InstalledDigest: prior})
				}
			}
		}
	}
	if e := host.Isolate(ctx, l.Target); e != nil {
		return Receipt{}, ErrHealth
	}
	return w.finish(Receipt{Lease: l, Outcome: Isolated})
}
