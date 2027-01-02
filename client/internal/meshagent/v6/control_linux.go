// control_linux.go|client/internal/meshagent/v6/control_linux.go|rev 6.0.3
//go:build linux && !android

package v6

import (
	"encoding/json"
	"errors"
	"fmt"
	"io"
	"net"
	"os"
	"os/exec"
	"strings"
	"time"

	network "github.com/bitwisexornot/netbranch/shared/mesh"
	"golang.org/x/sys/unix"
)

const controlDir = "/run/netbranch-v6"
const controlSocket = controlDir + "/agent.sock"

var errSession = errors.New("an active, unlocked local desktop or console is required")
var errControl = errors.New("check the installed human agent and its systemd service")

// No filenames, origins, login credentials or caller-supplied UIDs enter
// the socket. Device keys must never appear in the control response.
type localStatus struct {
	State       string   `json:"state"`
	Role        string   `json:"role"`
	Coordinator string   `json:"coordinator"`
	UID         uint32   `json:"uid"`
	Address     string   `json:"address,omitempty"`
	Routes      []string `json:"routes"`
	Generation  int64    `json:"generation,omitempty"`
	Serial      int64    `json:"serial,omitempty"`
	Expires     string   `json:"expires,omitempty"`
	Review      string   `json:"review,omitempty"`
	Code        string   `json:"code,omitempty"`
	Label       string   `json:"label,omitempty"`
	Desktop     bool     `json:"desktop,omitempty"`
	Message     string   `json:"message,omitempty"`
}

func credentialsOf(c *net.UnixConn) (*unix.Ucred, error) {
	raw, err := c.SyscallConn()
	if err != nil {
		return nil, errControl
	}
	var cred *unix.Ucred
	var e error
	if err = raw.Control(func(fd uintptr) { cred, e = unix.GetsockoptUcred(int(fd), unix.SOL_SOCKET, unix.SO_PEERCRED) }); err != nil || e != nil || cred == nil || cred.Pid <= 0 {
		return nil, errControl
	}
	return cred, nil
}

func request(command string) (localStatus, error) {
	var r localStatus
	c, err := net.DialTimeout("unix", controlSocket, 3*time.Second)
	if err != nil {
		return r, errControl
	}
	defer c.Close()
	sock := c.(*net.UnixConn)
	u, err := credentialsOf(sock)
	if err != nil || u.Uid != 0 {
		return r, errControl
	}
	limit := 6 * time.Second
	if command == "logout" || command == "down" {
		limit = 50 * time.Second
	}
	if c.SetDeadline(time.Now().Add(limit)) != nil {
		return r, errControl
	}
	if _, e := io.WriteString(c, command); e != nil || sock.CloseWrite() != nil {
		return r, errControl
	}
	if json.NewDecoder(io.LimitReader(c, 32768)).Decode(&r) != nil || r.State == "" {
		return localStatus{}, errControl
	}
	if r.State == "failed" {
		return r, errors.New(r.Message)
	}
	return r, nil
}

func activeStatus(c config, out io.Writer) error {
	r, e := request("status")
	if e != nil {
		return e
	}
	if r.Coordinator != c.Origin || r.Role != "human" {
		return errConfig
	}
	if err := show(r, out); err != nil {
		return err
	}
	if r.State != "active" {
		return errDevice
	}
	return nil
}
func show(r localStatus, out io.Writer) error {
	switch r.State {
	case "active":
		fmt.Fprintf(out, "Active %s generation=%d serial=%d expires=%s\n", r.Address, r.Generation, r.Serial, r.Expires)
	case "pending":
		fmt.Fprintf(out, "Open %s and verify code %s for %s\n", r.Review, r.Code, r.Label)
		return errPending
	case "ready", "down", "retired", "starting":
		fmt.Fprintln(out, r.State)
		if r.State == "starting" {
			return errPending
		}
	default:
		return errControl
	}
	return nil
}

// LocalCommand runs without privilege. Only the user application launches
// a browser, leaving the privileged daemon independent of the desktop.
func LocalCommand(args []string, out io.Writer) error {
	usage := errors.New("usage: netbranch up|status [--json]|down|logout|doctor")
	if len(args) == 0 || len(args) > 2 || len(args) == 2 && (args[0] != "status" || args[1] != "--json") {
		return usage
	}
	switch args[0] {
	case "up", "status", "down", "logout", "doctor":
	default:
		return usage
	}
	r, e := request(args[0])
	if e != nil {
		return e
	}
	// An older daemon can acknowledge local withdrawal without having
	// retired the enrollment. Never present that as a successful logout.
	if args[0] == "logout" && r.State != "retired" {
		return errors.New("enrollment retirement was not confirmed, retry netbranch logout")
	}
	if args[0] == "up" {
		until := time.Now().Add(25 * time.Second)
		for r.State == "starting" && time.Now().Before(until) {
			time.Sleep(350 * time.Millisecond)
			r, e = request("status")
			if e != nil {
				return e
			}
		}
		if r.State == "pending" {
			_ = show(r, out)
			if r.Desktop && os.Geteuid() != 0 && network.ValidOrigin(r.Coordinator) && strings.HasPrefix(r.Review, r.Coordinator+"/join/") && network.ValidID(strings.TrimPrefix(r.Review, r.Coordinator+"/join/")) {
				cmd := exec.Command("/usr/bin/xdg-open", r.Review)
				if cmd.Start() == nil {
					_ = cmd.Process.Release()
				}
			}
			return nil
		}
	}
	if len(args) == 2 {
		if r.State != "active" {
			return errSession
		}
		return json.NewEncoder(out).Encode(r)
	}
	if err := show(r, out); err != nil {
		return err
	}
	if r.State == "down" && (args[0] == "status" || args[0] == "up") {
		return errDevice
	}
	return nil
}
