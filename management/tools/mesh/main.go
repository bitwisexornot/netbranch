// main.go|management/tools/mesh/main.go|rev 6.0.0

// Command netbranch-mesh installs and serves one current-contract coordinator.
package main

import (
	"context"
	"fmt"
	"os"
	"os/signal"
	"strconv"
	"syscall"
	"time"

	"github.com/bitwisexornot/netbranch/management/server/mesh"
	"github.com/bitwisexornot/netbranch/management/server/mesh/v6"
	network "github.com/bitwisexornot/netbranch/shared/mesh"
)

func run(ctx context.Context, args []string) error {
	if (len(args) == 5 || len(args) == 7) && args[0] == "invite-v6" && args[1] == "--config" && args[3] == "--output" {
		input, err := v6.Check(args[2])
		if err != nil {
			return err
		}
		child, cancel := context.WithTimeout(ctx, 90*time.Second)
		defer cancel()
		if len(args) == 7 {
			site, e := strconv.Atoi(args[6])
			if args[5] != "--site" || e != nil || site < 0 || site > 254 || strconv.Itoa(site) != args[6] {
				return v6.ErrProfile
			}
			return input.InviteGatewayFile(child, args[4], &site)
		}
		return input.InviteFile(child, args[4])
	}
	if len(args) == 3 && args[1] == "--config" {
		switch args[0] {
		case "migrate-v6":
			child, cancel := context.WithTimeout(ctx, 2*time.Minute)
			defer cancel()
			return v6.Migrate(child, args[2])
		case "inspect-v6":
			p, err := v6.Inspect(args[2])
			if err != nil {
				return err
			}
			fmt.Fprintf(os.Stdout, "v6 profile valid, site %d, %s, all_to_all=%t\n", *p.Site, p.Network, *p.AllToAll)
			return nil
		case "check-v6", "serve-v6":
			input, err := v6.Check(args[2])
			if err != nil {
				return err
			}
			if args[0] == "serve-v6" {
				return input.Serve(ctx)
			}
			return nil
		}
	}
	if len(args) == 1 && args[0] == "version" {
		fmt.Fprintln(os.Stdout, "netbranch-mesh 6.0.0")
		return nil
	}
	if len(args) == 1 && args[0] == "id" {
		id, e := network.NewID()
		if e == nil {
			fmt.Fprintln(os.Stdout, id)
		}
		return e
	}
	if (len(args) != 2 && len(args) != 3) || (args[0] == "project") != (len(args) == 3) {
		return mesh.ErrInvalid
	}
	cmd, path := args[0], args[1]
	switch cmd {
	case "submit":
		result, e := mesh.Submit(ctx, path)
		if e != nil {
			return e
		}
		fmt.Fprintln(os.Stdout, string(result))
		return nil
	case "readers":
		return mesh.RunReaders(ctx, path)
	case "trust":
		a, e := mesh.ReadAuthority(path)
		if e != nil {
			return e
		}
		fmt.Fprintln(os.Stdout, a.Digest())
		return nil
	case "digest":
		i, e := mesh.ReadIntent(path)
		if e != nil {
			return e
		}
		hash, e := i.Digest()
		if e == nil {
			fmt.Fprintln(os.Stdout, hash)
		}
		return e
	case "plan", "apply", "verify", "status", "serve", "fingerprint", "project":
	default:
		return mesh.ErrInvalid
	}
	c, e := mesh.LoadConfig(path)
	if e != nil {
		return e
	}
	if cmd == "fingerprint" {
		fmt.Fprintln(os.Stdout, c.Fingerprint())
		return nil
	}
	start, cancel := context.WithTimeout(ctx, 30*time.Second)
	defer cancel()
	owner := cmd == "plan" || cmd == "apply"
	if !owner && (c.BootstrapProof != "" || c.BootstrapIntent != "") {
		return mesh.ErrInvalid
	}
	s, e := mesh.Open(start, c, owner)
	if e != nil {
		return e
	}
	defer s.Close()
	switch cmd {
	case "plan", "apply":
		e = s.Install(start, cmd == "apply")
	case "project":
		raw, err := s.Projection(start, args[2])
		if err != nil {
			return err
		}
		_, err = os.Stdout.Write(raw)
		return err
	case "verify":
		e = s.Verify(start)
	case "status":
		e = s.Ready(start)
	case "serve":
		return s.Serve(ctx)
	}
	if e == nil {
		fmt.Fprintf(os.Stdout, "%s %s %s ok\n", network.Contract, c.NetworkID, cmd)
	}
	return e
}

func main() {
	ctx, cancel := signal.NotifyContext(context.Background(), os.Interrupt, syscall.SIGTERM)
	e := run(ctx, os.Args[1:])
	cancel()
	if e != nil {
		fmt.Fprintln(os.Stderr, "netbranch-mesh:", e)
		os.Exit(1)
	}
}
