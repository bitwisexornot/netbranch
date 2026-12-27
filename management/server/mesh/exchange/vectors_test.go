// vectors_test.go|management/server/mesh/exchange/vectors_test.go|rev 5.0.0
//go:build integration

package exchange

import (
	"bytes"
	"crypto/ed25519"
	"encoding/base64"
	"encoding/json"
	"errors"
	"flag"
	"net"
	"os"
	"testing"
	"time"
)

var vectorsFile = flag.String("mesh-vectors", "vectors.json", "read-only paired wire conformance fixture")

const vectorsDigest = "6ed65a073ec979b4956e4277cd32bdea916adf392569370af89f57ffc27d377c"

type responseStream struct {
	net.Conn
	*bytes.Reader
}

func (c responseStream) Read(buf []byte) (int, error)  { return c.Reader.Read(buf) }
func (responseStream) SetReadDeadline(time.Time) error { return nil }

// TestPairedVectors runs the real transport response parser against the same
// known-answer cases as the other implementation. All keys are test-only.
func TestPairedVectors(t *testing.T) {
	data, err := os.ReadFile(*vectorsFile)
	if err != nil {
		t.Fatal(err)
	}
	if SHA256(data) != vectorsDigest {
		t.Fatal("unreviewed conformance fixture")
	}
	var suite struct {
		Seed, Signer, Leaf string
		Cases              []struct{ Path, Op, Request, Expected, Body, Digest, Signature string }
		Errors             []struct {
			Expected string
			Status   int
		}
	}
	if err := json.Unmarshal(data, &suite); err != nil {
		t.Fatal(err)
	}
	seed, err := base64.RawURLEncoding.Strict().DecodeString(suite.Seed)
	if err != nil || len(seed) != ed25519.SeedSize {
		t.Fatal("fixture key")
	}
	pub := ed25519.NewKeyFromSeed(seed).Public().(ed25519.PublicKey)
	if SHA256(pub) != suite.Signer || len(suite.Cases) != 15 || len(suite.Errors) != 4 {
		t.Fatal("fixture identity")
	}
	client := Client{key: pub, c: Config{SigningSHA256: suite.Signer, ClientSHA256: suite.Leaf}}
	call := func(path, req, wire string) ([]byte, Evidence, error) {
		end := time.Now().Add(2 * time.Second)
		var proof Evidence
		stream := responseStream{Reader: bytes.NewReader([]byte(wire))}
		payload, e := client.reply(stream, end, end, path, []byte(req), &proof, &exchangeTimes{})
		return payload, proof, e
	}
	for _, v := range suite.Cases {
		t.Run(v.Op, func(t *testing.T) {
			body, receipt, err := call(v.Path, v.Request, v.Expected)
			if err != nil || v.Path != "/private/"+v.Op || string(body) != v.Body || SHA256(body) != v.Digest || receipt.Signature != v.Signature {
				t.Fatalf("wire response mismatch: %v", err)
			}
			if _, _, e := call(v.Path, v.Request+" ", v.Expected); !errors.Is(e, ErrRefused) {
				t.Fatal("lost request binding")
			}
			if _, _, e := call(v.Path, v.Request, v.Expected+" "); !errors.Is(e, ErrInvalid) {
				t.Fatal("trailing data")
			}
		})
	}
	want := map[int]error{400: ErrInvalid, 403: ErrRefused, 409: ErrConflict, 503: ErrUnavailable}
	for _, v := range suite.Errors {
		body, receipt, err := call("/private/poll", "", v.Expected)
		if err == nil || !errors.Is(err, want[v.Status]) || body != nil || receipt.Signature != "" {
			t.Fatal("incorrect refusal", v.Status)
		}
		delete(want, v.Status)
	}
	if len(want) != 0 {
		t.Fatal("missing refusal status")
	}
	t.Log("15 signed responses and four refusal statuses", vectorsDigest)
}
