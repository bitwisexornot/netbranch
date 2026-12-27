// topology_box.go|shared/mesh/topology_box.go|rev 5.0.0

package mesh

import (
	"crypto/ecdh"
	"crypto/rand"

	"golang.org/x/crypto/nacl/box"
)

// X25519 rejects a low-order input before NaCl precomputation. Keep the
// existing NetBranch nonce-prefixed box format and no other service imports.
func validBoxKeys(public, private [32]byte) bool {
	if public[31]&128 != 0 || private == [32]byte{} {
		return false
	}
	pub, e := ecdh.X25519().NewPublicKey(public[:])
	if e != nil {
		return false
	}
	priv, e := ecdh.X25519().NewPrivateKey(private[:])
	if e != nil {
		return false
	}
	secret, e := priv.ECDH(pub)
	clear(secret)
	return e == nil
}

func SealPeerBox(body []byte, public, private [32]byte) ([]byte, error) {
	if !validBoxKeys(public, private) {
		return nil, ErrIdentity
	}
	var nonce [24]byte
	if _, e := rand.Read(nonce[:]); e != nil {
		return nil, e
	}
	return box.Seal(nonce[:], body, &nonce, &public, &private), nil
}

func OpenPeerBox(body []byte, public, private [32]byte) ([]byte, error) {
	var nonce [24]byte
	if len(body) < len(nonce)+box.Overhead || !validBoxKeys(public, private) {
		return nil, ErrIdentity
	}
	copy(nonce[:], body)
	plain, ok := box.Open(nil, body[len(nonce):], &nonce, &public, &private)
	if !ok {
		return nil, ErrIdentity
	}
	return plain, nil
}
