package cert

import (
	"crypto"
	"fmt"
	"maps"
	"slices"
)

// curveInfo is everything the cert package knows about one curve: the algorithms of its host keys, which agree on keys,
// and of its CA keys, which sign, and how its keys are written down. Each curve this version supports is an entry in
// curves; a certificate on any other curve is unknown, see Curve.Known.
type curveInfo struct {
	// flags are the names nebula-cert -curve accepts for the curve, the first being the one its help shows.
	flags []string
	// fipsApproved is whether FIPS 140-only mode allows the curve's algorithms.
	fipsApproved bool
	// hash fingerprints the curve's version 2 certificates and is the hash of its Noise suite.
	hash crypto.Hash

	// PEM banners of the curve's host and CA keys.
	publicKeyBanner                  string
	privateKeyBanner                 string
	signingPublicKeyBanner           string
	signingPrivateKeyBanner          string
	encryptedSigningPrivateKeyBanner string

	// Key sizes, and how messages name a CA's private key.
	publicKeySize         int
	privateKeySize        int
	signingPublicKeySize  int
	signingPrivateKeySize int
	signingKeyName        string

	// verify checks a CA's signature sig of m by its public key pk.
	verify func(pk, m, sig []byte) bool
	// signer returns a SignerLambda signing with a CA's private key.
	signer func(sk []byte) (SignerLambda, error)
	// normalize, if set, brings a signature from any signer to the one form verify accepts as canonical.
	normalize func(sig []byte) ([]byte, error)
	// alternateSignature, if set, returns the other valid encoding of a signature, which CAPool blocklisting also checks.
	alternateSignature func(sig []byte) ([]byte, error)
	// signingPublicKey derives a CA's public key from its private key.
	signingPublicKey func(sk []byte) ([]byte, error)
	// publicKey derives a host's public key from its private key.
	publicKey func(sk []byte) ([]byte, error)
	// generateKeypair makes a host keypair, generateSigningKeypair a CA keypair.
	generateKeypair        func() (pub, priv []byte, err error)
	generateSigningKeypair func() (pub, priv []byte, err error)
}

// curves holds every curve this build supports. Each curve adds itself from its own file.
var curves = map[Curve]*curveInfo{}

// Known is false for curves this version of nebula can not use, likely ones a newer version added.
func (c Curve) Known() bool {
	return curves[c] != nil
}

// Hash returns the hash of curve c: it fingerprints c's version 2 certificates and is the hash of its Noise suite. A
// curve this version does not know has none, and Hash returns 0.
func (c Curve) Hash() crypto.Hash {
	if ci := curves[c]; ci != nil {
		return ci.hash
	}
	return 0
}

// FIPSApproved reports whether FIPS 140-only mode allows curve c.
func (c Curve) FIPSApproved() bool {
	ci := curves[c]
	return ci != nil && ci.fipsApproved
}

// CurveFlags returns how nebula-cert -curve names each curve this version supports, in curve order.
func CurveFlags() []string {
	cs := slices.Sorted(maps.Keys(curves))
	out := make([]string, len(cs))
	for i, c := range cs {
		out[i] = curves[c].flags[0]
	}
	return out
}

// CurveByName returns the curve nebula-cert -curve names name, by any of its flags or by Curve.String.
func CurveByName(name string) (Curve, bool) {
	for c, ci := range curves {
		if slices.Contains(ci.flags, name) || name == c.String() {
			return c, true
		}
	}
	return 0, false
}

func curveFor(c Curve) (*curveInfo, error) {
	if ci := curves[c]; ci != nil {
		return ci, nil
	}
	return nil, fmt.Errorf("invalid curve: %s", c)
}

// GenerateKeypair makes a host keypair on curve c.
func GenerateKeypair(c Curve) (pub, priv []byte, err error) {
	ci, err := curveFor(c)
	if err != nil {
		return nil, nil, err
	}
	return ci.generateKeypair()
}

// GenerateSigningKeypair makes a CA keypair on curve c.
func GenerateSigningKeypair(c Curve) (pub, priv []byte, err error) {
	ci, err := curveFor(c)
	if err != nil {
		return nil, nil, err
	}
	return ci.generateSigningKeypair()
}

// keyKind is one of the kinds of key a curve has, each with its own PEM banner.
type keyKind int

const (
	hostPublicKey keyKind = iota
	hostPrivateKey
	signingPublicKey
	signingPrivateKey
	encryptedSigningPrivateKey
)

// key returns the PEM banner and size of the keys of kind k on curve c, whose entry ci is, and how messages name them.
func (ci *curveInfo) key(c Curve, k keyKind) (banner string, size int, name string) {
	switch k {
	case hostPublicKey:
		return ci.publicKeyBanner, ci.publicKeySize, c.String() + " public key"
	case hostPrivateKey:
		return ci.privateKeyBanner, ci.privateKeySize, c.String() + " private key"
	case signingPublicKey:
		return ci.signingPublicKeyBanner, ci.signingPublicKeySize, c.String() + " public key"
	case signingPrivateKey:
		return ci.signingPrivateKeyBanner, ci.signingPrivateKeySize, ci.signingKeyName + " private key"
	default:
		return ci.encryptedSigningPrivateKeyBanner, ci.signingPrivateKeySize, ci.signingKeyName + " private key"
	}
}

// curveByBanner returns the curve whose banner for keys of kind k is b.
func curveByBanner(b string, k keyKind) (Curve, *curveInfo) {
	for c, ci := range curves {
		if banner, _, _ := ci.key(c, k); banner == b {
			return c, ci
		}
	}
	return 0, nil
}
