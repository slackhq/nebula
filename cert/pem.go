package cert

import (
	"bufio"
	"bytes"
	"encoding/pem"
	"errors"
	"fmt"
	"io"
	"strings"
)

var ErrTruncatedPEMBlock = errors.New("truncated PEM block")

// NewPEMScanner returns a bufio.Scanner over each PEM block in r, with room for a certificate of MaxCertificateSize.
func NewPEMScanner(r io.Reader) *bufio.Scanner {
	s := bufio.NewScanner(r)
	s.Buffer(nil, 2*MaxCertificateSize)
	s.Split(SplitPEM)
	return s
}

var (
	pemBegin = []byte("-----BEGIN ")
	utf8BOM  = []byte("\xef\xbb\xbf")
)

// indexPEMBegin returns the index of the first BEGIN marker in data that starts a line, or -1. That is where pem.Decode
// reads a block from. A marker further into a line belongs to a block that is commented out or indented, which is text
// between blocks. A byte order mark may come before the marker.
func indexPEMBegin(data []byte) int {
	for i := 0; ; i += len(pemBegin) {
		n := bytes.Index(data[i:], pemBegin)
		if n == -1 {
			return -1
		}
		i += n
		lineStart := i
		if bytes.HasSuffix(data[:i], utf8BOM) {
			lineStart -= len(utf8BOM)
		}
		if lineStart == 0 || data[lineStart-1] == '\n' {
			return i
		}
	}
}

// SplitPEM is a split function for bufio.Scanner that returns each PEM block.
func SplitPEM(data []byte, atEOF bool) (advance int, token []byte, err error) {
	// Look for the start of a PEM block
	start := indexPEMBegin(data)
	if start == -1 {
		if atEOF && len(bytes.TrimSpace(data)) > 0 {
			// Non-whitespace content with no PEM block
			return 0, nil, ErrTruncatedPEMBlock
		}
		if atEOF {
			return len(data), nil, nil
		}
		// Request more data
		return 0, nil, nil
	}

	// Look for the end marker
	endMarkerStart := bytes.Index(data[start:], []byte("-----END "))
	if endMarkerStart == -1 {
		if atEOF {
			// Incomplete PEM block at EOF
			return 0, nil, ErrTruncatedPEMBlock
		}
		// Need more data to find the end
		return 0, nil, nil
	}

	// Find the actual end of the END line (after the newline)
	endMarkerStart += start
	endLineEnd := bytes.IndexByte(data[endMarkerStart:], '\n')
	var end int
	if endLineEnd == -1 {
		if atEOF {
			// END marker without newline at EOF - take it anyway
			end = len(data)
		} else {
			// Need more data
			return 0, nil, nil
		}
	} else {
		end = endMarkerStart + endLineEnd + 1
	}

	// Extract the PEM block
	pemBlock := data[start:end]

	// Return the valid PEM block
	return end, pemBlock, nil
}

const ( //cert banners
	CertificateBanner   = "NEBULA CERTIFICATE"
	CertificateV2Banner = "NEBULA CERTIFICATE V2"
)

const ( //key-agreement-key banners
	X25519PrivateKeyBanner = "NEBULA X25519 PRIVATE KEY"
	X25519PublicKeyBanner  = "NEBULA X25519 PUBLIC KEY"
	P256PrivateKeyBanner   = "NEBULA P256 PRIVATE KEY"
	P256PublicKeyBanner    = "NEBULA P256 PUBLIC KEY"

	X25519MLKEM768PrivateKeyBanner = "NEBULA X25519MLKEM768 PRIVATE KEY"
	X25519MLKEM768PublicKeyBanner  = "NEBULA X25519MLKEM768 PUBLIC KEY"

	MLKEM1024P384PrivateKeyBanner = "NEBULA MLKEM1024 P384 PRIVATE KEY"
	MLKEM1024P384PublicKeyBanner  = "NEBULA MLKEM1024 P384 PUBLIC KEY"

	MLKEM1024PrivateKeyBanner = "NEBULA MLKEM1024 PRIVATE KEY"
	MLKEM1024PublicKeyBanner  = "NEBULA MLKEM1024 PUBLIC KEY"
)

/* including "ECDSA" in the P256 banners is a clue that these keys should be used only for signing */
const ( //signing key banners
	EncryptedECDSAP256PrivateKeyBanner = "NEBULA ECDSA P256 ENCRYPTED PRIVATE KEY"
	ECDSAP256PrivateKeyBanner          = "NEBULA ECDSA P256 PRIVATE KEY"
	ECDSAP256PublicKeyBanner           = "NEBULA ECDSA P256 PUBLIC KEY"
	EncryptedEd25519PrivateKeyBanner   = "NEBULA ED25519 ENCRYPTED PRIVATE KEY"
	Ed25519PrivateKeyBanner            = "NEBULA ED25519 PRIVATE KEY"
	Ed25519PublicKeyBanner             = "NEBULA ED25519 PUBLIC KEY"

	EncryptedMLDSA65Ed25519PrivateKeyBanner = "NEBULA MLDSA65 ED25519 ENCRYPTED PRIVATE KEY"
	MLDSA65Ed25519PrivateKeyBanner          = "NEBULA MLDSA65 ED25519 PRIVATE KEY"
	MLDSA65Ed25519PublicKeyBanner           = "NEBULA MLDSA65 ED25519 PUBLIC KEY"

	EncryptedMLDSA87ECDSAP384PrivateKeyBanner = "NEBULA MLDSA87 ECDSA P384 ENCRYPTED PRIVATE KEY"
	MLDSA87ECDSAP384PrivateKeyBanner          = "NEBULA MLDSA87 ECDSA P384 PRIVATE KEY"
	MLDSA87ECDSAP384PublicKeyBanner           = "NEBULA MLDSA87 ECDSA P384 PUBLIC KEY"

	EncryptedMLDSA87PrivateKeyBanner = "NEBULA MLDSA87 ENCRYPTED PRIVATE KEY"
	MLDSA87PrivateKeyBanner          = "NEBULA MLDSA87 PRIVATE KEY"
	MLDSA87PublicKeyBanner           = "NEBULA MLDSA87 PUBLIC KEY"
)

// UnmarshalCertificateFromPEM will try to unmarshal the first pem block in a byte array, returning any non consumed
// data or an error on failure
func UnmarshalCertificateFromPEM(b []byte) (Certificate, []byte, error) {
	p, r := pem.Decode(b)
	if p == nil {
		return nil, r, ErrInvalidPEMBlock
	}

	c, err := unmarshalCertificateBlock(p)
	if err != nil {
		return nil, r, err
	}

	return c, r, nil

}

// unmarshalCertificateBlock decodes a single PEM block into a certificate.
// It returns ErrUnknownVersion for a "NEBULA CERTIFICATE V" banner it does not know, a newer version most likely, and
// ErrInvalidPEMCertificateBanner for anything else.
func unmarshalCertificateBlock(block *pem.Block) (Certificate, error) {
	switch block.Type {
	// Implementations must validate the resulting certificate contains valid information
	case CertificateBanner:
		return unmarshalCertificateV1(block.Bytes, nil)
	case CertificateV2Banner:
		return unmarshalCertificateV2(block.Bytes, nil)
	default:
		if strings.HasPrefix(block.Type, CertificateBanner+" V") {
			return nil, fmt.Errorf("%w: %s", ErrUnknownVersion, quoteBanner(block.Type))
		}
		return nil, fmt.Errorf("%w: %s", ErrInvalidPEMCertificateBanner, quoteBanner(block.Type))
	}
}

// maxBannerLen caps how much of an unrecognized PEM banner goes into an error, the input may not be trusted.
const maxBannerLen = 64

func quoteBanner(banner string) string {
	return quoteCapped(banner, maxBannerLen)
}

func marshalCertPublicKeyToPEM(c Certificate) []byte {
	if c.IsCA() {
		return MarshalSigningPublicKeyToPEM(c.Curve(), c.PublicKey())
	} else {
		return MarshalPublicKeyToPEM(c.Curve(), c.PublicKey())
	}
}

// MarshalPublicKeyToPEM returns a PEM representation of a public key used for ECDH.
// if your public key came from a certificate, prefer Certificate.PublicKeyPEM() if possible, to avoid mistakes!
func MarshalPublicKeyToPEM(curve Curve, b []byte) []byte {
	return marshalKey(curve, hostPublicKey, b)
}

// MarshalSigningPublicKeyToPEM returns a PEM representation of a public key used for signing.
// if your public key came from a certificate, prefer Certificate.PublicKeyPEM() if possible, to avoid mistakes!
func MarshalSigningPublicKeyToPEM(curve Curve, b []byte) []byte {
	return marshalKey(curve, signingPublicKey, b)
}

// UnmarshalPublicKeyFromPEM will try to unmarshal the first pem block in a byte array, returning any non
// consumed data or an error on failure. Only key-agreement (ECDH) public key banners are accepted.
// Use UnmarshalSigningPublicKeyFromPEM for Ed25519/ECDSA banners.
func UnmarshalPublicKeyFromPEM(b []byte) ([]byte, []byte, Curve, error) {
	return unmarshalKey(b, hostPublicKey, "public key")
}

// UnmarshalSigningPublicKeyFromPEM will try to unmarshal the first pem block in a byte array, returning any non
// consumed data or an error on failure. Only Ed25519/ECDSA public key banners are accepted.
// Use UnmarshalPublicKeyFromPEM for X25519/P256 (ECDH) banners.
func UnmarshalSigningPublicKeyFromPEM(b []byte) ([]byte, []byte, Curve, error) {
	return unmarshalKey(b, signingPublicKey, "Ed25519/ECDSA public key")
}

func MarshalPrivateKeyToPEM(curve Curve, b []byte) []byte {
	return marshalKey(curve, hostPrivateKey, b)
}

func MarshalSigningPrivateKeyToPEM(curve Curve, b []byte) []byte {
	return marshalKey(curve, signingPrivateKey, b)
}

// UnmarshalPrivateKeyFromPEM will try to unmarshal the first pem block in a byte array, returning any non
// consumed data or an error on failure
func UnmarshalPrivateKeyFromPEM(b []byte) ([]byte, []byte, Curve, error) {
	return unmarshalKey(b, hostPrivateKey, "private key")
}

func UnmarshalSigningPrivateKeyFromPEM(b []byte) ([]byte, []byte, Curve, error) {
	return unmarshalKey(b, signingPrivateKey, "Ed25519/ECDSA private key")
}

// marshalKey returns the PEM form of b, a key of kind kind on curve, or nil for a curve this version does not know.
func marshalKey(curve Curve, kind keyKind, b []byte) []byte {
	ci := curves[curve]
	if ci == nil {
		return nil
	}
	banner, _, _ := ci.key(curve, kind)
	return pem.EncodeToMemory(&pem.Block{Type: banner, Bytes: b})
}

// unmarshalKey unmarshals the first pem block in b as a key of kind kind, whose banners messages call what, and
// returns the key, any non consumed data and the curve its banner names.
func unmarshalKey(b []byte, kind keyKind, what string) ([]byte, []byte, Curve, error) {
	k, r := pem.Decode(b)
	if k == nil {
		return nil, r, 0, fmt.Errorf("input did not contain a valid PEM encoded block")
	}
	if kind == signingPrivateKey {
		if curve, ci := curveByBanner(k.Type, encryptedSigningPrivateKey); ci != nil {
			return nil, nil, curve, ErrPrivateKeyEncrypted
		}
	}
	curve, ci := curveByBanner(k.Type, kind)
	if ci == nil {
		return nil, r, 0, fmt.Errorf("bytes did not contain a proper %s banner", what)
	}
	if _, size, name := ci.key(curve, kind); len(k.Bytes) != size {
		return nil, r, 0, fmt.Errorf("key was not %d bytes, is invalid %s", size, name)
	}
	return k.Bytes, r, curve, nil
}
