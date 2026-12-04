package handshake

import (
	"github.com/DefinedNet/noise"
	"github.com/slackhq/nebula/cert"
)

func init() {
	curveSuites[cert.Curve_CURVE25519] = curveSuite{dh: noise.DH25519, dhPKCS11: noise.DH25519}
}
