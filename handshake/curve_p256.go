package handshake

import (
	"github.com/slackhq/nebula/cert"
	"github.com/slackhq/nebula/noiseutil"
)

func init() {
	curveSuites[cert.Curve_P256] = curveSuite{dh: noiseutil.DHP256, dhPKCS11: noiseutil.DHP256PKCS11}
}
