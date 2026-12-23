package main

import (
	"crypto/fips140"
	"flag"
	"fmt"
	"io"
	"os"

	"github.com/slackhq/nebula/pkclient"

	"github.com/slackhq/nebula/cert"
)

type keygenFlags struct {
	set        *flag.FlagSet
	outKeyPath *string
	outPubPath *string
	curve      *string
	p11url     *string
}

func newKeygenFlags() *keygenFlags {
	cf := keygenFlags{set: flag.NewFlagSet("keygen", flag.ContinueOnError)}
	cf.set.Usage = func() {}
	cf.outPubPath = cf.set.String("out-pub", "", "Required: path to write the public key to")
	cf.outKeyPath = cf.set.String("out-key", "", "Required: path to write the private key to")
	cf.curve = cf.set.String("curve", defaultCurve(), "ECDH Curve ("+curveFlags()+")")
	cf.p11url = p11Flag(cf.set)
	return &cf
}

func keygen(args []string, out io.Writer, errOut io.Writer) error {
	cf := newKeygenFlags()
	err := cf.set.Parse(args)
	if err != nil {
		return err
	}

	isP11 := len(*cf.p11url) > 0

	if !isP11 {
		if err = mustFlagString("out-key", cf.outKeyPath); err != nil {
			return err
		}
	} else if *cf.outKeyPath != "" {
		return newHelpErrorf("cannot set -out-key with -pkcs11")
	}
	if err = mustFlagString("out-pub", cf.outPubPath); err != nil {
		return err
	}

	var pub, rawPriv []byte
	var curve cert.Curve
	if isP11 {
		switch *cf.curve {
		case "P256":
			curve = cert.Curve_P256
		default:
			return fmt.Errorf("invalid curve for PKCS#11: %s", *cf.curve)
		}
	} else {
		var ok bool
		curve, ok = cert.CurveByName(*cf.curve)
		if !ok {
			return fmt.Errorf("invalid curve: %s", *cf.curve)
		}
		if fips140.Enforced() && !curve.FIPSApproved() {
			return fmt.Errorf("use of %s is not allowed in FIPS 140-only mode", curve)
		}
		var err error
		pub, rawPriv, err = cert.GenerateKeypair(curve)
		if err != nil {
			return fmt.Errorf("error while generating %s keys: %s", curve, err)
		}
	}

	if !isP11 && !isStdio(*cf.outKeyPath) {
		if existsNotDevice(*cf.outKeyPath) {
			return fmt.Errorf("refusing to overwrite existing key: %s", *cf.outKeyPath)
		}
	}

	if !isStdio(*cf.outPubPath) {
		if existsNotDevice(*cf.outPubPath) {
			return fmt.Errorf("refusing to overwrite existing public key: %s", *cf.outPubPath)
		}
	}

	var claims ioClaims
	if err := reserveOutputs(&claims,
		"out-key", *cf.outKeyPath,
		"out-pub", *cf.outPubPath,
	); err != nil {
		return err
	}

	if isP11 {
		p11Client, err := pkclient.FromUrl(*cf.p11url)
		if err != nil {
			return fmt.Errorf("error while creating PKCS#11 client: %w", err)
		}
		defer func(client *pkclient.PKClient) {
			_ = client.Close()
		}(p11Client)
		pub, err = p11Client.GetPubKey()
		if err != nil {
			return fmt.Errorf("error while getting public key: %w", err)
		}
	} else {
		err = writeOutput(*cf.outKeyPath, cert.MarshalPrivateKeyToPEM(curve, rawPriv), 0600, out)
		if err != nil {
			return fmt.Errorf("error while writing out-key: %s", err)
		}
	}
	err = writeOutput(*cf.outPubPath, cert.MarshalPublicKeyToPEM(curve, pub), 0600, out)
	if err != nil {
		return fmt.Errorf("error while writing out-pub: %s", err)
	}

	return nil
}

// existsNotDevice reports whether path exists and is not a device or fifo, like /dev/stdout, which are written through
func existsNotDevice(path string) bool {
	fi, err := os.Stat(path)
	return err == nil && !isDevice(fi)
}

// isDevice reports whether fi is a device or fifo
func isDevice(fi os.FileInfo) bool {
	return fi.Mode()&(os.ModeDevice|os.ModeCharDevice|os.ModeNamedPipe) != 0
}

func keygenSummary() string {
	return "keygen <flags>: create a public/private key pair. the public key can be passed to `nebula-cert sign`"
}

func keygenHelp(out io.Writer) {
	cf := newKeygenFlags()
	_, _ = out.Write([]byte("Usage of " + os.Args[0] + " " + keygenSummary() + "\n"))
	_, _ = out.Write([]byte(stdioHelpText))
	cf.set.SetOutput(out)
	cf.set.PrintDefaults()
}
