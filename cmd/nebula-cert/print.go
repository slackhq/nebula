package main

import (
	"encoding/json"
	"flag"
	"fmt"
	"io"
	"os"
	"strings"

	"github.com/skip2/go-qrcode"
	"github.com/slackhq/nebula/cert"
)

type printFlags struct {
	set        *flag.FlagSet
	json       *bool
	outQRPath  *string
	outPubPath *string
	path       *string
}

func newPrintFlags() *printFlags {
	pf := printFlags{set: flag.NewFlagSet("print", flag.ContinueOnError)}
	pf.set.Usage = func() {}
	pf.json = pf.set.Bool("json", false, "Optional: outputs certificates in json format")
	pf.outPubPath = pf.set.String("out-pub", "", "Optional: write each certificate public key in PEM format")
	pf.outQRPath = pf.set.String("out-qr", "", "Optional: output a qr code image (png) of the certificate")
	pf.path = pf.set.String("path", "", "Required: path to the certificate")

	return &pf
}

func printCert(args []string, out io.Writer, errOut io.Writer) error {
	pf := newPrintFlags()
	err := pf.set.Parse(args)
	if err != nil {
		return err
	}

	if err := mustFlagString("path", pf.path); err != nil {
		return err
	}

	var claims ioClaims
	if err := reserveInputs(&claims, "path", *pf.path); err != nil {
		return err
	}
	if err := reserveOutputs(&claims, "out-qr", *pf.outQRPath, "out-pub", *pf.outPubPath); err != nil {
		return err
	}

	if *pf.outPubPath != "" && !isStdio(*pf.outPubPath) {
		if *pf.outPubPath == *pf.outQRPath {
			return fmt.Errorf("-out-pub and -out-qr must use different paths")
		}
		if existsNotDevice(*pf.outPubPath) {
			return fmt.Errorf("refusing to overwrite existing public key: %s", *pf.outPubPath)
		}
	}

	rawCert, err := readInput("path", *pf.path, &claims)
	if err != nil {
		return fmt.Errorf("unable to read cert; %s", err)
	}

	// Keep stdout free of text and JSON when writing a QR code or PEM keys.
	outputToStdout := isStdio(*pf.outQRPath) || isStdio(*pf.outPubPath)
	var publicKeys []byte

	var c cert.Certificate
	var qrBytes []byte

	var jsonCerts []cert.Certificate

	for {
		c, rawCert, err = cert.UnmarshalCertificateFromPEM(rawCert)
		if err != nil {
			return fmt.Errorf("error while unmarshaling cert: %s", err)
		}

		if !outputToStdout {
			if *pf.json {
				jsonCerts = append(jsonCerts, c)
			} else {
				_, _ = out.Write([]byte(c.String()))
				_, _ = out.Write([]byte("\n"))
			}
		}

		if *pf.outPubPath != "" {
			publicKeys = append(publicKeys, c.MarshalPublicKeyPEM()...)
		}

		if *pf.outQRPath != "" {
			b, err := c.MarshalPEM()
			if err != nil {
				return fmt.Errorf("error while marshalling cert to PEM: %s", err)
			}
			qrBytes = append(qrBytes, b...)
		}

		if rawCert == nil || len(rawCert) == 0 || strings.TrimSpace(string(rawCert)) == "" {
			break
		}
	}

	if *pf.json && !outputToStdout {
		b, _ := json.Marshal(jsonCerts)
		_, _ = out.Write(b)
		_, _ = out.Write([]byte("\n"))
	}

	if *pf.outQRPath != "" {
		b, err := qrcode.Encode(string(qrBytes), qrcode.Medium, -5)
		if err != nil {
			return fmt.Errorf("error while generating qr code: %s", err)
		}

		err = writeOutput(*pf.outQRPath, b, 0600, out)
		if err != nil {
			return fmt.Errorf("error while writing out-qr: %s", err)
		}
	}

	if *pf.outPubPath != "" {
		if err := writeOutput(*pf.outPubPath, publicKeys, 0600, out); err != nil {
			return fmt.Errorf("error while writing out-pub: %w", err)
		}
	}

	return nil
}

func printSummary() string {
	return "print <flags>: prints details about a certificate"
}

func printHelp(out io.Writer) {
	pf := newPrintFlags()
	out.Write([]byte("Usage of " + os.Args[0] + " " + printSummary() + "\n"))
	out.Write([]byte(stdioHelpText))
	pf.set.SetOutput(out)
	pf.set.PrintDefaults()
}
