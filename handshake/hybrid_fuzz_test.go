package handshake

import (
	"bytes"
	"net/netip"
	"testing"
	"time"

	"github.com/slackhq/nebula/cert"
	ct "github.com/slackhq/nebula/cert_test"
	"github.com/slackhq/nebula/header"
)

func newFuzzHybridPeers(tb testing.TB) hybridPeers {
	tb.Helper()
	ca, _, caKey, _ := ct.NewTestCaCert(cert.Version2, hybridCurve, time.Now().Add(-time.Hour), time.Now().Add(time.Hour), nil, nil, nil)
	pool := cert.NewCAPool()
	if err := pool.AddCA(ca); err != nil {
		tb.Fatalf("AddCA: %v", err)
	}
	mk := func(name, network string) (*testCertState, []byte) {
		c, _, rawPrivKey, _ := ct.NewTestCert(
			cert.Version2, hybridCurve, ca, caKey,
			name, ca.NotBefore(), ca.NotAfter(), []netip.Prefix{netip.MustParsePrefix(network)}, nil, nil,
		)
		priv, _, _, err := cert.UnmarshalPrivateKeyFromPEM(rawPrivKey)
		if err != nil {
			tb.Fatalf("UnmarshalPrivateKeyFromPEM: %v", err)
		}
		hs, err := c.MarshalForHandshakes()
		if err != nil {
			tb.Fatalf("MarshalForHandshakes: %v", err)
		}
		cred, err := NewCredential(c, hs, priv, hybridCipherSuite(tb, hybridCurve))
		if err != nil {
			tb.Fatalf("NewCredential: %v", err)
		}
		return &testCertState{
			version: cert.Version2,
			creds:   map[cert.Version]*Credential{cert.Version2: cred},
		}, priv
	}
	initCS, initPriv := mk("initiator", "10.0.0.1/24")
	respCS, respPriv := mk("responder", "10.0.0.2/24")
	return hybridPeers{curve: hybridCurve, pool: pool, ca: ca, initCS: initCS, respCS: respCS, initPriv: initPriv, respPriv: respPriv}
}

func newFuzzHybridMachine(tb testing.TB, cs *testCertState, verifier CertVerifier, initiator bool, localIndex uint32) *Machine {
	tb.Helper()
	m, err := NewMachine(
		cert.Version2, cs.getCredential,
		verifier, func() (uint32, error) { return localIndex, nil },
		initiator, header.HandshakeIX1MLKEM,
	)
	if err != nil {
		tb.Fatalf("NewMachine: %v", err)
	}
	return m
}

// mutatePacket produces a fuzz-mutated copy of base using data as a mutation
// specification: truncate, extend, or XOR-flip bytes at offsets driven by data.
func mutatePacket(base, data []byte) []byte {
	if len(data) == 0 {
		return nil
	}
	mode := data[0] % 4
	rest := data[1:]
	switch mode {
	case 0:
		// Truncate to a fuzz-chosen length in [0, len(base)].
		if len(rest) == 0 || len(base) == 0 {
			return nil
		}
		n := int(rest[0]) % (len(base) + 1)
		if len(rest) >= 2 {
			n = (int(rest[0])<<8 | int(rest[1])) % (len(base) + 1)
		}
		return append([]byte(nil), base[:n]...)
	case 1:
		// Append arbitrary trailing bytes.
		out := make([]byte, 0, len(base)+len(rest))
		out = append(out, base...)
		return append(out, rest...)
	case 2:
		// XOR rest into base starting at a fuzz-chosen offset.
		out := append([]byte(nil), base...)
		if len(out) == 0 || len(rest) == 0 {
			return out
		}
		off := int(rest[0]) % len(out)
		for i, b := range rest[1:] {
			if off+i >= len(out) {
				break
			}
			out[off+i] ^= b
		}
		return out
	default:
		// Replace a single byte (or flip a bit) inside base.
		out := append([]byte(nil), base...)
		if len(out) == 0 || len(rest) < 2 {
			return out
		}
		off := int(rest[0]) % len(out)
		if len(rest) >= 3 {
			off = (int(rest[0])<<8 | int(rest[1])) % len(out)
			out[off] ^= rest[2]
		} else {
			out[off] ^= rest[1]
		}
		return out
	}
}

func assertKeysPair(t *testing.T, a, b *Result) {
	t.Helper()
	if a == nil || b == nil {
		t.Fatalf("expected non-nil results, got %v and %v", a, b)
	}
	if a.EKey == nil || a.DKey == nil || b.EKey == nil || b.DKey == nil {
		t.Fatalf("missing cipher keys in completed result")
	}
	for _, pair := range [][2]*Result{{a, b}, {b, a}} {
		ct, err := pair[0].EKey.Encrypt(nil, nil, []byte("fuzz-check"))
		if err != nil {
			t.Fatalf("Encrypt: %v", err)
		}
		pt, err := pair[1].DKey.Decrypt(nil, nil, ct)
		if err != nil {
			t.Fatalf("Decrypt: %v", err)
		}
		if !bytes.Equal(pt, []byte("fuzz-check")) {
			t.Fatalf("plaintext mismatch: got %q", pt)
		}
	}
}

// FuzzHybridMachine drives the 4-message HandshakeIX1MLKEM Machine with raw and
// mutated packets at each stage (msg1, msg2, msg3, msg4), verifying:
//   - ProcessPacket never panics on any input
//   - neither side completes early or produces asymmetric keys
//   - a modified msg3 or msg4 never authenticates
//   - when ProcessPacket returns a non-fatal error (!Failed()), the Machine
//     rolls back cleanly and still completes the legitimate handshake
//   - when Failed() is true, subsequent ProcessPacket calls return ErrMachineFailed
func FuzzHybridMachine(f *testing.F) {
	peers := newFuzzHybridPeers(f)
	verifier := testVerifier(peers.pool)

	// Capture a legitimate 4-message transcript for corpus seeds.
	seedInit := newFuzzHybridMachine(f, peers.initCS, verifier, true, 1000)
	seedResp := newFuzzHybridMachine(f, peers.respCS, verifier, false, 2000)
	seed1, err := seedInit.Initiate(nil)
	if err != nil {
		f.Fatalf("seed msg1: %v", err)
	}
	seed2, _, err := seedResp.ProcessPacket(nil, seed1)
	if err != nil {
		f.Fatalf("seed msg2: %v", err)
	}
	seed3, _, err := seedInit.ProcessPacket(nil, seed2)
	if err != nil {
		f.Fatalf("seed msg3: %v", err)
	}
	seed4, _, err := seedResp.ProcessPacket(nil, seed3)
	if err != nil {
		f.Fatalf("seed msg4: %v", err)
	}

	// Raw seeds at each stage.
	f.Add(uint8(0), seed1)
	f.Add(uint8(1), seed2)
	f.Add(uint8(2), seed3)
	f.Add(uint8(3), seed4)
	f.Add(uint8(0), []byte{})
	f.Add(uint8(2), seed3[:header.Len])
	f.Add(uint8(3), seed4[:header.Len])
	f.Add(uint8(3), make([]byte, header.Len+16))

	// Mutation seeds at each stage.
	for st := uint8(4); st < 8; st++ {
		f.Add(st, []byte{0, 0, header.Len})
		f.Add(st, []byte{1, 0xff, 0xaa})
		f.Add(st, []byte{2, header.Len, 0x01})
		f.Add(st, []byte{3, 0, header.Len + 1, 0x80})
	}

	f.Fuzz(func(t *testing.T, stage uint8, data []byte) {
		initM := newFuzzHybridMachine(t, peers.initCS, verifier, true, 1000)
		respM := newFuzzHybridMachine(t, peers.respCS, verifier, false, 2000)

		msg1, err := initM.Initiate(nil)
		if err != nil {
			t.Fatalf("Initiate: %v", err)
		}

		mutate := stage >= 4
		switch stage % 4 {
		case 0:
			// Stage 1: responder processes fuzzed msg1.
			pkt := data
			if mutate {
				pkt = mutatePacket(msg1, data)
			}
			out, res, err := respM.ProcessPacket(nil, pkt)
			if res != nil || respM.Complete() {
				t.Fatalf("responder completed on msg1")
			}
			if err != nil {
				if respM.Failed() {
					if _, _, err2 := respM.ProcessPacket(nil, msg1); err2 != ErrMachineFailed {
						t.Fatalf("failed machine returned %v, want ErrMachineFailed", err2)
					}
					return
				}
				// Non-fatal error: rollback must allow the real handshake to finish.
				msg2, res2, err := respM.ProcessPacket(nil, msg1)
				if err != nil || res2 != nil || len(msg2) == 0 {
					t.Fatalf("rollback failed on msg1: err=%v res=%v len=%d", err, res2, len(msg2))
				}
				msg3, res3, err := initM.ProcessPacket(nil, msg2)
				if err != nil || res3 != nil || len(msg3) == 0 {
					t.Fatalf("init msg2 after rollback: err=%v res=%v", err, res3)
				}
				msg4, respRes, err := respM.ProcessPacket(nil, msg3)
				if err != nil || respRes == nil || len(msg4) == 0 {
					t.Fatalf("resp msg3 after rollback: err=%v res=%v", err, respRes)
				}
				out4, initRes, err := initM.ProcessPacket(nil, msg4)
				if err != nil || initRes == nil || out4 != nil {
					t.Fatalf("init msg4 after rollback: err=%v res=%v", err, initRes)
				}
				assertKeysPair(t, initRes, respRes)
			} else if len(out) == 0 || respM.PeerCert() == nil {
				t.Fatalf("accepted msg1 without response or peer cert")
			}

		case 1:
			// Stage 2: initiator processes fuzzed msg2.
			msg2, res, err := respM.ProcessPacket(nil, msg1)
			if err != nil || res != nil {
				t.Fatalf("resp msg1: err=%v res=%v", err, res)
			}
			pkt := data
			if mutate {
				pkt = mutatePacket(msg2, data)
			}
			out, res, err := initM.ProcessPacket(nil, pkt)
			if res != nil || initM.Complete() {
				t.Fatalf("initiator completed on msg2")
			}
			if err != nil {
				if initM.Failed() {
					if _, _, err2 := initM.ProcessPacket(nil, msg2); err2 != ErrMachineFailed {
						t.Fatalf("failed machine returned %v, want ErrMachineFailed", err2)
					}
					return
				}
				// Non-fatal error: rollback must allow the real handshake to finish.
				msg3, res3, err := initM.ProcessPacket(nil, msg2)
				if err != nil || res3 != nil || len(msg3) == 0 {
					t.Fatalf("rollback failed on msg2: err=%v res=%v", err, res3)
				}
				msg4, respRes, err := respM.ProcessPacket(nil, msg3)
				if err != nil || respRes == nil || len(msg4) == 0 {
					t.Fatalf("resp msg3: err=%v res=%v", err, respRes)
				}
				out4, initRes, err := initM.ProcessPacket(nil, msg4)
				if err != nil || initRes == nil || out4 != nil {
					t.Fatalf("init msg4: err=%v res=%v", err, initRes)
				}
				assertKeysPair(t, initRes, respRes)
			} else if len(out) == 0 || initM.PeerCert() == nil {
				t.Fatalf("accepted msg2 without msg3 or peer cert")
			}

		case 2:
			// Stage 3: responder processes fuzzed msg3.
			msg2, _, err := respM.ProcessPacket(nil, msg1)
			if err != nil {
				t.Fatalf("resp msg1: %v", err)
			}
			msg3, res, err := initM.ProcessPacket(nil, msg2)
			if err != nil || res != nil {
				t.Fatalf("init msg2: err=%v res=%v", err, res)
			}
			pkt := data
			if mutate {
				pkt = mutatePacket(msg3, data)
			}
			msg4, respRes, err := respM.ProcessPacket(nil, pkt)
			if err == nil {
				if len(pkt) < header.Len || !bytes.Equal(pkt[header.Len:], msg3[header.Len:]) {
					t.Fatalf("responder accepted modified msg3")
				}
				if respRes == nil || !respM.Complete() || len(msg4) == 0 {
					t.Fatalf("responder accepted msg3 without completing and emitting msg4")
				}
				out4, initRes, err := initM.ProcessPacket(nil, msg4)
				if err != nil || initRes == nil || out4 != nil {
					t.Fatalf("init msg4: err=%v res=%v", err, initRes)
				}
				assertKeysPair(t, initRes, respRes)
				return
			}
			if respRes != nil || respM.Complete() {
				t.Fatalf("responder returned result on error")
			}
			if respM.Failed() {
				if _, _, err2 := respM.ProcessPacket(nil, msg3); err2 != ErrMachineFailed {
					t.Fatalf("failed machine returned %v, want ErrMachineFailed", err2)
				}
				return
			}
			// Non-fatal error: real msg3 must still complete.
			msg4, respRes, err = respM.ProcessPacket(nil, msg3)
			if err != nil || respRes == nil || len(msg4) == 0 {
				t.Fatalf("rollback failed on msg3: err=%v res=%v", err, respRes)
			}
			out4, initRes, err := initM.ProcessPacket(nil, msg4)
			if err != nil || initRes == nil || out4 != nil {
				t.Fatalf("init msg4 after rollback: err=%v res=%v", err, initRes)
			}
			assertKeysPair(t, initRes, respRes)

		case 3:
			// Stage 4: initiator processes fuzzed msg4.
			msg2, _, err := respM.ProcessPacket(nil, msg1)
			if err != nil {
				t.Fatalf("resp msg1: %v", err)
			}
			msg3, _, err := initM.ProcessPacket(nil, msg2)
			if err != nil {
				t.Fatalf("init msg2: %v", err)
			}
			msg4, respRes, err := respM.ProcessPacket(nil, msg3)
			if err != nil || respRes == nil {
				t.Fatalf("resp msg3: err=%v res=%v", err, respRes)
			}
			pkt := data
			if mutate {
				pkt = mutatePacket(msg4, data)
			}
			out4, initRes, err := initM.ProcessPacket(nil, pkt)
			if err == nil {
				if len(pkt) < header.Len || !bytes.Equal(pkt[header.Len:], msg4[header.Len:]) {
					t.Fatalf("initiator accepted modified msg4")
				}
				if initRes == nil || !initM.Complete() || out4 != nil {
					t.Fatalf("initiator accepted msg4 with unexpected state: res=%v complete=%v out=%d", initRes, initM.Complete(), len(out4))
				}
				assertKeysPair(t, initRes, respRes)
				return
			}
			if initRes != nil || initM.Complete() {
				t.Fatalf("initiator returned result on error")
			}
			if initM.Failed() {
				if _, _, err2 := initM.ProcessPacket(nil, msg4); err2 != ErrMachineFailed {
					t.Fatalf("failed machine returned %v, want ErrMachineFailed", err2)
				}
				return
			}
			// Non-fatal error: real msg4 must still complete.
			out4, initRes, err = initM.ProcessPacket(nil, msg4)
			if err != nil || initRes == nil || out4 != nil {
				t.Fatalf("rollback failed on msg4: err=%v res=%v", err, initRes)
			}
			assertKeysPair(t, initRes, respRes)
		}
	})
}
