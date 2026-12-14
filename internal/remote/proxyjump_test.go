package remote

import (
	"crypto/ed25519"
	"crypto/rand"
	"encoding/binary"
	"errors"
	"fmt"
	"io"
	"net"
	"strconv"
	"strings"
	"sync/atomic"
	"testing"

	"golang.org/x/crypto/ssh"
)

func genSigner(t *testing.T) ssh.Signer {
	t.Helper()
	_, priv, err := ed25519.GenerateKey(rand.Reader)
	if err != nil {
		t.Fatal(err)
	}
	s, err := ssh.NewSignerFromKey(priv)
	if err != nil {
		t.Fatal(err)
	}
	return s
}

// startMockBastion starts an SSH server accepting public-key auth and forwarding
// "direct-tcpip" channels to the requested destination host:port.
func startMockBastion(t *testing.T, authPub ssh.PublicKey, forwarded *atomic.Int32) (host string, port int) {
	t.Helper()
	cfg := &ssh.ServerConfig{
		PublicKeyCallback: func(_ ssh.ConnMetadata, key ssh.PublicKey) (*ssh.Permissions, error) {
			if string(key.Marshal()) == string(authPub.Marshal()) {
				return &ssh.Permissions{}, nil
			}
			return nil, errors.New("unauthorized bastion key")
		},
	}
	cfg.AddHostKey(genSigner(t))

	ln, err := net.Listen("tcp", "127.0.0.1:0")
	if err != nil {
		t.Fatal(err)
	}
	t.Cleanup(func() { _ = ln.Close() })

	go func() {
		for {
			c, err := ln.Accept()
			if err != nil {
				return
			}
			go func(conn net.Conn) {
				defer conn.Close()
				sc, chans, reqs, err := ssh.NewServerConn(conn, cfg)
				if err != nil {
					return
				}
				defer func() { _ = sc.Close() }()
				go ssh.DiscardRequests(reqs)
				for nc := range chans {
					if nc.ChannelType() != "direct-tcpip" {
						_ = nc.Reject(ssh.UnknownChannelType, "only direct-tcpip supported")
						continue
					}
					var p struct {
						DestAddr string
						DestPort uint32
						OrigAddr string
						OrigPort uint32
					}
					if err := ssh.Unmarshal(nc.ExtraData(), &p); err != nil {
						_ = nc.Reject(ssh.ConnectionFailed, err.Error())
						continue
					}
					up, err := net.Dial("tcp", net.JoinHostPort(p.DestAddr, strconv.Itoa(int(p.DestPort))))
					if err != nil {
						_ = nc.Reject(ssh.ConnectionFailed, err.Error())
						continue
					}
					forwarded.Add(1)
					ch, chReqs, err := nc.Accept()
					if err != nil {
						_ = up.Close()
						continue
					}
					go ssh.DiscardRequests(chReqs)
					go func() {
						_, _ = io.Copy(ch, up)
						_ = ch.CloseWrite()
					}()
					go func() {
						_, _ = io.Copy(up, ch)
						_ = up.Close()
					}()
				}
			}(c)
		}
	}()

	addr, pStr, _ := net.SplitHostPort(ln.Addr().String())
	p, _ := strconv.Atoi(pStr)
	return addr, p
}

// startMockTargetSSH starts a lightweight pure-Go SSH server responding to
// Enroll/Probe shell commands so ProxyJump tests run reliably without external sh.
func startMockTargetSSH(t *testing.T, allowPub ssh.PublicKey) (host string, port int) {
	t.Helper()
	cfg := &ssh.ServerConfig{
		PublicKeyCallback: func(_ ssh.ConnMetadata, key ssh.PublicKey) (*ssh.Permissions, error) {
			if string(key.Marshal()) == string(allowPub.Marshal()) {
				return &ssh.Permissions{}, nil
			}
			return nil, errors.New("unauthorized target key")
		},
	}
	cfg.AddHostKey(genSigner(t))

	ln, err := net.Listen("tcp", "127.0.0.1:0")
	if err != nil {
		t.Fatal(err)
	}
	t.Cleanup(func() { _ = ln.Close() })

	go func() {
		for {
			c, err := ln.Accept()
			if err != nil {
				return
			}
			go func(conn net.Conn) {
				defer conn.Close()
				sc, chans, reqs, err := ssh.NewServerConn(conn, cfg)
				if err != nil {
					return
				}
				defer func() { _ = sc.Close() }()
				go ssh.DiscardRequests(reqs)
				for nc := range chans {
					if nc.ChannelType() != "session" {
						_ = nc.Reject(ssh.UnknownChannelType, "unsupported")
						continue
					}
					ch, chReqs, err := nc.Accept()
					if err != nil {
						continue
					}
					go func() {
						defer func() { _ = ch.Close() }()
						for req := range chReqs {
							if req.Type != "exec" {
								if req.WantReply {
									_ = req.Reply(false, nil)
								}
								continue
							}
							if len(req.Payload) < 4 {
								_ = req.Reply(false, nil)
								continue
							}
							cmdLen := binary.BigEndian.Uint32(req.Payload[:4])
							cmd := ""
							if int(4+cmdLen) <= len(req.Payload) {
								cmd = string(req.Payload[4 : 4+cmdLen])
							}
							_ = req.Reply(true, nil)
							switch {
							case strings.Contains(cmd, "authorized_keys"):
								// key install check
							case strings.Contains(cmd, "sudo -n"):
								// passwordless sudo ok
							case strings.Contains(cmd, "PRETTY_NAME"):
								_, _ = fmt.Fprint(ch, "hostname=private-1\nos=Debian GNU/Linux 12\nkernel=6.1.0\narch=x86_64\ncpus=2\nmem_kb=2097152\nuptime_s=4321\n")
							case strings.Contains(cmd, "reboot-required"):
								_, _ = fmt.Fprint(ch, "load1=0.10\nload5=0.15\nload15=0.12\nmem_total_kb=2097152\nmem_avail_kb=1048576\ndisk_size_kb=20971520\ndisk_used_kb=4194304\nuptime_s=4321\nreboot=1\nupdates=3\n")
							}
							var exitStatus [4]byte
							_, _ = ch.SendRequest("exit-status", false, exitStatus[:])
							return
						}
					}()
				}
			}(c)
		}
	}()

	addr, pStr, _ := net.SplitHostPort(ln.Addr().String())
	p, _ := strconv.Atoi(pStr)
	return addr, p
}

func TestProxyJumpEnrollAndProbe(t *testing.T) {
	t.Parallel()
	r, err := Open(t.TempDir())
	if err != nil {
		t.Fatal(err)
	}
	pub, _, _, _, err := ssh.ParseAuthorizedKey([]byte(r.PublicKey()))
	if err != nil {
		t.Fatal(err)
	}

	var forwarded atomic.Int32
	bHost, bPort := startMockBastion(t, pub, &forwarded)
	tHost, tPort := startMockTargetSSH(t, pub)

	target := Target{
		Address:  tHost,
		Port:     tPort,
		User:     "deploy",
		JumpHost: bHost,
		JumpUser: "bastion",
		JumpPort: bPort,
	}

	// Enroll traverses the bastion and saves both bastion + target host keys (TOFU).
	res, err := r.Enroll(EnrollRequest{Target: target}, true)
	if err != nil {
		t.Fatalf("Enroll via ProxyJump failed: %v", err)
	}
	if res.Facts.Hostname != "private-1" || res.Facts.UptimeS != 4321 {
		t.Fatalf("unexpected facts: %+v", res.Facts)
	}
	if !res.Health.Reboot || res.Health.Updates != 3 || res.Health.UptimeS != 4321 {
		t.Fatalf("unexpected health: %+v", res.Health)
	}
	if forwarded.Load() == 0 {
		t.Fatal("expected SSH connections to traverse bastion direct-tcpip channel")
	}

	// Subsequent strict Probe reuses saved keys cleanly through bastion.
	h, err := r.Probe(target, true)
	if err != nil {
		t.Fatalf("strict Probe via ProxyJump failed: %v", err)
	}
	if !h.Reboot || h.MemTotalKB != 2097152 {
		t.Fatalf("unexpected probe health: %+v", h)
	}
}
