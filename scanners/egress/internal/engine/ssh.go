package engine

import (
	"context"
	"errors"
	"github.com/trinetra/cbom-go/cbom"
	"golang.org/x/crypto/ssh"
	"net"
	"time"
)

type SSHEngine struct{}

func (SSHEngine) Name() string { return "ssh" }
func (SSHEngine) Tool() cbom.Tool {
	return cbom.Tool{Name: "ssh-host-key", Version: ScannerVersion, Licence: "BSD-3-Clause"}
}
func (SSHEngine) Available(context.Context) error { return nil }
func (SSHEngine) Scan(ctx context.Context, address string) (Result, error) {
	dialer := net.Dialer{Timeout: 10 * time.Second}
	conn, err := dialer.DialContext(ctx, "tcp", address)
	if err != nil {
		return Result{}, err
	}
	defer conn.Close()
	if err = conn.SetDeadline(time.Now().Add(10 * time.Second)); err != nil {
		return Result{}, err
	}
	var keyType string
	stop := errors.New("host key recorded")
	cfg := ssh.ClientConfig{User: "inventory", HostKeyCallback: func(_ string, _ net.Addr, key ssh.PublicKey) error { keyType = key.Type(); return stop }}
	_, _, _, err = ssh.NewClientConn(conn, address, &cfg)
	if keyType == "" {
		return Result{}, err
	}
	return Result{Findings: []cbom.Finding{{AssetType: cbom.AssetKey, Name: keyType, Algorithm: keyType,
		Purposes: []cbom.Purpose{cbom.PurposeAuthentication}, Location: cbom.Location{Path: address}, IsObserved: true, Confidence: cbom.ConfidenceHigh}},
		Gaps: []Gap{{Kind: "ssh_kex_unobserved", Reason: "Only the presented host key was recorded", Count: 1}}}, nil
}
