package engine

import (
	"context"
	"crypto/tls"
	"crypto/x509"
	"github.com/trinetra/cbom-go/cbom"
	"net"
	"runtime"
	"strings"
	"time"
)

// TLSEngine observes one authenticated handshake with the operator-approved peer.
type TLSEngine struct{ Roots *x509.CertPool }

func (TLSEngine) Name() string { return "tls" }
func (TLSEngine) Tool() cbom.Tool {
	return cbom.Tool{Name: "Go TLS", Version: runtime.Version(), Licence: "BSD-3-Clause"}
}
func (TLSEngine) Available(context.Context) error { return nil }
func (e TLSEngine) Scan(ctx context.Context, address string) (Result, error) {
	dialer := tls.Dialer{NetDialer: &net.Dialer{Timeout: 10 * time.Second}, Config: &tls.Config{RootCAs: e.Roots, MinVersion: tls.VersionTLS12}}
	ctx, cancel := context.WithTimeout(ctx, 10*time.Second)
	defer cancel()
	conn, err := dialer.DialContext(ctx, "tcp", address)
	if err != nil {
		return Result{}, err
	}
	defer conn.Close()
	state := conn.(*tls.Conn).ConnectionState()
	observation := cbom.Finding{AssetType: cbom.AssetProtocol, Name: "TLS", Algorithm: tls.VersionName(state.Version),
		ParameterSet: strings.TrimPrefix(tls.VersionName(state.Version), "TLS "),
		Location:     cbom.Location{Path: address}, Confidence: cbom.ConfidenceHigh, IsObserved: true,
		Extra: map[string]string{"trinetra:version": tls.VersionName(state.Version)}, Snippet: tls.CipherSuiteName(state.CipherSuite)}
	rows := []cbom.Finding{observation}
	if state.CurveID != 0 {
		rows = append(rows, cbom.Finding{AssetType: cbom.AssetAlgorithm, Name: state.CurveID.String(), Algorithm: state.CurveID.String(), Primitive: cbom.PrimitiveKeyAgreement,
			Purposes: []cbom.Purpose{cbom.PurposeKeyAgreement}, Location: observation.Location, IsObserved: true, Confidence: cbom.ConfidenceHigh})
	}
	result := Result{Findings: rows}
	if state.CurveID == 0 {
		result.Gaps = []Gap{{Kind: "tls_group_unobserved", Reason: "No key establishment group was reported", Count: 1}}
	}
	return result, nil
}
