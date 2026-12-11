package engine

import (
	"context"
	"fmt"
 "os"
 "strings"
	"time"

	"github.com/trinetra/cbom-go/artifactstore"
	"github.com/trinetra/cbom-go/cbom"
	"github.com/trinetra/cbom-go/scannerapi"
)

// Scanner orchestrates the engines and produces the final CBOM.
type Scanner struct {
	registry *Registry
	store    *artifactstore.Store
}

// NewScanner builds a scanner.
func NewScanner(registry *Registry, store *artifactstore.Store) *Scanner {
	return &Scanner{registry: registry, store: store}
}

// Scan implements the scannerapi.ScanFunc contract.
func (s *Scanner) Scan(ctx context.Context, req scannerapi.ScanRequest) (scannerapi.ScanResponse, error) {
	// The endpoint is passed in the TargetRef field
	endpoint := req.TargetReference
    allowed := false
    for _, target := range strings.Split(os.Getenv("TRINETRA_NETWORK_TARGETS"), ",") {
        if strings.TrimSpace(target)==endpoint && endpoint!="" { allowed=true; break }
    }
    if !allowed { return scannerapi.ScanResponse{}, fmt.Errorf("endpoint outside approved scope") }
    if s.store.Exists(req.ScanID) {
        return scannerapi.ScanResponse{ArtifactReference:s.store.Reference(req.ScanID), FindingCount:-1}, nil
    }

	// Run the engines
	result, tools, err := s.registry.RunAll(ctx, endpoint)
	if err != nil {
		return scannerapi.ScanResponse{}, fmt.Errorf("engines: %w", err)
	}

	// Build the CBOM
	doc := cbom.Build(result.Findings, cbom.BuildOptions{
		ScanID:       req.ScanID,
		TargetName:endpoint, Timestamp:time.Now().UTC().Format(time.RFC3339), Tools:tools, Gaps:result.Gaps,
	})

	// Validate before storing
	if err := cbom.Validate(doc); err != nil {
		return scannerapi.ScanResponse{}, fmt.Errorf("validation: %w", err)
	}

	// Store it
	data, err := cbom.Marshal(doc)
    if err != nil { return scannerapi.ScanResponse{},err }
    if _, err := s.store.WriteCBOM(req.ScanID,data); err != nil { return scannerapi.ScanResponse{},err }
    return scannerapi.ScanResponse{ArtifactReference:s.store.Reference(req.ScanID), FindingCount:len(doc.Components)},nil
}
