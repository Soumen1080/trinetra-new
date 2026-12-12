package engine

import (
	"context"
	"fmt"
	"time"

	"github.com/trinetra/cbom-go/artifactstore"
	"github.com/trinetra/cbom-go/cbom"
	"github.com/trinetra/cbom-go/scannerapi"
	"github.com/trinetra/cbom-go/targetpath"
)

// Scanner orchestrates the engines and produces the final CBOM.
type Scanner struct {
	registry  *Registry
	store     *artifactstore.Store
	inputRoot string
}

// NewScanner builds a scanner.
func NewScanner(registry *Registry, store *artifactstore.Store, inputRoot string) *Scanner {
	return &Scanner{
		registry:  registry,
		store:     store,
		inputRoot: inputRoot,
	}
}

// Scan implements the scannerapi.ScanFunc contract.
func (s *Scanner) Scan(ctx context.Context, req scannerapi.ScanRequest) (scannerapi.ScanResponse, error) {
	// Resolve and validate the target path
	resolved, err := targetpath.Resolve(s.inputRoot, req.TargetReference)
	if err != nil {
		return scannerapi.ScanResponse{}, fmt.Errorf("target path: %w", err)
	}

	// Check if this exact scan already exists
	if s.store.Exists(req.ScanID) {
		return scannerapi.ScanResponse{ArtifactReference: s.store.Reference(req.ScanID), FindingCount: -1}, nil
	}

	// Run the engines
	result, tools, err := s.registry.RunAll(ctx, resolved)
	if err != nil {
		return scannerapi.ScanResponse{}, fmt.Errorf("engines: %w", err)
	}

	// Build the CBOM
	var files *int
	if len(tools) == 1 && tools[0].Name == "debug/elf+pe" {
		files = &result.FilesScanned
	}
	doc := cbom.Build(result.Findings, cbom.BuildOptions{
		ScanID:     req.ScanID,
		TargetName: req.TargetReference, Timestamp: time.Now().UTC().Format(time.RFC3339),
		Tools: tools, Gaps: result.Gaps, FilesScanned: files,
	})

	// Validate before storing
	if err := cbom.Validate(doc); err != nil {
		return scannerapi.ScanResponse{}, fmt.Errorf("validation: %w", err)
	}

	// Store it
	data, err := cbom.Marshal(doc)
	if err != nil {
		return scannerapi.ScanResponse{}, err
	}
	if _, err := s.store.WriteCBOM(req.ScanID, data); err != nil {
		return scannerapi.ScanResponse{}, err
	}
	return scannerapi.ScanResponse{ArtifactReference: s.store.Reference(req.ScanID), FindingCount: len(doc.Components)}, nil
}
