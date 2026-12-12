package engine

import (
	"context"
	"debug/elf"
	"debug/pe"
	"io/fs"
	"path/filepath"
	"runtime"
	"strings"

	"github.com/trinetra/cbom-go/cbom"
)

// ImportEngine records referenced functions without loading or executing the file.
type ImportEngine struct{}

func NewImportEngine() ImportEngine { return ImportEngine{} }
func (ImportEngine) Name() string   { return "binary-imports" }
func (ImportEngine) Tool() cbom.Tool {
	return cbom.Tool{Name: "debug/elf+pe", Version: runtime.Version(), Licence: "BSD-3-Clause"}
}
func (ImportEngine) Languages() []string             { return []string{"ELF and PE dynamic symbols"} }
func (ImportEngine) Available(context.Context) error { return nil }
func (ImportEngine) Scan(ctx context.Context, root string) (Result, error) {
	var result Result
	known := map[string]string{"EVP_sha256": "SHA-256", "EVP_aes_256_gcm": "AES", "RSA_public_encrypt": "RSA", "ECDSA_sign": "ECDSA"}
	err := filepath.WalkDir(root, func(path string, entry fs.DirEntry, err error) error {
		if err != nil {
			return err
		}
		if ctx.Err() != nil {
			return ctx.Err()
		}
		if !entry.Type().IsRegular() {
			return nil
		}
		rel, err := filepath.Rel(root, path)
		if err != nil {
			return err
		}
		symbols, gap := importedSymbols(path)
		if gap != "" {
			result.Gaps = append(result.Gaps, Gap{Path: rel, Kind: gap, Count: 1})
			return nil
		}
		result.FilesScanned++
		for _, sym := range symbols {
			location := cbom.Location{Path: filepath.ToSlash(rel), Symbol: sym}
			if algorithm, ok := known[sym]; ok {
				result.Findings = append(result.Findings, cbom.Finding{AssetType: cbom.AssetAlgorithm, Name: sym, Algorithm: algorithm,
					Location: location, DetectionMethod: cbom.DetectOther,
					Snippet: "Imported symbol: " + sym, Confidence: cbom.ConfidenceMedium})
			} else if sym == "CryptGenRandom" || sym == "BCryptGenRandom" {
				result.Findings = append(result.Findings, cbom.Finding{AssetType: cbom.AssetLibrary, Name: sym,
					Location: location, DetectionMethod: cbom.DetectOther,
					Snippet: "Imported Windows cryptography API: " + sym, Confidence: cbom.ConfidenceMedium})
			}
		}
		result.Gaps = append(result.Gaps, Gap{Path: rel, Kind: "static_and_indirect_calls_unobserved", Count: 1})
		return nil
	})
	return result, err
}

func importedSymbols(path string) ([]string, string) {
	var names []string
	if file, err := elf.Open(path); err == nil {
		defer file.Close()
		symbols, err := file.ImportedSymbols()
		if err != nil {
			return nil, "dynamic_symbols_unavailable"
		}
		for _, s := range symbols {
			names = append(names, s.Name)
		}
	} else if file, err := pe.Open(path); err == nil {
		defer file.Close()
		symbols, err := file.ImportedSymbols()
		if err != nil {
			return nil, "dynamic_symbols_unavailable"
		}
		for _, s := range symbols {
			name, _, _ := strings.Cut(s, ":")
			names = append(names, name)
		}
	} else {
		return nil, "unsupported_binary_format"
	}
	return names, ""
}
