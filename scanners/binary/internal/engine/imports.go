package engine

import (
	"context"
	"debug/elf"
	"io/fs"
	"path/filepath"
	"runtime"

	"github.com/trinetra/cbom-go/cbom"
)

// ImportEngine records referenced functions without loading or executing the file.
type ImportEngine struct{}
func NewImportEngine() ImportEngine { return ImportEngine{} }
func (ImportEngine) Name() string { return "elf-imports" }
func (ImportEngine) Tool() cbom.Tool { return cbom.Tool{Name:"debug/elf",Version:runtime.Version(),Licence:"BSD-3-Clause"} }
func (ImportEngine) Languages() []string { return []string{"ELF dynamic symbols"} }
func (ImportEngine) Available(context.Context) error { return nil }
func (ImportEngine) Scan(ctx context.Context, root string) (Result,error) {
	var result Result
	known:=map[string]string{"EVP_sha256":"SHA-256","EVP_aes_256_gcm":"AES","RSA_public_encrypt":"RSA","ECDSA_sign":"ECDSA"}
	err:=filepath.WalkDir(root,func(path string,entry fs.DirEntry,err error)error{
		if err!=nil {return err}
		if ctx.Err()!=nil {return ctx.Err()}
		if !entry.Type().IsRegular(){return nil}
		rel,err:=filepath.Rel(root,path); if err!=nil{return err}
		file,err:=elf.Open(path)
		if err!=nil {result.Gaps=append(result.Gaps,Gap{Path:rel,Kind:"unsupported_binary_format",Count:1});return nil}
		defer file.Close()
		symbols,err:=file.ImportedSymbols()
		if err!=nil {result.Gaps=append(result.Gaps,Gap{Path:rel,Kind:"dynamic_symbols_unavailable",Count:1});return nil}
		result.FilesScanned++
		for _,sym:=range symbols {
			if algorithm,ok:=known[sym.Name];ok {
				result.Findings=append(result.Findings,cbom.Finding{AssetType:cbom.AssetAlgorithm,Name:sym.Name,Algorithm:algorithm,
					Location:cbom.Location{Path:filepath.ToSlash(rel),Symbol:sym.Name},DetectionMethod:cbom.DetectOther,
					Snippet:"Imported symbol: "+sym.Name, Confidence:cbom.ConfidenceMedium})
			}
		}
		result.Gaps=append(result.Gaps,Gap{Path:rel,Kind:"static_and_indirect_calls_unobserved",Count:1})
		return nil
	})
	return result,err
}
