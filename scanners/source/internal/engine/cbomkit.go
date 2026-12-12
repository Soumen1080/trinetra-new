package engine

import (
	"context"
	"encoding/json"
	"fmt"
	"os"
	"os/exec"
	"path/filepath"
	"strconv"
	"strings"
	"time"

	"github.com/trinetra/cbom-go/cbom"
	"github.com/trinetra/cbom-go/targetpath"
)

// CBOMkitEngine adapts PQCA CBOMkit (Apache-2.0, Linux Foundation).
//
// Docker bundles the upstream action jar. An explicit CLI override may instead
// accept a workspace argument and emit CycloneDX JSON on stdout.
//
// § 7.1: what Trinetra takes is the inventory. What it explicitly discards is
// CBOMkit's compliance verdict — Trinetra scores, CBOMkit does not (P1).
type CBOMkitEngine struct {
	Jar    string
	Binary string
	// ExtraArgs are passed before the target path.
	ExtraArgs []string
	Version   string
}

// NewCBOMkitEngine reads configuration from the environment so deployment can
// enable the engine without a rebuild.
func NewCBOMkitEngine() *CBOMkitEngine {
	return &CBOMkitEngine{
		Jar:     os.Getenv("TRINETRA_CBOMKIT_JAR"),
		Binary:  os.Getenv("TRINETRA_CBOMKIT_BINARY"),
		Version: os.Getenv("TRINETRA_CBOMKIT_VERSION"),
	}
}

func (e *CBOMkitEngine) Name() string { return "cbomkit" }

func (e *CBOMkitEngine) Languages() []string {
	return []string{"java", "python", "csharp"}
}

func (e *CBOMkitEngine) Tool() cbom.Tool {
	version := e.Version
	if version == "" {
		version = "unknown"
	}
	return cbom.Tool{
		Vendor:  "PQCA",
		Name:    "cbomkit",
		Version: version,
		Licence: "Apache-2.0",
	}
}

// Available reports why the engine cannot run, so the reason reaches the user
// as a coverage gap instead of being silently swallowed.
func (e *CBOMkitEngine) Available(ctx context.Context) error {
	if e.Binary != "" {
		_, err := exec.LookPath(e.Binary)
		return err
	}
	if info, err := os.Stat(e.Jar); err != nil || !info.Mode().IsRegular() || info.Size() == 0 {
		return fmt.Errorf("CBOMkit action jar unavailable")
	}
	_, err := exec.LookPath("java")
	return err
}

// The action writes cbom.json and logs to stdout. Isolate both its working
// directory and output from the repository, other jobs and the scanner token.
func (e *CBOMkitEngine) run(ctx context.Context, root string) ([]byte, error) {
	if e.Binary != "" {
		args := append(append([]string{}, e.ExtraArgs...), root)
		return exec.CommandContext(ctx, e.Binary, args...).Output()
	}
	dir, err := os.MkdirTemp("", "cbomkit-")
	if err != nil {
		return nil, err
	}
	defer os.RemoveAll(dir)
	jar, err := filepath.Abs(e.Jar)
	if err != nil {
		return nil, err
	}
	ctx, cancel := context.WithTimeout(ctx, 4*time.Minute)
	defer cancel()
	cmd := exec.CommandContext(ctx, "java", "-Xmx1g", "-XX:ActiveProcessorCount=2",
		"-Duser.home="+dir, "-Djava.io.tmpdir="+dir, "-jar", jar)
	cmd.Dir = dir
	cmd.Env = []string{
		"LANG=C.UTF-8", "GITHUB_WORKSPACE=" + root, "CBOMKIT_OUTPUT_DIR=" + dir,
		"CBOMKIT_LANGUAGES=" + strings.Join(e.Languages(), ","),
		"CBOMKIT_JAVA_JAR_DIR=" + filepath.Join(filepath.Dir(jar), "java", "scan"),
		"CBOMKIT_JAVA_REQUIRE_BUILD=false", "CBOMKIT_GENERATE_MODULE_CBOMS=false",
		"CBOMKIT_WRITE_EMPTY_CBOMS=true", "CBOMKIT_EXCLUDE=",
	}
	if err := cmd.Run(); err != nil {
		return nil, err
	}
	return os.ReadFile(filepath.Join(dir, "cbom.json"))
}

// Scan runs CBOMkit and adapts its CycloneDX output.
func (e *CBOMkitEngine) Scan(ctx context.Context, root string) (Result, error) {
	out, err := e.run(ctx, root)
	if err != nil {
		return Result{}, fmt.Errorf("cbomkit invocation failed")
	}

	doc, err := parseCBOMkitOutput(out)
	if err != nil {
		// The adapter is the trust boundary: malformed output is a scanner
		// error, never a crash.
		return Result{}, fmt.Errorf("cbomkit output could not be parsed: %w", err)
	}

	if doc.BOMFormat != "CycloneDX" {
		return Result{}, fmt.Errorf("expected a CycloneDX document")
	}
	return adaptCBOMkit(doc, root), nil
}

// cbomkitDocument is the subset of CycloneDX that Trinetra reads back.
type cbomkitDocument struct {
	BOMFormat  string             `json:"bomFormat"`
	Components []cbomkitComponent `json:"components"`
}

type cbomkitComponent struct {
	Type             string `json:"type"`
	Name             string `json:"name"`
	CryptoProperties struct {
		AssetType string `json:"assetType"`
		OID       string `json:"oid"`
		Material  struct {
			Type string `json:"type"`
			Size int    `json:"size"`
		} `json:"relatedCryptoMaterialProperties"`
		AlgorithmProperties struct {
			Primitive              string   `json:"primitive"`
			ParameterSetIdentifier string   `json:"parameterSetIdentifier"`
			Curve                  string   `json:"curve"`
			Mode                   string   `json:"mode"`
			Padding                string   `json:"padding"`
			CryptoFunctions        []string `json:"cryptoFunctions"`
		} `json:"algorithmProperties"`
	} `json:"cryptoProperties"`
	Evidence struct {
		Occurrences []struct {
			Location string `json:"location"`
			Line     int    `json:"line"`
		} `json:"occurrences"`
	} `json:"evidence"`
	Properties []struct {
		Name  string `json:"name"`
		Value string `json:"value"`
	} `json:"properties"`
}

func parseCBOMkitOutput(raw []byte) (cbomkitDocument, error) {
	var doc cbomkitDocument
	if err := json.Unmarshal(raw, &doc); err != nil {
		return doc, fmt.Errorf("invalid json: %w", err)
	}
	return doc, nil
}

// AdaptCBOMkitDocument converts CBOMkit components into canonical findings.
//
// Exported so the adapter can be tested against recorded CBOMkit output without
// the engine installed — which is how this adapter is verified on a machine
// with no JRE.
func AdaptCBOMkitDocument(doc cbomkitDocument) Result {
	return adaptCBOMkit(doc, "")
}

func adaptCBOMkit(doc cbomkitDocument, root string) Result {
	var result Result

	for _, c := range doc.Components {
		// Non-cryptographic-asset components are legitimately present in a
		// CBOM and are skipped, not rejected.
		if c.Type != "cryptographic-asset" {
			continue
		}

		finding := cbom.Finding{
			AssetType:       cbomkitAssetType(c.CryptoProperties.AssetType, c.Properties),
			Name:            c.Name,
			OID:             c.CryptoProperties.OID,
			Primitive:       cbomkitPrimitive(c.CryptoProperties.AlgorithmProperties.Primitive),
			Mode:            normaliseMode(c.CryptoProperties.AlgorithmProperties.Mode),
			Padding:         normalisePadding(c.CryptoProperties.AlgorithmProperties.Padding),
			Curve:           c.CryptoProperties.AlgorithmProperties.Curve,
			DetectionMethod: cbom.DetectCBOMkit,
			// CBOMkit resolves symbols rather than matching text, so its
			// findings start at high confidence.
			Confidence: cbom.ConfidenceHigh,
			RuleID:     "cbomkit",
		}

		for _, fn := range c.CryptoProperties.AlgorithmProperties.CryptoFunctions {
			finding.Purposes = append(finding.Purposes, cbomkitPurpose(fn))
		}

		finding.Algorithm = cbomkitAlgorithmName(c.Name)
		material := c.CryptoProperties.Material
		if finding.AssetType == cbom.AssetRelatedMaterial && strings.HasSuffix(material.Type, "-key") {
			// Upstream key@<uuid> names change on every run.
			finding.AssetType = cbom.AssetKey
			finding.Name = strings.ReplaceAll(material.Type, "-", " ")
			finding.Algorithm = ""
			if material.Size > 0 {
				finding.KeySizeBits = cbom.IntPtr(material.Size)
			}
		}
		param := c.CryptoProperties.AlgorithmProperties.ParameterSetIdentifier
		if size, err := strconv.Atoi(param); err == nil && size > 0 {
			// Numeric parameters may be digest lengths or default values.
			// Action 2.4 assigns 128 to Java Cipher.getInstance("AES/...")
			// even when the source supplies no key. Require separate evidence.
			if finding.Algorithm == "rsa" {
				finding.KeySizeBits = cbom.IntPtr(size)
			} else if finding.Algorithm == "aes" {
				finding.Name = deriveName(finding)
			}
		} else if param != "" {
			finding.ParameterSet = param
		}

		// Trinetra's own namespaced properties survive a round trip through
		// CBOMkit's output if a previous stage added them.
		for _, p := range c.Properties {
			switch p.Name {
			case cbom.TrinetraKeySizeProperty:
				if size, err := strconv.Atoi(p.Value); err == nil && size > 0 {
					finding.KeySizeBits = cbom.IntPtr(size)
				}
			case cbom.TrinetraDataCategoryProperty:
				finding.DataCategory = p.Value
			}
		}

		missing := 0
		for _, occ := range c.Evidence.Occurrences {
			path := occ.Location
			// CBOMkit-action strips the leading slash from absolute paths.
			if root != "" {
				path = strings.TrimPrefix(path, strings.TrimPrefix(filepath.ToSlash(root), "/")+"/")
			}
			if root != "" && filepath.IsAbs(path) {
				path, _ = targetpath.RelativeTo(root, path)
			}
			if !filepath.IsLocal(path) || strings.ContainsAny(path, ":\\") || path == "." {
				missing++
				continue
			}
			finding.Location = cbom.Location{Path: filepath.ToSlash(path), Line: occ.Line}
			result.Findings = append(result.Findings, finding.Normalise())
		}
		if missing > 0 || len(c.Evidence.Occurrences) == 0 {
			result.Gaps = append(result.Gaps, Gap{
				Kind:   "unlocatable_finding",
				Reason: fmt.Sprintf("cbomkit reported %q with no source location", c.Name),
				Count:  max(1, missing),
			})
		}
	}

	return result
}

func cbomkitAssetType(raw string, props []struct {
	Name  string `json:"name"`
	Value string `json:"value"`
}) cbom.AssetType {
	// A Trinetra hint, if present, is authoritative: it disambiguates the
	// canonical types that share the related-crypto-material spelling.
	for _, p := range props {
		if p.Name == cbom.TrinetraAssetTypeProperty && p.Value != "" {
			return cbom.AssetType(p.Value)
		}
	}
	switch raw {
	case "algorithm":
		return cbom.AssetAlgorithm
	case "certificate":
		return cbom.AssetCertificate
	case "protocol":
		return cbom.AssetProtocol
	case "library":
		return cbom.AssetLibrary
	case "related-crypto-material":
		return cbom.AssetRelatedMaterial
	default:
		// Degrade rather than fail: a newer assetType from a third-party CBOM
		// should still ingest.
		return cbom.AssetAlgorithm
	}
}

func cbomkitPrimitive(raw string) cbom.Primitive {
	switch raw {
	case "block-cipher":
		return cbom.PrimitiveBlockCipher
	case "stream-cipher":
		return cbom.PrimitiveStreamCipher
	case "hash":
		return cbom.PrimitiveHash
	case "mac":
		return cbom.PrimitiveMAC
	case "ae":
		return cbom.PrimitiveAEAD
	case "signature":
		return cbom.PrimitiveSignature
	case "pke":
		return cbom.PrimitivePKE
	case "kem":
		return cbom.PrimitiveKEM
	case "key-agree":
		return cbom.PrimitiveKeyAgreement
	case "kdf":
		return cbom.PrimitiveKDF
	case "drbg":
		return cbom.PrimitiveDRBG
	case "":
		return ""
	default:
		return cbom.PrimitiveOther
	}
}

func cbomkitPurpose(raw string) cbom.Purpose {
	switch raw {
	case "encrypt":
		return cbom.PurposeEncryption
	case "decrypt":
		return cbom.PurposeDecryption
	case "sign":
		return cbom.PurposeDigitalSignature
	case "verify":
		return cbom.PurposeVerify
	case "encapsulate":
		return cbom.PurposeKeyEncapsulation
	case "keygen":
		return cbom.PurposeKeyAgreement
	case "derive":
		return cbom.PurposeKeyDerivation
	case "digest":
		return cbom.PurposeHashing
	case "tag":
		return cbom.PurposeAuthentication
	case "generate":
		return cbom.PurposeRandomGeneration
	default:
		return cbom.PurposeOther
	}
}

// cbomkitAlgorithmName strips size and mode from a display name to get the bare
// algorithm, e.g. "AES-128-CBC" -> "aes".
func cbomkitAlgorithmName(name string) string {
	lower := strings.ToLower(strings.TrimSpace(name))
	switch lower {
	case "sha-1", "sha-224", "sha-256", "sha-384", "sha-512":
		return strings.ReplaceAll(lower, "-", "")
	}
	for _, prefix := range []string{"ml-kem", "ml-dsa", "slh-dsa", "sha3"} {
		if strings.HasPrefix(lower, prefix+"-") {
			return prefix
		}
	}
	if lower == "" {
		return ""
	}
	fields := strings.FieldsFunc(lower, func(r rune) bool { return r == '-' || r == '_' || r == '/' })
	if len(fields) == 0 {
		return lower
	}
	return fields[0]
}
