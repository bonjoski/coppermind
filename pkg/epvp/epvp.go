// Package epvp implements PPMS v1 policy manifest emission, schema-driven
// fail-closed EPVP 1.0 policy validation, and BONJOSKI_POLICY_COPPERMIND
// startup enforcement for Coppermind via github.com/bonjoski/kit/epvp.
package epvp

import (
	"bytes"
	_ "embed"
	"encoding/json"
	"errors"
	"fmt"
	"io"
	"os"
	"strings"
	"sync"

	kitepvp "github.com/bonjoski/kit/epvp"
)

const (
	// ProtocolVersion is the supported EPVP wire protocol version.
	ProtocolVersion = kitepvp.ProtocolVersion
	// ToolName is the canonical Coppermind tool identifier.
	ToolName = "coppermind"
	// PolicyEnvVar is the ambient environment variable carrying the effective policy JSON.
	PolicyEnvVar = "BONJOSKI_POLICY_COPPERMIND"
	// MaxRequestBytes caps incoming EPVP stdin envelopes at 64 KiB (aligned with kit/epvp).
	MaxRequestBytes = kitepvp.MaxRequestBytes
	// MaxEnvPolicyBytes caps BONJOSKI_POLICY_COPPERMIND at 64 KiB.
	MaxEnvPolicyBytes = kitepvp.MaxEnvPolicyBytes
	// MaxArrayItems caps array lengths to prevent resource exhaustion.
	MaxArrayItems = kitepvp.MaxArrayItems
	// MaxStringLen caps individual string values to prevent resource exhaustion.
	MaxStringLen = kitepvp.MaxStringLen
)

// ErrPolicyInvalid is returned when BONJOSKI_POLICY_COPPERMIND fails fail-closed validation.
var ErrPolicyInvalid = errors.New("epvp: invalid BONJOSKI_POLICY_COPPERMIND policy")

//go:embed policy.manifest.json
var embeddedManifest []byte

// Request is the EPVP 1.0 validation request envelope.
type Request = kitepvp.Request

// ValidationError describes a single fail-closed policy violation without echoing raw secret values.
type ValidationError = kitepvp.ValidationError

// Response is the EPVP 1.0 validation response envelope.
type Response = kitepvp.Response

// Policy represents the effective runtime policy for Coppermind.
type Policy struct {
	RequireMemguardPrewrite     bool     `json:"require_memguard_prewrite"`
	BlockRawSecrets             bool     `json:"block_raw_secrets"`
	AllowCrossScopeSupersession bool     `json:"allow_cross_scope_supersession"`
	AllowedVaultScopes          []string `json:"allowed_vault_scopes"`
	MaxRecallLimit              int      `json:"max_recall_limit"`
	RequireSignedCapsules       bool     `json:"require_signed_capsules"`
}

// DefaultPolicy returns Coppermind's fail-closed PPMS v1 baseline policy.
func DefaultPolicy() Policy {
	return Policy{
		RequireMemguardPrewrite:     true,
		BlockRawSecrets:             true,
		AllowCrossScopeSupersession: false,
		AllowedVaultScopes:          []string{"bonjoski/*"},
		MaxRecallLimit:              20,
		RequireSignedCapsules:       true,
	}
}

var (
	validatorOnce sync.Once
	validatorInst *kitepvp.Validator
)

func validator() *kitepvp.Validator {
	validatorOnce.Do(func() {
		v, err := kitepvp.NewValidator(ToolName, embeddedManifest)
		if err != nil {
			panic("epvp: corrupt embedded policy.manifest.json: " + err.Error())
		}
		validatorInst = v
	})
	return validatorInst
}

// ManifestBytes returns a copy of Coppermind's embedded canonical PPMS v1 manifest.
func ManifestBytes() []byte {
	return validator().ManifestBytes()
}

// LoadFromEnv reads and strictly validates BONJOSKI_POLICY_COPPERMIND if set.
// When unset, it returns (DefaultPolicy(), false, nil) to preserve zero-config UX.
// When set, malformed, oversized (>64 KiB), or schema-invalid payloads fail closed.
func LoadFromEnv() (Policy, bool, error) {
	raw, ok := os.LookupEnv(PolicyEnvVar)
	return LoadFromEnvValue(raw, ok)
}

// LoadFromEnvValue validates a candidate policy environment value.
func LoadFromEnvValue(raw string, isSet bool) (Policy, bool, error) {
	if !isSet {
		return DefaultPolicy(), false, nil
	}
	pol := DefaultPolicy()
	if _, err := validator().LoadEnvValueInto(raw, true, &pol); err != nil {
		var pe *kitepvp.PolicyError
		if errors.As(err, &pe) {
			return Policy{}, true, fmt.Errorf("%w: field %s (%s): %s", ErrPolicyInvalid, pe.Field, pe.Code, pe.Message)
		}
		return Policy{}, true, fmt.Errorf("%w: failed to decode policy object", ErrPolicyInvalid)
	}
	if errs := validateVaultScopes(pol.AllowedVaultScopes); len(errs) > 0 {
		return Policy{}, true, fmt.Errorf("%w: field %s (%s): %s", ErrPolicyInvalid, errs[0].Field, errs[0].Code, errs[0].Message)
	}
	return pol, true, nil
}

// ScopeAllowed reports whether scopeStr is permitted by AllowedVaultScopes.
// Empty AllowedVaultScopes fails closed (denies all scopes).
func (p Policy) ScopeAllowed(scopeStr string) bool {
	if len(p.AllowedVaultScopes) == 0 {
		return false
	}
	norm := strings.TrimSpace(scopeStr)
	for _, pat := range p.AllowedVaultScopes {
		pat = strings.TrimSpace(pat)
		if pat == "*" {
			return true
		}
		if strings.HasSuffix(pat, "/*") {
			prefix := strings.TrimSuffix(pat, "/*")
			if prefix != "" && strings.HasPrefix(norm, prefix+"/") {
				return true
			}
			continue
		}
		if norm == pat && norm != "" {
			return true
		}
	}
	return false
}

// ValidateReader reads an EPVP 1.0 JSON request from r and validates the Coppermind policy block.
func ValidateReader(r io.Reader) Response {
	resp := Response{ProtocolVersion: ProtocolVersion, Tool: ToolName}
	if r == nil {
		resp.Errors = []ValidationError{{Field: "$", Code: "EMPTY_INPUT", Message: "validation input stream is nil"}}
		return resp
	}
	raw, err := io.ReadAll(io.LimitReader(r, MaxRequestBytes+1))
	if err != nil {
		resp.Errors = []ValidationError{{Field: "$", Code: "READ_ERROR", Message: "failed to read validation request"}}
		return resp
	}
	if len(bytes.TrimSpace(raw)) == 0 {
		resp.Errors = []ValidationError{{Field: "$", Code: "EMPTY_INPUT", Message: "empty validation payload"}}
		return resp
	}
	if len(raw) > MaxRequestBytes {
		resp.Errors = []ValidationError{{Field: "$", Code: "PAYLOAD_TOO_LARGE", Message: fmt.Sprintf("validation payload exceeds %d byte cap", MaxRequestBytes)}}
		return resp
	}
	return ValidateBytes(raw)
}

// ValidateBytes validates a raw JSON EPVP 1.0 request payload.
func ValidateBytes(raw []byte) Response {
	resp := validator().ValidateBytes(raw)
	if !resp.Valid {
		return resp
	}
	var req Request
	if err := json.Unmarshal(bytes.TrimSpace(raw), &req); err != nil {
		resp.Errors = []ValidationError{{Field: "$", Code: "MALFORMED_JSON", Message: "invalid EPVP request JSON"}}
		resp.Valid = false
		return resp
	}
	extraErrs, warnings := postValidatePolicy(req.Policy)
	resp.Warnings = append(resp.Warnings, warnings...)
	if len(extraErrs) > 0 {
		resp.Errors = append(resp.Errors, extraErrs...)
		resp.Valid = false
	}
	return resp
}

// ValidatePolicyBlock strictly validates a raw policy JSON object against the embedded PPMS v1 schema.
func ValidatePolicyBlock(rawPolicy []byte) ([]ValidationError, []string) {
	errs, warnings := validator().ValidatePolicyBlock(rawPolicy)
	if len(errs) > 0 {
		return errs, warnings
	}
	extraErrs, extraWarnings := postValidatePolicy(rawPolicy)
	warnings = append(warnings, extraWarnings...)
	return extraErrs, warnings
}

func postValidatePolicy(rawPolicy []byte) ([]ValidationError, []string) {
	pol := DefaultPolicy()
	if err := json.Unmarshal(rawPolicy, &pol); err != nil {
		return []ValidationError{{Field: "policy", Code: "MALFORMED_JSON", Message: "failed to decode policy object"}}, nil
	}
	if scopeErrs := validateVaultScopes(pol.AllowedVaultScopes); len(scopeErrs) > 0 {
		return scopeErrs, nil
	}
	return nil, collectPolicyWarnings(pol)
}

func collectPolicyWarnings(pol Policy) []string {
	var warnings []string
	if !pol.RequireMemguardPrewrite {
		warnings = append(warnings, "require_memguard_prewrite=false weakens cognitive firewall pre-write checks")
	}
	if !pol.BlockRawSecrets {
		warnings = append(warnings, "block_raw_secrets=false weakens credential quarantine guarantees")
	}
	if pol.AllowCrossScopeSupersession {
		warnings = append(warnings, "allow_cross_scope_supersession=true permits superseding memories across scopes")
	}
	if !pol.RequireSignedCapsules {
		warnings = append(warnings, "require_signed_capsules=false permits unsigned capsule imports")
	}
	return warnings
}

func validateVaultScopes(scopes []string) []ValidationError {
	var errs []ValidationError
	for i, s := range scopes {
		if containsParentTraversal(s) {
			errs = append(errs, ValidationError{
				Field:   fmt.Sprintf("allowed_vault_scopes[%d]", i),
				Code:    "INVALID_VALUE",
				Message: "scope pattern must not contain parent traversal ('..')",
			})
		}
	}
	return errs
}

func containsParentTraversal(s string) bool {
	if s == ".." {
		return true
	}
	for _, seg := range strings.Split(s, "/") {
		if seg == ".." {
			return true
		}
	}
	return false
}
