package vault

// Canonical provider metadata snapshot and digest binding. The digest is the lowercase
// hex SHA-256 of a fixed-field canonical JSON object covering provider_name,
// adapter_id, base_url, auth_scheme and canonical metadata_json. Each
// credential version snapshots that digest (plus provider_name, adapter_id,
// auth_scheme) and binds it into the secret AEAD AAD; decrypt-for-use fails
// closed when the current provider row digest differs from the version-bound
// snapshot (provider metadata drift requires rotation to re-bind).

import (
	"crypto/sha256"
	"encoding/hex"
	"encoding/json"
	"errors"
	"fmt"
	"io"
	"strings"
	"unicode/utf8"
)

const (
	maxProviderMetadataJSONBytes = 16384
	maxProviderBaseURLLength     = 2048
	maxStrictJSONDepth           = 32
)

type canonicalProviderMetadata struct {
	AdapterID    string `json:"adapter_id"`
	AuthScheme   string `json:"auth_scheme"`
	BaseURL      string `json:"base_url"`
	MetadataJSON string `json:"metadata_json"`
	ProviderName string `json:"provider_name"`
}

// CanonicalProviderMetadataJSON validates metadata_json as bounded UTF-8
// strict JSON (duplicate object keys and trailing data rejected at every
// nesting level), then re-encodes it deterministically with sorted object
// keys. It returns the canonical JSON text.
func CanonicalProviderMetadataJSON(raw string) (string, error) {
	if !utf8.ValidString(raw) {
		return "", fmt.Errorf("%w: metadata_json is not valid UTF-8", ErrInvalidInput)
	}
	if len(raw) == 0 || len(raw) > maxProviderMetadataJSONBytes {
		return "", fmt.Errorf("%w: metadata_json length is invalid", ErrInvalidInput)
	}
	dec := json.NewDecoder(strings.NewReader(raw))
	dec.UseNumber()
	value, err := decodeStrictJSONValue(dec, 0)
	if err != nil {
		return "", fmt.Errorf("%w: metadata_json is not valid strict JSON", ErrInvalidInput)
	}
	if _, keyErr := dec.Token(); !errors.Is(keyErr, io.EOF) {
		return "", fmt.Errorf("%w: metadata_json has trailing data", ErrInvalidInput)
	}
	canonical, err := json.Marshal(value)
	if err != nil {
		return "", fmt.Errorf("%w: metadata_json could not be canonicalized", ErrInvalidInput)
	}
	if len(canonical) > maxProviderMetadataJSONBytes {
		return "", fmt.Errorf("%w: metadata_json is too large", ErrInvalidInput)
	}
	return string(canonical), nil
}

func decodeStrictJSONValue(dec *json.Decoder, depth int) (any, error) {
	if depth > maxStrictJSONDepth {
		return nil, errors.New("JSON nesting too deep")
	}
	tok, err := dec.Token()
	if err != nil {
		return nil, err
	}
	if delim, ok := tok.(json.Delim); ok {
		switch delim {
		case '{':
			obj := make(map[string]any)
			for dec.More() {
				keyTok, err := dec.Token()
				if err != nil {
					return nil, err
				}
				key, ok := keyTok.(string)
				if !ok {
					return nil, errors.New("object key is not a string")
				}
				if _, dup := obj[key]; dup {
					return nil, errors.New("duplicate object key")
				}
				val, err := decodeStrictJSONValue(dec, depth+1)
				if err != nil {
					return nil, err
				}
				obj[key] = val
			}
			end, err := dec.Token()
			if err != nil {
				return nil, err
			}
			if end != json.Delim('}') {
				return nil, errors.New("malformed object")
			}
			return obj, nil
		case '[':
			arr := make([]any, 0)
			for dec.More() {
				val, err := decodeStrictJSONValue(dec, depth+1)
				if err != nil {
					return nil, err
				}
				arr = append(arr, val)
			}
			end, err := dec.Token()
			if err != nil {
				return nil, err
			}
			if end != json.Delim(']') {
				return nil, errors.New("malformed array")
			}
			return arr, nil
		default:
			return nil, errors.New("unexpected JSON delimiter")
		}
	}
	return tok, nil
}

// ComputeProviderMetadataDigest validates the provider metadata fields and
// returns the lowercase hex SHA-256 of the canonical provider metadata
// snapshot (covering provider_name, adapter_id, base_url, auth_scheme and
// canonical metadata_json).
func ComputeProviderMetadataDigest(providerName, adapterID, baseURL, authScheme, metadataJSON string) (string, error) {
	if err := validateBoundedText("provider_name", providerName, 1, MaxProviderNameBytes); err != nil {
		return "", err
	}
	if err := validateBoundedText("adapter_id", adapterID, 1, MaxAdapterIDBytes); err != nil {
		return "", err
	}
	if err := validateBoundedText("base_url", baseURL, 1, maxProviderBaseURLLength); err != nil {
		return "", err
	}
	if err := validateBoundedText("auth_scheme", authScheme, 1, MaxAuthSchemeBytes); err != nil {
		return "", err
	}
	canonicalMetadata, err := CanonicalProviderMetadataJSON(metadataJSON)
	if err != nil {
		return "", err
	}
	canonicalStruct := canonicalProviderMetadata{
		AdapterID:    adapterID,
		AuthScheme:   authScheme,
		BaseURL:      baseURL,
		MetadataJSON: canonicalMetadata,
		ProviderName: providerName,
	}
	encoded, err := json.Marshal(canonicalStruct)
	if err != nil {
		return "", fmt.Errorf("%w: provider metadata could not be canonicalized", ErrInvalidInput)
	}
	sum := sha256.Sum256(encoded)
	return hex.EncodeToString(sum[:]), nil
}
