package audit

// A strict JSON check for the wrapped-root item. encoding/json takes the last
// of two equal keys and ignores upper and lower case; an item written by
// someone else must not pass that way. Duplicate keys (also escaped or
// nested), other spellings, unknown fields and trailing data are refused.

import (
	"bytes"
	"encoding/json"
	"errors"
	"io"
)

type strictJSONKind uint8

const (
	strictJSONScalar strictJSONKind = iota
	strictJSONObject
)

type strictJSONSchema struct {
	kind   strictJSONKind
	fields map[string]*strictJSONSchema
}

func strictScalar() *strictJSONSchema { return &strictJSONSchema{kind: strictJSONScalar} }

func strictObject(fields map[string]*strictJSONSchema) *strictJSONSchema {
	return &strictJSONSchema{kind: strictJSONObject, fields: fields}
}

// scanStrictJSONSchemaValue validates a single JSON value against schema.
// schema == nil means "any value" (duplicate keys are still rejected at every
// nested object level). Tokens are decoded with encoding/json so escaped keys
// (for example "\u0072eason") compare equal to their canonical spelling and
// escaped duplicates are rejected.
func scanStrictJSONSchemaValue(dec *json.Decoder, schema *strictJSONSchema) error {
	tok, err := dec.Token()
	if err != nil {
		return err
	}
	if delim, ok := tok.(json.Delim); ok {
		switch delim {
		case '{':
			if schema != nil && schema.kind != strictJSONObject {
				return errors.New("unexpected JSON object")
			}
			keys := make(map[string]bool)
			for dec.More() {
				keyTok, err := dec.Token()
				if err != nil {
					return err
				}
				key, ok := keyTok.(string)
				if !ok {
					return errors.New("JSON object key is not a string")
				}
				if keys[key] {
					return errors.New("duplicate JSON object key")
				}
				keys[key] = true
				var child *strictJSONSchema
				if schema != nil && schema.kind == strictJSONObject {
					field, ok := schema.fields[key]
					if !ok {
						return errors.New("unknown or non-canonical JSON object key")
					}
					child = field
				}
				if err := scanStrictJSONSchemaValue(dec, child); err != nil {
					return err
				}
			}
			end, err := dec.Token()
			if err != nil {
				return err
			}
			if end != json.Delim('}') {
				return errors.New("malformed JSON object")
			}
			return nil
		case '[':
			if schema != nil {
				return errors.New("unexpected JSON array")
			}
			for dec.More() {
				if err := scanStrictJSONSchemaValue(dec, nil); err != nil {
					return err
				}
			}
			end, err := dec.Token()
			if err != nil {
				return err
			}
			if end != json.Delim(']') {
				return errors.New("malformed JSON array")
			}
			return nil
		default:
			return errors.New("unexpected JSON delimiter")
		}
	}
	// Scalar value (string, number, boolean or null).
	if schema != nil && schema.kind != strictJSONScalar {
		return errors.New("unexpected JSON scalar")
	}
	return nil
}

func validateStrictJSONSchema(data []byte, schema *strictJSONSchema) error {
	dec := json.NewDecoder(bytes.NewReader(data))
	dec.UseNumber()
	if err := scanStrictJSONSchemaValue(dec, schema); err != nil {
		return err
	}
	if _, err := dec.Token(); !errors.Is(err, io.EOF) {
		return errors.New("trailing data")
	}
	return nil
}

// The wrapped-root item (PassphraseRootProvider.LoadRoot).
var wrappedRootKDFStrictSchema = strictObject(map[string]*strictJSONSchema{
	"id":          strictScalar(),
	"version":     strictScalar(),
	"salt":        strictScalar(),
	"memory_kib":  strictScalar(),
	"time":        strictScalar(),
	"parallelism": strictScalar(),
})

var wrappedRootItemStrictSchema = strictObject(map[string]*strictJSONSchema{
	"format_version":   strictScalar(),
	"item_purpose":     strictScalar(),
	"root_lineage":     strictScalar(),
	"algorithm_id":     strictScalar(),
	"kdf":              wrappedRootKDFStrictSchema,
	"nonce":            strictScalar(),
	"ciphertext":       strictScalar(),
	"created_at":       strictScalar(),
	"provider_kind":    strictScalar(),
	"protection_level": strictScalar(),
})
