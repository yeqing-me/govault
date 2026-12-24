package state

import (
	"encoding/json"
	"errors"

	"github.com/txchen/govault/internal/vaultcore/api"
)

var errInvalidRawJSON = errors.New("state: invalid raw sync JSON")

// cipherRawSlices returns the raw JSON of each entry of the top-level
// ciphers array, as slices of raw without copying. The entries are in the
// same order as api.SyncResponse.Ciphers after unmarshaling raw.
func cipherRawSlices(raw []byte) ([]json.RawMessage, error) {
	i := skipJSONSpace(raw, 0)
	if i >= len(raw) || raw[i] != '{' {
		return nil, errInvalidRawJSON
	}
	i++
	for {
		i = skipJSONSpace(raw, i)
		if i >= len(raw) {
			return nil, errInvalidRawJSON
		}
		if raw[i] == '}' {
			return nil, nil
		}
		if raw[i] != '"' {
			return nil, errInvalidRawJSON
		}
		keyEnd, err := scanJSONString(raw, i)
		if err != nil {
			return nil, errInvalidRawJSON
		}
		var key string
		if err := json.Unmarshal(raw[i:keyEnd], &key); err != nil {
			return nil, errInvalidRawJSON
		}
		i = skipJSONSpace(raw, keyEnd)
		if i >= len(raw) || raw[i] != ':' {
			return nil, errInvalidRawJSON
		}
		i = skipJSONSpace(raw, i+1)
		if key == "ciphers" {
			return scanJSONArray(raw, i)
		}
		i, err = skipJSONValue(raw, i)
		if err != nil {
			return nil, errInvalidRawJSON
		}
		i = skipJSONSpace(raw, i)
		if i >= len(raw) {
			return nil, errInvalidRawJSON
		}
		switch raw[i] {
		case ',':
			i++
		case '}':
			return nil, nil
		default:
			return nil, errInvalidRawJSON
		}
	}
}

func scanJSONArray(raw []byte, i int) ([]json.RawMessage, error) {
	if i >= len(raw) || raw[i] != '[' {
		return nil, errInvalidRawJSON
	}
	i = skipJSONSpace(raw, i+1)
	if i < len(raw) && raw[i] == ']' {
		return nil, nil
	}
	var out []json.RawMessage
	for {
		start := i
		end, err := skipJSONValue(raw, start)
		if err != nil {
			return nil, errInvalidRawJSON
		}
		out = append(out, json.RawMessage(raw[start:end]))
		i = skipJSONSpace(raw, end)
		if i >= len(raw) {
			return nil, errInvalidRawJSON
		}
		switch raw[i] {
		case ',':
			i = skipJSONSpace(raw, i+1)
		case ']':
			return out, nil
		default:
			return nil, errInvalidRawJSON
		}
	}
}

func skipJSONValue(raw []byte, i int) (int, error) {
	i = skipJSONSpace(raw, i)
	if i >= len(raw) {
		return 0, errInvalidRawJSON
	}
	switch raw[i] {
	case '"':
		return scanJSONString(raw, i)
	case '{':
		i++
		i = skipJSONSpace(raw, i)
		if i < len(raw) && raw[i] == '}' {
			return i + 1, nil
		}
		for {
			i = skipJSONSpace(raw, i)
			if i >= len(raw) || raw[i] != '"' {
				return 0, errInvalidRawJSON
			}
			end, err := scanJSONString(raw, i)
			if err != nil {
				return 0, err
			}
			i = skipJSONSpace(raw, end)
			if i >= len(raw) || raw[i] != ':' {
				return 0, errInvalidRawJSON
			}
			i, err = skipJSONValue(raw, i+1)
			if err != nil {
				return 0, err
			}
			i = skipJSONSpace(raw, i)
			if i >= len(raw) {
				return 0, errInvalidRawJSON
			}
			switch raw[i] {
			case ',':
				i++
			case '}':
				return i + 1, nil
			default:
				return 0, errInvalidRawJSON
			}
		}
	case '[':
		i++
		i = skipJSONSpace(raw, i)
		if i < len(raw) && raw[i] == ']' {
			return i + 1, nil
		}
		for {
			var err error
			i, err = skipJSONValue(raw, i)
			if err != nil {
				return 0, err
			}
			i = skipJSONSpace(raw, i)
			if i >= len(raw) {
				return 0, errInvalidRawJSON
			}
			switch raw[i] {
			case ',':
				i = skipJSONSpace(raw, i+1)
			case ']':
				return i + 1, nil
			default:
				return 0, errInvalidRawJSON
			}
		}
	default:
		start := i
		for i < len(raw) && !isJSONDelimiter(raw[i]) {
			i++
		}
		if i == start {
			return 0, errInvalidRawJSON
		}
		return i, nil
	}
}

func scanJSONString(raw []byte, i int) (int, error) {
	if i >= len(raw) || raw[i] != '"' {
		return 0, errInvalidRawJSON
	}
	for i++; i < len(raw); i++ {
		switch raw[i] {
		case '\\':
			i++
			if i >= len(raw) {
				return 0, errInvalidRawJSON
			}
		case '"':
			return i + 1, nil
		}
	}
	return 0, errInvalidRawJSON
}

func skipJSONSpace(raw []byte, i int) int {
	for i < len(raw) {
		switch raw[i] {
		case ' ', '\t', '\r', '\n':
			i++
		default:
			return i
		}
	}
	return i
}

func isJSONDelimiter(b byte) bool {
	switch b {
	case ' ', '\t', '\r', '\n', ',', ']', '}':
		return true
	}
	return false
}

// cipherRawMap pairs the raw encrypted JSON of each cipher with its ID.
// It returns nil when the raw JSON and parsed ciphers do not match.
func cipherRawMap(raw []byte, ciphers []api.EncryptedCipher) map[string]json.RawMessage {
	slices, err := cipherRawSlices(raw)
	if err != nil || len(slices) != len(ciphers) {
		return nil
	}
	out := make(map[string]json.RawMessage, len(slices))
	for i := range slices {
		out[ciphers[i].ID] = slices[i]
	}
	return out
}
