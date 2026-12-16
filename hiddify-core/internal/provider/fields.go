package provider

import (
	"encoding/json"
	"io"
	"mime"
	"net/http"
)

// DecodeStrings accepts one JSON object. Only exact allowlisted field names
// and nonempty strings are valid. The caller checks which fields are required.
func DecodeStrings(r *http.Request, fields map[string]*string) bool {
	typ, _, err := mime.ParseMediaType(r.Header.Get("Content-Type"))
	if err != nil || typ != "application/json" {
		return false
	}
	dec := json.NewDecoder(r.Body)
	if t, err := dec.Token(); err != nil || t != json.Delim('{') {
		return false
	}

	for dec.More() {
		key, err := dec.Token()
		if err != nil {
			return false
		}
		name, _ := key.(string)
		dest, ok := fields[name]
		if !ok || dec.Decode(dest) != nil || *dest == "" {
			return false
		}
		delete(fields, name)
	}
	if _, err := dec.Token(); err != nil || dec.Decode(new(any)) != io.EOF {
		return false
	}
	return true
}
