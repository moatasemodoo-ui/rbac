// Package httpx holds the one JSON/error format every route shares.
// Before the merge the three tools each answered errors differently
// (plain text, {error:"..."}, {error:{code,message}}); now it is always
// {"error":{"code":"...","message":"..."}}.
package httpx

import (
	"encoding/json"
	"errors"
	"net/http"
)

type errorBody struct {
	Code    string `json:"code"`
	Message string `json:"message"`
}

func JSON(w http.ResponseWriter, status int, v any) {
	w.Header().Set("Content-Type", "application/json")
	w.WriteHeader(status)
	_ = json.NewEncoder(w).Encode(v)
}

func Error(w http.ResponseWriter, status int, code, message string) {
	JSON(w, status, map[string]errorBody{"error": {Code: code, Message: message}})
}

// Decode reads one JSON object with a size cap and strict fields.
// It returns false after writing the error response itself.
func Decode(w http.ResponseWriter, r *http.Request, maxBytes int64, dst any) bool {
	r.Body = http.MaxBytesReader(w, r.Body, maxBytes)
	dec := json.NewDecoder(r.Body)
	dec.DisallowUnknownFields()
	if err := dec.Decode(dst); err != nil {
		var maxErr *http.MaxBytesError
		if errors.As(err, &maxErr) {
			Error(w, http.StatusRequestEntityTooLarge, "payload_too_large", "request body is too large")
			return false
		}
		Error(w, http.StatusBadRequest, "invalid_request", "request body must be valid JSON matching the contract")
		return false
	}
	return true
}
