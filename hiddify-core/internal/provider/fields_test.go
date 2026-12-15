package provider

import (
	"net/http/httptest"
	"strings"
	"testing"

	"github.com/stretchr/testify/require"
)

func TestDecodeStrings(t *testing.T) {
	decode := func(body, contentType string) (string, bool) {
		r := httptest.NewRequest("POST", "/", strings.NewReader(body))
		r.Header.Set("Content-Type", contentType)
		var value string
		ok := DecodeStrings(r, map[string]*string{"key": &value})
		return value, ok
	}
	v, ok := decode(`{"key":"hi"}`, "application/json; charset=utf-8")
	require.True(t, ok)
	require.Equal(t, "hi", v)
	for _, invalid := range []string{
		`[]`, `{`, `{"Key":"wrong"}`, `{"key":"a","key":"b"}`, `{"key":null}`, `{"key":""}`, `{"key":true}`, `{"key":"a"} {}`, `{notjson}`,
	} {
		_, ok = decode(invalid, "application/json")
		require.False(t, ok, invalid)
	}
	_, ok = decode(`{"key":"hi"}`, "text/plain")
	require.False(t, ok)
}
