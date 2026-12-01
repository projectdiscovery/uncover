package shodan

import (
	"encoding/json"
	"testing"

	"github.com/stretchr/testify/require"
)

func TestShodanMatchToResult(t *testing.T) {
	var matches []map[string]interface{}
	err := json.Unmarshal([]byte(`[
		{"ip_str":"1.2.3.4","port":443,"hostnames":["a.example.com","b.example.com"]},
		{"ip_str":null,"port":null,"hostnames":null},
		{"ip_str":5,"port":"80","hostnames":"x"},
		{}
	]`), &matches)
	require.NoError(t, err)

	got := shodanMatchToResult("shodan", matches[0])
	require.Equal(t, "1.2.3.4", got.IP)
	require.Equal(t, 443, got.Port)
	require.Equal(t, "b.example.com", got.Host)

	for _, match := range matches[1:] {
		require.NotPanics(t, func() { shodanMatchToResult("shodan", match) })
	}
	got = shodanMatchToResult("shodan", matches[1])
	require.Empty(t, got.IP)
	require.Zero(t, got.Port)
}
