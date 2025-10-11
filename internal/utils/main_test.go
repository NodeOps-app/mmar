package utils

import (
	"errors"
	"fmt"
	"testing"
)

func TestParseBackend(t *testing.T) {
	type HostPort struct {
		host string
		port string
		err  error
	}
	testCases := map[string]HostPort{
		// Valid cases
		"https://abcd.com": {
			host: "abcd.com",
			port: "443",
			err:  nil,
		},
		"http://example.com": {
			host: "example.com",
			port: "80",
			err:  nil,
		},
		"http://localhost:3000": {
			host: "localhost",
			port: "3000",
			err:  nil,
		},
		"https://api.example.com:8443": {
			host: "api.example.com",
			port: "8443",
			err:  nil,
		},
		"localhost:1234": {
			host: "localhost",
			port: "1234",
			err:  nil,
		},
		"api.example.com": {
			host: "api.example.com",
			port: "80",
			err:  nil,
		},
		"192.168.1.100:8080": {
			host: "192.168.1.100",
			port: "8080",
			err:  nil,
		},
		":8080": {
			host: "0.0.0.0",
			port: "8080",
			err:  nil,
		},
		"::8080": {
			host: "[::]",
			port: "8080",
			err:  nil,
		},
		":3000": {
			host: "0.0.0.0",
			port: "3000",
			err:  nil,
		},
		"::443": {
			host: "[::]",
			port: "443",
			err:  nil,
		},

		// Error cases
		"": {
			host: "",
			port: "",
			err:  ErrInvalidBackendEmpty,
		},
		"https://": {
			host: "",
			port: "",
			err:  ErrInvalidURLEmptyHostname,
		},
		"http://": {
			host: "",
			port: "",
			err:  ErrInvalidURLEmptyHostname,
		},
		"invalid hostname": {
			host: "",
			port: "",
			err:  ErrInvalidHostnameSpaces,
		},
		"host with spaces": {
			host: "",
			port: "",
			err:  ErrInvalidHostnameSpaces,
		},
		":": {
			host: "",
			port: "",
			err:  fmt.Errorf("%w: empty port", ErrInvalidHostnamePortFormat),
		},
		"::": {
			host: "",
			port: "",
			err:  fmt.Errorf("%w: empty port", ErrInvalidHostnamePortFormat),
		},
	}

	for input, expected := range testCases {
		host, port, err := ParseBackend(input)

		// Check error
		if expected.err != nil {
			if err == nil {
				t.Errorf("ParseBackend(%q) expected error %v, got nil", input, expected.err)
				continue
			}
			// For error constants, use errors.Is
			if errors.Is(expected.err, ErrInvalidBackendEmpty) ||
				errors.Is(expected.err, ErrInvalidURLEmptyHostname) ||
				errors.Is(expected.err, ErrInvalidHostnameSpaces) {
				if !errors.Is(err, expected.err) {
					t.Errorf("ParseBackend(%q) expected error %v, got %v", input, expected.err, err)
					continue
				}
			} else {
				// For wrapped errors, check error message
				if err.Error() != expected.err.Error() {
					t.Errorf("ParseBackend(%q) expected error %v, got %v", input, expected.err, err)
					continue
				}
			}
			// For error cases, host and port should be empty
			if host != "" || port != "" {
				t.Errorf("ParseBackend(%q) with error should return empty host/port, got host=%q port=%q", input, host, port)
			}
		} else {
			if err != nil {
				t.Errorf("ParseBackend(%q) expected no error, got %v", input, err)
				continue
			}
			if host != expected.host {
				t.Errorf("ParseBackend(%q) host: got %q, want %q", input, host, expected.host)
			}
			if port != expected.port {
				t.Errorf("ParseBackend(%q) port: got %q, want %q", input, port, expected.port)
			}
		}
	}
}
