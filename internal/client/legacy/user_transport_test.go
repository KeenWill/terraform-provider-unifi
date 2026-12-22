package legacy

import (
	"context"
	"encoding/json"
	"errors"
	"io"
	"net/http"
	"net/http/httptest"
	"os"
	"strings"
	"testing"

	"github.com/filipowm/go-unifi/unifi"
)

func TestFingerprintVariants(t *testing.T) {
	for _, value := range []string{`1908`, `"1908"`, `null`, `""`, `0`} {
		payload := []byte(`{"meta":{"rc":"ok"},"data":[{"_id":"000123","dev_id_override":` + value + `} ]}`)
		normalized, err := normalizeUserResponse(payload)
		if err != nil {
			t.Fatal(err)
		}
		var response struct {
			Data []unifi.User `json:"data"`
		}
		if err := json.Unmarshal(normalized, &response); err != nil {
			t.Fatal(err)
		}
		if response.Data[0].ID != "000123" {
			t.Fatal("converted opaque ID")
		}
		expected := 0
		if strings.Contains(value, "1908") {
			expected = 1908
		}
		if response.Data[0].DevIdOverride != expected {
			t.Fatal("wrong fingerprint")
		}
	}
	for _, value := range []string{`"secret"`, `"1.5"`, `"-1"`, `"9999999999999999999999999999999"`} {
		_, err := normalizeUserResponse([]byte(`{"data":[{"dev_id_override":` + value + `}]}`))
		if err == nil || strings.Contains(err.Error(), "secret") {
			t.Fatalf("error %v", err)
		}
	}
}

func TestUserTransportReplaysNetwork11AndNestedCreate(t *testing.T) {
	payload, err := os.ReadFile("testdata/network11/configured-users.json")
	if err != nil {
		t.Fatal(err)
	}
	for _, path := range []string{"/proxy/network/api/s/default/rest/user", "/proxy/network/api/s/default/stat/user/02:00:00:00:00:11", "/proxy/network/api/s/default/group/user", "/proxy/network/api/s/default/cmd/stamgr"} {
		t.Run(path, func(t *testing.T) {
			responsePayload := payload
			if strings.HasSuffix(path, "group/user") {
				responsePayload = []byte(`{"meta":{"rc":"ok"},"data":[` + string(payload) + `]}`)
			}
			server := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) { _, _ = w.Write(responsePayload) }))
			defer server.Close()
			client := &http.Client{Transport: &UserCompatibilityTransport{Next: server.Client().Transport}}
			request, err := http.NewRequestWithContext(context.Background(), http.MethodGet, server.URL+path, nil)
			if err != nil {
				t.Fatal(err)
			}
			response, err := client.Do(request)
			if err != nil {
				t.Fatal(err)
			}
			defer response.Body.Close()
			if strings.HasSuffix(path, "group/user") {
				var envelope struct {
					Data []struct {
						Data []unifi.User `json:"data"`
					} `json:"data"`
				}
				if err := json.NewDecoder(response.Body).Decode(&envelope); err != nil {
					t.Fatal(err)
				}
				if envelope.Data[0].Data[0].DevIdOverride != 1908 {
					t.Fatal("nested decode failed")
				}
			} else {
				var envelope struct {
					Data []unifi.User `json:"data"`
				}
				if err := json.NewDecoder(response.Body).Decode(&envelope); err != nil {
					t.Fatal(err)
				}
				if envelope.Data[0].DevIdOverride != 1908 {
					t.Fatal("decode failed")
				}
			}
		})
	}
}

type usersFixture struct {
	users []unifi.User
	err   error
	site  string
}

func (f *usersFixture) ListUser(_ context.Context, site string) ([]unifi.User, error) {
	f.site = site
	return f.users, f.err
}

func TestConfiguredIdentityIsScopedAndUnambiguous(t *testing.T) {
	fixture := &usersFixture{users: []unifi.User{{ID: "configured", MAC: "02:00:00:00:00:aa", Name: "same"}, {ID: "other", MAC: "02:00:00:00:00:bb", Name: "same"}}}
	user, err := ConfiguredUserByMAC(context.Background(), fixture, "site-a", "02:00:00:00:00:AA")
	if err != nil || user.ID != "configured" || fixture.site != "site-a" {
		t.Fatalf("%v %v", user, err)
	}
	fixture.users = append(fixture.users, fixture.users[0])
	if _, err := ConfiguredUserByMAC(context.Background(), fixture, "site-a", "02:00:00:00:00:aa"); err == nil {
		t.Fatal("accepted duplicate")
	}
	fixture.err = errors.New("unauthorized")
	if _, err := ConfiguredUserByMAC(context.Background(), fixture, "site-a", "02:00:00:00:00:aa"); !errors.Is(err, fixture.err) {
		t.Fatal("lost auth error")
	}
}

func TestFingerprintDeleteAcknowledgement(t *testing.T) {
	for _, payload := range []string{"", "null"} {
		t.Run("body="+payload, func(t *testing.T) {
			server := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
				if r.Method != http.MethodDelete {
					t.Errorf("method = %s", r.Method)
				}
				_, _ = w.Write([]byte(payload))
			}))
			defer server.Close()
			client := &http.Client{Transport: &UserCompatibilityTransport{Next: server.Client().Transport}}
			request, err := http.NewRequestWithContext(context.Background(), http.MethodDelete, server.URL+"/v2/api/site/default/station/02:00:00:00:00:11/fingerprint_override", nil)
			if err != nil {
				t.Fatal(err)
			}
			response, err := client.Do(request)
			if err != nil {
				t.Fatal(err)
			}
			defer response.Body.Close()
			body, err := io.ReadAll(response.Body)
			if err != nil {
				t.Fatal(err)
			}
			if string(body) != payload {
				t.Fatalf("acknowledgement changed: %q", body)
			}
		})
	}
}

func TestFingerprintAcknowledgementDoesNotHideErrors(t *testing.T) {
	for _, tc := range []struct {
		name, method, path, body string
		status                   int
		wantError                bool
	}{
		{"malformed delete", http.MethodDelete, "/v2/api/site/default/station/mac/fingerprint_override", "{", 200, true},
		{"empty update", http.MethodPut, "/v2/api/site/default/station/mac/fingerprint_override", "", 200, true},
		{"empty user read", http.MethodGet, "/api/s/default/rest/user", "", 200, true},
		{"unauthorized", http.MethodDelete, "/v2/api/site/default/station/mac/fingerprint_override", "denied", 401, false},
	} {
		t.Run(tc.name, func(t *testing.T) {
			server := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
				w.WriteHeader(tc.status)
				_, _ = w.Write([]byte(tc.body))
			}))
			defer server.Close()
			client := &http.Client{Transport: &UserCompatibilityTransport{Next: server.Client().Transport}}
			req, err := http.NewRequestWithContext(context.Background(), tc.method, server.URL+tc.path, nil)
			if err != nil {
				t.Fatal(err)
			}
			resp, err := client.Do(req)
			if tc.wantError {
				if err == nil {
					resp.Body.Close()
					t.Fatal("accepted malformed object response")
				}
				return
			}
			if err != nil {
				t.Fatal(err)
			}
			defer resp.Body.Close()
			body, err := io.ReadAll(resp.Body)
			if err != nil {
				t.Fatal(err)
			}
			if resp.StatusCode != tc.status || string(body) != tc.body {
				t.Fatal("lost controller error")
			}
		})
	}
}

// Exercise the SDK that consumes the adapter, including its error handler.
func TestSDKFingerprintClear(t *testing.T) {
	for _, tc := range []struct {
		name, body string
		status     int
		wantError  bool
	}{
		{"empty", "", 200, false},
		{"null", "null", 200, false},
		{"malformed", "{", 200, true},
		{"unauthorized", "{}", 401, true},
	} {
		t.Run(tc.name, func(t *testing.T) {
			server := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
				if r.URL.Path == "/" {
					return
				}
				if r.Method != http.MethodDelete || !strings.HasSuffix(r.URL.Path, "/fingerprint_override") {
					t.Errorf("unexpected request %s %s", r.Method, r.URL.Path)
				}
				w.WriteHeader(tc.status)
				_, _ = w.Write([]byte(tc.body))
			}))
			defer server.Close()
			client, err := unifi.NewBareClient(&unifi.ClientConfig{
				URL: server.URL, APIKey: "synthetic",
				HttpRoundTripperProvider: func() http.RoundTripper {
					return &UserCompatibilityTransport{Next: server.Client().Transport}
				},
			})
			if err != nil {
				t.Fatal(err)
			}
			err = client.OverrideUserFingerprint(context.Background(), "default", "02:00:00:00:00:11", 0)
			if (err != nil) != tc.wantError {
				t.Fatalf("clear error = %v, wantError = %t", err, tc.wantError)
			}
		})
	}
}
