package volcenginecertcenter

import (
	"crypto/ed25519"
	"crypto/x509"
	"crypto/x509/pkix"
	"encoding/json"
	"encoding/pem"
	"math/big"
	"net/http"
	"net/http/httptest"
	"strings"
	"testing"
	"time"

	"github.com/volcengine/volcengine-go-sdk/service/certificateservice"
	ve "github.com/volcengine/volcengine-go-sdk/volcengine"
	vesession "github.com/volcengine/volcengine-go-sdk/volcengine/session"
)

func TestUploadCertificate(t *testing.T) {
	pub, key, err := ed25519.GenerateKey(nil)
	if err != nil {
		t.Fatal(err)
	}
	cert := &x509.Certificate{
		SerialNumber: big.NewInt(1),
		Subject:      pkix.Name{CommonName: "example.com"},
		NotBefore:    time.Date(2026, 1, 1, 0, 0, 0, 0, time.UTC),
		NotAfter:     time.Date(2027, 1, 2, 3, 4, 5, 0, time.UTC),
	}
	der, err := x509.CreateCertificate(nil, cert, cert, pub, key)
	if err != nil {
		t.Fatal(err)
	}
	certPEM := string(pem.EncodeToMemory(&pem.Block{Type: "CERTIFICATE", Bytes: der}))
	wantTag := "certimate-example.com-" + cert.NotAfter.Local().Format(time.DateTime)

	for _, scenario := range []struct {
		name   string
		result map[string]string
		wantID string
	}{
		{"new certificate", map[string]string{"InstanceId": "new"}, "new"},
		{"existing certificate", map[string]string{"RepeatId": "existing"}, "existing"},
		{"missing certificate ID", map[string]string{}, ""},
	} {
		t.Run(scenario.name, func(t *testing.T) {
			server := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
				query := r.URL.Query()
				if r.Method != http.MethodPost || query.Get("Action") != "ImportCertificate" || query.Get("Version") != "2024-10-01" {
					t.Error("upload did not use the Certificate Center import endpoint")
				}
				var request certificateservice.ImportCertificateInput
				if err := json.NewDecoder(r.Body).Decode(&request); err != nil {
					t.Errorf("decode upload request: %v", err)
				}
				if request.Repeatable == nil || *request.Repeatable ||
					ve.StringValue(request.ProjectName) != "test-project" || request.CertificateInfo == nil ||
					ve.StringValue(request.CertificateInfo.CertificateChain) != certPEM ||
					ve.StringValue(request.Tag) != wantTag ||
					ve.StringValue(request.CertificateInfo.PrivateKey) != "test-key" {
					t.Error("unexpected upload payload or duplicate policy")
				}
				w.Header().Set("Content-Type", "application/json")
				if err := json.NewEncoder(w).Encode(map[string]any{"ResponseMetadata": map[string]string{"RequestId": "test"}, "Result": scenario.result}); err != nil {
					t.Errorf("respond to import request: %v", err)
				}
			}))
			defer server.Close()

			manager, err := NewCertmgr(&CertmgrConfig{ProjectName: "test-project"})
			if err != nil {
				t.Fatal(err)
			}
			config := ve.NewConfig().WithAkSk("test", "test").WithRegion("cn-beijing").WithEndpoint(server.URL)
			session, err := vesession.NewSession(config)
			if err != nil {
				t.Fatal(err)
			}
			manager.sdkClient = certificateservice.New(session, config)
			result, err := manager.Upload(t.Context(), certPEM, "test-key")
			if scenario.wantID == "" {
				if err == nil || !strings.Contains(err.Error(), "empty certificate id") || result != nil {
					t.Fatalf("expected an empty ID to fail, got %v, %v", result, err)
				}
				return
			}
			if err != nil || result == nil || result.CertId != scenario.wantID {
				t.Fatalf("upload returned %v, %v, want %q", result, err, scenario.wantID)
			}
		})
	}
}

func TestUploadRejectsInvalidCertificate(t *testing.T) {
	manager := &Certmgr{}
	if result, err := manager.Upload(t.Context(), "invalid", "test-key"); err == nil || !strings.Contains(err.Error(), "failed to parse certificate") || result != nil {
		t.Fatalf("invalid certificate returned %v, %v", result, err)
	}
}
