package main

import (
	"bytes"
	"crypto/ecdsa"
	"crypto/elliptic"
	"crypto/rand"
	"crypto/tls"
	"crypto/x509"
	"crypto/x509/pkix"
	"encoding/json"
	"encoding/pem"
	"errors"
	"math/big"
	"net"
	"net/http"
	"strings"
	"testing"
	"time"
)

var validSecurityHeaders = map[string]string{
	"Strict-Transport-Security": "max-age=31536000; includeSubDomains; preload",
	"Content-Security-Policy": "default-src 'self'; script-src 'self'; frame-ancestors 'none'; " +
		"base-uri 'self'; form-action 'self'",
	"X-Content-Type-Options":       "nosniff",
	"X-Frame-Options":              "DENY",
	"Referrer-Policy":              "no-referrer",
	"Permissions-Policy":           "camera=(), microphone=(), geolocation=()",
	"Cross-Origin-Opener-Policy":   "same-origin",
	"Cross-Origin-Resource-Policy": "same-origin",
	"Cross-Origin-Embedder-Policy": "require-corp",
}

func TestEverySecurityValidatorReturnsKnownStatus(t *testing.T) {
	for _, definition := range securityHeaders {
		definition := definition
		t.Run(definition.Name, func(t *testing.T) {
			result := definition.Validate(validSecurityHeaders[definition.Name])
			if result.Status != "PASS" && result.Status != "WARN" && result.Status != "FAIL" {
				t.Fatalf("unexpected status %q", result.Status)
			}
			if result.Message == "" {
				t.Fatal("validator returned an empty message")
			}
		})
	}
}

func TestValidSecurityHeadersAllPass(t *testing.T) {
	headers := make(http.Header)
	for name, value := range validSecurityHeaders {
		headers.Set(name, value)
	}
	headers.Set("Cache-Control", "no-store")

	findings := analyzeHeaders(fetchResult{Scheme: "HTTPS", ResponseHeaders: headers})
	for name := range validSecurityHeaders {
		current := requireFinding(t, findings, name)
		if current.Status != "PASS" {
			t.Errorf("%s status = %s, message = %s", name, current.Status, current.Message)
		}
	}
}

func TestCSPValidation(t *testing.T) {
	tests := []struct {
		name        string
		value       string
		wantStatus  string
		wantMessage string
	}{
		{"empty", "", "FAIL", "Empty policy"},
		{"non-enforcing", "report-uri /csp", "FAIL", "no recognized enforcing directives"},
		{"weak", "default-src 'self'; script-src 'unsafe-inline'", "WARN", "unsafe-inline"},
		{"wildcard", "default-src *; frame-ancestors 'none'; base-uri 'self'; form-action 'self'", "FAIL", "Wildcard"},
	}
	for _, test := range tests {
		t.Run(test.name, func(t *testing.T) {
			result := validateCSP(test.value)
			if result.Status != test.wantStatus {
				t.Fatalf("status = %s, want %s", result.Status, test.wantStatus)
			}
			if !strings.Contains(result.Message, test.wantMessage) {
				t.Fatalf("message %q does not contain %q", result.Message, test.wantMessage)
			}
		})
	}
}

func TestHSTSWithoutMaxAgeIsHighSeverityFailure(t *testing.T) {
	headers := make(http.Header)
	headers.Set("Strict-Transport-Security", "includeSubDomains")
	current := requireFinding(t, analyzeHeaders(fetchResult{
		Scheme:          "HTTPS",
		ResponseHeaders: headers,
	}), "Strict-Transport-Security")

	if current.Status != "FAIL" || current.Severity != "HIGH" {
		t.Fatalf("finding = %#v", current)
	}
}

func TestHSTSDeliveredOverHTTPFailsScan(t *testing.T) {
	headers := make(http.Header)
	for name, value := range validSecurityHeaders {
		headers.Set(name, value)
	}
	headers.Set("Cache-Control", "no-store")
	result := fetchResult{Scheme: "HTTP", ResponseHeaders: headers}
	findings := analyzeHeaders(result)
	current := requireFinding(t, findings, "Strict-Transport-Security")

	if current.Status != "FAIL" || current.Severity != "HIGH" {
		t.Fatalf("finding = %#v", current)
	}
	if !strings.Contains(current.Message, "insecure HTTP") {
		t.Fatalf("message = %q", current.Message)
	}
	if code := exitCodeFor(result, findings); code != 1 {
		t.Fatalf("exit code = %d, want 1", code)
	}
}

func TestPermissionsPolicyRejectsWildcards(t *testing.T) {
	for _, value := range []string{
		"camera=*, microphone=(), geolocation=()",
		"camera=(*), microphone=(), geolocation=()",
	} {
		result := validatePermissionsPolicy(value)
		if result.Status != "FAIL" || !strings.Contains(result.Message, "allows all origins") {
			t.Errorf("value %q produced %#v", value, result)
		}
	}
}

func TestCacheControlRequiresExactUnqualifiedDirective(t *testing.T) {
	invalidValues := []string{
		"public, x-no-store=1",
		"public, no-cacheable",
		"no-store=1",
		`no-cache="Set-Cookie"`,
		`private="Set-Cookie, Authorization"`,
	}
	for _, value := range invalidValues {
		t.Run(value, func(t *testing.T) {
			headers := make(http.Header)
			headers.Set("Cache-Control", value)
			current := requireFinding(t, analyzeHeaders(fetchResult{ResponseHeaders: headers}), "Cache-Control")
			if current.Status != "WARN" {
				t.Fatalf("status = %s, want WARN", current.Status)
			}
		})
	}

	for _, value := range []string{"NO-STORE", "public, no-cache"} {
		t.Run(value, func(t *testing.T) {
			headers := make(http.Header)
			headers.Set("Cache-Control", value)
			current := requireFinding(t, analyzeHeaders(fetchResult{ResponseHeaders: headers}), "Cache-Control")
			if current.Status != "PASS" {
				t.Fatalf("status = %s, want PASS", current.Status)
			}
		})
	}
}

func TestXSSProtectionStatuses(t *testing.T) {
	tests := []struct {
		value  string
		status string
	}{
		{"0", "INFO"},
		{"1; mode=block", "DEPRECATED"},
	}
	for _, test := range tests {
		headers := make(http.Header)
		headers.Set("X-XSS-Protection", test.value)
		current := requireFinding(t, analyzeHeaders(fetchResult{ResponseHeaders: headers}), "X-XSS-Protection")
		if current.Status != test.status {
			t.Errorf("value %q status = %s, want %s", test.value, current.Status, test.status)
		}
	}
}

func TestNormalizeURL(t *testing.T) {
	tests := map[string]string{
		"example.com":           "https://example.com",
		" HTTPS://example.com ": "HTTPS://example.com",
		"http://example.com":    "http://example.com",
	}
	for input, want := range tests {
		if got := normalizeURL(input); got != want {
			t.Errorf("normalizeURL(%q) = %q, want %q", input, got, want)
		}
	}
}

func TestParseCLIAcceptsOptionsAfterURL(t *testing.T) {
	options, help, err := parseCLI([]string{
		"example.com", "-v", "--method", "GET", "-t", "5",
		"--no-redirects", "--no-verify-ssl", "--user-agent=test-agent",
	})
	if err != nil {
		t.Fatal(err)
	}
	if help {
		t.Fatal("unexpected help result")
	}
	if options.Fetch.URL != "https://example.com" || options.Fetch.Method != "GET" {
		t.Fatalf("options = %#v", options)
	}
	if options.Fetch.Timeout != 5*time.Second || options.Fetch.FollowRedirects || options.Fetch.VerifyTLS {
		t.Fatalf("options = %#v", options)
	}
	if !options.Verbose || options.Fetch.UserAgent != "test-agent" {
		t.Fatalf("options = %#v", options)
	}
}

func TestParseCLIRejectsNonpositiveTimeout(t *testing.T) {
	for _, value := range []string{"0", "-1"} {
		_, _, err := parseCLI([]string{"example.com", "--timeout", value})
		if err == nil || !strings.Contains(err.Error(), "greater than zero") {
			t.Fatalf("value %q error = %v", value, err)
		}
	}
}

func TestParseCLITLSEnumerationOptions(t *testing.T) {
	options, help, err := parseCLI([]string{
		"example.com", "--tls-enum", "--json",
		"--tls-versions=tls1.2,tls1.3", "--tls-timeout", "3",
		"--tls-servername", "www.example.com", "--tls-verify-cert",
		"--tls-no-insecure", "--no-tls13-ciphers", "--no-tls-groups",
	})
	if err != nil {
		t.Fatal(err)
	}
	if help || !options.TLSEnumerate || !options.JSON || !options.TLSVerifyCert {
		t.Fatalf("options = %#v", options)
	}
	if options.TLSVersions != "tls1.2,tls1.3" || options.TLSTimeout != 3*time.Second {
		t.Fatalf("options = %#v", options)
	}
	if options.TLSServerName != "www.example.com" || options.TLSIncludeInsecure || options.TLSProbeCiphers || options.TLSProbeGroups {
		t.Fatalf("options = %#v", options)
	}
	if _, _, err := parseCLI([]string{"example.com", "--tls-json"}); err == nil {
		t.Fatal("expected --tls-json to be rejected")
	}
	for _, flag := range []string{"--tls-enum-all", "--tlsenum-all"} {
		allOptions, _, err := parseCLI([]string{"example.com", flag})
		if err != nil {
			t.Fatalf("parseCLI(%s): %v", flag, err)
		}
		if !allOptions.TLSEnumerate || !allOptions.TLSIncludeAllGroups {
			t.Fatalf("%s options = %#v", flag, allOptions)
		}
	}
}

func TestRunJSONOutputIsValidJSON(t *testing.T) {
	var stdout, stderr bytes.Buffer
	if code := run([]string{"--tls-local", "--json"}, &stdout, &stderr, "http-check"); code != 0 {
		t.Fatalf("--tls-local --json exit code = %d, stderr = %s", code, stderr.String())
	}
	var local map[string]any
	if err := json.Unmarshal(stdout.Bytes(), &local); err != nil {
		t.Fatalf("--tls-local --json output is not valid JSON: %v\n%s", err, stdout.String())
	}
	if _, ok := local["key_exchange_groups"]; !ok {
		t.Fatalf("local JSON missing key_exchange_groups: %s", stdout.String())
	}

	server, _ := startLocalServer(t, true, http.HandlerFunc(func(writer http.ResponseWriter, request *http.Request) {
		for name, value := range validSecurityHeaders {
			writer.Header().Set(name, value)
		}
		writer.Header().Set("Cache-Control", "no-store")
		writer.WriteHeader(http.StatusOK)
	}))

	stdout.Reset()
	stderr.Reset()
	if code := run([]string{server.URL, "--no-verify-ssl", "--json"}, &stdout, &stderr, "http-check"); code != 0 {
		t.Fatalf("HTTP --json exit code = %d, stderr = %s", code, stderr.String())
	}
	var httpOnly map[string]any
	if err := json.Unmarshal(stdout.Bytes(), &httpOnly); err != nil {
		t.Fatalf("HTTP --json output is not valid JSON: %v\n%s", err, stdout.String())
	}
	if _, ok := httpOnly["findings"]; !ok {
		t.Fatalf("HTTP JSON missing findings: %s", stdout.String())
	}
	if _, ok := httpOnly["summary"]; !ok {
		t.Fatalf("HTTP JSON missing summary: %s", stdout.String())
	}
	if _, ok := httpOnly["tls"]; ok {
		t.Fatalf("HTTP-only JSON should omit tls: %s", stdout.String())
	}

	stdout.Reset()
	stderr.Reset()
	if code := run([]string{
		server.URL, "--no-verify-ssl", "--tls-enum",
		"--tls-versions", "tls1.3", "--no-tls13-ciphers", "--json",
	}, &stdout, &stderr, "http-check"); code != 0 {
		t.Fatalf("HTTP+TLS --json exit code = %d, stderr = %s", code, stderr.String())
	}
	var combined map[string]any
	if err := json.Unmarshal(stdout.Bytes(), &combined); err != nil {
		t.Fatalf("HTTP+TLS --json output is not valid JSON: %v\n%s", err, stdout.String())
	}
	if _, ok := combined["findings"]; !ok {
		t.Fatalf("combined JSON missing findings: %s", stdout.String())
	}
	tlsSection, ok := combined["tls"].(map[string]any)
	if !ok {
		t.Fatalf("combined JSON missing tls: %s", stdout.String())
	}
	scans, ok := tlsSection["scans"].([]any)
	if !ok || len(scans) != 1 {
		t.Fatalf("unexpected tls scans: %#v", tlsSection["scans"])
	}
	defaultGroups, ok := scans[0].(map[string]any)["key_exchange_groups"].([]any)
	if !ok || len(defaultGroups) == 0 {
		t.Fatalf("expected supported key_exchange_groups in default JSON: %#v", scans[0])
	}
	for _, entry := range defaultGroups {
		if !entry.(map[string]any)["supported"].(bool) {
			t.Fatalf("default --tls-enum --json should omit unsupported groups: %#v", entry)
		}
	}

	stdout.Reset()
	stderr.Reset()
	if code := run([]string{
		server.URL, "--no-verify-ssl", "--tls-enum-all",
		"--tls-versions", "tls1.3", "--no-tls13-ciphers", "--json",
	}, &stdout, &stderr, "http-check"); code != 0 {
		t.Fatalf("HTTP+TLS --tls-enum-all --json exit code = %d, stderr = %s", code, stderr.String())
	}
	var combinedAll map[string]any
	if err := json.Unmarshal(stdout.Bytes(), &combinedAll); err != nil {
		t.Fatalf("HTTP+TLS --tls-enum-all --json output is not valid JSON: %v\n%s", err, stdout.String())
	}
	allGroups := combinedAll["tls"].(map[string]any)["scans"].([]any)[0].(map[string]any)["key_exchange_groups"].([]any)
	if len(allGroups) <= len(defaultGroups) {
		t.Fatalf("--tls-enum-all groups (%d) should exceed default supported groups (%d)", len(allGroups), len(defaultGroups))
	}
}

func TestRunTLSLocalDoesNotRequireURL(t *testing.T) {
	var stdout, stderr bytes.Buffer
	if code := run([]string{"--tls-local"}, &stdout, &stderr, "http-check"); code != 0 {
		t.Fatalf("exit code = %d, stderr = %s", code, stderr.String())
	}
	output := stdout.String()
	for _, want := range []string{
		"Go TLS capabilities",
		"X25519MLKEM768",
		"SecP256r1MLKEM768",
		"SecP384r1MLKEM1024",
		"MLKEM1024",
		"MLDSA44",
		"MLDSA65",
		"MLDSA87",
	} {
		if !strings.Contains(output, want) {
			t.Fatalf("output missing %q:\n%s", want, output)
		}
	}
}

func TestFetchUsesFinalSchemeAfterRedirect(t *testing.T) {
	tlsServer, trustedClient := startLocalServer(t, true, http.HandlerFunc(func(writer http.ResponseWriter, request *http.Request) {
		if request.Method != http.MethodHead {
			t.Errorf("method = %s, want HEAD", request.Method)
		}
		if request.UserAgent() != "test-agent" {
			t.Errorf("user agent = %q", request.UserAgent())
		}
		writer.Header().Set("Strict-Transport-Security", validSecurityHeaders["Strict-Transport-Security"])
		writer.WriteHeader(http.StatusOK)
	}))

	redirectServer, _ := startLocalServer(t, false, http.HandlerFunc(func(writer http.ResponseWriter, request *http.Request) {
		http.Redirect(writer, request, tlsServer.URL, http.StatusMovedPermanently)
	}))

	result := fetchHeadersWithClient(fetchOptions{
		URL:             redirectServer.URL,
		Timeout:         2 * time.Second,
		FollowRedirects: true,
		UserAgent:       "test-agent",
		Method:          http.MethodHead,
		VerifyTLS:       true,
	}, trustedClient)

	if result.Error != "" {
		t.Fatal(result.Error)
	}
	if result.OriginalScheme != "HTTP" || result.Scheme != "HTTPS" {
		t.Fatalf("schemes = %s -> %s", result.OriginalScheme, result.Scheme)
	}
	if result.FinalURL != tlsServer.URL || len(result.RedirectChain) != 1 {
		t.Fatalf("redirect result = %#v", result)
	}
	if result.TLSInfo == nil || result.TLSInfo.NotAfter == "" {
		t.Fatalf("TLS info = %#v", result.TLSInfo)
	}
	current := requireFinding(t, analyzeHeaders(result), "Strict-Transport-Security")
	if current.Status != "PASS" {
		t.Fatalf("HSTS finding = %#v", current)
	}
}

func TestFetchCanStopAtInitialRedirect(t *testing.T) {
	server, client := startLocalServer(t, false, http.HandlerFunc(func(writer http.ResponseWriter, request *http.Request) {
		http.Redirect(writer, request, "https://example.com/", http.StatusMovedPermanently)
	}))

	result := fetchHeadersWithClient(fetchOptions{
		URL:             server.URL,
		Timeout:         2 * time.Second,
		FollowRedirects: false,
		UserAgent:       "test-agent",
		Method:          http.MethodHead,
		VerifyTLS:       true,
	}, client)

	if result.Error != "" || result.StatusCode != http.StatusMovedPermanently {
		t.Fatalf("result = %#v", result)
	}
	if result.Scheme != "HTTP" || len(result.RedirectChain) != 0 {
		t.Fatalf("result = %#v", result)
	}
}

func TestEnumerateTLSUsesURLTarget(t *testing.T) {
	server, _ := startLocalServer(t, true, http.HandlerFunc(func(writer http.ResponseWriter, request *http.Request) {
		writer.WriteHeader(http.StatusOK)
	}))
	options := cliOptions{
		TLSVersions:        "tls1.3",
		TLSTimeout:         2 * time.Second,
		TLSIncludeInsecure: false,
		TLSProbeCiphers:    false,
		TLSProbeGroups:     true,
	}
	report, err := enumerateTLS(server.URL, options)
	if err != nil {
		t.Fatal(err)
	}
	if report.Target.Address != strings.TrimPrefix(server.URL, "https://") {
		t.Fatalf("target = %#v", report.Target)
	}
	if len(report.Scans) != 1 || report.Scans[0].Name != "TLS 1.3" {
		t.Fatalf("scans = %#v", report.Scans)
	}
}

func TestFetchRejectsNonpositiveTimeoutWithoutRequest(t *testing.T) {
	result := fetchHeadersWithClient(fetchOptions{
		URL:     "http://127.0.0.1",
		Timeout: 0,
		Method:  http.MethodHead,
	}, http.DefaultClient)
	if result.Error != "Timeout must be greater than zero" {
		t.Fatalf("error = %q", result.Error)
	}
}

func TestExitCodes(t *testing.T) {
	if code := exitCodeFor(fetchResult{Error: "connection failed"}, nil); code != 2 {
		t.Fatalf("request error code = %d", code)
	}
	if code := exitCodeFor(fetchResult{}, []finding{{Status: "ERROR"}}); code != 1 {
		t.Fatalf("validation error code = %d", code)
	}
	if code := exitCodeFor(fetchResult{}, []finding{{Status: "PASS"}, {Status: "WARN"}}); code != 0 {
		t.Fatalf("successful code = %d", code)
	}
}

func TestInfoFindingDoesNotReduceReportScore(t *testing.T) {
	var output bytes.Buffer
	printReport(&output, fetchResult{
		URL:              "https://example.com",
		OriginalScheme:   "HTTPS",
		Scheme:           "HTTPS",
		StatusCode:       http.StatusOK,
		FinalURL:         "https://example.com",
		ResponseTimeMsec: 1,
	}, []finding{
		{Header: "Test-Pass", Status: "PASS", Message: "valid", Severity: "NONE"},
		{Header: "Test-Info", Status: "INFO", Message: "informational", Severity: "NONE"},
	}, false)

	if !strings.Contains(output.String(), "100/100") || !strings.Contains(output.String(), "(1/1 passed)") {
		t.Fatalf("report did not contain expected score:\n%s", output.String())
	}
}

func TestRunHelpAndInvalidURL(t *testing.T) {
	var stdout, stderr bytes.Buffer
	if code := run([]string{"--help"}, &stdout, &stderr, "http-check"); code != 0 {
		t.Fatalf("help exit code = %d", code)
	}
	if !strings.Contains(stdout.String(), "Usage: http-check") {
		t.Fatalf("help output = %q", stdout.String())
	}

	stdout.Reset()
	stderr.Reset()
	if code := run([]string{"https://"}, &stdout, &stderr, "http-check"); code != 1 {
		t.Fatalf("invalid URL exit code = %d", code)
	}
}

func requireFinding(t *testing.T, findings []finding, header string) finding {
	t.Helper()
	for _, current := range findings {
		if current.Header == header {
			return current
		}
	}
	t.Fatalf("finding for %s not found", header)
	return finding{}
}

type localServer struct {
	URL    string
	server *http.Server
}

func startLocalServer(t *testing.T, useTLS bool, handler http.Handler) (*localServer, *http.Client) {
	t.Helper()
	listener, err := net.Listen("tcp", "127.0.0.1:0")
	if err != nil {
		t.Fatal(err)
	}

	client := &http.Client{}
	scheme := "http"
	if useTLS {
		certificate, certificateDER := newTestCertificate(t)
		listener = tls.NewListener(listener, &tls.Config{
			Certificates: []tls.Certificate{certificate},
			MinVersion:   tls.VersionTLS12,
		})
		roots := x509.NewCertPool()
		parsedCertificate, err := x509.ParseCertificate(certificateDER)
		if err != nil {
			t.Fatal(err)
		}
		roots.AddCert(parsedCertificate)
		client.Transport = &http.Transport{TLSClientConfig: &tls.Config{
			RootCAs:    roots,
			MinVersion: tls.VersionTLS12,
		}}
		scheme = "https"
	}

	server := &http.Server{Handler: handler}
	local := &localServer{
		URL:    scheme + "://" + listener.Addr().String(),
		server: server,
	}
	go func() {
		if serveErr := server.Serve(listener); serveErr != nil && !errors.Is(serveErr, http.ErrServerClosed) {
			t.Errorf("local server failed: %v", serveErr)
		}
	}()
	t.Cleanup(func() {
		if closeErr := local.server.Close(); closeErr != nil {
			t.Errorf("closing local server: %v", closeErr)
		}
	})
	return local, client
}

func newTestCertificate(t *testing.T) (tls.Certificate, []byte) {
	t.Helper()
	privateKey, err := ecdsa.GenerateKey(elliptic.P256(), rand.Reader)
	if err != nil {
		t.Fatal(err)
	}
	template := &x509.Certificate{
		SerialNumber: big.NewInt(1),
		Subject:      pkix.Name{CommonName: "localhost"},
		Issuer:       pkix.Name{CommonName: "Test CA"},
		NotBefore:    time.Now().Add(-time.Hour),
		NotAfter:     time.Now().Add(time.Hour),
		KeyUsage:     x509.KeyUsageDigitalSignature,
		ExtKeyUsage:  []x509.ExtKeyUsage{x509.ExtKeyUsageServerAuth},
		IPAddresses:  []net.IP{net.ParseIP("127.0.0.1")},
		DNSNames:     []string{"localhost"},
	}
	certificateDER, err := x509.CreateCertificate(rand.Reader, template, template, &privateKey.PublicKey, privateKey)
	if err != nil {
		t.Fatal(err)
	}
	privateKeyDER, err := x509.MarshalPKCS8PrivateKey(privateKey)
	if err != nil {
		t.Fatal(err)
	}
	certificatePEM := pem.EncodeToMemory(&pem.Block{Type: "CERTIFICATE", Bytes: certificateDER})
	privateKeyPEM := pem.EncodeToMemory(&pem.Block{Type: "PRIVATE KEY", Bytes: privateKeyDER})
	certificate, err := tls.X509KeyPair(certificatePEM, privateKeyPEM)
	if err != nil {
		t.Fatal(err)
	}
	return certificate, certificateDER
}
