package main

import (
	"fmt"
	"strconv"
	"strings"
)

type validationResult struct {
	Status  string
	Message string
}

func validateHSTS(value string) validationResult {
	directives := strings.Split(strings.ToLower(strings.TrimSpace(value)), ";")
	var maxAge *int64
	includeSubdomains := false
	preload := false

	for _, rawDirective := range directives {
		directive := strings.TrimSpace(rawDirective)
		if strings.HasPrefix(directive, "max-age=") {
			parsed, err := strconv.ParseInt(strings.TrimSpace(strings.SplitN(directive, "=", 2)[1]), 10, 64)
			if err != nil {
				return validationResult{"FAIL", fmt.Sprintf("Invalid max-age value: '%s'", directive)}
			}
			maxAge = &parsed
		} else if directive == "includesubdomains" {
			includeSubdomains = true
		} else if directive == "preload" {
			preload = true
		}
	}

	if maxAge == nil {
		return validationResult{"FAIL", "Missing required 'max-age' directive"}
	}
	if *maxAge < 31536000 {
		return validationResult{
			"FAIL",
			fmt.Sprintf("max-age=%ds is less than the recommended 31536000s (1 year)", *maxAge),
		}
	}

	notes := make([]string, 0, 2)
	if !includeSubdomains {
		notes = append(notes, "consider adding 'includeSubDomains'")
	}
	if !preload {
		notes = append(notes, "consider adding 'preload'")
	}

	message := fmt.Sprintf("Valid (max-age=%ds)", *maxAge)
	if len(notes) > 0 {
		return validationResult{"WARN", message + " — " + strings.Join(notes, ", ")}
	}
	return validationResult{"PASS", message}
}

func validateCSP(value string) validationResult {
	policy := strings.ToLower(strings.TrimSpace(value))
	directives := make([]string, 0)
	for _, rawDirective := range strings.Split(policy, ";") {
		if directive := strings.TrimSpace(rawDirective); directive != "" {
			directives = append(directives, directive)
		}
	}

	enforcingDirectives := map[string]bool{
		"default-src": true, "script-src": true, "script-src-elem": true,
		"script-src-attr": true, "style-src": true, "style-src-elem": true,
		"style-src-attr": true, "img-src": true, "connect-src": true,
		"font-src": true, "object-src": true, "media-src": true,
		"frame-src": true, "child-src": true, "worker-src": true,
		"manifest-src": true, "frame-ancestors": true, "base-uri": true,
		"form-action": true, "sandbox": true, "upgrade-insecure-requests": true,
		"block-all-mixed-content": true, "navigate-to": true,
		"trusted-types": true, "require-trusted-types-for": true,
	}

	if len(directives) == 0 {
		return validationResult{"FAIL", "Empty policy does not enforce any restrictions"}
	}

	directiveNames := make(map[string]bool, len(directives))
	hasEnforcingDirective := false
	for _, directive := range directives {
		parts := strings.Fields(directive)
		if len(parts) == 0 {
			continue
		}
		directiveNames[parts[0]] = true
		if enforcingDirectives[parts[0]] {
			hasEnforcingDirective = true
		}
	}
	if !hasEnforcingDirective {
		return validationResult{"FAIL", "Policy contains no recognized enforcing directives"}
	}

	errors := make([]string, 0)
	warnings := make([]string, 0)
	hasUnsafeInline := strings.Contains(policy, "'unsafe-inline'")
	hasUnsafeEval := strings.Contains(policy, "'unsafe-eval'")
	switch {
	case hasUnsafeInline && hasUnsafeEval:
		errors = append(errors, "Contains both 'unsafe-inline' and 'unsafe-eval' — effectively disables XSS protection")
	case hasUnsafeInline:
		warnings = append(warnings, "Contains 'unsafe-inline' — weakens XSS protection for inline scripts/styles")
	case hasUnsafeEval:
		warnings = append(warnings, "Contains 'unsafe-eval' — allows eval() which is a common XSS vector")
	}

	for _, directive := range directives {
		parts := strings.Fields(directive)
		if len(parts) == 0 {
			continue
		}
		if parts[0] == "default-src" && containsString(parts[1:], "*") {
			errors = append(errors, "Wildcard '*' in default-src effectively disables CSP protection")
			break
		}
	}

	for _, directive := range directives {
		parts := strings.Fields(directive)
		if len(parts) == 0 {
			continue
		}
		for _, source := range parts[1:] {
			if source == "http:" || source == "https:" {
				warnings = append(warnings, fmt.Sprintf(
					"Scheme source '%s' in '%s' allows loading from any HTTP(S) origin",
					source, parts[0],
				))
			}
		}
	}

	if !directiveNames["default-src"] {
		warnings = append(warnings, "Missing 'default-src' — fallback behavior is unpredictable across browsers")
	}
	if !directiveNames["script-src"] && !directiveNames["default-src"] {
		warnings = append(warnings, "Missing 'script-src' — no explicit script source control")
	}
	if !directiveNames["frame-ancestors"] {
		warnings = append(warnings, "Missing 'frame-ancestors' — needed to fully replace X-Frame-Options")
	}
	if !directiveNames["base-uri"] {
		warnings = append(warnings, "Missing 'base-uri' — <base> tag can be used to hijack relative URLs")
	}
	if !directiveNames["form-action"] {
		warnings = append(warnings, "Missing 'form-action' — no restriction on where forms can submit")
	}

	if len(errors) > 0 {
		return validationResult{"FAIL", strings.Join(errors, "; ")}
	}
	if len(warnings) > 0 {
		return validationResult{"WARN", "Valid policy present — " + strings.Join(warnings, "; ")}
	}
	return validationResult{"PASS", "Valid policy present"}
}

func validateXContentTypeOptions(value string) validationResult {
	if strings.EqualFold(strings.TrimSpace(value), "nosniff") {
		return validationResult{"PASS", "MIME sniffing disabled"}
	}
	return validationResult{"FAIL", fmt.Sprintf("Invalid value: '%s'. Must be nosniff", value)}
}

func validateXFrameOptions(value string) validationResult {
	normalized := strings.ToLower(strings.TrimSpace(value))
	switch {
	case normalized == "deny":
		return validationResult{"PASS", "Strongest setting — prevents all framing"}
	case normalized == "sameorigin":
		return validationResult{"PASS", "Allows framing from same origin only (sufficient for most sites)"}
	case strings.HasPrefix(normalized, "allow-from"):
		return validationResult{
			"FAIL",
			"'ALLOW-FROM' is obsolete and not supported by modern browsers. Use CSP 'frame-ancestors' instead.",
		}
	default:
		return validationResult{"FAIL", fmt.Sprintf("Invalid value: '%s'. Must be DENY or SAMEORIGIN", value)}
	}
}

func validateReferrerPolicy(value string) validationResult {
	policies := map[string]string{
		"no-referrer":                     "Strongest — sends no referrer",
		"no-referrer-when-downgrade":      "Default browser behavior — no referrer on HTTPS→HTTP",
		"origin":                          "Sends only the origin (scheme+host+port)",
		"origin-when-cross-origin":        "Full URL for same-origin, origin for cross-origin",
		"same-origin":                     "Sends referrer only for same-origin requests",
		"strict-origin":                   "Like origin, but stripped on HTTPS→HTTP downgrade",
		"strict-origin-when-cross-origin": "Like origin-when-cross-origin, stripped on downgrade",
		"unsafe-url":                      "WEAK — sends full URL to all origins",
	}
	normalized := strings.ToLower(strings.TrimSpace(value))
	message, ok := policies[normalized]
	if !ok {
		return validationResult{"FAIL", fmt.Sprintf("Invalid value: '%s'", value)}
	}
	if normalized == "unsafe-url" {
		return validationResult{"FAIL", "Weak policy: " + message}
	}
	return validationResult{"PASS", message}
}

func validatePermissionsPolicy(value string) validationResult {
	value = strings.TrimSpace(value)
	if value == "" {
		return validationResult{"FAIL", "Empty value"}
	}

	directives := make([]string, 0)
	for _, rawDirective := range strings.Split(value, ",") {
		if directive := strings.TrimSpace(rawDirective); directive != "" {
			directives = append(directives, directive)
		}
	}
	for _, directive := range directives {
		parts := strings.SplitN(directive, "=", 2)
		if len(parts) != 2 {
			return validationResult{"FAIL", fmt.Sprintf("Invalid directive syntax: '%s'", directive)}
		}
		allowlist := strings.TrimSpace(parts[1])
		innerValues := []string{}
		if strings.HasPrefix(allowlist, "(") && strings.HasSuffix(allowlist, ")") {
			innerValues = strings.Fields(allowlist[1 : len(allowlist)-1])
		}
		if allowlist == "*" || containsString(innerValues, "*") {
			return validationResult{"FAIL", fmt.Sprintf("'%s' allows all origins (*)", strings.TrimSpace(parts[0]))}
		}
	}

	if len(directives) == 0 {
		return validationResult{"FAIL", "No directives found"}
	}
	if len(directives) < 3 {
		return validationResult{
			"WARN",
			fmt.Sprintf("Policy present with %d directive(s) — consider covering more features", len(directives)),
		}
	}
	return validationResult{"PASS", fmt.Sprintf("Policy present with %d directives", len(directives))}
}

func validateCOOP(value string) validationResult {
	switch strings.ToLower(strings.TrimSpace(value)) {
	case "same-origin":
		return validationResult{"PASS", "Browsing context isolated to the same origin"}
	case "same-origin-allow-popups":
		return validationResult{"WARN", "Allows same-origin popups to retain their opener relationship"}
	default:
		return validationResult{"FAIL", fmt.Sprintf("Invalid value: '%s'", value)}
	}
}

func validateCORP(value string) validationResult {
	switch strings.ToLower(strings.TrimSpace(value)) {
	case "same-origin":
		return validationResult{"PASS", "Resource access restricted to the same origin"}
	case "same-site":
		return validationResult{"WARN", "Resource access allowed to the same site"}
	case "cross-origin":
		return validationResult{"WARN", "Resource access allowed cross-origin"}
	default:
		return validationResult{"FAIL", fmt.Sprintf("Invalid value: '%s'", value)}
	}
}

func validateCOEP(value string) validationResult {
	switch strings.ToLower(strings.TrimSpace(value)) {
	case "require-corp":
		return validationResult{"PASS", "Embedded resources must explicitly permit cross-origin use"}
	case "credentialless":
		return validationResult{"PASS", "Cross-origin no-CORS requests omit credentials"}
	default:
		return validationResult{"FAIL", fmt.Sprintf("Invalid value: '%s'", value)}
	}
}

func containsString(values []string, target string) bool {
	for _, value := range values {
		if value == target {
			return true
		}
	}
	return false
}
