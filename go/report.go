package main

import (
	"fmt"
	"io"
	"os"
	"strings"
	"time"
	"unicode/utf8"

	"http-check/internal/tlsenum"
)

type colors struct {
	Reset  string
	Bold   string
	Red    string
	Green  string
	Yellow string
	Blue   string
	Cyan   string
	Gray   string
}

func colorsFor(writer io.Writer) colors {
	file, ok := writer.(*os.File)
	if !ok || strings.EqualFold(os.Getenv("TERM"), "dumb") {
		return colors{}
	}
	info, err := file.Stat()
	if err != nil || info.Mode()&os.ModeCharDevice == 0 {
		return colors{}
	}
	return colors{
		Reset:  "\033[0m",
		Bold:   "\033[1m",
		Red:    "\033[91m",
		Green:  "\033[92m",
		Yellow: "\033[93m",
		Blue:   "\033[94m",
		Cyan:   "\033[96m",
		Gray:   "\033[90m",
	}
}

func printReport(writer io.Writer, result fetchResult, findings []finding, verbose bool) {
	color := colorsFor(writer)
	const width = 72
	line := func(character string) {
		fmt.Fprintf(writer, "  %s\n", strings.Repeat(character, width-2))
	}

	fmt.Fprintln(writer)
	fmt.Fprintf(writer, "  %s%s%s\n", color.Bold, strings.Repeat("═", width-2), color.Reset)
	fmt.Fprintf(writer, "  %s  OWASP HTTP Security Header Checker%s\n", color.Bold, color.Reset)
	fmt.Fprintf(writer, "  %s%s%s\n", color.Bold, strings.Repeat("═", width-2), color.Reset)
	fmt.Fprintf(writer, "  Target:      %s%s%s\n", color.Cyan, result.URL, color.Reset)

	if result.Error != "" {
		fmt.Fprintf(writer, "  Status:      %sERROR%s\n", color.Red, color.Reset)
		fmt.Fprintf(writer, "  %s%s%s\n", color.Red, result.Error, color.Reset)
		fmt.Fprintf(writer, "  %s%s%s\n\n", color.Bold, strings.Repeat("═", width-2), color.Reset)
		return
	}

	if result.FinalURL != "" && result.FinalURL != result.URL {
		fmt.Fprintf(writer, "  Final URL:   %s%s%s\n", color.Cyan, result.FinalURL, color.Reset)
	}
	fmt.Fprintf(writer, "  HTTP Code:   %s%d%s\n", color.Blue, result.StatusCode, color.Reset)
	fmt.Fprintf(writer, "  Protocol:    %s%s%s\n", color.Blue, result.Scheme, color.Reset)
	fmt.Fprintf(writer, "  Response:    %.1fms\n", result.ResponseTimeMsec)

	if len(result.RedirectChain) > 0 {
		fmt.Fprint(writer, "  Redirects:   ")
		for index, current := range result.RedirectChain {
			if index > 0 {
				fmt.Fprint(writer, " → ")
			}
			fmt.Fprintf(writer, "%s%d %s%s", color.Gray, current.Status, current.URL, color.Reset)
		}
		fmt.Fprintf(writer, " → %s%d %s%s\n", color.Gray, result.StatusCode, result.FinalURL, color.Reset)
	}

	if result.Scheme == "HTTPS" && result.TLSInfo != nil {
		fmt.Fprintf(writer, "  SSL Subject: %s\n", displayOr(result.TLSInfo.SubjectCN, "N/A"))
		fmt.Fprintf(writer, "  SSL Issuer:  %s\n", displayOr(result.TLSInfo.IssuerCN, "N/A"))
		fmt.Fprintf(writer, "  SSL Valid:   %s — %s\n", result.TLSInfo.NotBefore, result.TLSInfo.NotAfter)
		if len(result.TLSInfo.AltNames) > 0 {
			limit := len(result.TLSInfo.AltNames)
			suffix := ""
			if limit > 5 {
				limit = 5
				suffix = "..."
			}
			fmt.Fprintf(writer, "  SANs:        %s%s\n", strings.Join(result.TLSInfo.AltNames[:limit], ", "), suffix)
		}
	}

	fmt.Fprintf(writer, "  Timestamp:   %s\n", time.Now().Format("2006-01-02 15:04:05"))
	fmt.Fprintf(writer, "  %s%s%s\n", color.Bold, strings.Repeat("═", width-2), color.Reset)

	summary := summarizeFindings(findings)
	passed, failed, warned, errored, total, score := summary.Passed, summary.Failed, summary.Warned, summary.Errored, summary.Total, summary.Score
	scoreColor := color.Red
	if failed == 0 && warned == 0 && errored == 0 {
		scoreColor = color.Green
	} else if failed+errored <= 2 {
		scoreColor = color.Yellow
	}

	fmt.Fprintln(writer)
	fmt.Fprintf(writer, "  %sSUMMARY%s\n", color.Bold, color.Reset)
	line("─")
	fmt.Fprintf(writer, "  Score:         %s%s%d/100%s  (%d/%d passed)\n", scoreColor, color.Bold, score, color.Reset, passed, total)
	fmt.Fprintf(writer, "  %s✓ Passed:       %3d%s\n", color.Green, passed, color.Reset)
	fmt.Fprintf(writer, "  %s✗ Failed/Missing:%3d%s\n", color.Red, failed, color.Reset)
	fmt.Fprintf(writer, "  %s⚠ Warnings:     %3d%s\n", color.Yellow, warned, color.Reset)
	if errored > 0 {
		fmt.Fprintf(writer, "  %s! Errors:       %3d%s\n", color.Red, errored, color.Reset)
	}

	fmt.Fprintln(writer)
	fmt.Fprintf(writer, "  %sDETAILED FINDINGS%s\n", color.Bold, color.Reset)
	line("─")

	type statusStyle struct {
		Icon  string
		Color string
	}
	styles := map[string]statusStyle{
		"PASS":       {fmt.Sprintf("%s✓ PASS %s", color.Green, color.Reset), color.Green},
		"FAIL":       {fmt.Sprintf("%s✗ FAIL %s", color.Red, color.Reset), color.Red},
		"MISSING":    {fmt.Sprintf("%s✗ MISS %s", color.Red, color.Reset), color.Red},
		"WARN":       {fmt.Sprintf("%s⚠ WARN %s", color.Yellow, color.Reset), color.Yellow},
		"DEPRECATED": {fmt.Sprintf("%s⚠ DEPR %s", color.Yellow, color.Reset), color.Yellow},
		"ERROR":      {fmt.Sprintf("%s! ERR  %s", color.Red, color.Reset), color.Red},
		"INFO":       {fmt.Sprintf("%s  INFO %s", color.Gray, color.Reset), color.Gray},
	}

	for _, current := range findings {
		style, ok := styles[current.Status]
		if !ok {
			style = statusStyle{"  ???? ", color.Reset}
		}
		fmt.Fprintln(writer)
		fmt.Fprintf(writer, "  %s %s%s%s\n", style.Icon, color.Bold, current.Header, color.Reset)
		if current.Value != "" {
			maxLength := 80
			if verbose {
				maxLength = 120
			}
			fmt.Fprintf(writer, "       Value: %s%s%s\n", color.Gray, truncate(current.Value, maxLength), color.Reset)
		}
		fmt.Fprintf(writer, "       %s%s%s\n", style.Color, current.Message, color.Reset)
		if current.Status != "PASS" && current.Description != "" {
			fmt.Fprintf(writer, "       %s→ %s%s\n", color.Gray, current.Description, color.Reset)
		}
		if current.Status != "PASS" && current.Recommendation != "" {
			for _, recommendationLine := range strings.Split(current.Recommendation, "\n") {
				fmt.Fprintf(writer, "       %s  %s%s\n", color.Cyan, recommendationLine, color.Reset)
			}
		}
		if current.Status != "PASS" && current.OWASPRef != "" {
			fmt.Fprintf(writer, "       %s  Ref: %s%s\n", color.Gray, current.OWASPRef, color.Reset)
		}
	}

	critical := make([]finding, 0)
	for _, current := range findings {
		if current.Severity == "HIGH" && current.Status != "PASS" {
			critical = append(critical, current)
		}
	}
	if len(critical) > 0 {
		fmt.Fprintln(writer)
		fmt.Fprintf(writer, "  %s%s⚠ CRITICAL REMEDIATION ITEMS%s\n", color.Bold, color.Red, color.Reset)
		line("─")
		for _, current := range critical {
			fmt.Fprintf(writer, "  %s• %s%s: %s\n", color.Red, current.Header, color.Reset, current.Message)
		}
	}

	fmt.Fprintln(writer)
	fmt.Fprintf(writer, "  %s%s%s\n", color.Bold, strings.Repeat("═", width-2), color.Reset)
	fmt.Fprintf(writer, "  %sReferences:%s\n", color.Gray, color.Reset)
	fmt.Fprintf(writer, "  %s  • OWASP Secure Headers Project:  https://owasp.org/www-project-secure-headers/%s\n", color.Gray, color.Reset)
	fmt.Fprintf(writer, "  %s  • OWASP CSP Cheat Sheet:        https://cheatsheetseries.owasp.org/cheatsheets/Content_Security_Policy_Cheat_Sheet.html%s\n", color.Gray, color.Reset)
	fmt.Fprintf(writer, "  %s  • Security Headers Scanner:       https://securityheaders.com/%s\n", color.Gray, color.Reset)
	fmt.Fprintf(writer, "  %s  • Mozilla Observatory:           https://observatory.mozilla.org/%s\n\n", color.Gray, color.Reset)

	if result.OriginalScheme == "HTTP" {
		fmt.Fprintf(writer, "  %s%s⚠  WARNING: Target URL starts with HTTP%s\n", color.Red, color.Bold, color.Reset)
		if result.Scheme == "HTTPS" {
			fmt.Fprintf(writer, "  %s   The initial request is insecure before the HTTPS redirect.%s\n", color.Red, color.Reset)
		} else {
			fmt.Fprintf(writer, "  %s   HSTS and many security features require HTTPS.%s\n", color.Red, color.Reset)
			fmt.Fprintf(writer, "  %s   All HTTP traffic should be redirected to HTTPS.%s\n", color.Red, color.Reset)
		}
		fmt.Fprintln(writer)
	}
}

func summarizeFindings(findings []finding) reportSummary {
	summary := reportSummary{}
	for _, current := range findings {
		if current.Status != "INFO" {
			summary.Total++
		}
		switch current.Status {
		case "PASS":
			summary.Passed++
		case "FAIL", "MISSING":
			summary.Failed++
		case "WARN", "DEPRECATED":
			summary.Warned++
		case "ERROR":
			summary.Errored++
		}
	}
	if summary.Total > 0 {
		summary.Score = summary.Passed * 100 / summary.Total
	}
	return summary
}

func buildJSONReport(result fetchResult, findings []finding, tlsReport *tlsenum.Report) jsonReport {
	report := jsonReport{
		URL:              result.URL,
		OriginalScheme:   result.OriginalScheme,
		Scheme:           result.Scheme,
		FinalURL:         result.FinalURL,
		StatusCode:       result.StatusCode,
		ResponseTimeMsec: result.ResponseTimeMsec,
		RedirectChain:    result.RedirectChain,
		TLSInfo:          result.TLSInfo,
		ResponseHeaders:  result.ResponseHeaders,
		Error:            result.Error,
		Timestamp:        time.Now().Format(time.RFC3339),
		TLS:              tlsReport,
	}
	if result.Error == "" {
		summary := summarizeFindings(findings)
		report.Summary = &summary
		report.Findings = findings
	}
	return report
}

func truncate(value string, maxLength int) string {
	if maxLength <= 0 || utf8.RuneCountInString(value) <= maxLength {
		return value
	}
	if maxLength <= 3 {
		return strings.Repeat(".", maxLength)
	}
	runes := []rune(value)
	return string(runes[:maxLength-3]) + "..."
}

func displayOr(value, fallback string) string {
	if value == "" {
		return fallback
	}
	return value
}
