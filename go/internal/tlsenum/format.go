package tlsenum

import (
	"bytes"
	"fmt"
	"strings"
)

func FormatLocal(local LocalCapabilities) string {
	var buffer bytes.Buffer
	fmt.Fprintf(&buffer, "Go TLS capabilities (%s)\n", local.GoVersion)
	fmt.Fprintln(&buffer, "\nTLS versions")
	for _, version := range local.Versions {
		fmt.Fprintf(&buffer, "  %s (%s)\n", version.Name, version.Hex)
	}
	fmt.Fprintln(&buffer, "\nKey exchange groups")
	for _, group := range local.Groups {
		tag := ""
		if group.HybridPQ {
			tag = " [hybrid post-quantum]"
		} else if group.PostQuantum {
			tag = " [post-quantum]"
		}
		if group.Provider != "" && group.Provider != "crypto/tls" {
			tag += fmt.Sprintf(" [%s]", group.Provider)
		}
		fmt.Fprintf(&buffer, "  %s (%s) - %s%s\n", group.Name, group.Hex, group.Kind, tag)
	}
	if len(local.SignatureSchemes) > 0 {
		fmt.Fprintln(&buffer, "\nSignature schemes")
		for _, scheme := range local.SignatureSchemes {
			tag := ""
			if scheme.PostQuantum {
				tag = " [post-quantum]"
			}
			if scheme.Provider != "" && scheme.Provider != "crypto/tls" {
				tag += fmt.Sprintf(" [%s]", scheme.Provider)
			}
			fmt.Fprintf(&buffer, "  %s (%s) - %s%s\n", scheme.Name, scheme.Hex, scheme.Kind, tag)
		}
	}
	fmt.Fprintln(&buffer, "\nCipher suites")
	for _, cipher := range local.Ciphers {
		status := "secure"
		if cipher.Insecure {
			status = "insecure"
		}
		fmt.Fprintf(&buffer, "  %s (%s) - %s - %s\n", cipher.Name, cipher.Hex, status, strings.Join(cipher.SupportedVersions, ", "))
	}
	if len(local.Notes) > 0 {
		fmt.Fprintln(&buffer, "\nNotes")
		for _, note := range local.Notes {
			fmt.Fprintf(&buffer, "  - %s\n", note)
		}
	}
	return buffer.String()
}

func FormatReport(report *Report) string {
	var buffer bytes.Buffer
	fmt.Fprintf(&buffer, "TLS enumeration for %s\n", report.Target.Address)
	if report.Target.ServerName != "" {
		fmt.Fprintf(&buffer, "SNI: %s\n", report.Target.ServerName)
	}
	fmt.Fprintf(&buffer, "Certificate verification: %t\n", report.Target.VerifyCertificate)
	fmt.Fprintf(&buffer, "Timeout per probe: %s\n", report.Target.Timeout)
	for _, scan := range report.Scans {
		status := "not supported"
		if scan.Supported {
			status = "supported"
		}
		fmt.Fprintf(&buffer, "\n%s (%s): %s", scan.Name, scan.Hex, status)
		if !scan.Supported && scan.Error != "" {
			fmt.Fprintf(&buffer, " - %s", scan.Error)
		}
		fmt.Fprintln(&buffer)
		if len(scan.Ciphers) > 0 {
			fmt.Fprintln(&buffer, "  Cipher suites")
			for _, cipher := range scan.Ciphers {
				if !cipher.Supported {
					continue
				}
				tag := ""
				if cipher.Insecure {
					tag = " [insecure]"
				}
				group := ""
				if cipher.Group != "" {
					group = " via " + cipher.Group
				}
				fmt.Fprintf(&buffer, "    + %s (%s)%s%s\n", cipher.Name, cipher.Hex, group, tag)
			}
		}
		if len(scan.Groups) > 0 {
			fmt.Fprintln(&buffer, "  TLS 1.3 key exchange groups")
			for _, group := range scan.Groups {
				marker := "-"
				if group.Supported {
					marker = "+"
				}
				tag := ""
				if group.HybridPQ {
					tag = " [hybrid post-quantum]"
				} else if group.PostQuantum {
					tag = " [post-quantum]"
				}
				if group.Provider != "" && group.Provider != "crypto/tls" {
					tag += fmt.Sprintf(" [%s]", group.Provider)
				}
				detail := group.Error
				if group.Supported {
					detail = group.Cipher
				}
				if detail == "" {
					fmt.Fprintf(&buffer, "    %s %s (%s)%s\n", marker, group.Name, group.Hex, tag)
				} else {
					fmt.Fprintf(&buffer, "    %s %s (%s)%s - %s\n", marker, group.Name, group.Hex, tag, detail)
				}
			}
		}
	}
	if len(report.Notes) > 0 {
		fmt.Fprintln(&buffer, "\nNotes")
		for _, note := range report.Notes {
			fmt.Fprintf(&buffer, "  - %s\n", note)
		}
	}
	return buffer.String()
}
