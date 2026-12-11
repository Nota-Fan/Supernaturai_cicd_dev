package security

default allow = true

# Блокируем сборку, если Trivy нашел критические уязвимости (CRITICAL)
deny[msg] {
    result := input.Results[_]
    vuln := result.Vulnerabilities[_]
    vuln.Severity == "CRITICAL"
    msg := sprintf("БЛОКИРОВКА: критическая уязвимость %s в пакете %s", [vuln.VulnerabilityID, vuln.PkgName])
}
