package security

import rego.v1

default allow := false

allow if {
    count(deny) == 0
}

# Блокируем сборку, если Trivy нашел критические уязвимости (CRITICAL)
deny contains msg if {
    result := input.Results[_]
    vuln := result.Vulnerabilities[_]
    vuln.Severity == "CRITICAL"
    msg := sprintf("БЛОКИРОВКА: критическая уязвимость %s в пакете %s", [vuln.VulnerabilityID, vuln.PkgName])
}
