package security

import rego.v1

# ===================================================================
# ПРАВИЛО ALLOW (Разрешение)
# ===================================================================
# Если массив deny пуст (нет ни одной строчки с ошибкой), 
# то правило allow возвращает true. 
# CI с флагом --fail проверяет это правило: если false -> пайплайн красный.
allow if {
    count(deny) == 0
}

# ===================================================================
# ПРАВИЛО 1: Блокировка уязвимостей уровня CRITICAL или HIGH
# ===================================================================
# (Работает с trivy-report.json)
deny contains msg if {
    vuln := input.Results[_].Vulnerabilities[_]
    vuln.Severity == "CRITICAL"
    msg := sprintf(
        "ОБНАРУЖЕНА УЯЗВИМОСТЬ КРИТИЧЕСКОГО УРОВНЯ: %s (пакет: %s)",
        [vuln.VulnerabilityID, vuln.PkgName],
    )
}

warn contains msg if {
    vuln := input.Results[_].Vulnerabilities[_]
    vuln.Severity == "HIGH"
    msg := sprintf(
        "Предупреждение (HIGH CVE): %s (пакет: %s)",
        [vuln.VulnerabilityID, vuln.PkgName],
    )
}

# ===================================================================
# ПРАВИЛО 2: Блокировка запуска контейнера от суперпользователя root
# ===================================================================
# ВНИМАНИЕ: Это правило сработает, только если в OPA передадут JSON 
# с метаданными Docker-образа (input.config.User).
deny contains msg if {
    input.config.User == ""
    msg := "КОНТЕЙНЕР ЗАПУСКАЕТСЯ ОТ ROOT: поле User не задано (по умолчанию root)"
}

deny contains msg if {
    input.config.User == "root"
    msg := "КОНТЕЙНЕР ЗАПУСКАЕТСЯ ОТ ROOT: явно указан пользователь root"
}

deny contains msg if {
    input.config.User == "0"
    msg := "КОНТЕЙНЕР ЗАПУСКАЕТСЯ ОТ ROOT: указан UID 0"
}

deny contains msg if {
    startswith(input.config.User, "root:")
    msg := "КОНТЕЙНЕР ЗАПУСКАЕТСЯ ОТ ROOT: указан пользователь root с группой"
}

# ===================================================================
# ПРАВИЛО 3: Блокировка запрещённых копилефтных лицензий
# ===================================================================
# ВНИМАНИЕ: Это правило сработает, только если в OPA передадут 
# JSON от CycloneDX SBOM.
forbidden_licenses := {
    "GPL-3.0",
    "GPL-3.0-only",
    "GPL-3.0-or-later",
    "AGPL-3.0",
    "AGPL-3.0-only",
    "AGPL-3.0-or-later",
}

deny contains msg if {
    component := input.components[_]
    startswith(component.purl, "pkg:pypi/")
    license := component.licenses[_]
    license_id := license.license.id
    forbidden_licenses[license_id]
    msg := sprintf(
        "ЗАПРЕЩЁННАЯ ЛИЦЕНЗИЯ: компонент '%s' использует лицензию '%s'",
        [component.name, license_id],
    )
}
