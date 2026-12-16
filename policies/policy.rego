package security

import rego.v1

# ===================================================================
# ПРАВИЛО ALLOW (Разрешение)
# ===================================================================
allow if {
    count(deny) == 0
}

# ===================================================================
# ПРАВИЛО 1: Блокировка уязвимостей уровня CRITICAL или HIGH
# ===================================================================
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
        "ОБНАРУЖЕНА УЯЗВИМОСТЬ ВЫСОКОГО УРОВНЯ: %s (пакет: %s)",
        [vuln.VulnerabilityID, vuln.PkgName],
    )
}

# ===================================================================
# ПРАВИЛО 2: Блокировка запуска контейнера от суперпользователя root
# ===================================================================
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


# ===================================================================
# ПРАВИЛО 4: Контроль портов — запрет привилегированных портов (< 1024)
# ===================================================================
deny contains msg if {
    some port_spec, _ in input.config.ExposedPorts
    port_num := to_number(split(port_spec, "/")[0])
    port_num < 1024
    msg := sprintf(
        "ЗАПРЕЩЁН ПРИВИЛЕГИРОВАННЫЙ ПОРТ: %s (порт < 1024). Non-root контейнер должен использовать порты >= 1024",
        [port_spec],
    )
}

deny contains msg if {
    is_array(input.config.ExposedPorts)
    some port_item in input.config.ExposedPorts
    # ИСПРАВЛЕНО: в Rego нет tostring, используем sprintf("%v", ...)
    port_spec := sprintf("%v", [port_item])
    port_num := to_number(split(port_spec, "/")[0])
    port_num < 1024
    msg := sprintf(
        "ЗАПРЕЩЁН ПРИВИЛЕГИРОВАННЫЙ ПОРТ: %s (порт < 1024). Non-root контейнер должен использовать порты >= 1024",
        [port_spec],
    )
}

# ===================================================================
# ПРАВИЛО 5: Запрет тега :latest и нефиксированных тегов образа
# ===================================================================
image_refs contains ref if {
    ref := input.config.Image
}

image_refs contains ref if {
    ref := input.Image
}

image_refs contains ref if {
    ref := input.image
}

image_refs contains ref if {
    ref := input.RepoTags[_]
}

unpinned_or_latest(ref) if {
    ref != ""
    not contains(ref, "@sha256:")
    no_digest := split(ref, "@")[0]
    parts := split(no_digest, "/")
    last := parts[count(parts) - 1]
    not contains(last, ":")
}

unpinned_or_latest(ref) if {
    ref != ""
    not contains(ref, "@sha256:")
    no_digest := split(ref, "@")[0]
    parts := split(no_digest, "/")
    last := parts[count(parts) - 1]
    contains(last, ":")
    tag := split(last, ":")[1]
    tag == "latest"
}


unpinned_tag_direct if {
    input.config.Tag == "latest"
}

unpinned_tag_direct if {
    input.Tag == "latest"
}

deny contains msg if {
    some ref in image_refs
    unpinned_or_latest(ref)
    msg := sprintf(
        "ЗАПРЕЩЁН НЕФИКСИРОВАННЫЙ ТЕГ ОБРАЗА (:latest или тег не указан): %s. Используйте конкретную версию (например, 1.2.3) или digest @sha256:...",
        [ref],
    )
}

deny contains msg if {
    unpinned_tag_direct
    msg := "ЗАПРЕЩЁН ТЕГ :latest в метаданных образа. Укажите фиксированный тег версии"
}

warn contains msg if {
    some ref in image_refs
    unpinned_or_latest(ref)
    msg := sprintf(
        "ПРЕДУПРЕЖДЕНИЕ: образ использует нефиксированный тег (:latest или без тега): %s",
        [ref],
    )
}

warn contains msg if {
    unpinned_tag_direct
    msg := "ПРЕДУПРЕЖДЕНИЕ: в метаданных образа указан тег :latest"
}