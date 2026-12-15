# policies/policy.rego
package security

import rego.v1

# ===================================================================
# ПРАВИЛО ALLOW (Разрешение)
# ===================================================================
# Если массив deny пуст (нет ни одной блокировки), правило allow = true.
# В CI с флагом --fail это означает, что пайплайн проходит успешно.
allow if {
    count(deny) == 0
}

# ===================================================================
# ПРАВИЛО 1: Блокировка уязвимостей уровня CRITICAL или HIGH
# (на основе JSON-отчёта сканера Trivy)
# ===================================================================
# Угроза: известные уязвимости высокого уровня позволяют скомпрометировать
# контейнер, получить доступ к данным или выполнить произвольный код.
deny contains msg if {
    vuln := input.Results[_].Vulnerabilities[_]
    vuln.Severity == "CRITICAL"
    msg := sprintf(
        "ОБНАРУЖЕНА УЯЗВИМОСТЬ КРИТИЧЕСКОГО УРОВНЯ: %s (пакет: %s)",
        [vuln.VulnerabilityID, vuln.PkgName],
    )
}

deny contains msg if {
    vuln := input.Results[_].Vulnerabilities[_]
    vuln.Severity == "HIGH"
    msg := sprintf(
        "ОБНАРУЖЕНА УЯЗВИМОСТЬ ВЫСОКОГО УРОВНЯ: %s (пакет: %s)",
        [vuln.VulnerabilityID, vuln.PkgName],
    )
}

# ===================================================================
# ПРАВИЛО 2: Блокировка запуска контейнера от суперпользователя root
# (проверка метаданных образа / Dockerfile)
# ===================================================================
# Угроза: запуск от root нарушает принцип наименьших привилегий (ФСТЭК)
# и повышает риск container escape в случае компрометации приложения.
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
# (на основе JSON-файла CycloneDX SBOM)
# ===================================================================
# Угроза: GPL-3.0 / AGPL-3.0 в проприетарном/государственном продукте
# могут потребовать раскрытия исходного кода всего продукта.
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
# (проверка input.config.ExposedPorts)
# ===================================================================
# Угроза/требование: non-root контейнер не может биндить порты < 1024
# (например, 80, 443, 22) без дополнительных capabilities (CAP_NET_BIND_SERVICE).
# Использование таких портов нарушает принцип наименьших привилегий.
# Разрешаем только порты >= 1024 (например, 8080/tcp, 8443/tcp).
deny contains msg if {
    # Стандартный формат Docker/OCI: объект вида {"80/tcp": {}, "8080/tcp": {}}
    some port_spec, _ in input.config.ExposedPorts
    port_num := to_number(split(port_spec, "/")[0])
    port_num < 1024
    msg := sprintf(
        "ЗАПРЕЩЁН ПРИВИЛЕГИРОВАННЫЙ ПОРТ: %s (порт < 1024). Non-root контейнер должен использовать порты >= 1024",
        [port_spec],
    )
}

# Дополнительно поддерживаем случай, если ExposedPorts передан как массив
# строк/чисел, например: ["80/tcp", "8080/tcp"] или [80, 8080]
deny contains msg if {
    is_array(input.config.ExposedPorts)
    some port_item in input.config.ExposedPorts
    port_spec := tostring(port_item)
    port_num := to_number(split(port_spec, "/")[0])
    port_num < 1024
    msg := sprintf(
        "ЗАПРЕЩЁН ПРИВИЛЕГИРОВАННЫЙ ПОРТ: %s (порт < 1024). Non-root контейнер должен использовать порты >= 1024",
        [port_spec],
    )
}

# ===================================================================
# ПРАВИЛО 5: Запрет тега :latest и нефиксированных тегов образа
# (deny / warn)
# ===================================================================
# Угроза: тег :latest (или отсутствие тега, что означает неявный :latest)
# делает сборку невоспроизводимой и может внезапно подтянуть уязвимый
# или несовместимый образ. Для аттестации и стабильности нужен фиксированный
# тег версии (например, 1.2.3) или digest @sha256:...
#
# Собираем все возможные ссылки на образ из метаданных:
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

# Вспомогательное правило: тег latest или тег отсутствует (неявный latest).
# Если образ зафиксирован по digest (@sha256:...), считаем его безопасным.
unpinned_or_latest(ref) if {
    not contains(ref, "@sha256:")
    no_digest := split(ref, "@")[0]
    parts := split(no_digest, "/")
    last := parts[count(parts) - 1]
    not contains(last, ":")
}

unpinned_or_latest(ref) if {
    not contains(ref, "@sha256:")
    no_digest := split(ref, "@")[0]
    parts := split(no_digest, "/")
    last := parts[count(parts) - 1]
    contains(last, ":")
    tag := split(last, ":")[1]
    tag == "latest"
}

# Проверка прямого поля Tag == "latest"
unpinned_tag_direct if {
    input.config.Tag == "latest"
}

unpinned_tag_direct if {
    input.Tag == "latest"
}

# Блокировка (deny): не допускаем сборку на нефиксированных тегах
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

# Предупреждение (warn): дублируем в отдельный набор для мягкого режима
# и для наглядности в логах CI (если команда решит не блокировать, а предупреждать,
# можно убрать deny-блоки выше и оставить только warn).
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