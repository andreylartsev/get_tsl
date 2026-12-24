#!/usr/bin/env bash
set -euo pipefail

SCRIPT_DIR="$(cd -- "$(dirname -- "${BASH_SOURCE[0]}")" && pwd)"
CLASSES_DIR="$SCRIPT_DIR/build/classes"

fail() {
    printf 'Ошибка: %s\n' "$1" >&2
    exit 1
}

if [[ -z "${JAVA_CSP_HOME:-}" ]]; then
    fail "переменная окружения JAVA_CSP_HOME не задана; укажите каталог с JAR-файлами JavaCSP"
fi
if [[ ! -d "$JAVA_CSP_HOME" ]]; then
    fail "каталог JAVA_CSP_HOME не найден: $JAVA_CSP_HOME"
fi

for jar in JCSP.jar JCP.jar ASN1P.jar asn1rt.jar JCryptoP.jar; do
    if [[ ! -f "$JAVA_CSP_HOME/$jar" ]]; then
        fail "в JAVA_CSP_HOME отсутствует обязательный файл $jar"
    fi
done

if [[ ! -f "$CLASSES_DIR/ru/example/signature/SignFile.class" ]]; then
    fail "пример не собран; сначала выполните $SCRIPT_DIR/build.sh"
fi

if ! command -v java >/dev/null 2>&1; then
    fail "команда java не найдена; установите OpenJDK 17"
fi

exec java -cp "$CLASSES_DIR:$JAVA_CSP_HOME/*" \
    ru.example.signature.SignFile "$@"
