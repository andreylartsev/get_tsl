#!/usr/bin/env bash
set -euo pipefail

SCRIPT_DIR="$(cd -- "$(dirname -- "${BASH_SOURCE[0]}")" && pwd)"
BUILD_DIR="$SCRIPT_DIR/build"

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

if ! command -v javac >/dev/null 2>&1; then
    fail "команда javac не найдена; установите OpenJDK 17"
fi

rm -rf "$BUILD_DIR"
mkdir -p "$BUILD_DIR/classes"

javac --release 17 -encoding UTF-8 \
    -cp "$JAVA_CSP_HOME/*" \
    -d "$BUILD_DIR/classes" \
    "$SCRIPT_DIR/src/ru/example/signature/SignFile.java"

printf 'Сборка завершена: %s\n' "$BUILD_DIR/classes"
