# Работа с нативными ключевыми контейнерами КриптоПро из Java

Статья описывает практическую интеграцию Java-приложения с нативными ключевыми контейнерами КриптоПро на диске (`HDIMAGE`) через КриптоПро JavaCSP 5.0 R3. Целевая среда: Linux x86_64, JDK 17, установленный КриптоПро CSP 5.0 R3 и библиотеки КриптоПро JavaCSP 5.0 R3.

**!! Примеры кода даны __как есть__ и требуют проверки перед использованием.**

В область статьи входят:

- получение доступа к ключевому контейнеру `HDIMAGE` из Java;
- перечисление доступных контейнеров и выбор нужного алиаса;
- получение закрытого ключа, сертификата и цепочки сертификатов;
- формирование и проверка подписи по ГОСТ Р 34.10-2012;
- шифрование и расшифрование сообщения CMS через `EnvelopedSignature`;
- запуск сервиса от отдельного пользователя и передача пароля через systemd-credential.

В область статьи не входят хранилища доверенных сертификатов и списков отзыва `uCA` и `mCA`, настройка TLS и установка КриптоПро CSP. Хранилища `uCA`/`mCA` обновляет утилита [`update_ca_from_tsl`](../update_ca_from_tsl/README.md); она не создаёт ключевые контейнеры, не импортирует закрытые ключи и не связывает сертификат удостоверяющего центра с закрытым ключом.

## Терминология и границы

`HDIMAGE` — нативный ключевой контейнер КриптоПро на диске. На Linux контейнеры пользователя размещаются в иерархии `/var/opt/cprocsp/keys`. Контейнер может содержать закрытый ключ и связанный с ним сертификат (обычно с цепочкой промежуточных сертификатов). Наличие сертификата в контейнере не гарантируется: закрытый ключ может быть доступен, даже если `KeyStore.getCertificate` возвращает `null`.

JavaCSP не копирует закрытый ключ в обычный Java-объект в открытом виде. `PrivateKey`, полученный из `KeyStore`, является дескриптором: криптографическую операцию по нему выполняет нативный провайдер КриптоПро. Экспортировать такой ключ в файл или другую программу штатными средствами нельзя.

Не следует путать ключевой контейнер с хранилищем доверенных сертификатов. Сертификаты удостоверяющих центров и списки отзыва, опубликованные `get_tsl` и импортированные `update_ca_from_tsl`, находятся в `uCA` или `mCA` и используются для проверки доверия. Они не являются содержимым ключевого контейнера и не заменяют установку личного сертификата и закрытого ключа.

## Требования к окружению

| Компонент | Требование |
|---|---|
| Операционная система | Linux x86_64 |
| КриптоПро CSP | 5.0 R3, архитектура x86_64 |
| КриптоПро JavaCSP | 5.0 R3, дистрибутив для Java 11 и выше (суффикс `-A`) |
| JDK | JDK 17 |
| Учётная запись | Отдельный пользователь ОС — владелец ключевых контейнеров |
| Лицензия | Действующая лицензия КриптоПро CSP и, при необходимости, JavaCSP для серверной ОС |

Установка JavaCSP в каталог JRE для Java 11 и выше не требуется: JAR-файлы добавляются в classpath, а провайдеры регистрируются в приложении. Для Java 8 применяется отдельная установка через `setup_console.sh`; этот сценарий здесь не рассматривается.

Проверить версию Java:

```bash
java -version
```

Проверить наличие действующей лицензии JavaCSP:

```bash
java -cp '/opt/cryptopro/java-csp/*' ru.CryptoPro.JCSP.JCSPLicense -required
```

Путь `/opt/cryptopro/java-csp` в примерах — каталог, куда администратор скопировал JAR-файлы из дистрибутива JavaCSP. Замените его на фактический путь.

## Зависимости и classpath

Рекомендуется сохранить все JAR-файлы из каталога дистрибутива JavaCSP в одном каталоге и подключать их целиком. Не следует вручную выбирать отдельные файлы, переименовывать их или распаковывать классы в fat JAR: JavaCSP и его JNI-библиотеки рассчитаны на использование неизменённых JAR-файлов.

Для примеров из статьи нужны следующие группы файлов:

| Назначение | Файлы |
|---|---|
| Провайдер `JCSP`, `KeyStore`, `Signature` | `JCSP.jar`, `JCP.jar`, `ASN1P.jar`, `asn1rt.jar` |
| Провайдер шифрования `CryptoProvider` | `JCryptoP.jar` |
| CMS-конверт `EnvelopedSignature` | `AdES-core.jar`, `CAdES.jar` |
| Зависимости CAdES | `bcprov-jdk15on-1.60.jar`, `bcpkix-jdk15on-1.60.jar` в версии из комплекта JavaCSP |
| Проверка отозванности сертификатов (при необходимости) | `JCPRevCheck.jar`, `JCPRevTools.jar` |
| TLS (вне области статьи) | `cpSSL.jar`, `sspiSSL.jar` |

Версии BouncyCastle и других зависимостей должны соответствовать руководству JavaCSP 5.0 R3 и комплекту поставки. Не заменяйте их произвольными версиями из других источников.

Нативные библиотеки КриптоПро CSP (`libcapi10.so.4`, другие библиотеки из `/opt/cprocsp/lib/amd64`) и JNI-библиотека JavaCSP (`libcspjni.so`) должны быть доступны загрузчику разделяемых библиотек. Если библиотека `libcspjni.so` из дистрибутива JavaCSP находится не в системном каталоге, добавьте её каталог в `LD_LIBRARY_PATH` или в `-Djava.library.path`. Точный путь зависит от способа установки дистрибутива.

Пример запуска приложения:

```bash
/usr/lib/jvm/java-17-openjdk-amd64/bin/java \
  -cp '/opt/cryptopro/java-csp/*:/opt/smev/lib/*' \
  ru.example.CryptoProService
```

## Инициализация провайдеров

Классы в примерах приведены без объявления `package`; разместите их в одном пакете приложения или используйте приведённые имена как основу для собственных классов.

Провайдеры следует регистрировать до создания объектов `KeyStore`, `Signature`, `Cipher` и CMS. Для примеров достаточно `JCSP` и `CryptoProvider`. Провайдер `RevCheck` нужен только для операций проверки цепочек сертификатов и отозванности, которые в статью не входят.

```java
import java.security.Security;
import ru.CryptoPro.Crypto.CryptoProvider;
import ru.CryptoPro.JCSP.JCSP;

public final class CryptoProProviders {

    private CryptoProProviders() {
    }

    public static synchronized void init() {
        System.setProperty("ru.CryptoPro.defaultProv", JCSP.PROVIDER_NAME);
        if (Security.getProvider(JCSP.PROVIDER_NAME) == null) {
            Security.addProvider(new JCSP());
        }
        if (Security.getProvider(CryptoProvider.PROVIDER_NAME) == null) {
            Security.addProvider(new CryptoProvider());
        }
    }
}
```

Свойство `ru.CryptoPro.defaultProv` задаёт провайдер по умолчанию для библиотеки CAdES и должно быть установлено до первого создания CMS-объекта. Если приложение одновременно использует JCP и JCSP, не полагайтесь на провайдер по умолчанию: явно передавайте имя провайдера в `getInstance`, а для CAdES учитывайте, что свойство действует на процесс целиком.

Повторный вызов `CryptoProProviders.init()` безопасен: уже зарегистрированные провайдеры повторно не добавляются.

## Перечисление контейнеров и получение ключа

Метод `aliases()` возвращает строковые имена, по которым `KeyStore` находит контейнеры. Формат алиаса зависит от версии КриптоПро и способа создания контейнера; в нём может присутствовать путь вида `HDIMAGE\...`. Не следует угадывать алиас по отображаемому имени контейнера: конкретный алиас нужно получить перечислением и закрепить в конфигурации сервиса.

```java
import java.io.IOException;
import java.security.GeneralSecurityException;
import java.security.KeyStore;
import java.util.Collections;
import java.util.List;
import ru.CryptoPro.JCSP.JCSP;

public final class NativeKeyStore {

    private NativeKeyStore() {
    }

    public static List<String> aliases() throws GeneralSecurityException, IOException {
        KeyStore keyStore = KeyStore.getInstance(JCSP.HD_STORE_NAME, JCSP.PROVIDER_NAME);
        keyStore.load(null, null);
        return Collections.list(keyStore.aliases());
    }
}
```

Пароль контейнера передаётся в `getKey`. Для неинтерактивного сервиса нельзя использовать вариант с запросом пароля через графическое окно: пароль должен быть заранее прочитан из защищённого источника. При неверном пароле `getKey` выбрасывает `UnrecoverableKeyException`; сообщение об ошибке не должно содержать пароль.

```java
import java.io.IOException;
import java.security.GeneralSecurityException;
import java.security.Key;
import java.security.KeyStore;
import java.security.KeyStoreException;
import java.security.PrivateKey;
import java.security.UnrecoverableKeyException;
import java.security.cert.Certificate;
import java.security.cert.CertificateException;
import java.security.cert.X509Certificate;
import ru.CryptoPro.JCSP.JCSP;

public record NativeKeyMaterial(
        PrivateKey privateKey,
        X509Certificate certificate,
        Certificate[] chain
) {

    public static NativeKeyMaterial load(String alias, char[] password)
            throws GeneralSecurityException, IOException {
        KeyStore keyStore = KeyStore.getInstance(JCSP.HD_STORE_NAME, JCSP.PROVIDER_NAME);
        keyStore.load(null, null);

        if (!keyStore.containsAlias(alias)) {
            throw new KeyStoreException("Ключевой контейнер с указанным алиасом не найден");
        }

        Key key;
        try {
            key = keyStore.getKey(alias, password);
        } catch (UnrecoverableKeyException e) {
            throw new KeyStoreException(
                    "Не удалось получить закрытый ключ: проверьте пароль и алиас", e);
        }
        if (!(key instanceof PrivateKey privateKey)) {
            throw new KeyStoreException("Алиас не содержит закрытый ключ");
        }

        Certificate certificate = keyStore.getCertificate(alias);
        if (!(certificate instanceof X509Certificate x509Certificate)) {
            throw new CertificateException("В контейнере отсутствует сертификат X.509");
        }

        Certificate[] chain = keyStore.getCertificateChain(alias);
        if (chain == null || chain.length == 0) {
            chain = new Certificate[] {x509Certificate};
        }

        return new NativeKeyMaterial(privateKey, x509Certificate, chain);
    }
}
```

Если `getCertificate` вернул `null`, закрытый ключ может оставаться доступным для подписи, но для проверки подписи и CMS потребуется отдельно получить подходящий сертификат. Приведённый пример намеренно завершается ошибкой, чтобы сервис не начал работать с неполной парой «ключ — сертификат». Не следует подставлять в эту проверку первый попавшийся сертификат из `uCA`: он должен соответствовать закрытому ключу контейнера.

### Чтение пароля из systemd-credential

В примере пароль читается из файла, который systemd предоставляет сервису через `LoadCredential`. Каталог, на который указывает переменная `CREDENTIALS_DIRECTORY`, доступен только процессу сервиса. Файл должен содержать пароль одной строкой и не должен быть доступен другим пользователям ОС; перевод строки в конце файла не учитывается.

```java
import java.io.IOException;
import java.io.Reader;
import java.nio.charset.StandardCharsets;
import java.nio.file.Files;
import java.nio.file.Path;
import java.util.Arrays;

public final class SystemdCredentialPassword {

    private SystemdCredentialPassword() {
    }

    public static char[] read(String credentialName) throws IOException {
        String credentialsDirectory = System.getenv("CREDENTIALS_DIRECTORY");
        if (credentialsDirectory == null || credentialsDirectory.isBlank()) {
            throw new IllegalStateException("Каталог учётных данных systemd не задан");
        }

        try (Reader reader = Files.newBufferedReader(
                Path.of(credentialsDirectory, credentialName), StandardCharsets.UTF_8)) {
            char[] buffer = new char[64];
            int length = 0;
            int symbol;
            while ((symbol = reader.read()) != -1) {
                if (symbol == '\n' || symbol == '\r') {
                    break;
                }
                if (length == buffer.length) {
                    char[] expanded = Arrays.copyOf(buffer, buffer.length * 2);
                    Arrays.fill(buffer, '\0');
                    buffer = expanded;
                }
                buffer[length++] = (char) symbol;
            }
            char[] password = Arrays.copyOf(buffer, length);
            Arrays.fill(buffer, '\0');
            return password;
        }
    }
}
```

Промежуточный буфер очищается до возврата результата; возвращённый массив `char[]` нужно очистить после использования.

```java
char[] password = SystemdCredentialPassword.read("key-container-password");
try {
    NativeKeyMaterial material = NativeKeyMaterial.load("<алиас>", password);
} finally {
    java.util.Arrays.fill(password, '\0');
}
```

Если сервис запускается не через systemd, замените источник пароля на другой защищённый механизм (например, файл с правами `0600` у сервисного пользователя или хранилище секретов). Не передавайте пароль аргументом командной строки и не сохраняйте его в `EnvironmentFile` или `Environment=`: значения переменных окружения и аргументы процесса доступны другим способам наблюдения за процессами.

## Подпись и проверка подписи

Для ГОСТ Р 34.10-2012 с хэшированием ГОСТ Р 34.11-2012 (256 бит) документированное имя алгоритма в JavaCSP:

```text
GOST3411_2012_256withGOST3410_2012_256
```

Для варианта 512 бит:

```text
GOST3411_2012_512withGOST3410_2012_512
```

```java
import java.security.GeneralSecurityException;
import java.security.PrivateKey;
import java.security.Signature;
import java.security.cert.X509Certificate;
import ru.CryptoPro.JCSP.JCSP;

public final class GostSignature {

    private static final String SIGN_2012_256 =
            "GOST3411_2012_256withGOST3410_2012_256";

    private GostSignature() {
    }

    public static byte[] sign(PrivateKey key, byte[] data) throws GeneralSecurityException {
        Signature signature = Signature.getInstance(SIGN_2012_256, JCSP.PROVIDER_NAME);
        signature.initSign(key);
        signature.update(data);
        return signature.sign();
    }

    public static boolean verify(
            X509Certificate certificate,
            byte[] data,
            byte[] signatureBytes
    ) throws GeneralSecurityException {
        Signature signature = Signature.getInstance(SIGN_2012_256, JCSP.PROVIDER_NAME);
        signature.initVerify(certificate);
        signature.update(data);
        return signature.verify(signatureBytes);
    }
}
```

Java-интерфейс `Signature` формирует подпись над переданными данными. Если протокол обмена требует CMS/CAdES-сообщение, а не отдельное значение подписи, нужно использовать соответствующие классы из `CAdES.jar` и `AdES-core.jar`, а не считать вывод `Signature` готовым CMS-сообщением.

Для проверки подписи конкретной внешней системой может потребоваться совместимое с КриптоПро CSP представление подписи с обратным порядком байт. В руководстве JavaCSP для этого предусмотрены имена `CryptoProSignature_2012_256` и `CryptoProSignature_2012_512`. Выбор между стандартным именем и совместимым вариантом должен определяться требованиями проверяющей стороны; проверьте оба варианта на тестовом сообщении.

## Шифрование и расшифрование CMS

Для шифрования данных на сертификат получателя и расшифрования закрытым ключом получателя используется CMS-конверт `EnvelopedSignature` из `CAdES.jar`. Его документация: [Javadoc EnvelopedSignature](https://docs.cryptopro.ru/jcp-jcsp/javadoc/CAdES/ru/CryptoPro/CAdES/EnvelopedSignature.html).

Провайдер `CryptoProvider` и свойство `ru.CryptoPro.defaultProv=JCSP` должны быть инициализированы до создания конверта. Для CAdES также нужны BouncyCastle версии из комплекта JavaCSP.

```java
import java.io.ByteArrayInputStream;
import java.io.ByteArrayOutputStream;
import java.security.PrivateKey;
import java.security.cert.X509Certificate;
import ru.CryptoPro.CAdES.EnvelopedSignature;

public final class CmsEnvelope {

    private CmsEnvelope() {
    }

    public static byte[] encrypt(X509Certificate recipient, byte[] plaintext) throws Exception {
        try (ByteArrayOutputStream encrypted = new ByteArrayOutputStream()) {
            EnvelopedSignature envelope = new EnvelopedSignature();
            envelope.addKeyTransRecipient(recipient);
            envelope.open(encrypted);
            envelope.update(plaintext, 0, plaintext.length);
            envelope.close();
            return encrypted.toByteArray();
        }
    }

    public static byte[] decrypt(
            X509Certificate recipientCertificate,
            PrivateKey recipientKey,
            byte[] encrypted
    ) throws Exception {
        EnvelopedSignature envelope = new EnvelopedSignature(
                new ByteArrayInputStream(encrypted));
        try (ByteArrayOutputStream plaintext = new ByteArrayOutputStream()) {
            envelope.decrypt(recipientCertificate, recipientKey, plaintext);
            return plaintext.toByteArray();
        }
    }
}
```

Метод `addKeyTransRecipient` предназначен для ключа обмена, используемого по схеме транспортировки ключа. Если сертификат получателя и его контейнер используют ключевой обмен (key agreement), вместо него применяется `addKeyAgreeRecipient`. Неверный выбор способа или типа ключа приводит к ошибке шифрования либо к невозможности расшифрования у получателя.

Для расшифрования в `decrypt` передаются сертификат получателя и соответствующий ему закрытый ключ из контейнера. Сертификат должен соответствовать закрытому ключу: подстановка сертификата из `uCA` или другого контейнера не приведёт к расшифрованию. Контейнер с ключом только для подписи не подходит для расшифрования CMS; требования к ключу должны быть учтены при выпуске сертификата и создании контейнера.

По умолчанию `EnvelopedSignature` использует алгоритм шифрования содержимого, установленный библиотекой. Если требуется конкретный алгоритм (например, Магма), его выбирают конструктором с `EncryptionKeyAlgorithm` в соответствии с документацией версии и проверяют совместимость с получателем. Не смешивайте формат CMS с произвольным симметричным шифрованием через `Cipher`: `Cipher` не предназначен для расшифрования произвольного сообщения непосредственно закрытым ключом.

## Запуск сервиса и права доступа

Сервис должен работать от отдельного пользователя ОС, который является владельцем ключевых контейнеров, и не должен запускаться от `root` (в том числе через `sudo`).

Проверить пользователя сервиса:

```bash
systemctl show -p User --value <имя-сервиса>
```

Если сервис работает от пользователя `smev`, контейнеры должны быть доступны в его хранилище. Каталоги КриптоПро `/var/opt/cprocsp/keys`, `/var/opt/cprocsp/tmp` и `/var/opt/cprocsp/users` создаются штатной настройкой КриптоПро под администратором (например, разовым запуском `configure.sh` из распакованного дистрибутива JavaCSP или созданием контейнера от `root`). Не используйте `chmod -R 777`: предоставляйте доступ к каталогам только сервисному пользователю и администратору.

Проверить видимость контейнеров от имени сервисного пользователя можно штатной утилитой CSP:

```bash
sudo -u smev /opt/cprocsp/bin/amd64/csptest -keyset -enum_cont -verifycontext -fqcn
```

Команда должна быть выполнена тем же пользователем, который будет запускать Java-приложение; иначе она покажет контейнеры другой учётной записи или не покажет нужные. Набор параметров `csptest` проверяйте по документации установленной версии КриптоПро.

Пример unit-файла systemd:

```ini
[Unit]
Description=Java service using CryptoPro HDIMAGE key container
After=local-fs.target

[Service]
User=smev
Group=smev
WorkingDirectory=/opt/smev
Environment=JAVA_HOME=/usr/lib/jvm/java-17-openjdk-amd64
Environment=LD_LIBRARY_PATH=/opt/cprocsp/lib/amd64
LoadCredential=key-container-password:/etc/credstore/smev-key-container-password
ExecStart=/usr/lib/jvm/java-17-openjdk-amd64/bin/java -cp "/opt/smev/lib/*:/opt/cryptopro/java-csp/*" ru.example.CryptoProService
Restart=on-failure

[Install]
WantedBy=multi-user.target
```

Перед запуском:

1. Создайте каталог credential-файлов с правами `0700` для `root` и файл `smev-key-container-password` с правами `0600` для `root`; пароль в нём должен быть известен только администратору и сервису через systemd.
2. Укажите в `LD_LIBRARY_PATH` фактические каталоги библиотек CSP и JavaCSP; путь `/opt/cprocsp/lib/amd64` приведён для архитектуры x86_64 и стандартной установки CSP.
3. Убедитесь, что JAR-файлы JavaCSP и приложения доступны пользователю `smev` на чтение, а каталог контейнеров — на доступ, необходимый КриптоПро.
4. Замените имя класса `ru.example.CryptoProService` на класс приложения.

В коде сервиса `SystemdCredentialPassword.read("key-container-password")` найдёт файл по переменной `CREDENTIALS_DIRECTORY`, которую systemd устанавливает для процесса. При запуске вне systemd переменная отсутствует; для локальной отладки можно временно задать тестовый каталог с тестовым паролем, но не следует помещать пароль в unit-файл или командную строку.

## Диагностика

| Симптом | Вероятная причина | Действие |
|---|---|---|
| `NoClassDefFoundError: ru/CryptoPro/JCP/tools/Platform` | В classpath нет `JCP.jar` или других JAR из комплекта JavaCSP | Добавить полный набор JAR из дистрибутива, не ограничиваться `JCSP.jar` |
| `NoSuchProviderException: JCSP` или `NoSuchProviderException: Crypto` | Провайдер не зарегистрирован либо JAR отсутствуют в classpath | Вызвать `CryptoProProviders.init()` до операций JCA/JCE, проверить classpath |
| `NoSuchAlgorithmException: HDIMAGE KeyStore not available` или `HDImageStore not available` | Не зарегистрирован JCSP либо используется имя хранилища от JCP | Использовать `KeyStore.getInstance(JCSP.HD_STORE_NAME, JCSP.PROVIDER_NAME)`, проверить установленный CSP и провайдер |
| `UnsatisfiedLinkError` с `libcspjni.so` или `libcapi10.so.4` | Не установлен КриптоПро CSP, неверная архитектура или нативные библиотеки не найдены | Установить CSP 5.0 R3 x86_64, проверить `LD_LIBRARY_PATH` и `-Djava.library.path` |
| Список `aliases()` пуст | Запуск от другого пользователя, контейнер отсутствует в его хранилище или нет прав | Проверить пользователя сервиса и вывод `csptest -keyset -enum_cont -verifycontext -fqcn` от этого пользователя |
| Ошибка получения ключа (`UnrecoverableKeyException` или `getKey` вернул `null`) | Неверный пароль, неверный алиас, алиас не содержит ключ | Проверить пароль и точный алиас из `aliases()`, не подставлять отображаемое имя контейнера |
| `getCertificate` вернул `null` | Сертификат не установлен в контейнере | Получить и связать подходящий сертификат штатными средствами; для подписи без проверки сертификата ключ может оставаться доступным |
| Не удаётся расшифровать CMS | Ключ только для подписи, неверный тип ключа или неверный способ получателя, не совпадает сертификат | Проверить назначение ключа и сертификата, использовать `addKeyAgreeRecipient` для key agreement или `addKeyTransRecipient` для ключа обмена, сверить сертификат с ключом |
| Проверка подписи не проходит у внешней системы | Не совпадает представление подписи, алгоритм или сертификат | Проверить требование к формату подписи, при необходимости использовать совместимое имя `CryptoProSignature_2012_256`, проверить целостность данных и соответствие сертификата |
| Конфликт провайдеров JCP/JCSP | В процессе одновременно используются разные провайдеры, а операции не указывают провайдера явно | Указывать провайдера в каждом `getInstance`; для CAdES установить `ru.CryptoPro.defaultProv=JCSP` до операций |
| Ошибка лицензии при инициализации | Нет действующей лицензии или установлена несовместимая версия | Проверить `JCSPLicense -required`, установить действующую лицензию и совместимые версии CSP/JavaCSP |
| Ошибка доступа при открытии контейнера | Нет прав на `/var/opt/cprocsp/keys`, `/var/opt/cprocsp/tmp` или `/var/opt/cprocsp/users`, неверный владелец | Исправить владельца и права без выдачи прав `777`, проверить запуск от сервисного пользователя |

## Проверка на целевом стенде

!! **Весь код требует проверки перед использованием**

Для комплексной проверки можно использовать следующий тестовый класс, собранный вместе с классами из статьи:

```java
import java.nio.charset.StandardCharsets;
import java.util.Arrays;
import java.util.List;

public final class NativeKeySmokeTest {

    private NativeKeySmokeTest() {
    }

    public static void main(String[] args) throws Exception {
        if (args.length != 1) {
            throw new IllegalArgumentException("Укажите алиас ключевого контейнера");
        }

        CryptoProProviders.init();
        List<String> aliases = NativeKeyStore.aliases();
        System.out.println("Доступные алиасы: " + aliases);
        if (!aliases.contains(args[0])) {
            throw new IllegalStateException("Алиас не найден в хранилище HDIMAGE");
        }

        char[] password = SystemdCredentialPassword.read("key-container-password");
        NativeKeyMaterial material;
        try {
            material = NativeKeyMaterial.load(args[0], password);
        } finally {
            Arrays.fill(password, '\0');
        }

        byte[] data = "проверочное сообщение".getBytes(StandardCharsets.UTF_8);

        byte[] signature = GostSignature.sign(material.privateKey(), data);
        if (!GostSignature.verify(material.certificate(), data, signature)) {
            throw new IllegalStateException("Проверка подписи не прошла");
        }

        byte[] encrypted = CmsEnvelope.encrypt(material.certificate(), data);
        byte[] decrypted = CmsEnvelope.decrypt(
                material.certificate(), material.privateKey(), encrypted);
        if (!Arrays.equals(data, decrypted)) {
            throw new IllegalStateException("Расшифрованные данные не совпали");
        }

        System.out.println("Проверка ключевого контейнера выполнена");
    }
}
```

Тестовый класс выполняет и подпись, и CMS на одном контейнере. Если проверяемый контейнер предназначен только для подписи или только для ключевого обмена, разделите проверки на два тестовых метода и используйте для CMS контейнер с подходящим типом ключа.

Порядок проверки на стенде:

1. Убедиться, что установлены JDK 17, КриптоПро CSP 5.0 R3 и совместимый дистрибутив JavaCSP 5.0 R3; проверить лицензию `JCSPLicense -required`.
2. Разместить JAR-файлы JavaCSP и BouncyCastle из комплекта в `/opt/cryptopro/java-csp`, а исходные файлы примеров — в отдельном тестовом каталоге. Собрать их компилятором JDK 17 с classpath `/opt/cryptopro/java-csp/*`.
3. Запустить тестовый класс от сервисного пользователя с временным `CREDENTIALS_DIRECTORY` и тестовым файлом пароля `key-container-password`. Убедиться, что список `NativeKeyStore.aliases()` содержит нужный алиас.
4. Проверить подпись: сформировать подпись `GostSignature.sign`, проверить её `GostSignature.verify`, а также проверить результат внешней проверяющей системой, если она используется.
5. Проверить CMS: зашифровать тестовые данные на сертификат получателя `CmsEnvelope.encrypt` и расшифровать их `CmsEnvelope.decrypt`. Для проверки использовать контейнер с ключом, поддерживающим необходимый тип операции; для подписи и расшифрования могут потребоваться разные контейнеры.
6. Провести негативные проверки: неверный пароль, отсутствующий алиас, отсутствие сертификата, запуск от пользователя без доступа к контейнеру. Убедиться, что приложение завершается с понятной ошибкой и не выводит пароль или содержимое ключа в журнал.
7. Настроить systemd unit из статьи, создать credential-файл с правами `0600` и проверить, что сервис запускается от `smev`, читает пароль через `CREDENTIALS_DIRECTORY`, успешно выполняет операции с контейнером и не имеет прав `root`.

Пример компиляции тестового класса (файлы примеров находятся в `/tmp/cp-check/src`):

```bash
javac -encoding UTF-8 -cp '/opt/cryptopro/java-csp/*' \
  -d /tmp/cp-check/classes /tmp/cp-check/src/*.java
```

Пример запуска тестового класса от сервисного пользователя:

```bash
sudo -u smev env CREDENTIALS_DIRECTORY=/run/cp-check-credentials \
  java -cp '/opt/cryptopro/java-csp/*:/tmp/cp-check/classes' \
  NativeKeySmokeTest '<алиас>'
```

Каталог `/run/cp-check-credentials` и файл `key-container-password` создаются заранее для тестового пользователя; не используйте для этого эксплуатационный секрет. Время жизни тестовых классов и временных файлов ограничьте проверкой. Если классы из примеров размещены в пакете, укажите полное имя тестового класса в команде запуска.

## Ссылки

- КриптоПро JavaCSP, официальная страница продукта: https://cryptopro.ru/products/csp/jcsp
- КриптоПро CSP 5.0 R3. Руководство программиста. JavaCSP и Android: https://cryptopro.ru/sites/default/files/docs/csp/50r3/%D0%96%D0%A2%D0%AF%D0%98.00101-03%2096%2002.%20%D0%A0%D1%83%D0%BA%D0%BE%D0%B2%D0%BE%D0%B4%D1%81%D1%82%D0%B2%D0%BE%20%D0%BF%D1%80%D0%BE%D0%B3%D1%80%D0%B0%D0%BC%D0%BC%D0%B8%D1%81%D1%82%D0%B0.%20JavaCSP.pdf
- КриптоПро CSP 5.0 R3. Инструкция по использованию. JavaCSP: https://cryptopro.ru/sites/default/files/docs/csp/50r3/%D0%96%D0%A2%D0%AF%D0%98.00101-03%2092%2004.%20%D0%98%D0%BD%D1%81%D1%82%D1%80%D1%83%D0%BA%D1%86%D0%B8%D1%8F%20%D0%BF%D0%BE%20%D0%B8%D1%81%D0%BF%D0%BE%D0%BB%D1%8C%D0%B7%D0%BE%D0%B2%D0%B0%D0%BD%D0%B8%D1%8E.%20JavaCSP.pdf
- Javadoc `ru.CryptoPro.JCSP.JCSP`: https://docs.cryptopro.ru/jcp-jcsp/javadoc/JCSP/ru/CryptoPro/JCSP/JCSP.html
- Javadoc `ru.CryptoPro.Crypto.CryptoProvider`: https://docs.cryptopro.ru/jcp-jcsp/javadoc/JCryptoP/ru/CryptoPro/Crypto/CryptoProvider.html
- Javadoc `ru.CryptoPro.AdES.AdESConfig`: https://docs.cryptopro.ru/jcp-jcsp/javadoc/CAdES/ru/CryptoPro/AdES/AdESConfig.html
- Javadoc `ru.CryptoPro.CAdES.EnvelopedSignature`: https://docs.cryptopro.ru/jcp-jcsp/javadoc/CAdES/ru/CryptoPro/CAdES/EnvelopedSignature.html
- Публичный пример интеграции с JavaCSP 5.0 для Java 11+: https://github.com/Raiffeisen-DGTL/data-signing
- Публичный пример шаблона JCA/JCE с устаревшим провайдером JCP (не JCSP): https://github.com/elenaem26/CryptoProJcpExample
