package ru.example.signature;

import java.io.Console;
import java.io.IOException;
import java.io.InputStream;
import java.nio.file.FileAlreadyExistsException;
import java.nio.file.Files;
import java.nio.file.InvalidPathException;
import java.nio.file.LinkOption;
import java.nio.file.Path;
import java.security.GeneralSecurityException;
import java.security.InvalidKeyException;
import java.security.Key;
import java.security.KeyStore;
import java.security.KeyStoreException;
import java.security.NoSuchAlgorithmException;
import java.security.NoSuchProviderException;
import java.security.PrivateKey;
import java.security.Provider;
import java.security.Security;
import java.security.Signature;
import java.security.SignatureException;
import java.security.UnrecoverableEntryException;
import java.security.UnrecoverableKeyException;
import java.security.cert.Certificate;
import java.security.cert.X509Certificate;
import java.util.ArrayList;
import java.util.Arrays;
import java.util.HashMap;
import java.util.LinkedHashMap;
import java.util.List;
import java.util.Locale;
import java.util.Map;
import java.util.Set;
import javax.security.auth.DestroyFailedException;
import com.objsys.asn1j.runtime.Asn1BerDecodeBuffer;
import com.objsys.asn1j.runtime.Asn1BerEncodeBuffer;
import com.objsys.asn1j.runtime.Asn1Null;
import com.objsys.asn1j.runtime.Asn1ObjectIdentifier;
import ru.CryptoPro.Crypto.CryptoProvider;
import ru.CryptoPro.JCP.ASN.CryptographicMessageSyntax.CMSVersion;
import ru.CryptoPro.JCP.ASN.CryptographicMessageSyntax.CertificateChoices;
import ru.CryptoPro.JCP.ASN.CryptographicMessageSyntax.CertificateSet;
import ru.CryptoPro.JCP.ASN.CryptographicMessageSyntax.ContentInfo;
import ru.CryptoPro.JCP.ASN.CryptographicMessageSyntax.DigestAlgorithmIdentifier;
import ru.CryptoPro.JCP.ASN.CryptographicMessageSyntax.DigestAlgorithmIdentifiers;
import ru.CryptoPro.JCP.ASN.CryptographicMessageSyntax.EncapsulatedContentInfo;
import ru.CryptoPro.JCP.ASN.CryptographicMessageSyntax.IssuerAndSerialNumber;
import ru.CryptoPro.JCP.ASN.CryptographicMessageSyntax.SignatureAlgorithmIdentifier;
import ru.CryptoPro.JCP.ASN.CryptographicMessageSyntax.SignatureValue;
import ru.CryptoPro.JCP.ASN.CryptographicMessageSyntax.SignedData;
import ru.CryptoPro.JCP.ASN.CryptographicMessageSyntax.SignerIdentifier;
import ru.CryptoPro.JCP.ASN.CryptographicMessageSyntax.SignerInfo;
import ru.CryptoPro.JCP.ASN.CryptographicMessageSyntax.SignerInfos;
import ru.CryptoPro.JCP.ASN.PKIX1Explicit88.CertificateSerialNumber;
import ru.CryptoPro.JCP.ASN.PKIX1Explicit88.Name;
import ru.CryptoPro.JCP.params.JCPProtectionParameter;
import ru.CryptoPro.JCP.params.OID;
import ru.CryptoPro.JCP.tools.AlgorithmUtility;
import ru.CryptoPro.JCSP.JCSP;

public final class SignFile {

    private static final String KEY_ALGORITHM_256 = "GOST3410_2012_256";
    private static final String KEY_ALGORITHM_512 = "GOST3410_2012_512";
    private static final String KEY_ALGORITHM_DH_256 = "GOST3410DH_2012_256";
    private static final String KEY_ALGORITHM_DH_512 = "GOST3410DH_2012_512";
    private static final String SIGNATURE_ALGORITHM_256 =
            "GOST3411_2012_256withGOST3410_2012_256";
    private static final String SIGNATURE_ALGORITHM_512 =
            "GOST3411_2012_512withGOST3410_2012_512";
    private static final String SIGNATURE_ALGORITHM_DH_256 =
            "GOST3411_2012_256withGOST3410DH_2012_256";
    private static final String SIGNATURE_ALGORITHM_DH_512 =
            "GOST3411_2012_512withGOST3410DH_2012_512";
    private static final int BUFFER_SIZE = 65536;
    private static final String CMS_OID_DATA = "1.2.840.113549.1.7.1";
    private static final String CMS_OID_SIGNED = "1.2.840.113549.1.7.2";
    private static final List<String> PREFERRED_STORE_TYPES = List.of(
            JCSP.HD_STORE_NAME, JCSP.REG_STORE_NAME);
    private static final Set<String> NON_CONTAINER_STORE_TYPES = Set.of(
            JCSP.FILE_STORE_NAME.toUpperCase(Locale.ROOT),
            JCSP.SST_STORE_NAME.toUpperCase(Locale.ROOT),
            JCSP.PFX_STORE_NAME.toUpperCase(Locale.ROOT),
            JCSP.CERT_STORE_NAME.toUpperCase(Locale.ROOT),
            JCSP.MY_STORE_NAME.toUpperCase(Locale.ROOT),
            JCSP.CA_STORE_NAME.toUpperCase(Locale.ROOT),
            JCSP.ROOT_STORE_NAME.toUpperCase(Locale.ROOT),
            JCSP.ADDRESS_BOOK_STORE_NAME.toUpperCase(Locale.ROOT),
            "TRUSTSTORE",
            "MEMORYSTORE",
            "HDIMAGEFILEINTERNAL");
    private static final String USAGE =
            "Использование: SignFile <путь-к-файлу> <имя-контейнера>";

    private SignFile() {
    }

    public static void main(String[] args) {
        if (args.length != 2) {
            System.err.println(USAGE);
            System.exit(2);
            return;
        }

        try {
            execute(args[0], args[1]);
        } catch (SignFailure error) {
            System.err.println("Ошибка: " + error.getMessage());
            System.exit(1);
        } catch (Throwable error) {
            System.err.println(
                    "Ошибка выполнения: " + rootCauseName(error));
            System.exit(1);
        }
    }

    private static void execute(String fileArgument, String containerArgument)
            throws SignFailure {
        if (fileArgument.isEmpty()) {
            throw new SignFailure("Не указан путь к подписываемому файлу");
        }
        if (containerArgument.isBlank()) {
            throw new SignFailure("Не указано имя ключевого контейнера");
        }

        Path source;
        try {
            source = Path.of(fileArgument).toAbsolutePath().normalize();
        } catch (InvalidPathException error) {
            throw new SignFailure("Некорректный путь к подписываемому файлу");
        }

        if (!Files.isRegularFile(source)) {
            throw new SignFailure("Файл не найден или не является обычным файлом: "
                    + source);
        }
        if (!Files.isReadable(source)) {
            throw new SignFailure("Нет доступа на чтение файла: " + source);
        }

        Path signatureFile = source.resolveSibling(
                source.getFileName().toString() + ".sig");
        if (Files.exists(signatureFile, LinkOption.NOFOLLOW_LINKS)) {
            throw new SignFailure(
                    "Файл подписи уже существует и не будет перезаписан: "
                            + signatureFile);
        }

        Console console = System.console();
        if (console == null) {
            throw new SignFailure(
                    "Интерактивная консоль недоступна: запустите пример в терминале");
        }

        initProviders();
        ResolvedContainer container = resolveContainer(containerArgument);
        KeyStore keyStore = container.keyStore();
        String alias = container.alias();
        X509Certificate certificate = loadCertificate(keyStore, alias);

        PrivateKey privateKey;
        char[] password = null;
        try {
            password = console.readPassword("Пароль ключевого контейнера: ");
            if (password == null) {
                throw new SignFailure("Ввод пароля отменён");
            }
            privateKey = loadPrivateKey(keyStore, alias, password);
        } finally {
            if (password != null) {
                Arrays.fill(password, '\0');
            }
        }

        String algorithm = resolveSignatureAlgorithm(privateKey);
        byte[] rawSignature = signFile(privateKey, algorithm, source);
        if (!verifyFile(certificate, algorithm, source, rawSignature)) {
            throw new SignFailure(
                    "Сформированная подпись не прошла локальную проверку сертификатом контейнера");
        }
        byte[] cmsSignature =
                createDetachedCms(rawSignature, certificate);

        writeSignature(signatureFile, cmsSignature);

        System.out.println("Исходный файл: " + source);
        System.out.println("Файл подписи: " + signatureFile);
        System.out.println("Формат подписи: CMS/PKCS#7, отсоединённая");
        System.out.println("Размер подписи, байт: " + cmsSignature.length);
        System.out.println("Локальная проверка: выполнена успешно");
    }

    private static synchronized void initProviders() throws SignFailure {
        try {
            if (Security.getProvider(JCSP.PROVIDER_NAME) == null) {
                Security.addProvider(new JCSP());
            }
            if (Security.getProvider(CryptoProvider.PROVIDER_NAME) == null) {
                Security.addProvider(new CryptoProvider());
            }
        } catch (SecurityException error) {
            throw new SignFailure(
                    "Не удалось зарегистрировать провайдеры КриптоПро");
        } catch (LinkageError error) {
            throw new SignFailure(
                    "Не удалось загрузить JavaCSP или библиотеки КриптоПро CSP: проверьте JAVA_CSP_HOME и установку CSP");
        }
    }

    private static ResolvedContainer resolveContainer(String requested)
            throws SignFailure {
        ParsedContainerName parsedName = parseContainerName(requested);
        Map<String, Provider.Service> services = containerStoreServices();
        Map<String, String> typesByToken = new LinkedHashMap<>();
        List<String> storeTypes = new ArrayList<>(services.keySet());
        storeTypes.sort((left, right) -> {
            int leftPriority = storePriority(left);
            int rightPriority = storePriority(right);
            if (leftPriority != rightPriority) {
                return Integer.compare(leftPriority, rightPriority);
            }
            return left.compareToIgnoreCase(right);
        });
        for (String storeType : storeTypes) {
            addStoreToken(typesByToken, storeType, storeType);
        }

        Provider provider = Security.getProvider(JCSP.PROVIDER_NAME);
        String explicitStoreType = parsedName.prefix() == null
                ? null
                : resolveStoreType(parsedName.prefix(), typesByToken, provider);
        if (explicitStoreType != null) {
            KeyStore keyStore = tryOpenStore(explicitStoreType);
            if (keyStore == null) {
                throw new SignFailure(
                        "Не удалось открыть хранилище ключевых контейнеров "
                                + explicitStoreType);
            }
            String alias;
            try {
                alias = findAlias(
                        keyStore, requested, parsedName.alias());
            } catch (KeyStoreException error) {
                throw new SignFailure(
                        "Не удалось проверить алиас ключевого контейнера в хранилище "
                                + explicitStoreType);
            }
            if (alias == null) {
                throw new SignFailure(
                        "Ключевой контейнер не найден в хранилище "
                                + explicitStoreType + ": " + requested);
            }
            return new ResolvedContainer(keyStore, alias);
        }

        ResolvedContainer match = null;
        String matchedStoreType = null;
        boolean storeOpened = false;
        for (String storeType : storeTypes) {
            KeyStore keyStore = tryOpenStore(storeType);
            if (keyStore == null) {
                continue;
            }
            storeOpened = true;
            String alias;
            try {
                alias = findAlias(keyStore, requested);
            } catch (KeyStoreException error) {
                continue;
            }
            if (alias == null) {
                continue;
            }
            if (match != null) {
                throw new SignFailure(
                        "Ключевой контейнер найден в нескольких хранилищах ("
                                + matchedStoreType + ", " + storeType
                                + "); укажите полное имя контейнера с префиксом хранилища: "
                                + requested);
            }
            match = new ResolvedContainer(keyStore, alias);
            matchedStoreType = storeType;
        }
        if (match != null) {
            return match;
        }
        if (!storeOpened) {
            throw new SignFailure(
                    "Не удалось открыть ни одно доступное хранилище ключевых контейнеров");
        }
        throw new SignFailure(
                "Ключевой контейнер не найден ни в одном доступном хранилище ключевых контейнеров: "
                        + requested);
    }

    private static Map<String, Provider.Service> containerStoreServices()
            throws SignFailure {
        Provider provider = Security.getProvider(JCSP.PROVIDER_NAME);
        if (provider == null) {
            throw new SignFailure("Провайдер JCSP не зарегистрирован");
        }
        Map<String, Provider.Service> services = new HashMap<>();
        for (Provider.Service service : provider.getServices()) {
            if (!"KeyStore".equals(service.getType())
                    || !isContainerStoreType(service.getAlgorithm())) {
                continue;
            }
            services.put(service.getAlgorithm(), service);
        }
        for (String preferredType : PREFERRED_STORE_TYPES) {
            boolean present = services.keySet().stream()
                    .anyMatch(type -> type.equalsIgnoreCase(preferredType));
            if (!present) {
                services.put(preferredType, null);
            }
        }
        return services;
    }

    private static boolean isContainerStoreType(String storeType) {
        if (storeType == null || storeType.isBlank()) {
            return false;
        }
        return !NON_CONTAINER_STORE_TYPES.contains(
                storeType.toUpperCase(Locale.ROOT));
    }

    private static int storePriority(String storeType) {
        for (int index = 0; index < PREFERRED_STORE_TYPES.size(); index++) {
            if (PREFERRED_STORE_TYPES.get(index).equalsIgnoreCase(storeType)) {
                return index;
            }
        }
        return Integer.MAX_VALUE;
    }

    private static void addStoreToken(
            Map<String, String> typesByToken, String token, String storeType) {
        if (token == null || token.isBlank()) {
            return;
        }
        typesByToken.putIfAbsent(normalizeStoreToken(token), storeType);
    }

    private static String normalizeStoreToken(String value) {
        String normalized = value.trim().toUpperCase(Locale.ROOT);
        if (normalized.endsWith("STORE") && normalized.length() > 5) {
            normalized = normalized.substring(0, normalized.length() - 5);
        }
        return normalized;
    }

    private static String resolveStoreType(
            String prefix, Map<String, String> typesByToken,
            Provider provider) {
        String storeType = typesByToken.get(normalizeStoreToken(prefix));
        if (storeType != null) {
            return storeType;
        }
        Provider.Service service = provider.getService("KeyStore", prefix);
        if (service == null || !isContainerStoreType(service.getAlgorithm())) {
            return null;
        }
        return service.getAlgorithm();
    }

    private static ParsedContainerName parseContainerName(String requested) {
        if (requested.regionMatches(0, "\\\\.\\", 0, 4)) {
            int separator = requested.indexOf('\\', 4);
            if (separator > 4) {
                return new ParsedContainerName(
                        requested.substring(4, separator),
                        requested.substring(separator + 1));
            }
            return new ParsedContainerName(null, requested);
        }
        int separator = requested.indexOf('\\');
        if (separator > 0) {
            return new ParsedContainerName(
                    requested.substring(0, separator),
                    requested.substring(separator + 1));
        }
        return new ParsedContainerName(null, requested);
    }

    private static KeyStore tryOpenStore(String storeType) {
        try {
            KeyStore keyStore = KeyStore.getInstance(
                    storeType, JCSP.PROVIDER_NAME);
            keyStore.load(null, null);
            return keyStore;
        } catch (GeneralSecurityException | IOException
                 | RuntimeException error) {
            return null;
        }
    }

    private static String findAlias(KeyStore keyStore, String... candidates)
            throws KeyStoreException {
        for (String candidate : candidates) {
            if (candidate != null && !candidate.isEmpty()
                    && keyStore.containsAlias(candidate)) {
                return candidate;
            }
        }
        return null;
    }

    private static PrivateKey loadPrivateKey(
            KeyStore keyStore, String alias, char[] password)
            throws SignFailure {
        PrivateKey privateKey;
        try {
            Key key = keyStore.getKey(alias, password);
            if (!(key instanceof PrivateKey loadedKey)) {
                throw new SignFailure(
                        "Указанный алиас не содержит закрытый ключ");
            }
            resolveSignatureAlgorithm(loadedKey);
            privateKey = loadedKey;
        } catch (UnrecoverableKeyException error) {
            throw new SignFailure(
                    "Не удалось получить закрытый ключ: проверьте пароль и алиас контейнера");
        } catch (NoSuchAlgorithmException | KeyStoreException error) {
            throw new SignFailure(
                    "Не удалось получить закрытый ключ из контейнера");
        }

        KeyStore.PasswordProtection protection =
                new JCPProtectionParameter(password, true, true);
        try {
            keyStore.getEntry(alias, protection);
        } catch (UnrecoverableEntryException | NoSuchAlgorithmException
                 | KeyStoreException error) {
            throw new SignFailure(
                    "Не удалось открыть ключевой контейнер для подписи");
        } finally {
            try {
                protection.destroy();
            } catch (DestroyFailedException ignored) {
            }
        }
        return privateKey;
    }

    private static String resolveSignatureAlgorithm(Key key)
            throws SignFailure {
        String keyAlgorithm = key.getAlgorithm();
        if (KEY_ALGORITHM_256.equals(keyAlgorithm)) {
            return SIGNATURE_ALGORITHM_256;
        }
        if (KEY_ALGORITHM_512.equals(keyAlgorithm)) {
            return SIGNATURE_ALGORITHM_512;
        }
        if (KEY_ALGORITHM_DH_256.equals(keyAlgorithm)) {
            return SIGNATURE_ALGORITHM_DH_256;
        }
        if (KEY_ALGORITHM_DH_512.equals(keyAlgorithm)) {
            return SIGNATURE_ALGORITHM_DH_512;
        }
        throw new SignFailure(
                "Ключ контейнера не подходит для подписи: неподдерживаемый алгоритм "
                        + keyAlgorithm
                        + "; требуются GOST3410_2012_256, GOST3410_2012_512, GOST3410DH_2012_256 или GOST3410DH_2012_512");
    }

    private static X509Certificate loadCertificate(
            KeyStore keyStore, String alias) throws SignFailure {
        Certificate certificate;
        try {
            certificate = keyStore.getCertificate(alias);
        } catch (KeyStoreException error) {
            throw new SignFailure(
                    "Не удалось получить сертификат из ключевого контейнера");
        }
        if (certificate == null) {
            throw new SignFailure(
                    "В ключевом контейнере отсутствует сертификат: для CMS/PKCS#7-подписи сертификат X.509 обязателен");
        }
        if (!(certificate instanceof X509Certificate x509Certificate)) {
            throw new SignFailure(
                    "Сертификат ключевого контейнера не является сертификатом X.509");
        }
        return x509Certificate;
    }

    private static byte[] signFile(
            PrivateKey privateKey, String algorithm, Path file)
            throws SignFailure {
        try {
            Signature signer = Signature.getInstance(
                    algorithm, JCSP.PROVIDER_NAME);
            try {
                signer.initSign(privateKey);
            } catch (InvalidKeyException error) {
                throw new SignFailure(
                        "Ключ контейнера не подходит для подписи по алгоритму "
                                + algorithm);
            }
            updateFromFile(signer, file);
            return signer.sign();
        } catch (NoSuchAlgorithmException | NoSuchProviderException error) {
            throw new SignFailure(
                    "Алгоритм подписи или провайдер JCSP недоступен: "
                            + algorithm);
        } catch (SignatureException error) {
            throw new SignFailure(
                    "Не удалось сформировать подпись: проверьте тип и размер ключа");
        } catch (IOException error) {
            throw new SignFailure(
                    "Не удалось прочитать подписываемый файл: " + file);
        }
    }

    private static boolean verifyFile(
            X509Certificate certificate, String algorithm, Path file,
            byte[] signature)
            throws SignFailure {
        try {
            Signature verifier = Signature.getInstance(
                    algorithm, JCSP.PROVIDER_NAME);
            try {
                verifier.initVerify(certificate);
            } catch (InvalidKeyException error) {
                throw new SignFailure(
                        "Сертификат контейнера не подходит для проверки подписи по алгоритму "
                                + algorithm);
            }
            updateFromFile(verifier, file);
            return verifier.verify(signature);
        } catch (NoSuchAlgorithmException | NoSuchProviderException error) {
            throw new SignFailure(
                    "Алгоритм проверки подписи или провайдер JCSP недоступен: "
                            + algorithm);
        } catch (SignatureException error) {
            return false;
        } catch (IOException error) {
            throw new SignFailure(
                    "Не удалось повторно прочитать подписываемый файл: " + file);
        }
    }

    private static byte[] createDetachedCms(
            byte[] signature, X509Certificate certificate)
            throws SignFailure {
        try {
            String publicKeyAlgorithm =
                    certificate.getPublicKey().getAlgorithm();
            String digestOid =
                    AlgorithmUtility.keyAlgToDigestOid(publicKeyAlgorithm);
            String keyOid =
                    AlgorithmUtility.keyAlgToKeyAlgorithmOid(publicKeyAlgorithm);
            if (digestOid == null || keyOid == null) {
                throw new SignFailure(
                        "Алгоритм открытого ключа сертификата не поддерживается для CMS/PKCS#7: "
                                + publicKeyAlgorithm);
            }

            ContentInfo contentInfo = new ContentInfo();
            contentInfo.contentType = new Asn1ObjectIdentifier(
                    new OID(CMS_OID_SIGNED).value);

            SignedData signedData = new SignedData();
            contentInfo.content = signedData;
            signedData.version = new CMSVersion(1);

            signedData.digestAlgorithms =
                    new DigestAlgorithmIdentifiers(1);
            DigestAlgorithmIdentifier digestAlgorithm =
                    new DigestAlgorithmIdentifier(new OID(digestOid).value);
            digestAlgorithm.parameters = new Asn1Null();
            signedData.digestAlgorithms.elements[0] = digestAlgorithm;

            signedData.encapContentInfo = new EncapsulatedContentInfo(
                    new Asn1ObjectIdentifier(new OID(CMS_OID_DATA).value),
                    null);

            signedData.certificates = new CertificateSet(1);
            ru.CryptoPro.JCP.ASN.PKIX1Explicit88.Certificate asn1Certificate =
                    new ru.CryptoPro.JCP.ASN.PKIX1Explicit88.Certificate();
            asn1Certificate.decode(
                    new Asn1BerDecodeBuffer(certificate.getEncoded()));
            signedData.certificates.elements = new CertificateChoices[1];
            signedData.certificates.elements[0] = new CertificateChoices();
            signedData.certificates.elements[0].set_certificate(
                    asn1Certificate);

            signedData.signerInfos = new SignerInfos(1);
            SignerInfo signerInfo = new SignerInfo();
            signedData.signerInfos.elements[0] = signerInfo;
            signerInfo.version = new CMSVersion(1);
            signerInfo.sid = new SignerIdentifier();

            Name issuerName = new Name();
            issuerName.decode(new Asn1BerDecodeBuffer(
                    certificate.getIssuerX500Principal().getEncoded()));
            CertificateSerialNumber serialNumber =
                    new CertificateSerialNumber(certificate.getSerialNumber());
            signerInfo.sid.set_issuerAndSerialNumber(
                    new IssuerAndSerialNumber(issuerName, serialNumber));

            signerInfo.digestAlgorithm =
                    new DigestAlgorithmIdentifier(new OID(digestOid).value);
            signerInfo.digestAlgorithm.parameters = new Asn1Null();
            signerInfo.signatureAlgorithm =
                    new SignatureAlgorithmIdentifier(new OID(keyOid).value);
            signerInfo.signatureAlgorithm.parameters = new Asn1Null();
            signerInfo.signature = new SignatureValue(signature);

            Asn1BerEncodeBuffer encodeBuffer = new Asn1BerEncodeBuffer();
            contentInfo.encode(encodeBuffer, true);
            return encodeBuffer.getMsgCopy();
        } catch (SignFailure error) {
            throw error;
        } catch (Exception error) {
            throw new SignFailure(
                    "Не удалось сформировать CMS/PKCS#7-подпись: "
                            + rootCauseName(error));
        }
    }

    private static void updateFromFile(Signature signature, Path file)
            throws IOException, SignatureException {
        byte[] buffer = new byte[BUFFER_SIZE];
        try (InputStream input = Files.newInputStream(file)) {
            int length;
            while ((length = input.read(buffer)) != -1) {
                signature.update(buffer, 0, length);
            }
        }
    }

    private static void writeSignature(Path signatureFile, byte[] signature)
            throws SignFailure {
        Path parent = signatureFile.getParent();
        Path temporary = null;
        try {
            temporary = Files.createTempFile(parent, ".signfile-", ".tmp");
            Files.write(temporary, signature);
            try {
                Files.move(temporary, signatureFile);
                temporary = null;
            } catch (FileAlreadyExistsException error) {
                throw new SignFailure(
                        "Файл подписи уже существует и не будет перезаписан: "
                                + signatureFile);
            }
        } catch (IOException error) {
            throw new SignFailure(
                    "Не удалось сохранить подпись в файл: " + signatureFile);
        } finally {
            if (temporary != null) {
                try {
                    Files.deleteIfExists(temporary);
                } catch (IOException ignored) {
                    temporary.toFile().deleteOnExit();
                }
            }
        }
    }

    private static String rootCauseName(Throwable error) {
        Throwable current = error;
        while (current.getCause() != null && current.getCause() != current) {
            current = current.getCause();
        }
        return current.getClass().getSimpleName();
    }

    private record ParsedContainerName(String prefix, String alias) {
    }

    private record ResolvedContainer(KeyStore keyStore, String alias) {
    }

    private static final class SignFailure extends Exception {

        private static final long serialVersionUID = 1L;

        private SignFailure(String message) {
            super(message);
        }
    }
}
