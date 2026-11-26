package io.github.doctorlestrange.cryptease;

import java.nio.charset.StandardCharsets;
import java.security.GeneralSecurityException;
import java.security.SecureRandom;
import java.util.Arrays;
import java.util.Base64;
import java.util.Objects;
import java.util.Optional;
import javax.crypto.Cipher;
import javax.crypto.KeyGenerator;
import javax.crypto.SecretKey;
import javax.crypto.SecretKeyFactory;
import javax.crypto.spec.GCMParameterSpec;
import javax.crypto.spec.IvParameterSpec;
import javax.crypto.spec.PBEKeySpec;
import javax.crypto.spec.SecretKeySpec;

/**
 * Provides symmetric key generation, passphrase-based key derivation (PBKDF2-HMAC-SHA256),
 * authenticated encryption (AES-GCM, ChaCha20-Poly1305), and legacy CBC ciphers (3DES, DES).
 */
public final class CryptoService {

    public static final String ENVELOPE_PREFIX = "CE2";
    public static final int PBKDF2_DEFAULT_ITERATIONS = 600_000;
    private static final int PBKDF2_MIN_ITERATIONS = 100_000;
    private static final int PBKDF2_MAX_ITERATIONS = 5_000_000;
    private static final int PBKDF2_SALT_BYTES = 16;

    private static final int AEAD_IV_BYTES = 12;
    private static final int AEAD_TAG_BITS = 128;
    private static final int AEAD_TAG_BYTES = AEAD_TAG_BITS / 8;
    private static final int CBC_IV_BYTES = 8;

    private static final char[] PASSPHRASE_ALPHABET = "abcdefghjkmnpqrstuvwxyz23456789".toCharArray();
    private static final SecureRandom SECURE_RANDOM = new SecureRandom();

    private CryptoService() {
    }

    /**
     * Supported encryption standards.
     */
    public enum EncryptionMethod {
        AES_256_GCM("AES256GCM", "AES", "AES/GCM/NoPadding", 256, 32, true, false,
                "AES-256-GCM (Recommended)"),
        CHACHA20_POLY1305("CHACHA20", "ChaCha20", "ChaCha20-Poly1305", 256, 32, true, false,
                "ChaCha20-Poly1305"),
        AES_192_GCM("AES192GCM", "AES", "AES/GCM/NoPadding", 192, 24, true, false,
                "AES-192-GCM"),
        AES_128_GCM("AES128GCM", "AES", "AES/GCM/NoPadding", 128, 16, true, false,
                "AES-128-GCM"),
        TRIPLE_DES_168("3DES168", "DESede", "DESede/CBC/PKCS5Padding", 168, 24, false, true,
                "3DES-168 (Legacy)"),
        DES_56("DES56", "DES", "DES/CBC/PKCS5Padding", 56, 8, false, true,
                "DES-56 (Legacy - Weak)");

        private final String code;
        private final String keyAlgorithm;
        private final String transformation;
        private final int keyBits;
        private final int keyBytes;
        private final boolean authenticated;
        private final boolean legacy;
        private final String displayName;

        EncryptionMethod(
                String code,
                String keyAlgorithm,
                String transformation,
                int keyBits,
                int keyBytes,
                boolean authenticated,
                boolean legacy,
                String displayName) {
            this.code = code;
            this.keyAlgorithm = keyAlgorithm;
            this.transformation = transformation;
            this.keyBits = keyBits;
            this.keyBytes = keyBytes;
            this.authenticated = authenticated;
            this.legacy = legacy;
            this.displayName = displayName;
        }

        public String code() {
            return code;
        }

        public String keyAlgorithm() {
            return keyAlgorithm;
        }

        public String transformation() {
            return transformation;
        }

        public int keyBits() {
            return keyBits;
        }

        public int keyBytes() {
            return keyBytes;
        }

        public boolean isAuthenticated() {
            return authenticated;
        }

        public boolean isLegacy() {
            return legacy;
        }

        public String displayName() {
            return displayName;
        }

        public int ivLengthBytes() {
            return authenticated ? AEAD_IV_BYTES : CBC_IV_BYTES;
        }

        public static EncryptionMethod fromCode(String code) {
            for (EncryptionMethod method : values()) {
                if (method.code.equalsIgnoreCase(code)) {
                    return method;
                }
            }
            throw new IllegalArgumentException("Unsupported encryption method in ciphertext: " + code);
        }

        @Override
        public String toString() {
            return displayName;
        }
    }

    /**
     * Key input mode.
     */
    public enum KeyMode {
        PASSPHRASE("PBKDF2", "Passphrase"),
        SECRET_KEY("RAW", "Secret Key");

        private final String code;
        private final String label;

        KeyMode(String code, String label) {
            this.code = code;
            this.label = label;
        }

        public String code() {
            return code;
        }

        public String label() {
            return label;
        }

        @Override
        public String toString() {
            return label;
        }
    }

    /**
     * Metadata parsed from a ciphertext header.
     */
    public record CipherMetadata(EncryptionMethod method, KeyMode keyMode) {
    }

    /**
     * Generates a Base64-encoded random secret key for the given method.
     */
    public static String generateKeyBase64(EncryptionMethod method) throws GeneralSecurityException {
        Objects.requireNonNull(method, "Encryption method must not be null");
        KeyGenerator generator = KeyGenerator.getInstance(method.keyAlgorithm());
        generator.init(method.keyBits(), SECURE_RANDOM);
        SecretKey secretKey = generator.generateKey();
        byte[] encoded = secretKey.getEncoded();
        try {
            return Base64.getEncoder().encodeToString(encoded);
        } finally {
            if (encoded != null) {
                Arrays.fill(encoded, (byte) 0);
            }
        }
    }

    /**
     * Generates a high-entropy, human-readable random passphrase (4 groups of 5 chars).
     */
    public static String generatePassphrase() {
        StringBuilder sb = new StringBuilder(23);
        for (int group = 0; group < 4; group++) {
            if (group > 0) {
                sb.append('-');
            }
            for (int i = 0; i < 5; i++) {
                sb.append(PASSPHRASE_ALPHABET[SECURE_RANDOM.nextInt(PASSPHRASE_ALPHABET.length)]);
            }
        }
        return sb.toString();
    }

    /**
     * Decodes and validates a Base64 secret key for the specified encryption method.
     */
    public static SecretKey parseRawKey(String base64Key, EncryptionMethod method) {
        Objects.requireNonNull(method, "Encryption method must not be null");
        if (base64Key == null || base64Key.isBlank()) {
            throw new IllegalArgumentException("Secret key is empty. Please enter or generate a secret key.");
        }
        String cleaned = base64Key.replaceAll("\\s+", "");
        byte[] decoded;
        try {
            decoded = Base64.getDecoder().decode(cleaned);
        } catch (IllegalArgumentException e) {
            throw new IllegalArgumentException(
                    "Invalid Base64 secret key for " + method.displayName()
                            + ". Enter a valid Base64 key or switch Key Mode to Passphrase.",
                    e);
        }
        try {
            if (decoded.length != method.keyBytes()) {
                throw new IllegalArgumentException(
                        "Invalid key length (" + decoded.length + " bytes) for " + method.displayName()
                                + ". Expected " + method.keyBytes() + " bytes (" + expectedBase64Length(method.keyBytes())
                                + " Base64 characters).");
            }
            return new SecretKeySpec(decoded, 0, decoded.length, method.keyAlgorithm());
        } finally {
            Arrays.fill(decoded, (byte) 0);
        }
    }

    /**
     * Encrypts plaintext using either a raw Base64 secret key or a PBKDF2-derived passphrase.
     */
    public static String encrypt(String plainText, String keyOrPassphrase, EncryptionMethod method, KeyMode keyMode)
            throws GeneralSecurityException {
        Objects.requireNonNull(plainText, "Plaintext must not be null");
        Objects.requireNonNull(method, "Encryption method must not be null");
        Objects.requireNonNull(keyMode, "Key mode must not be null");

        byte[] plainBytes = plainText.getBytes(StandardCharsets.UTF_8);
        byte[] iv = new byte[method.ivLengthBytes()];
        SECURE_RANDOM.nextBytes(iv);

        if (keyMode == KeyMode.SECRET_KEY) {
            SecretKey key = parseRawKey(keyOrPassphrase, method);
            byte[] cipherBytes = runCipher(Cipher.ENCRYPT_MODE, plainBytes, key, method, iv);
            String payloadB64 = Base64.getEncoder().encodeToString(concat(iv, cipherBytes));
            return ENVELOPE_PREFIX + ":" + method.code() + ":RAW:" + payloadB64;
        }

        if (keyOrPassphrase == null || keyOrPassphrase.isEmpty()) {
            throw new IllegalArgumentException("Passphrase is empty. Please enter a passphrase.");
        }

        byte[] salt = new byte[PBKDF2_SALT_BYTES];
        SECURE_RANDOM.nextBytes(salt);
        SecretKey derivedKey = deriveKey(keyOrPassphrase, salt, PBKDF2_DEFAULT_ITERATIONS, method);
        byte[] cipherBytes = runCipher(Cipher.ENCRYPT_MODE, plainBytes, derivedKey, method, iv);
        String payloadB64 = Base64.getEncoder().encodeToString(concat(salt, iv, cipherBytes));
        return ENVELOPE_PREFIX + ":" + method.code() + ":PBKDF2:" + PBKDF2_DEFAULT_ITERATIONS + ":" + payloadB64;
    }

    /**
     * Decrypts a Cryptease {@code CE2:...} ciphertext using the algorithm and KDF recorded in its header.
     */
    public static String decrypt(String cipherText, String keyOrPassphrase) throws GeneralSecurityException {
        if (cipherText == null || cipherText.isBlank()) {
            throw new IllegalArgumentException("Input text is empty. Please enter ciphertext to decrypt.");
        }

        String cleaned = cipherText.replaceAll("\\s+", "");
        String[] parts = cleaned.split(":", -1);
        if (parts.length < 4 || !ENVELOPE_PREFIX.equals(parts[0])) {
            throw new IllegalArgumentException(
                    "Unrecognized ciphertext format. Expected a valid Cryptease (CE2) encrypted message.");
        }

        EncryptionMethod method = EncryptionMethod.fromCode(parts[1]);
        String modeCode = parts[2];

        if ("RAW".equals(modeCode)) {
            if (parts.length != 4) {
                throw new IllegalArgumentException("Malformed RAW ciphertext envelope.");
            }
            byte[] payload = decodeBase64Payload(parts[3]);
            int ivLen = method.ivLengthBytes();
            validateCipherPayloadLength(payload.length, ivLen, method);

            byte[] iv = Arrays.copyOfRange(payload, 0, ivLen);
            byte[] cipherBytes = Arrays.copyOfRange(payload, ivLen, payload.length);
            SecretKey key = parseRawKey(keyOrPassphrase, method);
            return decryptPayload(cipherBytes, key, method, iv);
        }

        if ("PBKDF2".equals(modeCode)) {
            if (parts.length != 5) {
                throw new IllegalArgumentException("Malformed PBKDF2 ciphertext envelope.");
            }
            if (keyOrPassphrase == null || keyOrPassphrase.isEmpty()) {
                throw new IllegalArgumentException("Passphrase is empty. Please enter the passphrase used for encryption.");
            }
            int iterations = parseIterations(parts[3]);
            byte[] payload = decodeBase64Payload(parts[4]);
            int ivLen = method.ivLengthBytes();
            int headerLen = PBKDF2_SALT_BYTES + ivLen;
            validateCipherPayloadLength(payload.length - PBKDF2_SALT_BYTES, ivLen, method);

            byte[] salt = Arrays.copyOfRange(payload, 0, PBKDF2_SALT_BYTES);
            byte[] iv = Arrays.copyOfRange(payload, PBKDF2_SALT_BYTES, headerLen);
            byte[] cipherBytes = Arrays.copyOfRange(payload, headerLen, payload.length);
            SecretKey derivedKey = deriveKey(keyOrPassphrase, salt, iterations, method);
            return decryptPayload(cipherBytes, derivedKey, method, iv);
        }

        throw new IllegalArgumentException("Unsupported key derivation mode in ciphertext: " + modeCode);
    }

    /**
     * Inspects a ciphertext string prefix to identify its encryption method and key mode in O(1) time.
     */
    public static Optional<CipherMetadata> inspectCiphertextHeader(String cipherText) {
        if (cipherText == null || cipherText.isBlank()) {
            return Optional.empty();
        }
        StringBuilder headerBuilder = new StringBuilder(64);
        int colons = 0;
        int len = cipherText.length();
        for (int i = 0; i < len && headerBuilder.length() < 64; i++) {
            char ch = cipherText.charAt(i);
            if (Character.isWhitespace(ch)) {
                continue;
            }
            if (ch == ':') {
                colons++;
                if (colons == 3) {
                    break;
                }
            }
            headerBuilder.append(ch);
        }
        if (colons < 3) {
            return Optional.empty();
        }
        String[] parts = headerBuilder.toString().split(":", -1);
        if (parts.length != 3 || !ENVELOPE_PREFIX.equals(parts[0])) {
            return Optional.empty();
        }
        try {
            EncryptionMethod method = EncryptionMethod.fromCode(parts[1]);
            KeyMode mode = switch (parts[2]) {
                case "RAW" -> KeyMode.SECRET_KEY;
                case "PBKDF2" -> KeyMode.PASSPHRASE;
                default -> null;
            };
            return mode != null ? Optional.of(new CipherMetadata(method, mode)) : Optional.empty();
        } catch (IllegalArgumentException e) {
            return Optional.empty();
        }
    }

    /**
     * Checks whether a raw Base64 key matches the expected byte length for {@code method}.
     */
    public static boolean isRawKeyCompatible(String base64Key, EncryptionMethod method) {
        try {
            parseRawKey(base64Key, method);
            return true;
        } catch (IllegalArgumentException e) {
            return false;
        }
    }

    private static SecretKey deriveKey(String passphrase, byte[] salt, int iterations, EncryptionMethod method)
            throws GeneralSecurityException {
        char[] chars = passphrase.toCharArray();
        PBEKeySpec spec = new PBEKeySpec(chars, salt, iterations, method.keyBytes() * 8);
        byte[] derived = null;
        try {
            SecretKeyFactory factory = SecretKeyFactory.getInstance("PBKDF2WithHmacSHA256");
            derived = factory.generateSecret(spec).getEncoded();
            return new SecretKeySpec(derived, 0, derived.length, method.keyAlgorithm());
        } finally {
            spec.clearPassword();
            Arrays.fill(chars, '\0');
            if (derived != null) {
                Arrays.fill(derived, (byte) 0);
            }
        }
    }

    private static byte[] runCipher(
            int cipherMode,
            byte[] input,
            SecretKey key,
            EncryptionMethod method,
            byte[] iv) throws GeneralSecurityException {
        Cipher cipher = Cipher.getInstance(method.transformation());
        if (method == EncryptionMethod.AES_256_GCM
                || method == EncryptionMethod.AES_192_GCM
                || method == EncryptionMethod.AES_128_GCM) {
            cipher.init(cipherMode, key, new GCMParameterSpec(AEAD_TAG_BITS, iv));
        } else {
            cipher.init(cipherMode, key, new IvParameterSpec(iv));
        }
        return cipher.doFinal(input);
    }

    private static String decryptPayload(
            byte[] cipherBytes,
            SecretKey key,
            EncryptionMethod method,
            byte[] iv) throws GeneralSecurityException {
        try {
            byte[] plainBytes = runCipher(Cipher.DECRYPT_MODE, cipherBytes, key, method, iv);
            return new String(plainBytes, StandardCharsets.UTF_8);
        } catch (GeneralSecurityException e) {
            throw new GeneralSecurityException(
                    "Decryption failed: the key/passphrase is incorrect or the ciphertext was modified/corrupted.", e);
        }
    }

    private static int parseIterations(String raw) {
        int iterations;
        try {
            iterations = Integer.parseInt(raw);
        } catch (NumberFormatException e) {
            throw new IllegalArgumentException("Invalid PBKDF2 iteration count in ciphertext.");
        }
        if (iterations < PBKDF2_MIN_ITERATIONS || iterations > PBKDF2_MAX_ITERATIONS) {
            throw new IllegalArgumentException(
                    "PBKDF2 iteration count out of supported range (" + iterations + ").");
        }
        return iterations;
    }

    private static byte[] decodeBase64Payload(String base64) {
        try {
            return Base64.getDecoder().decode(base64);
        } catch (IllegalArgumentException e) {
            throw new IllegalArgumentException("Corrupted ciphertext: payload is not valid Base64.", e);
        }
    }

    private static void validateCipherPayloadLength(int ivAndCipherLen, int ivLen, EncryptionMethod method) {
        if (method.isAuthenticated()) {
            if (ivAndCipherLen < ivLen + AEAD_TAG_BYTES) {
                throw new IllegalArgumentException("Invalid ciphertext: data is too short or truncated.");
            }
        } else {
            if (ivAndCipherLen < ivLen + CBC_IV_BYTES || (ivAndCipherLen - ivLen) % CBC_IV_BYTES != 0) {
                throw new IllegalArgumentException("Invalid legacy ciphertext: data is truncated or corrupted.");
            }
        }
    }

    private static int expectedBase64Length(int bytes) {
        return ((bytes + 2) / 3) * 4;
    }

    private static byte[] concat(byte[]... arrays) {
        int total = 0;
        for (byte[] arr : arrays) {
            total += arr.length;
        }
        byte[] out = new byte[total];
        int offset = 0;
        for (byte[] arr : arrays) {
            System.arraycopy(arr, 0, out, offset, arr.length);
            offset += arr.length;
        }
        return out;
    }
}
