package io.github.doctorlestrange.cryptease;

import static org.junit.jupiter.api.Assertions.assertEquals;
import static org.junit.jupiter.api.Assertions.assertFalse;
import static org.junit.jupiter.api.Assertions.assertNotEquals;
import static org.junit.jupiter.api.Assertions.assertThrows;
import static org.junit.jupiter.api.Assertions.assertTrue;

import io.github.doctorlestrange.cryptease.CryptoService.CipherMetadata;
import io.github.doctorlestrange.cryptease.CryptoService.EncryptionMethod;
import io.github.doctorlestrange.cryptease.CryptoService.KeyMode;
import java.security.GeneralSecurityException;
import java.util.Base64;
import java.util.Optional;
import org.junit.jupiter.api.Test;
import org.junit.jupiter.params.ParameterizedTest;
import org.junit.jupiter.params.provider.EnumSource;

class CryptoServiceTest {

    @ParameterizedTest
    @EnumSource(EncryptionMethod.class)
    void roundTripWithSecretKeySupportsAllStandardsAndUnicode(EncryptionMethod method) throws Exception {
        String key = CryptoService.generateKeyBase64(method);
        assertTrue(CryptoService.isRawKeyCompatible(key, method));

        String plaintext = "Hello Cryptease!\nLine 2 with UTF-8: café, 日本語, 🔐🚀";
        String cipherText = CryptoService.encrypt(plaintext, key, method, KeyMode.SECRET_KEY);

        Optional<CipherMetadata> meta = CryptoService.inspectCiphertextHeader(cipherText);
        assertTrue(meta.isPresent());
        assertEquals(method, meta.get().method());
        assertEquals(KeyMode.SECRET_KEY, meta.get().keyMode());

        assertEquals(plaintext, CryptoService.decrypt(cipherText, key));
    }

    @ParameterizedTest
    @EnumSource(EncryptionMethod.class)
    void roundTripWithPassphraseSupportsAllStandards(EncryptionMethod method) throws Exception {
        String passphrase = CryptoService.generatePassphrase();
        assertFalse(passphrase.isBlank());

        String plaintext = "Passphrase-protected secret message 🔒";
        String cipherText = CryptoService.encrypt(plaintext, passphrase, method, KeyMode.PASSPHRASE);

        Optional<CipherMetadata> meta = CryptoService.inspectCiphertextHeader(cipherText);
        assertTrue(meta.isPresent());
        assertEquals(method, meta.get().method());
        assertEquals(KeyMode.PASSPHRASE, meta.get().keyMode());

        assertEquals(plaintext, CryptoService.decrypt(cipherText, passphrase));
    }

    @ParameterizedTest
    @EnumSource(EncryptionMethod.class)
    void encryptUsesRandomIvSoIdenticalInputsProduceDifferentCiphertexts(EncryptionMethod method) throws Exception {
        String key = CryptoService.generateKeyBase64(method);
        String plaintext = "Repeated message for nonce/IV uniqueness check.";

        String c1 = CryptoService.encrypt(plaintext, key, method, KeyMode.SECRET_KEY);
        String c2 = CryptoService.encrypt(plaintext, key, method, KeyMode.SECRET_KEY);

        assertNotEquals(c1, c2);
        assertEquals(plaintext, CryptoService.decrypt(c1, key));
        assertEquals(plaintext, CryptoService.decrypt(c2, key));
    }

    @Test
    void supportsEmptyPlaintextAndLargePayloadForAead() throws Exception {
        for (EncryptionMethod method : new EncryptionMethod[]{
            EncryptionMethod.AES_256_GCM, EncryptionMethod.CHACHA20_POLY1305}) {
            String key = CryptoService.generateKeyBase64(method);

            String emptyCipher = CryptoService.encrypt("", key, method, KeyMode.SECRET_KEY);
            assertEquals("", CryptoService.decrypt(emptyCipher, key));

            String large = "0123456789ABCDEF".repeat(4096);
            String largeCipher = CryptoService.encrypt(large, key, method, KeyMode.SECRET_KEY);
            assertEquals(large, CryptoService.decrypt(largeCipher, key));
        }
    }

    @Test
    void toleratesWhitespaceInRawKeysAndWrappedCiphertext() throws Exception {
        String key = CryptoService.generateKeyBase64(EncryptionMethod.CHACHA20_POLY1305);
        String wrappedKey = "  " + key.substring(0, 12) + "\n" + key.substring(12) + " \r\n";

        String cipher = CryptoService.encrypt("Secret message", wrappedKey,
                EncryptionMethod.CHACHA20_POLY1305, KeyMode.SECRET_KEY);
        String wrappedCipher = cipher.substring(0, 18) + "\n  " + cipher.substring(18) + " \n";

        assertEquals("Secret message", CryptoService.decrypt(wrappedCipher, wrappedKey));
    }

    @Test
    void detectsTamperedCiphertextAndWrongSecretForAeadStandards() throws Exception {
        for (EncryptionMethod method : new EncryptionMethod[]{
            EncryptionMethod.AES_256_GCM,
            EncryptionMethod.AES_192_GCM,
            EncryptionMethod.AES_128_GCM,
            EncryptionMethod.CHACHA20_POLY1305}) {

            String key1 = CryptoService.generateKeyBase64(method);
            String key2 = CryptoService.generateKeyBase64(method);
            String cipher = CryptoService.encrypt("Sensitive payload", key1, method, KeyMode.SECRET_KEY);

            assertThrows(GeneralSecurityException.class, () -> CryptoService.decrypt(cipher, key2));

            String[] parts = cipher.split(":", 4);
            byte[] rawPayload = Base64.getDecoder().decode(parts[3]);
            rawPayload[rawPayload.length - 1] ^= 0x01;
            String tampered = parts[0] + ":" + parts[1] + ":" + parts[2] + ":"
                    + Base64.getEncoder().encodeToString(rawPayload);

            assertThrows(GeneralSecurityException.class, () -> CryptoService.decrypt(tampered, key1));
        }

        String passCipher = CryptoService.encrypt(
                "Password secret", "correct-horse-battery", EncryptionMethod.AES_256_GCM, KeyMode.PASSPHRASE);
        assertThrows(GeneralSecurityException.class,
                () -> CryptoService.decrypt(passCipher, "wrong-passphrase"));
    }

    @Test
    void rejectsInvalidKeysAndMalformedEnvelopes() {
        assertThrows(IllegalArgumentException.class,
                () -> CryptoService.parseRawKey(null, EncryptionMethod.AES_256_GCM));
        assertThrows(IllegalArgumentException.class,
                () -> CryptoService.parseRawKey("   ", EncryptionMethod.AES_256_GCM));
        assertThrows(IllegalArgumentException.class,
                () -> CryptoService.parseRawKey("my-plain-password", EncryptionMethod.AES_256_GCM));

        String nineByteBase64 = Base64.getEncoder().encodeToString(new byte[9]);
        IllegalArgumentException lenEx = assertThrows(IllegalArgumentException.class,
                () -> CryptoService.parseRawKey(nineByteBase64, EncryptionMethod.DES_56));
        assertTrue(lenEx.getMessage().contains("9 bytes"));

        assertThrows(IllegalArgumentException.class, () -> CryptoService.decrypt("", "abc"));
        assertThrows(IllegalArgumentException.class, () -> CryptoService.decrypt("not-ce2-format", "abc"));
        assertThrows(IllegalArgumentException.class,
                () -> CryptoService.decrypt("CE2:AES256GCM:PBKDF2:999999999:AAAA", "pass"));
        assertThrows(IllegalArgumentException.class,
                () -> CryptoService.decrypt("CE2:UNKNOWN:RAW:AAAA", "pass"));

        assertTrue(CryptoService.inspectCiphertextHeader(" \n CE2:AES256GCM:\tRAW:AAAA").isPresent());
        assertFalse(CryptoService.inspectCiphertextHeader("CE2:AES256GCM:RAW").isPresent());
        assertFalse(CryptoService.inspectCiphertextHeader("CE2:UNKNOWN:RAW:AAAA").isPresent());
    }
}
