package rsa_project;

import java.nio.charset.StandardCharsets;
import java.security.GeneralSecurityException;
import java.security.KeyPair;
import java.security.PrivateKey;
import java.security.PublicKey;
import java.security.spec.MGF1ParameterSpec;
import java.util.Arrays;
import java.util.Base64;
import javax.crypto.Cipher;
import javax.crypto.spec.OAEPParameterSpec;
import javax.crypto.spec.PSource;

public class EncryptionDemo {

    private static final String TRANSFORMATION = "RSA/ECB/OAEPWithSHA-256AndMGF1Padding";

    // OAEP settings from the assignment, same ones used for encrypt and decrypt
    static OAEPParameterSpec oaepSpec() {
        return new OAEPParameterSpec(
                "SHA-256",
                "MGF1",
                MGF1ParameterSpec.SHA256,
                PSource.PSpecified.DEFAULT);
    }

    public static byte[] encrypt(PublicKey pub, String message) throws GeneralSecurityException {
        Cipher cipher = Cipher.getInstance(TRANSFORMATION);
        cipher.init(Cipher.ENCRYPT_MODE, pub, oaepSpec());
        return cipher.doFinal(message.getBytes(StandardCharsets.UTF_8));
    }

    public static String decrypt(PrivateKey priv, byte[] ciphertext) throws GeneralSecurityException {
        Cipher cipher = Cipher.getInstance(TRANSFORMATION);
        cipher.init(Cipher.DECRYPT_MODE, priv, oaepSpec());
        return new String(cipher.doFinal(ciphertext), StandardCharsets.UTF_8);
    }

    static String b64(byte[] data) {
        return Base64.getEncoder().encodeToString(data);
    }

    public static void main(String[] args) throws Exception {
        KeyPair alice = KeyManager.generateRsaKeyPair();
        KeyPair bob = KeyManager.generateRsaKeyPair();

        String message = "Hello Bob, this is a secret message from Alice.";

        System.out.println("=== RSA-OAEP Encryption Demo (" + TRANSFORMATION + ") ===");
        System.out.println("OAEP parameters: SHA-256, MGF1 with SHA-256, PSource.PSpecified.DEFAULT");
        System.out.println("Plaintext: " + message);
        System.out.println();

        // test 1: bob's keys, should work
        System.out.println("[Test 1] Correct private key (Bob) decrypts");
        byte[] ct = encrypt(bob.getPublic(), message);
        System.out.println("Ciphertext (Base64): " + b64(ct));
        System.out.println("Ciphertext length: " + ct.length + " bytes");
        String recovered = decrypt(bob.getPrivate(), ct);
        System.out.println("Recovered: " + recovered);
        System.out.println("Matches original: " + message.equals(recovered));
        System.out.println();

        // test 2: alice's private key on bob's ciphertext, should throw
        System.out.println("[Test 2] Wrong private key (Alice) fails to decrypt");
        try {
            String wrong = decrypt(alice.getPrivate(), ct);
            System.out.println("UNEXPECTED: decrypted to " + wrong);
        } catch (GeneralSecurityException e) {
            System.out.println("Decryption failed as expected: "
                    + e.getClass().getSimpleName()
                    + (e.getMessage() != null ? " - " + e.getMessage() : ""));
        }
        System.out.println();

        // test 3: same message twice, ciphertexts should be different
        System.out.println("[Test 3] Repeated encryption of the same message");
        byte[] ct1 = encrypt(bob.getPublic(), message);
        byte[] ct2 = encrypt(bob.getPublic(), message);
        System.out.println("Ciphertext 1 (Base64): " + b64(ct1));
        System.out.println("Ciphertext 2 (Base64): " + b64(ct2));
        System.out.println("Ciphertexts are different: " + !Arrays.equals(ct1, ct2));
        String r1 = decrypt(bob.getPrivate(), ct1);
        String r2 = decrypt(bob.getPrivate(), ct2);
        System.out.println("Decrypted 1 matches original: " + message.equals(r1));
        System.out.println("Decrypted 2 matches original: " + message.equals(r2));
        System.out.println("(OAEP uses a random seed, so every encryption looks different.)");
    }
}
