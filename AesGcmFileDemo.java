package rsa_project;

import java.nio.charset.StandardCharsets;
import java.nio.file.Files;
import java.nio.file.Path;
import java.security.KeyPair;
import java.security.SecureRandom;
import java.util.Arrays;
import java.util.Base64;
import javax.crypto.Cipher;
import javax.crypto.KeyGenerator;
import javax.crypto.SecretKey;
import javax.crypto.spec.GCMParameterSpec;
import javax.crypto.spec.SecretKeySpec;

/* bonus - Hybrid file encryption.*/

public class AesGcmFileDemo {

    private static final String RSA_TRANSFORMATION = "RSA/ECB/OAEPWithSHA-256AndMGF1Padding";
    private static final String AES_TRANSFORMATION = "AES/GCM/NoPadding";

    private static final int AES_KEY_BITS = 256;
    private static final int GCM_IV_BYTES = 12;   // recommended IV size for GCM
    private static final int GCM_TAG_BITS = 128;  // authentication tag size

    public static void main(String[] args) throws Exception {

        Path original = Path.of("sample.txt");
        Path encrypted = Path.of("sample.enc");
        Path decrypted = Path.of("sample_decrypted.txt");

        String content = "Confidential report from Alice to Bob.\n".repeat(20);
        Files.writeString(original, content, StandardCharsets.UTF_8);

        System.out.println("--- Bonus: Hybrid File Encryption (AES-GCM + RSA-OAEP) ---");
        System.out.println("Original file: " + original + " (" + Files.size(original) + " bytes)");
        System.out.println();

        KeyPair bob = KeyManager.generateRsaKeyPair();

        // ===== Alice's side =====

        KeyGenerator keyGen = KeyGenerator.getInstance("AES");
        keyGen.init(AES_KEY_BITS);
        SecretKey aesKey = keyGen.generateKey();
        System.out.println("[1] Fresh AES key generated: " + AES_KEY_BITS + " bits");

        byte[] iv = new byte[GCM_IV_BYTES];
        new SecureRandom().nextBytes(iv);

        Cipher aes = Cipher.getInstance(AES_TRANSFORMATION);
        aes.init(Cipher.ENCRYPT_MODE, aesKey, new GCMParameterSpec(GCM_TAG_BITS, iv));
        byte[] fileCiphertext = aes.doFinal(Files.readAllBytes(original));
        Files.write(encrypted, fileCiphertext);

        System.out.println("[2] File encrypted with AES-GCM: " + encrypted
                + " (" + fileCiphertext.length + " bytes, includes 16-byte tag)");
        System.out.println("    IV (Base64): " + Base64.getEncoder().encodeToString(iv));

        Cipher rsa = Cipher.getInstance(RSA_TRANSFORMATION);
        rsa.init(Cipher.ENCRYPT_MODE, bob.getPublic(), EncryptionDemo.oaepSpec());
        byte[] encryptedAesKey = rsa.doFinal(aesKey.getEncoded());

        System.out.println("[3] AES key encrypted with RSA-OAEP: "
                + encryptedAesKey.length + " bytes");
        System.out.println("    Encrypted AES key (Base64): "
                + Base64.getEncoder().encodeToString(encryptedAesKey));
        System.out.println();

        // ===== Bob's side =====

        rsa.init(Cipher.DECRYPT_MODE, bob.getPrivate(), EncryptionDemo.oaepSpec());
        byte[] recoveredKeyBytes = rsa.doFinal(encryptedAesKey);
        SecretKey recoveredAesKey = new SecretKeySpec(recoveredKeyBytes, "AES");

        System.out.println("[4] AES key recovered with Bob's private key: "
                + Arrays.equals(aesKey.getEncoded(), recoveredKeyBytes));

        aes.init(Cipher.DECRYPT_MODE, recoveredAesKey, new GCMParameterSpec(GCM_TAG_BITS, iv));
        byte[] plainFile = aes.doFinal(Files.readAllBytes(encrypted));
        Files.write(decrypted, plainFile);

        boolean match = Arrays.equals(Files.readAllBytes(original), plainFile);

        System.out.println("[5] File decrypted: " + decrypted + " (" + plainFile.length + " bytes)");
        System.out.println("    Decrypted file matches original: " + match);
    }
}
