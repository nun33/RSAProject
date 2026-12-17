package rsa_project;

import java.nio.charset.StandardCharsets;
import java.security.KeyPair;
import java.security.interfaces.RSAPublicKey;



public class OaepLimitDemo {

    private static final int SHA256_BYTES = 32;

    private static final int[] TEST_SIZES = {100, 190, 191};

    public static void main(String[] args) throws Exception {

        KeyPair bob = KeyManager.generateRsaKeyPair();

        int k = (((RSAPublicKey) bob.getPublic()).getModulus().bitLength() + 7) / 8;

        int maxMessage = k - 2 * SHA256_BYTES - 2;

        System.out.println("--- RSA-OAEP Message Size Limit ---");
        System.out.println("Modulus size k: " + k + " bytes");
        System.out.println("Hash length hLen (SHA-256): " + SHA256_BYTES + " bytes");
        System.out.println("Maximum message = k - 2*hLen - 2 = "
                + k + " - " + (2 * SHA256_BYTES) + " - 2 = " + maxMessage + " bytes");
        System.out.println();

        for (int size : TEST_SIZES) {
            testMessage(bob, size);
        }
    }

    private static void testMessage(KeyPair bob, int size) {

        String message = buildAsciiMessage(size);

        System.out.println("Message size: "
                + message.getBytes(StandardCharsets.UTF_8).length + " bytes");

        try {
            byte[] ciphertext = EncryptionDemo.encrypt(bob.getPublic(), message);

            String recovered = EncryptionDemo.decrypt(bob.getPrivate(), ciphertext);

            boolean match = message.equals(recovered);

            System.out.println("Result: SUCCESS - encrypted to "
                    + ciphertext.length + " bytes, recovered correctly: " + match);

        } catch (Exception e) {
            System.out.println("Result: FAILED - "
                    + e.getClass().getSimpleName() + ": " + e.getMessage());
        }

        System.out.println();
    }

    private static String buildAsciiMessage(int size) {

        String pattern = "ABCDEFGHIJKLMNOPQRSTUVWXYZ0123456789";
        StringBuilder sb = new StringBuilder();

        while (sb.length() < size) {
            sb.append(pattern);
        }
        sb.setLength(size);

        String message = sb.toString();

        if (message.getBytes(StandardCharsets.UTF_8).length != size) {
            throw new IllegalStateException("Message is not exactly " + size + " bytes");
        }
        return message;
    }
}
