package rsa_project;

import java.security.KeyPair;
import java.security.Signature;
import java.nio.charset.StandardCharsets;

public class DigitalSignature {

    public static void main(String[] args) throws Exception {

        KeyPair alice = KeyManager.generateRsaKeyPair();

        String message = "Hello Bob, this is Alice.";

        System.out.println("--- Digital Signatures ---");
        System.out.println("Original message: " + message);

        Signature signer = Signature.getInstance("SHA256withRSA");

        signer.initSign(alice.getPrivate());

        signer.update(message.getBytes(StandardCharsets.UTF_8));

        byte[] digitalSignature = signer.sign();

        System.out.println("Digital signature created successfully.");

        Signature verifier = Signature.getInstance("SHA256withRSA");

        verifier.initVerify(alice.getPublic());

        verifier.update(message.getBytes(StandardCharsets.UTF_8));

        boolean isValid = verifier.verify(digitalSignature);

        System.out.println("Original message verification: " + isValid);

        String modifiedMessage = "Hello Bob, this is Eve.";

        System.out.println("Modified message: " + modifiedMessage);

        verifier.initVerify(alice.getPublic());

        verifier.update(modifiedMessage.getBytes(StandardCharsets.UTF_8));

        boolean isModifiedValid = verifier.verify(digitalSignature);

        System.out.println("Modified message verification: " + isModifiedValid);

    }
}
