/*
 * Click nbfs://nbhost/SystemFileSystem/Templates/Licenses/license-default.txt to change this license
 * Click nbfs://nbhost/SystemFileSystem/Templates/Classes/Main.java to edit this template
 */
package rsa_project;

import java.security.KeyPair;
import java.security.KeyPairGenerator;
import java.security.PublicKey;
import java.security.interfaces.RSAPublicKey;

public class KeyManager {

    public static KeyPair generateRsaKeyPair() throws Exception {
        KeyPairGenerator kpg = KeyPairGenerator.getInstance("RSA");
        kpg.initialize(2048); // RSA-2048 as required
        return kpg.generateKeyPair();
    }

    public static void displayPublicKey(String owner, PublicKey pub) {
        RSAPublicKey rsaPub = (RSAPublicKey) pub;

        System.out.println("--- " + owner + " public key ---");

        System.out.println("Modulus n (hex, first 64 chars): "
                + toHexPrefix(rsaPub.getModulus().toByteArray(), 64));

        System.out.println("Modulus n bit length: "
                + rsaPub.getModulus().bitLength());

        System.out.println("Public exponent e: "
                + rsaPub.getPublicExponent());

        System.out.println("Private exponent d: kept secret (never printed).");

        System.out.println();
    }

    static String toHexPrefix(byte[] data, int maxChars) {
        StringBuilder sb = new StringBuilder();

        for (byte b : data) {
            sb.append(String.format("%02x", b));

            if (sb.length() >= maxChars) break;
        }

        if (sb.length() > maxChars)
            sb.setLength(maxChars);

        return sb.toString() + "...";
    }

    public static void main(String[] args) throws Exception {

        KeyPair alice = generateRsaKeyPair();
        KeyPair bob = generateRsaKeyPair();

        displayPublicKey("Alice", alice.getPublic());
        displayPublicKey("Bob", bob.getPublic());
    }
}
