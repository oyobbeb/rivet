package io.github.oyobbeb.rivet;

import java.nio.charset.StandardCharsets;
import java.security.GeneralSecurityException;
import java.security.PrivateKey;
import java.security.Signature;

public final class RivetLaunch {
    private RivetLaunch() {}

    /** Use locally configured identifiers, a fresh server nonce, and an enrolled P-256 key.
     * The key may be a non-exportable AndroidKeyStore handle. Returns an ECDSA DER signature. */
    public static byte[] sign(String audience, String tenant, String device,
                              byte[] nonce, PrivateKey key) throws GeneralSecurityException {
        if (nonce == null || nonce.length != 32) {
            throw new IllegalArgumentException("Expected a 32-byte nonce");
        }
        StringBuilder message = new StringBuilder("Rivet/device/v1\0");
        for (String field : new String[] {audience, tenant, device}) {
            if (field == null || !field.matches("[A-Za-z0-9._-]{1,64}")) {
                throw new IllegalArgumentException("Invalid device scope");
            }
            message.append(field).append('\0');
        }
        message.append("launch\0");
        Signature signer = Signature.getInstance("SHA256withECDSA");
        signer.initSign(key);
        signer.update(message.toString().getBytes(StandardCharsets.US_ASCII));
        signer.update(nonce);
        return signer.sign();
    }
}
