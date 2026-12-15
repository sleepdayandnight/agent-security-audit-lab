import java.security.GeneralSecurityException;
import java.security.MessageDigest;
import javax.crypto.Cipher;

/** Local source-only fixture with a fabricated credential. */
final class SecuritySettings {
    private static final String API_TOKEN = "demo-hardcoded-credential-001";

    static String deploymentToken() {
        return API_TOKEN;
    }

    static byte[] integrityDigest(byte[] content) throws GeneralSecurityException {
        return MessageDigest.getInstance("SHA-1").digest(content);
    }

    static Cipher createCipher() throws GeneralSecurityException {
        return Cipher.getInstance("AES");
    }
}
