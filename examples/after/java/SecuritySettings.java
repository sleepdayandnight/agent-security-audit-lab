import java.security.GeneralSecurityException;
import java.security.MessageDigest;
import java.util.Objects;
import javax.crypto.Cipher;

/** Local source-only fixture after applying the audit recommendations. */
final class SecuritySettings {
    static String deploymentToken() {
        return Objects.requireNonNull(System.getenv("APP_API_TOKEN"), "APP_API_TOKEN is required");
    }

    static byte[] integrityDigest(byte[] content) throws GeneralSecurityException {
        return MessageDigest.getInstance("SHA-256").digest(content);
    }

    static Cipher createCipher() throws GeneralSecurityException {
        // Supply a unique nonce per key when initializing this cipher for encryption.
        return Cipher.getInstance("AES/GCM/NoPadding");
    }
}
