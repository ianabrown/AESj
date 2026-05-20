import javax.crypto.Cipher;
import javax.crypto.CipherInputStream;
import javax.crypto.CipherOutputStream;
import javax.crypto.KeyGenerator;
import javax.crypto.SecretKey;
import javax.crypto.spec.IvParameterSpec;
import java.io.FileInputStream;
import java.io.FileOutputStream;
import java.security.SecureRandom;

public class AesFileTool {

    private static final String TRANSFORMATION = "AES/CBC/PKCS5Padding";
    private static final int KEY_SIZE_BITS = 128;

    public static void main(String[] args) throws Exception {
        if (args.length != 3) {
            System.err.println("Usage: java AesFileTool <encrypt|decrypt> <input> <output>");
            System.exit(1);
        }

        String mode = args[0].toLowerCase();
        String inputPath = args[1];
        String outputPath = args[2];

        // Example fixed key; for production, use a proper key management scheme
        byte[] keyBytes = "0123456789abcdef".getBytes("UTF-8"); // 16 bytes
        SecretKey key = new javax.crypto.spec.SecretKeySpec(keyBytes, "AES");

        if (mode.equals("encrypt")) {
            encrypt(key, inputPath, outputPath);
        } else if (mode.equals("decrypt")) {
            decrypt(key, inputPath, outputPath);
        } else {
            System.err.println("Mode must be 'encrypt' or 'decrypt'");
            System.exit(1);
        }
    }

    static void encrypt(SecretKey key, String inPath, String outPath) throws Exception {
        Cipher cipher = Cipher.getInstance(TRANSFORMATION);
        SecureRandom random = new SecureRandom();
        byte[] iv = new byte[16];
        random.nextBytes(iv);
        IvParameterSpec ivSpec = new IvParameterSpec(iv);

        cipher.init(Cipher.ENCRYPT_MODE, key, ivSpec);

        try (FileInputStream fis = new FileInputStream(inPath);
             FileOutputStream fos = new FileOutputStream(outPath);
             CipherOutputStream cos = new CipherOutputStream(fos, cipher)) {

            // Write IV first
            fos.write(iv);

            // Stream the file
            byte[] buffer = new byte[8192];
            int n;
            while ((n = fis.read(buffer)) != -1) {
                cos.write(buffer, 0, n);
            }
        }
    }

    static void decrypt(SecretKey key, String inPath, String outPath) throws Exception {
        Cipher cipher = Cipher.getInstance(TRANSFORMATION);

        try (FileInputStream fis = new FileInputStream(inPath);
             FileOutputStream fos = new FileOutputStream(outPath)) {

            // Read IV first
            byte[] iv = new byte[16];
            if (fis.read(iv) != 16) {
                throw new RuntimeException("Input file too short or not properly encrypted.");
            }
            IvParameterSpec ivSpec = new IvParameterSpec(iv);

            cipher.init(Cipher.DECRYPT_MODE, key, ivSpec);

            try (CipherInputStream cis = new CipherInputStream(fis, cipher)) {
                byte[] buffer = new byte[8192];
                int n;
                while ((n = cis.read(buffer)) != -1) {
                    fos.write(buffer, 0, n);
                }
            }
        }
    }
}