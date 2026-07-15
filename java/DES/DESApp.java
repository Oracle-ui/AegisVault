import javax.crypto.Cipher;
import javax.crypto.KeyGenerator;
import javax.crypto.SecretKey;
import javax.crypto.spec.SecretKeySpec;
import java.io.File;
import java.io.FileInputStream;
import java.io.FileOutputStream;
import java.security.SecureRandom;
import java.util.Scanner;

public class DESApp {

    public static void main(String[] args) {
        try {
            Scanner scanner = new Scanner(System.in);
            System.out.println("=== DES Encryption/Decryption ===");
            System.out.println("1. Generate Key");
            System.out.println("2. Encrypt File");
            System.out.println("3. Decrypt File");
            System.out.print("Choose option: ");
            int option = Integer.parseInt(scanner.nextLine());

            if (option == 1) {
                KeyGenerator keyGen = KeyGenerator.getInstance("DES");
                keyGen.init(56, new SecureRandom());
                SecretKey secretKey = keyGen.generateKey();
                byte[] keyBytes = secretKey.getEncoded();
                System.out.println("Generated Key (hex): " + bytesToHex(keyBytes));
            } else if (option == 2) {
                System.out.print("Enter path to plaintext file (.open): ");
                String inputPath = scanner.nextLine();
                System.out.print("Enter hex key: ");
                String hexKey = scanner.nextLine();
                encryptFile(inputPath, hexKey);
            } else if (option == 3) {
                System.out.print("Enter path to ciphertext file (.close): ");
                String inputPath = scanner.nextLine();
                System.out.print("Enter hex key: ");
                String hexKey = scanner.nextLine();
                decryptFile(inputPath, hexKey);
            } else {
                System.out.println("Invalid option.");
            }

        } catch (Exception e) {
            e.printStackTrace();
        }
    }

    private static void encryptFile(String inputPath, String hexKey) throws Exception {
        byte[] keyBytes = hexToBytes(hexKey);
        SecretKeySpec keySpec = new SecretKeySpec(keyBytes, "DES");
        Cipher cipher = Cipher.getInstance("DES/ECB/PKCS5Padding");
        cipher.init(Cipher.ENCRYPT_MODE, keySpec);

        byte[] fileBytes = readFileBytes(inputPath);
        byte[] encryptedBytes = cipher.doFinal(fileBytes);

        String outputPath = inputPath.replace(".open", ".close");
        writeFileBytes(outputPath, encryptedBytes);

        System.out.println("Encrypted file saved to: " + outputPath);
    }

    private static void decryptFile(String inputPath, String hexKey) throws Exception {
        byte[] keyBytes = hexToBytes(hexKey);
        SecretKeySpec keySpec = new SecretKeySpec(keyBytes, "DES");
        Cipher cipher = Cipher.getInstance("DES/ECB/PKCS5Padding");
        cipher.init(Cipher.DECRYPT_MODE, keySpec);

        byte[] fileBytes = readFileBytes(inputPath);
        byte[] decryptedBytes = cipher.doFinal(fileBytes);

        String outputPath = inputPath.replace(".close", ".open");
        writeFileBytes(outputPath, decryptedBytes);

        System.out.println("Decrypted file saved to: " + outputPath);
    }

    private static byte[] readFileBytes(String path) throws Exception {
        File file = new File(path);
        byte[] bytes = new byte[(int) file.length()];
        try (FileInputStream fis = new FileInputStream(file)) {
            fis.read(bytes);
        }
        return bytes;
    }

    private static void writeFileBytes(String path, byte[] bytes) throws Exception {
        try (FileOutputStream fos = new FileOutputStream(path)) {
            fos.write(bytes);
        }
    }

    private static String bytesToHex(byte[] bytes) {
        StringBuilder sb = new StringBuilder();
        for (byte b : bytes) {
            sb.append(String.format("%02X", b));
        }
        return sb.toString();
    }

    private static byte[] hexToBytes(String hex) {
        int len = hex.length();
        byte[] data = new byte[len / 2];
        for (int i = 0; i < len; i += 2) {
            data[i / 2] = (byte) ((Character.digit(hex.charAt(i), 16) << 4)
                                 + Character.digit(hex.charAt(i+1), 16));
        }
        return data;
    }
}
