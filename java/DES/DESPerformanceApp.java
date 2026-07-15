import javax.crypto.Cipher;
import javax.crypto.spec.SecretKeySpec;
import java.io.File;
import java.io.FileInputStream;
import java.io.FileOutputStream;
import java.util.Scanner;

public class DESPerformanceApp {

    public static void main(String[] args) {
        Scanner scanner = new Scanner(System.in);

        try {
            System.out.println("=== DES Performance Testing ===");
            System.out.println("1. Encrypt File");
            System.out.println("2. Decrypt File");
            System.out.print("Choose option: ");

            int option = Integer.parseInt(scanner.nextLine());

            if (option == 1) {
                System.out.print("Enter path to plaintext file (.open): ");
                String inputPath = scanner.nextLine();

                System.out.print("Enter hexadecimal DES key: ");
                String hexKey = scanner.nextLine();

                encryptFile(inputPath, hexKey);

            } else if (option == 2) {
                System.out.print("Enter path to ciphertext file (.close): ");
                String inputPath = scanner.nextLine();

                System.out.print("Enter hexadecimal DES key: ");
                String hexKey = scanner.nextLine();

                decryptFile(inputPath, hexKey);

            } else {
                System.out.println("Invalid option.");
            }

        } catch (NumberFormatException e) {
            System.out.println("Error: Enter option 1 or 2.");

        } catch (Exception e) {
            System.out.println("Operation failed: " + e.getMessage());
            e.printStackTrace();

        } finally {
            scanner.close();
        }
    }

    private static void encryptFile(String inputPath, String hexKey)
            throws Exception {

        validateInputFile(inputPath);
        byte[] keyBytes = validateAndConvertKey(hexKey);

        SecretKeySpec keySpec = new SecretKeySpec(keyBytes, "DES");
        Cipher cipher = Cipher.getInstance("DES/ECB/PKCS5Padding");
        cipher.init(Cipher.ENCRYPT_MODE, keySpec);

        byte[] fileBytes = readFileBytes(inputPath);
        long fileSizeBytes = fileBytes.length;

        long startTime = System.nanoTime();
        byte[] encryptedBytes = cipher.doFinal(fileBytes);
        long endTime = System.nanoTime();

        String outputPath = createOutputPath(inputPath, ".open", ".close");
        writeFileBytes(outputPath, encryptedBytes);

        displayPerformanceResults(
                "Encryption",
                fileSizeBytes,
                endTime - startTime
        );

        System.out.println("Encrypted file saved to: " + outputPath);
    }

    private static void decryptFile(String inputPath, String hexKey)
            throws Exception {

        validateInputFile(inputPath);
        byte[] keyBytes = validateAndConvertKey(hexKey);

        SecretKeySpec keySpec = new SecretKeySpec(keyBytes, "DES");
        Cipher cipher = Cipher.getInstance("DES/ECB/PKCS5Padding");
        cipher.init(Cipher.DECRYPT_MODE, keySpec);

        byte[] fileBytes = readFileBytes(inputPath);
        long fileSizeBytes = fileBytes.length;

        long startTime = System.nanoTime();
        byte[] decryptedBytes = cipher.doFinal(fileBytes);
        long endTime = System.nanoTime();

        String outputPath = createOutputPath(
                inputPath,
                ".close",
                "_decrypted.open"
        );

        writeFileBytes(outputPath, decryptedBytes);

        displayPerformanceResults(
                "Decryption",
                fileSizeBytes,
                endTime - startTime
        );

        System.out.println("Decrypted file saved to: " + outputPath);
    }

    private static void displayPerformanceResults(
            String operation,
            long fileSizeBytes,
            long elapsedNanoseconds) {

        double elapsedMilliseconds =
                elapsedNanoseconds / 1_000_000.0;

        double elapsedSeconds =
                elapsedNanoseconds / 1_000_000_000.0;

        long fileSizeBits = fileSizeBytes * 8;

        double bitsPerSecond = elapsedSeconds > 0
                ? fileSizeBits / elapsedSeconds
                : 0;

        System.out.println();
        System.out.println("=== " + operation + " Results ===");
        System.out.println("Input file size: " + fileSizeBytes + " bytes");
        System.out.println("Input file size: " + fileSizeBits + " bits");
        System.out.printf(
                "%s time: %.6f ms%n",
                operation,
                elapsedMilliseconds
        );
        System.out.printf(
                "Processing speed: %.2f bits/second%n",
                bitsPerSecond
        );
    }

    private static byte[] validateAndConvertKey(String hexKey) {
        String cleanedKey = hexKey.trim();

        if (!cleanedKey.matches("[0-9A-Fa-f]{16}")) {
            throw new IllegalArgumentException(
                    "DES key must contain exactly 16 hexadecimal characters."
            );
        }

        return hexToBytes(cleanedKey);
    }

    private static void validateInputFile(String path) {
        File file = new File(path);

        if (!file.exists()) {
            throw new IllegalArgumentException(
                    "The specified input file does not exist."
            );
        }

        if (!file.isFile()) {
            throw new IllegalArgumentException(
                    "The supplied path is not a regular file."
            );
        }
    }

    private static String createOutputPath(
            String inputPath,
            String expectedExtension,
            String outputExtension) {

        if (inputPath.endsWith(expectedExtension)) {
            return inputPath.substring(
                    0,
                    inputPath.length() - expectedExtension.length()
            ) + outputExtension;
        }

        return inputPath + outputExtension;
    }

    private static byte[] readFileBytes(String path) throws Exception {
        File file = new File(path);

        if (file.length() > Integer.MAX_VALUE) {
            throw new IllegalArgumentException(
                    "The file is too large for this laboratory program."
            );
        }

        byte[] bytes = new byte[(int) file.length()];

        try (FileInputStream inputStream =
                     new FileInputStream(file)) {

            int totalRead = 0;

            while (totalRead < bytes.length) {
                int bytesRead = inputStream.read(
                        bytes,
                        totalRead,
                        bytes.length - totalRead
                );

                if (bytesRead == -1) {
                    break;
                }

                totalRead += bytesRead;
            }

            if (totalRead != bytes.length) {
                throw new IllegalStateException(
                        "The complete file could not be read."
                );
            }
        }

        return bytes;
    }

    private static void writeFileBytes(
            String path,
            byte[] bytes) throws Exception {

        try (FileOutputStream outputStream =
                     new FileOutputStream(path)) {

            outputStream.write(bytes);
        }
    }

    private static byte[] hexToBytes(String hex) {
        int length = hex.length();
        byte[] data = new byte[length / 2];

        for (int index = 0; index < length; index += 2) {
            int highDigit = Character.digit(
                    hex.charAt(index),
                    16
            );

            int lowDigit = Character.digit(
                    hex.charAt(index + 1),
                    16
            );

            data[index / 2] =
                    (byte) ((highDigit << 4) + lowDigit);
        }

        return data;
    }
}
