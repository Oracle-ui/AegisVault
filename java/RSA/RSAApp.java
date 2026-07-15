import java.math.BigInteger;
import java.security.SecureRandom;
import java.util.Scanner;

public class RSAApp {
    private BigInteger p, q, n, phi, e, d;
    private int bitlen = 512;
    private SecureRandom r;

    public RSAApp(int bits) {
        r = new SecureRandom();
        bitlen = bits;
        p = BigInteger.probablePrime(bitlen, r);
        q = BigInteger.probablePrime(bitlen, r);
        n = p.multiply(q);
        phi = p.subtract(BigInteger.ONE).multiply(q.subtract(BigInteger.ONE));
        e = BigInteger.probablePrime(bitlen / 2, r);
        while (phi.gcd(e).compareTo(BigInteger.ONE) > 0 && e.compareTo(phi) < 0) {
            e = e.add(BigInteger.ONE);
        }
        d = e.modInverse(phi);
    }

    public synchronized String encrypt(String message) {
        return new BigInteger(message.getBytes()).modPow(e, n).toString();
    }

    public synchronized String decrypt(String message) {
        return new String(new BigInteger(message).modPow(d, n).toByteArray());
    }

    public static void main(String[] args) {
        Scanner scanner = new Scanner(System.in);
        int bits = 512;
        if (args.length > 0) {
            bits = Integer.parseInt(args[0]);
        }
        long startTime = System.nanoTime();
        RSAApp rsa = new RSAApp(bits);
        long endTime = System.nanoTime();
        double keyGenTime = (endTime - startTime) / 1_000_000.0;

        System.out.println("=== RSA Key Generation ===");
        System.out.println("p: " + rsa.p);
        System.out.println("q: " + rsa.q);
        System.out.println("n: " + rsa.n);
        System.out.println("e: " + rsa.e);
        System.out.println("d: " + rsa.d);
        System.out.println("Key generation time: " + keyGenTime + " ms");

        System.out.print("Enter plaintext: ");
        String plaintext = scanner.nextLine();

        long encStart = System.nanoTime();
        String ciphertext = rsa.encrypt(plaintext);
        long encEnd = System.nanoTime();
        double encTime = (encEnd - encStart) / 1_000_000.0;

        System.out.println("Ciphertext: " + ciphertext);
        System.out.println("Encryption time: " + encTime + " ms");

        long decStart = System.nanoTime();
        String decrypted = rsa.decrypt(ciphertext);
        long decEnd = System.nanoTime();
        double decTime = (decEnd - decStart) / 1_000_000.0;

        System.out.println("Decrypted text: " + decrypted);
        System.out.println("Decryption time: " + decTime + " ms");
    }
}
