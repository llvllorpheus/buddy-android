package app.buddy.assistant;

import android.content.Context;
import android.net.Uri;

import java.io.EOFException;
import java.io.File;
import java.io.FileInputStream;
import java.io.FileOutputStream;
import java.io.IOException;
import java.io.InputStream;
import java.io.OutputStream;
import java.nio.ByteBuffer;
import java.security.SecureRandom;
import java.util.Arrays;

import javax.crypto.AEADBadTagException;
import javax.crypto.Cipher;
import javax.crypto.SecretKey;
import javax.crypto.SecretKeyFactory;
import javax.crypto.spec.GCMParameterSpec;
import javax.crypto.spec.PBEKeySpec;
import javax.crypto.spec.SecretKeySpec;

/**
 * Streaming chunked AES-256-GCM encryption for password-locked full backups (.buddyenc).
 * Key derivation uses PBKDF2-HMAC-SHA256 (210,000 iterations, 16-byte random salt).
 * Each chunk (up to 64 KiB) is authenticated with a unique IV and AAD binding header, chunk index, and EOF flag.
 */
final class BackupCrypto {
    static final byte[] MAGIC = {'B', 'U', 'D', 'D', 'Y', 'E', 'N', 'C'};
    private static final byte VERSION = 1;
    private static final int ITERATIONS = 210_000;
    private static final int SALT_LEN = 16;
    private static final int NONCE_PREFIX_LEN = 8;
    private static final int HEADER_LEN = MAGIC.length + 1 + 4 + SALT_LEN + NONCE_PREFIX_LEN; // 37
    private static final int TAG_BITS = 128;
    private static final int TAG_BYTES = TAG_BITS / 8;
    private static final int CHUNK_SIZE = 64 * 1024;
    private static final int MIN_ITERATIONS = 10_000;
    private static final int MAX_ITERATIONS = 2_000_000;

    static final class WrongPasswordException extends IllegalArgumentException {
        WrongPasswordException() {
            super("Wrong password or corrupted backup.");
        }
    }

    private BackupCrypto() {
    }

    /** True when the stream begins with the BUDDYENC magic header. Does not close the stream. */
    static boolean isEncrypted(InputStream in) {
        if (in == null) return false;
        try {
            byte[] buf = new byte[MAGIC.length];
            int got = readAtMost(in, buf, MAGIC.length);
            return got == MAGIC.length && Arrays.equals(buf, MAGIC);
        } catch (IOException e) {
            return false;
        }
    }

    /** Peeks the first 8 bytes of a document URI to check whether it is an encrypted .buddyenc backup. */
    static boolean isEncrypted(Context c, Uri uri) {
        if (c == null || uri == null) return false;
        try (InputStream in = c.getContentResolver().openInputStream(uri)) {
            return isEncrypted(in);
        } catch (Exception e) {
            return false;
        }
    }

    /** Stream-encrypts {@code inFile} into {@code out} using chunked AES-256-GCM. Does not close {@code out}. */
    static void encrypt(File inFile, OutputStream out, char[] password) throws Exception {
        if (password == null || password.length == 0) throw new IllegalArgumentException("Password is empty.");
        SecureRandom rng = new SecureRandom();
        byte[] salt = new byte[SALT_LEN];
        byte[] noncePrefix = new byte[NONCE_PREFIX_LEN];
        rng.nextBytes(salt);
        rng.nextBytes(noncePrefix);

        SecretKey key = deriveKey(password, salt, ITERATIONS);
        byte[] header = ByteBuffer.allocate(HEADER_LEN)
                .put(MAGIC)
                .put(VERSION)
                .putInt(ITERATIONS)
                .put(salt)
                .put(noncePrefix)
                .array();
        out.write(header);

        Cipher cipher = Cipher.getInstance("AES/GCM/NoPadding");
        byte[] buf = new byte[CHUNK_SIZE];
        byte[] nextBuf = new byte[CHUNK_SIZE];
        byte[] frameHead = new byte[5];
        try (InputStream in = new FileInputStream(inFile)) {
            int curLen = readAtMost(in, buf, CHUNK_SIZE);
            int idx = 0;
            while (true) {
                int nextLen = curLen == CHUNK_SIZE ? readAtMost(in, nextBuf, CHUNK_SIZE) : 0;
                byte finalByte = (nextLen == 0) ? (byte) 1 : (byte) 0;
                byte[] iv = chunkIv(noncePrefix, idx);
                byte[] aad = chunkAad(header, idx, finalByte);

                cipher.init(Cipher.ENCRYPT_MODE, key, new GCMParameterSpec(TAG_BITS, iv));
                cipher.updateAAD(aad);
                byte[] ct = curLen > 0 ? cipher.doFinal(buf, 0, curLen) : cipher.doFinal(new byte[0]);

                ByteBuffer.wrap(frameHead).putInt(curLen).put(finalByte);
                out.write(frameHead);
                out.write(ct);

                if (finalByte == 1) break;
                byte[] tmp = buf;
                buf = nextBuf;
                nextBuf = tmp;
                curLen = nextLen;
                idx++;
            }
        }
        out.flush();
    }

    /** Stream-decrypts an encrypted backup from {@code in} into {@code outFile}. Deletes {@code outFile} on failure. */
    static void decrypt(InputStream in, File outFile, char[] password) throws Exception {
        if (password == null || password.length == 0) throw new WrongPasswordException();
        byte[] header = new byte[HEADER_LEN];
        readFully(in, header, HEADER_LEN);
        ByteBuffer hb = ByteBuffer.wrap(header);
        byte[] magic = new byte[MAGIC.length];
        hb.get(magic);
        if (!Arrays.equals(magic, MAGIC)) throw new IllegalArgumentException("Not an encrypted Buddy backup.");
        byte version = hb.get();
        if (version != VERSION) throw new IllegalArgumentException("Unsupported encrypted backup version: " + version);
        int iterations = hb.getInt();
        if (iterations < MIN_ITERATIONS || iterations > MAX_ITERATIONS) {
            throw new IllegalArgumentException("Invalid backup key parameters.");
        }
        byte[] salt = new byte[SALT_LEN];
        byte[] noncePrefix = new byte[NONCE_PREFIX_LEN];
        hb.get(salt);
        hb.get(noncePrefix);

        SecretKey key = deriveKey(password, salt, iterations);
        Cipher cipher = Cipher.getInstance("AES/GCM/NoPadding");
        byte[] frameHead = new byte[5];
        boolean completed = false;
        try (OutputStream out = new FileOutputStream(outFile)) {
            int idx = 0;
            while (true) {
                readFully(in, frameHead, 5);
                ByteBuffer fb = ByteBuffer.wrap(frameHead);
                int plainLen = fb.getInt();
                byte finalByte = fb.get();
                if (plainLen < 0 || plainLen > CHUNK_SIZE || (finalByte != 0 && finalByte != 1)) {
                    throw new IllegalArgumentException("Corrupted encrypted backup frame.");
                }
                int ctLen = plainLen + TAG_BYTES;
                byte[] ct = new byte[ctLen];
                readFully(in, ct, ctLen);

                byte[] iv = chunkIv(noncePrefix, idx);
                byte[] aad = chunkAad(header, idx, finalByte);
                cipher.init(Cipher.DECRYPT_MODE, key, new GCMParameterSpec(TAG_BITS, iv));
                cipher.updateAAD(aad);
                byte[] plain;
                try {
                    plain = cipher.doFinal(ct, 0, ctLen);
                } catch (AEADBadTagException bad) {
                    throw new WrongPasswordException();
                }
                if (plain.length != plainLen) throw new IllegalArgumentException("Corrupted encrypted backup chunk.");
                if (plainLen > 0) out.write(plain);

                if (finalByte == 1) {
                    if (in.read() != -1) throw new IllegalArgumentException("Unexpected trailing data in encrypted backup.");
                    completed = true;
                    break;
                }
                idx++;
                if (idx < 0) throw new IllegalArgumentException("Encrypted backup too large.");
            }
            out.flush();
        } finally {
            if (!completed) outFile.delete();
        }
    }

    private static SecretKey deriveKey(char[] password, byte[] salt, int iterations) throws Exception {
        PBEKeySpec spec = new PBEKeySpec(password, salt, iterations, 256);
        try {
            SecretKeyFactory skf = SecretKeyFactory.getInstance("PBKDF2WithHmacSHA256");
            byte[] raw = skf.generateSecret(spec).getEncoded();
            try {
                return new SecretKeySpec(raw, "AES");
            } finally {
                Arrays.fill(raw, (byte) 0);
            }
        } finally {
            spec.clearPassword();
        }
    }

    private static byte[] chunkIv(byte[] noncePrefix, int index) {
        return ByteBuffer.allocate(NONCE_PREFIX_LEN + 4).put(noncePrefix).putInt(index).array();
    }

    private static byte[] chunkAad(byte[] header, int index, byte finalByte) {
        return ByteBuffer.allocate(header.length + 5).put(header).putInt(index).put(finalByte).array();
    }

    private static int readAtMost(InputStream in, byte[] buf, int max) throws IOException {
        int off = 0;
        while (off < max) {
            int n = in.read(buf, off, max - off);
            if (n < 0) break;
            off += n;
        }
        return off;
    }

    private static void readFully(InputStream in, byte[] buf, int len) throws IOException {
        int got = readAtMost(in, buf, len);
        if (got < len) throw new EOFException("Encrypted backup is truncated.");
    }
}
