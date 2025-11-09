package com.desdemo;

import java.util.Arrays;
import java.util.logging.Logger;

public class DESEncryption {
    private static Logger log = Logger.getLogger(DESEncryption.class.getName());

    private final static int NUMBER_OF_ROUNDS = 16;

    private byte[] key;

    public DESEncryption() {}

    private static int[] permutationArray = {
            58, 50, 42, 34, 26, 18, 10,  2,
            60, 52, 44, 36, 28, 20, 12,  4,
            62, 54, 46, 38, 30, 22, 14,  6,
            64, 56, 48, 40, 32, 24, 16,  8,
            57, 49, 41, 33, 25, 17,  9,  1,
            59, 51, 43, 35, 27, 19, 11,  3,
            61, 53, 45, 37, 29, 21, 13,  5,
            63, 55, 47, 39, 31, 23, 15,  7
    };

    private static int[] reversePermutationArray =
            {40,8,48,16,56,24,64,32,
                    39,7,47,15,55,23,63,31,
                    38,6,46,14,54,22,62,30,
                    37,5,45,13,53,21,61,29,
                    36,4,44,12,52,20,60,28,
                    35,3,43,11,51,19,59,27,
                    34,2,42,10,50,18,58,26,
                    33,1,41,9,49,17,57,25};

    private static int[] expansionTable =
            {
                    32,  1,  2,  3,  4,  5,
                    4,  5,  6,  7,  8,  9,
                    8,  9, 10, 11, 12, 13,
                    12, 13, 14, 15, 16, 17,
                    16, 17, 18, 19, 20, 21,
                    20, 21, 22, 23, 24, 25,
                    24, 25, 26, 27, 28, 29,
                    28, 29, 30, 31, 32,  1
            };

    private static int[][] s1 = {
            {14, 4, 13,  1,  2, 15, 11,  8,  3, 10,  6, 12,  5,  9,  0,  7},
            {0, 15, 7, 4, 14, 2, 13, 1, 10, 6, 12, 11,  9,  5,  3,  8},
            {4, 1, 14,  8, 13,  6, 2, 11, 15, 12,  9,  7,  3, 10,  5,  0},
            {15, 12, 8, 2, 4, 9, 1, 7, 5, 11, 3, 14, 10, 0, 6, 13}
    };

    private static int[][] s2 = {
            {15, 1, 8, 14, 6, 11, 3, 4, 9, 7, 2, 13, 12, 0, 5, 10},
            {3, 13,  4, 7, 15,  2,  8, 14, 12,  0, 1, 10,  6,  9, 11,  5},
            {0, 14, 7, 11, 10,  4, 13,  1,  5,  8, 12,  6,  9,  3,  2, 15},
            {13, 8, 10, 1, 3, 15, 4, 2, 11, 6, 7, 12, 0, 5, 14,  9}
    };

    private static int[][] s3 = {
            {10, 0, 9, 14, 6, 3, 15, 5,  1, 13, 12, 7, 11, 4, 2,  8},
            {13, 7, 0, 9, 3,  4, 6, 10, 2, 8, 5, 14, 12, 11, 15, 1},
            {13, 6, 4, 9, 8, 15, 3, 0, 11, 1, 2, 12, 5, 10, 14,  7},
            {1, 10, 13, 0, 6, 9, 8, 7, 4, 15, 14, 3, 11, 5, 2, 12}
    };

    private static int[][] s4 = {
            {7, 13, 14, 3, 0, 6, 9, 10, 1, 2, 8, 5, 11, 12, 4, 15},
            {13, 8, 11, 5, 6, 15, 0, 3, 4, 7, 2, 12, 1, 10, 14,  9},
            {10, 6, 9, 0, 12, 11, 7, 13, 15, 1, 3, 14, 5, 2, 8, 4},
            {3, 15, 0, 6, 10, 1, 13, 8, 9,  4, 5, 11, 12, 7, 2, 14}
    };

    private static int[][] s5 = {
            {2, 12, 4, 1, 7, 10, 11, 6, 8, 5, 3, 15, 13, 0, 14, 9},
            {14, 11, 2, 12,  4, 7, 13, 1, 5, 0, 15, 10, 3, 9, 8, 6},
            {4, 2, 1, 11, 10, 13, 7, 8, 15, 9, 12, 5, 6, 3, 0, 14},
            {11, 8, 12, 7, 1, 14, 2, 13, 6, 15, 0, 9, 10, 4, 5, 3}
    };

    private static int[][] s6 = {
            {12, 1, 10, 15, 9, 2, 6, 8, 0, 13, 3, 4, 14, 7, 5, 11},
            {10, 15, 4, 2, 7, 12, 9, 5, 6, 1, 13, 14, 0, 11, 3, 8},
            {9, 14, 15, 5, 2, 8, 12, 3, 7, 0, 4, 10, 1, 13, 11, 6},
            {4, 3, 2, 12, 9, 5, 15, 10, 11, 14, 1, 7, 6, 0, 8, 13}
    };

    private static int[][] s7 = {
            {4, 11, 2, 14, 15,  0, 8, 13 , 3, 12, 9 , 7,  5, 10, 6, 1},
            {13 , 0, 11, 7, 4, 9, 1, 10, 14, 3, 5, 12, 2, 15, 8, 6},
            {1, 4, 11, 13, 12, 3, 7, 14, 10, 15, 6, 8, 0, 5, 9, 2},
            {6, 11, 13, 8, 1, 4, 10, 7, 9, 5, 0, 15, 14, 2, 3, 12}
    };

    private static int[][] s8 = {
            {13, 2, 8,  4, 6, 15, 11, 1, 10, 9, 3, 14, 5, 0, 12, 7},
            {1, 15, 13, 8, 10, 3, 7, 4, 12, 5, 6 ,11, 0, 14, 9, 2},
            {7, 11, 4, 1, 9, 12, 14, 2,  0, 6, 10 ,13, 15, 3, 5, 8},
            {2, 1, 14, 7, 4, 10, 8, 13, 15, 12, 9, 0, 3, 5, 6 ,11}
    };

    private static int[][][] s = {s1, s2, s3, s4, s5, s6, s7, s8};

    private static int[] KEY_SHIFTS =
            {
                    0,  1,  1,  2,  2,  2,  2,  2,  2,  1,  2,  2,  2,  2,  2,  2,  1
            };

    private static int[] permutedChoice1 =
            {
                    57, 49, 41, 33, 25, 17,  9,
                    1, 58, 50, 42, 34, 26, 18,
                    10,  2, 59, 51, 43, 35, 27,
                    19, 11,  3, 60, 52, 44, 36,
                    63, 55, 47, 39, 31, 23, 15,
                    7, 62, 54, 46, 38, 30, 22,
                    14,  6, 61, 53, 45, 37, 29,
                    21, 13,  5, 28, 20, 12,  4
            };
    private static int[] PermutedChoice2 =
            {
                    14, 17, 11, 24,  1,  5,
                    3, 28, 15,  6, 21, 10,
                    23, 19, 12,  4, 26,  8,
                    16,  7, 27, 20, 13,  2,
                    41, 52, 31, 37, 47, 55,
                    30, 40, 51, 45, 33, 48,
                    44, 49, 39, 56, 34, 53,
                    46, 42, 50, 36, 29, 32
            };

    static int[] p =
            {
                    16,  7, 20, 21,
                    29, 12, 28, 17,
                    1, 15, 23, 26,
                    5, 18, 31, 10,
                    2,  8, 24, 14,
                    32, 27,  3,  9,
                    19, 13, 30,  6,
                    22, 11,  4, 25
            };

    private static final String[] WEAK_KEYS_56BIT = {
            "00000000000000",
            "FFFFFFFFFFFFFF",
            "0000000FFFFFFF",
            "FFFFFFF0000000"
    };

    private static final String[] SEMI_WEAK_KEYS_56BIT = {
            "01FE01FE01FE01", "FE01FE01FE01FE01",
            "1FE01FE01FE01F", "E01FE01FE01FE01F",
            "01E001E001E001", "E001E001E001E001",
            "FE1FFE1FFE1FFE", "1F011F011F011F01",
            "011F011F011F01", "FEE0FEE0FEE0FEE0",
            "E00FE00FE00FE0", "1F1F1F1F1F1F1F1F"
    };

    private long[] keys;

    public DESEncryption(String key) {
        keys = new long[17];// first value is dummy
        buildKeySchedule(hash(key));
    }



    public byte[] encryptText(String text) {
        byte[] bytes = text.getBytes(java.nio.charset.StandardCharsets.UTF_8);
        if (bytes.length == 0) {
            return bytes;
        }

        if (bytes.length % 8 != 0) {
            int fillLength = 8 - (bytes.length % 8);

            byte[] newBytes = new byte[bytes.length + fillLength];
            System.arraycopy(bytes, 0, newBytes, 0, bytes.length);
            bytes = newBytes;
        }

        int i = 0;
        do {
            var arr = Arrays.copyOfRange(bytes, i, i + 8);
            arr = encrypt(arr);
            System.arraycopy(arr, 0, bytes, i, arr.length);
            i += 8;
        } while (i < bytes.length);
        return bytes;
    }


    public String decryptText(byte[] ciphertext) {
        byte[] decryptedText = new byte[ciphertext.length];
        if (ciphertext.length == 0) {
            return "";
        }

        int i = 0;
        do {
            var arr = Arrays.copyOfRange(ciphertext, i, i + 8);
            arr = decrypt(arr);
            System.arraycopy(arr, 0, decryptedText, i, arr.length);
            i += 8;
        } while (i < ciphertext.length);

        if (decryptedText[decryptedText.length - 1] == 0) {
            int lastDataIndex = -1;
            // Iterate from the end to find the first non-zero byte
            for (int k = decryptedText.length - 1; k >= 0; k--) {
                if (decryptedText[k] != 0) {
                    lastDataIndex = k;
                    break;
                }
            }

            // If the whole block isn't zero (a rare edge case), remove the padding
            if (lastDataIndex != -1) {
                int actualLength = lastDataIndex + 1;

                byte[] newBytes = new byte[actualLength];
                System.arraycopy(decryptedText, 0, newBytes, 0, actualLength);
                decryptedText = newBytes;
            }
        }

        return new String(decryptedText, java.nio.charset.StandardCharsets.UTF_8);
    }

    private byte[] encrypt(byte[] input) {
        if (input.length != 8) {
            throw new IllegalArgumentException("input must be a block of 32 bits");
        }
        // initial permutation
        input = initialPermutation(input);

        //16 rounds of feistel enc
        byte[] previousLeft, previousRight;
        byte[] left, right;
        previousLeft = new byte[]{input[0], input[1], input[2], input[3]};
        previousRight = new byte[]{input[4], input[5], input[6], input[7]};

        for (int i = 0; i < 16; i++) {
            left = new byte[4];
            right = new byte[4];

            Arrays.copyOfRange(previousRight, 0, 4);

            Arrays.copyOfRange(previousLeft, 0, 4);
            right = xor(right, feistelEncryption(previousRight, getRoundKey(i)));

            previousLeft = left;
            previousRight = right;

            double entropyMin = calculateEntropyMin(left, right);
            double entropyMax = calculateEntropyMax(left, right);
            log.info("Step " + (i + 1) + " Min Entropy: " + entropyMin + ", Max entropy: " + entropyMax);
        }

        input = finalPermutation(input);

        return input;
    }

    private double calculateEntropyMin(byte[] left, byte[] right) {
        double counter = 0;
        for (int i = 0; i < left.length; i++) {
            counter += countSetBits(left[i]);
            counter += countSetBits(right[i]);
        }

        return counter / 64.0;
    }

    private int countSetBits(byte b) {
        int count = 0;
        String bitString = Integer.toBinaryString(b & 0xFF);
        for (int i = 0; i < bitString.length(); i++) {
            if (bitString.charAt(i) == '1') {
                count++;
            }
        }
        return count;
    }

    private double calculateEntropyMax(byte[] left, byte[] right) {
        double probabilityOf1 = calculateEntropyMin(left, right);
        double probabilityOf0 = 1 - probabilityOf1;
        double[] probabilities = new double[]{probabilityOf0, probabilityOf1};

        double result = 0;
        for (double probability : probabilities) {
            result += entropyFormula(probability);
        }
        return result * (-1.0);
    }

    private double entropyFormula(double probability) {
        return probability * log2(probability);
    }

    private double log2(double x) {
        return Math.log(x) / Math.log(2);
    }

    private byte[] xor(byte[] x, byte[] y) {
        byte[] output = new byte[x.length];
        for (int i = 0; i < x.length; i++) {
            output[i] = (byte) (x[i] ^ y[i]);
        }
        return output;
    }

    private byte[] feistelEncryption(byte[] input, byte[] roundKey) {
        //expand to the size of round key
        byte[] expanded = expand(input);

        //XOR expanded and roundkey
        byte[] result = xor(expanded, roundKey);

        var permuted = applyRoundPermutations(result);

        var finalResult = finalFeistelPermutation(permuted);

        return finalResult;
    }

    private byte[] getRoundKey(int round) {

        long key = keys[round + 1];
        String keyString = Long.toBinaryString(key);
        while (keyString.length() < 48) {
            keyString = "0" + keyString;
        }
        char[] chars = keyString.toCharArray();

        byte[] output = new byte[6];
        for (int i = output.length - 1; i >= 0; i--) {
            for (int j = 0; j < 8; j++) {
                byte number = (byte) ((chars[i * 8 + j]-'0'));
                byte shiftedNumber = (byte) (number << (8 - j - 1));
                output[i] += shiftedNumber;
            }

        }
        return output;
    }

    private byte[] decrypt(byte[] input) {
        if (input.length != 8) {
            throw new IllegalArgumentException("input must be a block of 32 bits");
        }
        if (input.length != 8) {
            throw new IllegalArgumentException("input must be a block of 32 bits");
        }
        // initial permutation
        input = initialPermutation(input);

        //16 rounds of feistel enc
        byte[] previousLeft, previousRight;
        byte[] left, right;
        previousLeft = new byte[]{input[0], input[1], input[2], input[3]};
        previousRight = new byte[]{input[4], input[5], input[6], input[7]};

        for (int i = 15; i >= 0; i--) {
            left = new byte[4];
            right = new byte[4];

            Arrays.copyOfRange(previousRight, 0, 4);

            Arrays.copyOfRange(previousLeft, 0, 4);
            right = xor(right, feistelEncryption(previousRight, getRoundKey(i)));

            previousLeft = left;
            previousRight = right;
        }


        //final permuatation
        input = finalPermutation(input);
        return input;
    }

    private byte[] expand(byte[] input) {
        String binaryString = "";
        for (byte b : input) {
            binaryString += String.format("%8s", Integer.toBinaryString(b & 0xFF)).replace(' ', '0');
        }
        char[] chars = binaryString.toCharArray();
        char[] newChars = new char[expansionTable.length];
        for (int i = 0; i < 48; i++) {
            newChars[i] = chars[expansionTable[i] - 1];
        }
        byte[] output = new byte[6];
        for (int i = input.length - 1; i >= 0; i--) {
            for (int j = 0; j < 8; j++) {
                byte number = (byte) ((newChars[i * 8 + j]-'0'));
                byte shiftedNumber = (byte) (number << (8 - j - 1));
                output[i] += shiftedNumber;
            }

        }
        return output;
    }

    private String applyRoundPermutations(byte[] input) {
        String binaryString = "";
        for (byte b : input) {
            binaryString += String.format("%8s", Integer.toBinaryString(b & 0xFF)).replace(' ', '0');
        }
        while (binaryString.length() < 48) {
            binaryString = "0" + binaryString;
        }

        // Split into eight 6-bit strings
        String[] sin = new String[8];
        for (int i = 0; i < 8; i++) {
            sin[i] = binaryString.substring(0, 6);
            binaryString = binaryString.substring(6);
        }


        // Do S-Box calculations
        String[] sout = new String[8];
        for (int i = 0 ; i < 8; i++) {
            int[][] currentSbox = s[i];
            String cur = sin[i];

            // Get binary values
            int row = Integer.parseInt(cur.charAt(0) + "" + cur.charAt(5), 2);
            int col = Integer.parseInt(cur.substring(1, 5), 2);

            // Do S-Box table lookup
            sout[i] = Integer.toBinaryString(currentSbox[row][col]);

            // Make sure the string is 4 bits
            while(sout[i].length() < 4)
                sout[i] = "0" + sout[i];

        }

        // Merge S-Box outputs into one 32-bit string
        String merged = "";
        for (int i = 0; i < 8; i++) {
            merged = merged + sout[i];
        }

        return merged;

    }

    protected byte[] initialPermutation(byte[] input) {
        byte[] output = new byte[input.length];
        String binaryString = "";
        for (byte b : input) {
            binaryString += String.format("%8s", Integer.toBinaryString(b & 0xFF)).replace(' ', '0');
        }
        char[] chars = binaryString.toCharArray();
        char[] newChars = new char[chars.length];
        for (int i = 0; i < 64; i++) {
            newChars[i] = chars[permutationArray[i] - 1];
        }
        for (int i = input.length - 1; i >= 0; i--) {
            for (int j = 0; j < 8; j++) {
                byte number = (byte) ((newChars[i * 8 + j]-'0'));
                byte shiftedNumber = (byte) (number << (8 - j - 1));
                output[i] += shiftedNumber;
            }

        }
        return output;
    }

    private byte[] finalPermutation(byte[] input) {
        byte[] output = new byte[input.length];
        String binaryString = "";
        for (byte b : input) {
            binaryString += String.format("%8s", Integer.toBinaryString(b & 0xFF)).replace(' ', '0');
        }
        char[] chars = binaryString.toCharArray();
        char[] newChars = new char[chars.length];
        for (int i = 0; i < 64; i++) {
            newChars[i] = chars[reversePermutationArray[i] - 1];
        }
        for (int i = input.length - 1; i >= 0; i--) {
            for (int j = 0; j < 8; j++) {
                byte number = (byte) ((newChars[i * 8 + j] - '0'));
                byte shiftedNumber = (byte) (number << (8 - j - 1));
                output[i] += shiftedNumber;
            }

        }
        return output;
    }

    private byte[] finalFeistelPermutation(String binaryString) {
        byte[] output = new byte[binaryString.length() / 8];
        char[] chars = binaryString.toCharArray();
        char[] newChars = new char[chars.length];
        for (int i = 0; i < 32; i++) {
            newChars[i] = chars[p[i] - 1];
        }
        for (int i = output.length - 1; i >= 0; i--) {
            for (int j = 0; j < 8; j++) {
                byte number = (byte) ((newChars[i * 8 + j] - '0'));
                byte shiftedNumber = (byte) (number << (8 - j - 1));
                output[i] += shiftedNumber;
            }

        }
        return output;
    }

    /**
     * Hash Function from user <b>sfussenegger</b> on stackoverflow
     *
     * @param string : String to hash
     * @return 64-bit long hash value
     * @source http://stackoverflow.com/questions/1660501/what-is-a-good-64bit-hash-function-in-java-for-textual-strings
     */

    // adapted from String.hashCode()
    public static long hash(String string) {
        long h = 1125899906842597L; // prime
        int len = string.length();

        for (int i = 0; i < len; i++) {
            h = 31*h + string.charAt(i);
        }
        return h;
    }

    public void buildKeySchedule(long key) {

        // Convert long value to 64bit binary string
        String binKey = Long.toBinaryString(key);

        // Add leading zeros if not at key length for ease of computations
        while (binKey.length() < 64)
            binKey = "0" + binKey;

        // For the 56-bit permuted key
        String binaryKeyPC1 = "";

        // Apply Permuted Choice 1 (64 -> 56 bit)
        for (int i = 0; i < permutedChoice1.length; i++)
            binaryKeyPC1 = binaryKeyPC1 + binKey.charAt(permutedChoice1[i]-1);


        String binKey_PC1_hex = Long.toHexString(Long.parseLong(binaryKeyPC1, 2));
        while (binKey_PC1_hex.length() < 14) {
            binKey_PC1_hex = "0" + binKey_PC1_hex;
        }

        for (String weakKey : WEAK_KEYS_56BIT) {
            if (weakKey.equalsIgnoreCase(binKey_PC1_hex)) {
                System.err.println("WARNING: The derived key is a WEAK KEY and should not be used.");
                throw new IllegalArgumentException("Weak key detected.");
            }
        }

        for (String semiWeakKey : SEMI_WEAK_KEYS_56BIT) {
            if (semiWeakKey.equalsIgnoreCase(binKey_PC1_hex)) {
                System.err.println("WARNING: The derived key is a SEMI-WEAK KEY and should not be used.");
                throw new IllegalArgumentException("Semi-weak key detected.");
            }
        }

        String sL, sR;
        int iL, iR;

        // Split permuted string in half | 56/2 = 28
        sL = binaryKeyPC1.substring(0, 28);
        sR = binaryKeyPC1.substring(28);

        // Parse binary strings into integers for shifting
        iL = Integer.parseInt(sL, 2);
        iR = Integer.parseInt(sR, 2);

        // Build the keys (Start at index 1)
        for (int i = 1; i < keys.length; i++) {

            // Perform left shifts according to key shift array
            iL = Integer.rotateLeft(iL, KEY_SHIFTS[i]);
            iR = Integer.rotateLeft(iR, KEY_SHIFTS[i]);

            // Merge the two halves
            long merged = ((long)iL << 28) + iR;

            // 56-bit merged
            String sMerged = Long.toBinaryString(merged);

            // Fix length if leading zeros absent
            while (sMerged.length() < 56)
                sMerged = "0" + sMerged;

            // For the 56-bit permuted key
            String binaryKeyPC2 = "";

            // Apply Permuted Choice 2 (56 -> 48 bit)
            for (int j = 0; j < PermutedChoice2.length; j++)
                binaryKeyPC2 = binaryKeyPC2 + sMerged.charAt(PermutedChoice2[j]-1);

            // Set the 48-bit key
            keys[i] = Long.parseLong(binaryKeyPC2, 2);
        }
    }

    /*
    private static byte swapBitsInByte(byte value, int n, int m) {
        // Extract bit n and bit m (0 = least significant bit)
        int bitN = (value >> n) & 1;
        int bitM = (value >> m) & 1;

        // If bits are the same, nothing to swap
        if (bitN == bitM) {
            return value;
        }

        // Create mask with bits n and m set
        int mask = (1 << n) | (1 << m);

        // Flip both bits using XOR
        return (byte) (value ^ mask);
    }

    private static byte[] swapBitsInByteVector(byte[] vector, int n, int m) {
        int nthBitPosition = n / 16;
        int mthBitPosition = m / 16;
        if (nthBitPosition == mthBitPosition) {
            swapBitsInByte(vector[nthBitPosition], n, m);
        } else {
            int bitN = ((vector[nthBitPosition] >> n) & 1);
            int bitM = ((vector[mthBitPosition] >> m) & 1);

            int nMask = (1 << mthBitPosition);
        }
        return vector;
        }
    }

     */

}
