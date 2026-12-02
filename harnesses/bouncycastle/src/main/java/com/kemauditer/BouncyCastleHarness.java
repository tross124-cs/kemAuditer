package com.kemauditer;

import java.io.IOException;
import java.nio.file.Files;
import java.nio.file.Path;
import java.security.MessageDigest;
import java.security.SecureRandom;
import java.time.Instant;
import java.time.ZoneOffset;
import java.time.format.DateTimeFormatter;
import java.util.ArrayList;
import java.util.List;
import java.util.Locale;

import org.bouncycastle.crypto.AsymmetricCipherKeyPair;
import org.bouncycastle.crypto.SecretWithEncapsulation;
import org.bouncycastle.crypto.generators.MLKEMKeyPairGenerator;
import org.bouncycastle.crypto.kems.MLKEMExtractor;
import org.bouncycastle.crypto.kems.MLKEMGenerator;
import org.bouncycastle.crypto.params.MLKEMKeyGenerationParameters;
import org.bouncycastle.crypto.params.MLKEMParameters;
import org.bouncycastle.crypto.params.MLKEMPrivateKeyParameters;
import org.bouncycastle.crypto.params.MLKEMPublicKeyParameters;

public final class BouncyCastleHarness {
    private static final String[] LEVELS = {"512", "768", "1024"};
    private static final String[] MUTATIONS = {"first-bit", "last-bit", "random-bits"};
    private static final SecureRandom RANDOM = new SecureRandom();
    private static volatile byte resultSink;

    private BouncyCastleHarness() {}

    public static void main(String[] args) {
        try {
            run(args);
        } catch (Exception error) {
            System.err.println("Bouncy Castle harness failed: " + error.getMessage());
            System.exit(1);
        }
    }

    private static void run(String[] args) throws Exception {
        String level = null;
        String mutation = null;
        int batches = 0;
        int batchSize = 0;
        for (int i = 0; i < args.length; i += 2) {
            if (i + 1 >= args.length) {
                throw new IllegalArgumentException("missing value for " + args[i]);
            }
            switch (args[i]) {
                case "--level" -> level = args[i + 1];
                case "--mutation" -> mutation = args[i + 1];
                case "--batches" -> batches = Integer.parseInt(args[i + 1]);
                case "--batch-size" -> batchSize = Integer.parseInt(args[i + 1]);
                default -> throw new IllegalArgumentException("unknown argument " + args[i]);
            }
        }
        if (!contains(LEVELS, level)) {
            throw new IllegalArgumentException("--level must be 512, 768, or 1024");
        }
        if (!contains(MUTATIONS, mutation)) {
            throw new IllegalArgumentException("--mutation must be first-bit, last-bit, or random-bits");
        }
        if (batches < 1 || batchSize < 1) {
            throw new IllegalArgumentException("--batches and --batch-size must be positive");
        }

        MLKEMParameters parameters = parametersFor(level);
        if (!"0".equals(System.getenv("KEMAUDITER_VERIFY_CORRECTNESS"))) {
            runCorrectness(parameters, mutation, batches, batchSize);
        }
        runExperiment(parameters, level, mutation, batches, batchSize);
    }

    private static boolean contains(String[] values, String value) {
        if (value == null) {
            return false;
        }
        for (String candidate : values) {
            if (candidate.equals(value)) {
                return true;
            }
        }
        return false;
    }

    private static MLKEMParameters parametersFor(String level) {
        return switch (level) {
            case "512" -> MLKEMParameters.ml_kem_512;
            case "768" -> MLKEMParameters.ml_kem_768;
            case "1024" -> MLKEMParameters.ml_kem_1024;
            default -> throw new IllegalArgumentException("unsupported ML-KEM level: " + level);
        };
    }

    private static Keypair generateKeypair(MLKEMParameters parameters) {
        MLKEMKeyPairGenerator generator = new MLKEMKeyPairGenerator();
        generator.init(new MLKEMKeyGenerationParameters(RANDOM, parameters));
        AsymmetricCipherKeyPair pair = generator.generateKeyPair();
        return new Keypair(
                (MLKEMPublicKeyParameters) pair.getPublic(),
                (MLKEMPrivateKeyParameters) pair.getPrivate());
    }

    private static Encapsulation encapsulate(MLKEMPublicKeyParameters publicKey) {
        SecretWithEncapsulation encapsulation = new MLKEMGenerator(RANDOM).generateEncapsulated(publicKey);
        try {
            return new Encapsulation(encapsulation.getEncapsulation().clone(), encapsulation.getSecret().clone());
        } finally {
            try {
                encapsulation.destroy();
            } catch (javax.security.auth.DestroyFailedException error) {
                throw new IllegalStateException("could not destroy encapsulated secret", error);
            }
        }
    }

    private static byte[] decapsulate(MLKEMPrivateKeyParameters privateKey, byte[] ciphertext) {
        return new MLKEMExtractor(privateKey).extractSecret(ciphertext);
    }

    private static byte[] mutateCiphertext(byte[] ciphertext, String mutation) {
        byte[] mutated = ciphertext.clone();
        switch (mutation) {
            case "first-bit" -> mutated[0] ^= (byte) 0x80;
            case "last-bit" -> mutated[mutated.length - 1] ^= 0x01;
            case "random-bits" -> {
                byte[] mask = new byte[mutated.length];
                do {
                    RANDOM.nextBytes(mask);
                } while (allZero(mask));
                for (int i = 0; i < mutated.length; i++) {
                    mutated[i] ^= mask[i];
                }
            }
            default -> throw new IllegalArgumentException("unsupported mutation method " + mutation);
        }
        return mutated;
    }

    private static boolean allZero(byte[] bytes) {
        int aggregate = 0;
        for (byte value : bytes) {
            aggregate |= value;
        }
        return aggregate == 0;
    }

    private static void runCorrectness(
            MLKEMParameters parameters, String mutation, int batches, int batchSize) {
        int acceptedMismatches = 0;
        int rejectedMatches = 0;
        boolean debug = "1".equals(System.getenv("KEMAUDITER_DEBUG"));
        for (int batch = 0; batch < batches; batch++) {
            if (debug) {
                System.out.printf("Correctness batch %d/%d%n", batch + 1, batches);
            }

            Keypair keypair = generateKeypair(parameters);
            List<byte[]> secrets = new ArrayList<>(batchSize);
            List<byte[]> validCiphertexts = new ArrayList<>(batchSize);
            List<byte[]> invalidCiphertexts = new ArrayList<>(batchSize);
            for (int i = 0; i < batchSize; i++) {
                Encapsulation encapsulation = encapsulate(keypair.publicKey());
                secrets.add(encapsulation.secret());
                validCiphertexts.add(encapsulation.ciphertext());
                invalidCiphertexts.add(mutateCiphertext(encapsulation.ciphertext(), mutation));
            }
            for (int i = 0; i < batchSize; i++) {
                byte[] acceptedSecret = decapsulate(keypair.privateKey(), validCiphertexts.get(i));
                byte[] rejectedSecret = decapsulate(keypair.privateKey(), invalidCiphertexts.get(i));
                if (!MessageDigest.isEqual(secrets.get(i), acceptedSecret)) {
                    acceptedMismatches++;
                }
                if (MessageDigest.isEqual(secrets.get(i), rejectedSecret)) {
                    rejectedMatches++;
                }
            }
        }
        if (acceptedMismatches != 0 || rejectedMatches != 0) {
            throw new IllegalStateException(
                    "correctness failed: " + acceptedMismatches + " valid-secret mismatches, "
                            + rejectedMatches + " invalid-secret matches");
        }
        System.out.printf("Correctness verified across %d batches of %d ciphertexts.%n", batches, batchSize);
    }

    private static void warmup(MLKEMParameters parameters, String mutation) {
        Keypair keypair = generateKeypair(parameters);
        Encapsulation encapsulation = encapsulate(keypair.publicKey());
        byte[] accepted = decapsulate(keypair.privateKey(), encapsulation.ciphertext());
        byte[] rejected = decapsulate(
                keypair.privateKey(), mutateCiphertext(encapsulation.ciphertext(), mutation));
        resultSink ^= encapsulation.secret()[0] ^ accepted[0] ^ rejected[0];
    }

    private static double measureSample(Keypair keypair, List<byte[]> ciphertexts) {
        long started = System.nanoTime();
        for (byte[] ciphertext : ciphertexts) {
            byte[] secret = decapsulate(keypair.privateKey(), ciphertext);
            resultSink ^= secret[0];
        }
        return (double) (System.nanoTime() - started) / ciphertexts.size();
    }

    private static void runExperiment(
            MLKEMParameters parameters, String level, String mutation, int batches, int batchSize)
            throws IOException {
        warmup(parameters, mutation);
        double[] validResults = new double[batches];
        double[] invalidResults = new double[batches];
        boolean debug = "1".equals(System.getenv("KEMAUDITER_DEBUG"));
        for (int batch = 0; batch < batches; batch++) {
            if (debug) {
                System.out.printf("Timing batch %d/%d%n", batch + 1, batches);
            }

            Keypair validKeypair = generateKeypair(parameters);
            Keypair invalidKeypair = generateKeypair(parameters);
            List<byte[]> validCiphertexts = new ArrayList<>(batchSize);
            List<byte[]> invalidCiphertexts = new ArrayList<>(batchSize);
            for (int i = 0; i < batchSize; i++) {
                Encapsulation validEncapsulation = encapsulate(validKeypair.publicKey());
                Encapsulation invalidEncapsulation = encapsulate(invalidKeypair.publicKey());
                validCiphertexts.add(validEncapsulation.ciphertext());
                invalidCiphertexts.add(mutateCiphertext(invalidEncapsulation.ciphertext(), mutation));
                resultSink ^= validEncapsulation.secret()[0] ^ invalidEncapsulation.secret()[0];
            }
            boolean invalidFirst = RANDOM.nextBoolean();
            List<byte[]> first = invalidFirst ? invalidCiphertexts : validCiphertexts;
            List<byte[]> second = invalidFirst ? validCiphertexts : invalidCiphertexts;
            Keypair firstKeypair = invalidFirst ? invalidKeypair : validKeypair;
            Keypair secondKeypair = invalidFirst ? validKeypair : invalidKeypair;
            double firstResult = measureSample(firstKeypair, first);
            double secondResult = measureSample(secondKeypair, second);
            validResults[batch] = invalidFirst ? secondResult : firstResult;
            invalidResults[batch] = invalidFirst ? firstResult : secondResult;
        }
        exportResults(level, mutation, batches, batchSize, validResults, invalidResults);
        System.out.printf(
                "Timing experiment completed: %d valid and %d invalid measurements.%n", batches, batches);
    }

    private static void exportResults(
            String level, String mutation, int batches, int batchSize, double[] valid, double[] invalid)
            throws IOException {
        String datetime = DateTimeFormatter.ofPattern("yyyy-MM-dd'T'HH:mm:ss.SSS'Z'")
                .withZone(ZoneOffset.UTC)
                .format(Instant.now());
        Path resultsDirectory = Path.of("results");
        Files.createDirectories(resultsDirectory);
        String filename = String.format(
                Locale.ROOT,
                "timing_results_bouncycastle_ml-kem-%s_%s_n%d_b%d.json",
                level,
                mutation,
                batches,
                batchSize);
        Path output = resultsDirectory.resolve(filename);
        String json = String.format(
                Locale.ROOT,
                "{%n  \"datetime\": \"%s\",%n  \"algorithm\": \"ML-KEM-%s\",%n"
                        + "  \"library\": \"bouncycastle\",%n  \"level\": %s,%n"
                        + "  \"mutation\": \"%s\",%n  \"N\": %d,%n"
                        + "  \"B\": %d,%n  \"verify_correctness\": %b,%n"
                        + "  \"valid\": %s,%n  \"invalid\": %s%n}%n",
                datetime,
                level,
                level,
                mutation,
                batches,
                batchSize,
                !"0".equals(System.getenv("KEMAUDITER_VERIFY_CORRECTNESS")),
                jsonArray(valid),
                jsonArray(invalid));
        Files.writeString(output, json);
        System.out.println("Results saved to " + output);
    }

    private static String jsonArray(double[] values) {
        StringBuilder json = new StringBuilder("[");
        for (int i = 0; i < values.length; i++) {
            if (i > 0) {
                json.append(", ");
            }
            json.append(String.format(Locale.ROOT, "%.3f", values[i]));
        }
        return json.append(']').toString();
    }

    private record Keypair(MLKEMPublicKeyParameters publicKey, MLKEMPrivateKeyParameters privateKey) {}

    private record Encapsulation(byte[] ciphertext, byte[] secret) {}
}
