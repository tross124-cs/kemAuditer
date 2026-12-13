package com.kemauditer;

import java.io.IOException;
import java.io.BufferedReader;
import java.io.InputStreamReader;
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
        String mutation = "first-bit";
        String sample = null;
        boolean worker = false;
        int batches = 1;
        int batchSize = 0;
        for (int i = 0; i < args.length; i++) {
            if (!args[i].equals("--worker") && i + 1 >= args.length) {
                throw new IllegalArgumentException("missing value for " + args[i]);
            }
            switch (args[i]) {
                case "--worker" -> worker = true;
                case "--level" -> level = args[i + 1];
                case "--mutation" -> mutation = args[i + 1];
                case "--batches" -> batches = Integer.parseInt(args[i + 1]);
                case "--batch-size" -> batchSize = Integer.parseInt(args[i + 1]);
                case "--sample" -> sample = args[i + 1];
                default -> throw new IllegalArgumentException("unknown argument " + args[i]);
            }
            if (!args[i].equals("--worker")) {
                i++;
            }
        }
        if (!contains(LEVELS, level)) {
            throw new IllegalArgumentException("--level must be 512, 768, or 1024");
        }
        if (!contains(MUTATIONS, mutation)) {
            throw new IllegalArgumentException("--mutation must be first-bit, last-bit, or random-bits");
        }
        if (batchSize < 1) {
            throw new IllegalArgumentException("--batch-size must be positive");
        }
        if (worker && sample != null) {
            throw new IllegalArgumentException("--worker cannot be combined with --sample");
        }
        if (!worker && sample == null) {
            throw new IllegalArgumentException("provide --sample or --worker");
        }

        MLKEMParameters parameters = parametersFor(level);
        if (!"0".equals(System.getenv("KEMAUDITER_VERIFY_CORRECTNESS"))) {
            if (batches < 1) {
                throw new IllegalArgumentException("--batches must be positive for correctness");
            }
            runCorrectness(parameters, mutation, batches, batchSize);
        }
        if (worker) {
            BufferedReader input = new BufferedReader(new InputStreamReader(System.in));
            WorkerBatch prepared = prepareWorkerBatch(parameters, batchSize);
            System.out.println("KEMAUDITER_WORKER_READY=1");
            System.out.flush();
            String nextSample;
            while ((nextSample = input.readLine()) != null) {
                List<byte[]> ciphertexts = prepared.ciphertexts(nextSample);
                double timing = measureSample(
                        prepared.keypair(), ciphertexts, !nextSample.equals("valid"));
                prepared = prepareWorkerBatch(parameters, batchSize);
                System.out.printf(Locale.ROOT, "KEMAUDITER_SAMPLE_RESULT=%.9f%n",
                        timing);
                System.out.flush();
            }
        } else {
            System.out.printf(Locale.ROOT, "KEMAUDITER_SAMPLE_RESULT=%.9f%n",
                    runExperiment(parameters, sample, batchSize));
        }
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

    private static long configuredDelayMilliseconds() {
        long delayMilliseconds;
        try {
            delayMilliseconds = Long.parseLong(
                    System.getenv().getOrDefault("KEMAUDITER_DELAY", "0"));
            if (delayMilliseconds < 0 || delayMilliseconds > 2_147_483_647L) {
                throw new NumberFormatException("outside supported millisecond range");
            }
        } catch (NumberFormatException error) {
            throw new IllegalArgumentException(
                    "Invalid KEMAUDITER_DELAY milliseconds value.", error);
        }
        return delayMilliseconds;
    }

    private static double measureSample(
            Keypair keypair, List<byte[]> ciphertexts, boolean invalid) {
        long delayMilliseconds = configuredDelayMilliseconds();
        long started = System.nanoTime();
        for (byte[] ciphertext : ciphertexts) {
            if (invalid && delayMilliseconds > 0) {
                long deadline = System.nanoTime() + delayMilliseconds * 1_000_000L;
                while (System.nanoTime() < deadline) {
                }
            }
            byte[] secret = decapsulate(keypair.privateKey(), ciphertext);
            resultSink ^= secret[0];
        }
        return (double) (System.nanoTime() - started) / ciphertexts.size();
    }

    private static double runExperiment(
            MLKEMParameters parameters, String sample, int batchSize) {
        boolean valid = sample.equals("valid");
        String mutation = switch (sample) {
            case "valid", "invalid-first-bit" -> "first-bit";
            case "invalid-last-bit" -> "last-bit";
            case "invalid-random-bits" -> "random-bits";
            default -> throw new IllegalArgumentException("unsupported sample category " + sample);
        };
        warmup(parameters, mutation);
        Keypair keypair = generateKeypair(parameters);
        List<byte[]> ciphertexts = new ArrayList<>(batchSize);
        for (int i = 0; i < batchSize; i++) {
            Encapsulation encapsulation = encapsulate(keypair.publicKey());
            byte[] ciphertext = valid
                    ? encapsulation.ciphertext()
                    : mutateCiphertext(encapsulation.ciphertext(), mutation);
            ciphertexts.add(ciphertext);
            resultSink ^= encapsulation.secret()[0];
        }
        return measureSample(keypair, ciphertexts, !valid);
    }

    private static WorkerBatch prepareWorkerBatch(MLKEMParameters parameters, int batchSize) {
        warmup(parameters, "first-bit");
        Keypair keypair = generateKeypair(parameters);
        List<byte[]> valid = new ArrayList<>(batchSize);
        List<byte[]> invalidFirstBit = new ArrayList<>(batchSize);
        List<byte[]> invalidLastBit = new ArrayList<>(batchSize);
        List<byte[]> invalidRandomBits = new ArrayList<>(batchSize);
        for (int i = 0; i < batchSize; i++) {
            Encapsulation encapsulation = encapsulate(keypair.publicKey());
            byte[] ciphertext = encapsulation.ciphertext();
            valid.add(ciphertext);
            invalidFirstBit.add(mutateCiphertext(ciphertext, "first-bit"));
            invalidLastBit.add(mutateCiphertext(ciphertext, "last-bit"));
            invalidRandomBits.add(mutateCiphertext(ciphertext, "random-bits"));
            resultSink ^= encapsulation.secret()[0];
        }
        return new WorkerBatch(keypair, valid, invalidFirstBit, invalidLastBit, invalidRandomBits);
    }

    private static void exportResults(
            String level, String mutation, int batches, int batchSize, double[] valid, double[] invalid)
            throws IOException {
        long delayMilliseconds = configuredDelayMilliseconds();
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
                        + "  \"delay\": %d,%n  \"delay_unit\": \"ms\",%n"
                        + "  \"valid\": %s,%n  \"invalid\": %s%n}%n",
                datetime,
                level,
                level,
                mutation,
                batches,
                batchSize,
                !"0".equals(System.getenv("KEMAUDITER_VERIFY_CORRECTNESS")),
                delayMilliseconds,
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

    private record WorkerBatch(
            Keypair keypair,
            List<byte[]> valid,
            List<byte[]> invalidFirstBit,
            List<byte[]> invalidLastBit,
            List<byte[]> invalidRandomBits) {
        private List<byte[]> ciphertexts(String sample) {
            return switch (sample) {
                case "valid" -> valid;
                case "invalid-first-bit" -> invalidFirstBit;
                case "invalid-last-bit" -> invalidLastBit;
                case "invalid-random-bits" -> invalidRandomBits;
                default -> throw new IllegalArgumentException("unsupported sample category " + sample);
            };
        }
    }
}
