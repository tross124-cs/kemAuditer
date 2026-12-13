package main

import (
	"bufio"
	"flag"
	"fmt"
	"os"
)

// run parses workload settings and executes correctness or timing mode.
func run() error {
	level := flag.String("level", "", "ML-KEM parameter set: 768 or 1024")
	mutation := flag.String("mutation", "", "ciphertext mutation: first-bit, last-bit, or random-bits")
	sample := flag.String("sample", "", "sample category to time")
	worker := flag.Bool("worker", false, "read sample categories from stdin and time them")
	batches := flag.Int("batches", 0, "number of batches (N)")
	batchSize := flag.Int("batch-size", 0, "ciphertexts per batch (B)")
	correctness := flag.Bool("correctness", false, "run correctness verification instead of timing")
	flag.Parse()

	if flag.NArg() != 0 {
		return fmt.Errorf("unexpected arguments: %v", flag.Args())
	}
	if *level != "768" && *level != "1024" {
		return fmt.Errorf("Go crypto/mlkem supports only ML-KEM-768 and ML-KEM-1024; got %q", *level)
	}
	if *mutation != "" && !mutationIsSupported(*mutation) {
		return fmt.Errorf("unsupported mutation method %q; choose first-bit, last-bit, or random-bits", *mutation)
	}
	if *batchSize < 1 {
		return fmt.Errorf("--batch-size must be positive")
	}
	if *worker && *sample != "" {
		return fmt.Errorf("--worker cannot be combined with --sample")
	}
	if *correctness {
		if *worker || *sample != "" || !mutationIsSupported(*mutation) || *batches < 1 {
			return fmt.Errorf("correctness mode requires --mutation and positive --batches, and cannot use sample mode")
		}
		return runCorrectness(*level, *mutation, *batches, *batchSize)
	}
	if *worker {
		prepared, err := prepareWorkerSamples(*level, *batchSize)
		if err != nil {
			return err
		}
		writer := bufio.NewWriter(os.Stdout)
		if _, err := fmt.Fprintln(writer, "KEMAUDITER_WORKER_READY=1"); err != nil {
			return err
		}
		if err := writer.Flush(); err != nil {
			return err
		}
		scanner := bufio.NewScanner(os.Stdin)
		for scanner.Scan() {
			sample := scanner.Text()
			current, ok := prepared[sample]
			if !ok {
				return fmt.Errorf("unsupported sample category %q", sample)
			}
			timing, err := measureSample(current.keypair, current.ciphertexts, sample != "valid")
			if err != nil {
				return err
			}
			prepared, err = prepareWorkerSamples(*level, *batchSize)
			if err != nil {
				return err
			}
			if _, err := fmt.Fprintf(writer, "KEMAUDITER_SAMPLE_RESULT=%.9f\n", timing); err != nil {
				return err
			}
			if err := writer.Flush(); err != nil {
				return err
			}
		}
		return scanner.Err()
	}
	if *sample == "" {
		return fmt.Errorf("provide --sample or --worker")
	}
	timing, err := runOneSample(*level, *sample, *batchSize)
	if err != nil {
		return err
	}
	fmt.Printf("KEMAUDITER_SAMPLE_RESULT=%.9f\n", timing)
	return nil
}

// main is invoked by main.py, which builds this binary and runs correctness first.
func main() {
	if err := run(); err != nil {
		fmt.Fprintln(os.Stderr, err)
		os.Exit(1)
	}
}
