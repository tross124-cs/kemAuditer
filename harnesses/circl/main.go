package main

import (
	"flag"
	"fmt"
	"os"
)

// run parses workload settings and executes correctness or timing mode.
func run() error {
	level := flag.String("level", "", "ML-KEM parameter set: 512, 768, or 1024")
	mutation := flag.String("mutation", "", "ciphertext mutation: first-bit, last-bit, or random-bits")
	batches := flag.Int("batches", 0, "number of batches (N)")
	batchSize := flag.Int("batch-size", 0, "ciphertexts per batch (B)")
	correctness := flag.Bool("correctness", false, "run correctness verification instead of timing")
	flag.Parse()

	if flag.NArg() != 0 {
		return fmt.Errorf("unexpected arguments: %v", flag.Args())
	}
	scheme, err := schemeFor(*level)
	if err != nil {
		return err
	}
	if !mutationIsSupported(*mutation) {
		return fmt.Errorf("unsupported mutation method %q; choose first-bit, last-bit, or random-bits", *mutation)
	}
	if *batches < 1 || *batchSize < 1 {
		return fmt.Errorf("--batches and --batch-size must be positive")
	}
	if *correctness {
		return runCorrectness(scheme, *mutation, *batches, *batchSize)
	}
	return runExperiment(scheme, *level, *mutation, *batches, *batchSize)
}

// main is invoked by main.py, which runs correctness before timing.
func main() {
	if err := run(); err != nil {
		fmt.Fprintln(os.Stderr, err)
		os.Exit(1)
	}
}
