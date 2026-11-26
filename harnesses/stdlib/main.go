package main

import (
	"flag"
	"fmt"
	"os"
)

// run parses workload settings and executes correctness or timing mode.
func run() error {
	level := flag.String("level", "", "ML-KEM parameter set: 768 or 1024")
	mutation := flag.String("mutation", "", "ciphertext mutation: first-bit, last-bit, or random-bits")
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
	if !mutationIsSupported(*mutation) {
		return fmt.Errorf("unsupported mutation method %q; choose first-bit, last-bit, or random-bits", *mutation)
	}
	if *batches < 1 || *batchSize < 1 {
		return fmt.Errorf("--batches and --batch-size must be positive")
	}
	if *correctness {
		return runCorrectness(*level, *mutation, *batches, *batchSize)
	}
	return runExperiment(*level, *mutation, *batches, *batchSize)
}

// main is invoked by main.py, which builds this binary and runs correctness first.
func main() {
	if err := run(); err != nil {
		fmt.Fprintln(os.Stderr, err)
		os.Exit(1)
	}
}
