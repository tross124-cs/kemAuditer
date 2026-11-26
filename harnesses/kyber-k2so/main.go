package main

import (
	"flag"
	"fmt"
	"os"
)

func main() {
	level := flag.String("level", "", "ML-KEM parameter set: 512, 768, or 1024")
	mutation := flag.String("mutation", "", "ciphertext mutation: first-bit, last-bit, or random-bits")
	batches := flag.Int("batches", 0, "number of batches (N)")
	batchSize := flag.Int("batch-size", 0, "ciphertexts per batch (B)")
	correctness := flag.Bool("correctness", false, "run correctness verification instead of timing")
	flag.Parse()

	if flag.NArg() != 0 {
		fmt.Fprintf(os.Stderr, "unexpected arguments: %v\n", flag.Args())
		os.Exit(2)
	}
	if _, err := operationsFor(*level); err != nil {
		fmt.Fprintln(os.Stderr, err)
		os.Exit(2)
	}
	if !mutationIsSupported(*mutation) {
		fmt.Fprintf(os.Stderr, "unsupported mutation method %q; choose first-bit, last-bit, or random-bits\n", *mutation)
		os.Exit(2)
	}
	if *batches < 1 || *batchSize < 1 {
		fmt.Fprintln(os.Stderr, "--batches and --batch-size must be positive")
		os.Exit(2)
	}

	var err error
	if *correctness {
		operations, operationErr := operationsFor(*level)
		if operationErr != nil {
			err = operationErr
		} else {
			err = runCorrectness(operations, *mutation, *batches, *batchSize)
		}
	} else {
		err = runExperiment(*level, *mutation, *batches, *batchSize)
	}
	if err != nil {
		fmt.Fprintln(os.Stderr, err)
		os.Exit(1)
	}
}
