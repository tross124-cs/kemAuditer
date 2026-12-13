package main

import (
	"bufio"
	"flag"
	"fmt"
	"os"
)

func main() {
	level := flag.String("level", "", "ML-KEM parameter set: 512, 768, or 1024")
	mutation := flag.String("mutation", "", "ciphertext mutation: first-bit, last-bit, or random-bits")
	sample := flag.String("sample", "", "sample category to time")
	worker := flag.Bool("worker", false, "read sample categories from stdin and time them")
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
	if *mutation != "" && !mutationIsSupported(*mutation) {
		fmt.Fprintf(os.Stderr, "unsupported mutation method %q; choose first-bit, last-bit, or random-bits\n", *mutation)
		os.Exit(2)
	}
	if *batchSize < 1 {
		fmt.Fprintln(os.Stderr, "--batch-size must be positive")
		os.Exit(2)
	}
	if *worker && *sample != "" {
		fmt.Fprintln(os.Stderr, "--worker cannot be combined with --sample")
		os.Exit(2)
	}

	var err error
	if *correctness {
		if *worker || *sample != "" || !mutationIsSupported(*mutation) || *batches < 1 {
			fmt.Fprintln(os.Stderr, "correctness mode requires --mutation and positive --batches, and cannot use sample mode")
			os.Exit(2)
		}
		operations, operationErr := operationsFor(*level)
		if operationErr != nil {
			err = operationErr
		} else {
			err = runCorrectness(operations, *mutation, *batches, *batchSize)
		}
	} else if *worker {
		prepared, prepareErr := prepareWorkerSamples(*level, *batchSize)
		if prepareErr != nil {
			err = prepareErr
		} else {
			writer := bufio.NewWriter(os.Stdout)
			if _, err = fmt.Fprintln(writer, "KEMAUDITER_WORKER_READY=1"); err == nil {
				err = writer.Flush()
			}
			scanner := bufio.NewScanner(os.Stdin)
			for err == nil && scanner.Scan() {
				sample := scanner.Text()
				current, ok := prepared[sample]
				if !ok {
					err = fmt.Errorf("unsupported sample category %q", sample)
					break
				}
				var timing float64
				timing, err = measureSample(current.operations, current.privateKey, current.ciphertexts, sample != "valid")
				if err != nil {
					break
				}
				prepared, err = prepareWorkerSamples(*level, *batchSize)
				if err != nil {
					break
				}
				_, err = fmt.Fprintf(writer, "KEMAUDITER_SAMPLE_RESULT=%.9f\n", timing)
				if err == nil {
					err = writer.Flush()
				}
			}
			if err == nil {
				err = scanner.Err()
			}
		}
	} else {
		if *sample == "" {
			fmt.Fprintln(os.Stderr, "provide --sample or --worker")
			os.Exit(2)
		}
		var timing float64
		timing, err = runOneSample(*level, *sample, *batchSize)
		if err == nil {
			fmt.Printf("KEMAUDITER_SAMPLE_RESULT=%.9f\n", timing)
		}
	}
	if err != nil {
		fmt.Fprintln(os.Stderr, err)
		os.Exit(1)
	}
}
