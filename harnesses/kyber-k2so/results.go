package main

import (
	"encoding/json"
	"fmt"
	"os"
	"path/filepath"
	"strconv"
	"time"
)

type timingResults struct {
	Datetime          string    `json:"datetime"`
	Algorithm         string    `json:"algorithm"`
	Library           string    `json:"library"`
	Level             int       `json:"level"`
	Mutation          string    `json:"mutation"`
	N                 int       `json:"N"`
	B                 int       `json:"B"`
	VerifyCorrectness bool      `json:"verify_correctness"`
	Delay             int       `json:"delay"`
	DelayUnit         string    `json:"delay_unit"`
	Valid             []float64 `json:"valid"`
	Invalid           []float64 `json:"invalid"`
}

func exportResults(
	level, mutation string,
	batches, batchSize int,
	valid, invalid []float64,
) error {
	if len(valid) != batches || len(invalid) != batches {
		return fmt.Errorf("result arrays must each contain one measurement per batch")
	}
	delayMilliseconds := 0
	if value := os.Getenv("KEMAUDITER_DELAY"); value != "" {
		parsed, err := strconv.Atoi(value)
		if err != nil || parsed < 0 || parsed > 2_147_483_647 {
			return fmt.Errorf("invalid KEMAUDITER_DELAY milliseconds value %q", value)
		}
		delayMilliseconds = parsed
	}
	if err := os.MkdirAll("results", 0o755); err != nil {
		return fmt.Errorf("create results directory: %w", err)
	}

	filename := fmt.Sprintf(
		"timing_results_kyber-k2so_ml-kem-%s_%s_n%d_b%d.json",
		level,
		mutation,
		batches,
		batchSize,
	)
	path := filepath.Join("results", filename)
	file, err := os.Create(path)
	if err != nil {
		return fmt.Errorf("create result file %s: %w", path, err)
	}

	levelNumber := 0
	switch level {
	case "512":
		levelNumber = 512
	case "768":
		levelNumber = 768
	case "1024":
		levelNumber = 1024
	default:
		_ = file.Close()
		return fmt.Errorf("unsupported ML-KEM level %q", level)
	}
	results := timingResults{
		Datetime:          time.Now().UTC().Format("2006-01-02T15:04:05.000Z"),
		Algorithm:         "ML-KEM-" + level,
		Library:           "kyber-k2so",
		Level:             levelNumber,
		Mutation:          mutation,
		N:                 batches,
		B:                 batchSize,
		VerifyCorrectness: os.Getenv("KEMAUDITER_VERIFY_CORRECTNESS") != "0",
		Delay:             delayMilliseconds,
		DelayUnit:         "ms",
		Valid:             valid,
		Invalid:           invalid,
	}

	encoder := json.NewEncoder(file)
	encoder.SetIndent("", "  ")
	if err := encoder.Encode(results); err != nil {
		_ = file.Close()
		return fmt.Errorf("write result file %s: %w", path, err)
	}
	if err := file.Close(); err != nil {
		return fmt.Errorf("close result file %s: %w", path, err)
	}
	fmt.Printf("Results saved to %s\n", path)
	return nil
}
