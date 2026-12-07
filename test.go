package main

import "time"

import "fmt"

func main() {
	started := time.Now()

    time.Sleep(10 * time.Millisecond)

    fmt.Println(time.Since(started).Nanoseconds())
}
