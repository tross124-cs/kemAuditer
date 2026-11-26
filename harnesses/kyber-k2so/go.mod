module github.com/tross124-cs/kemauditer-kyber-k2so-harness

go 1.26.0

require github.com/symbolicsoft/kyber-k2so v0.0.0

require (
	golang.org/x/crypto v0.48.0 // indirect
	golang.org/x/sys v0.41.0 // indirect
)

replace github.com/symbolicsoft/kyber-k2so => ./kyber-k2so
