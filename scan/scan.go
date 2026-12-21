// Package scan streams untrusted input into trusted, stateless detectors.
package scan

import (
	"bufio"
	"errors"
	"io"
)

// Detector must neither retain nor mutate the borrowed line.
type Detector interface {
	ID() string
	Match(line []byte) bool
}

type Finding struct {
	Rule string `json:"rule"`
	Line int    `json:"line"`
}

type Report struct {
	Version  string    `json:"version"`
	Findings []Finding `json:"findings"`
}

type Engine interface {
	Scan(io.Reader) (Report, error)
}

// Lines evaluates rules in registration order. IDs must be static constants.
type Lines []Detector

const MaxLine = 1024 * 1024
const MaxFindings = 10000

func (rules Lines) Scan(r io.Reader) (Report, error) {
	result := Report{Version: "1", Findings: []Finding{}}
	s := bufio.NewScanner(r)
	s.Buffer(make([]byte, 32*1024), MaxLine+2)
	for n := 1; s.Scan(); n++ {
		line := s.Bytes()
		if len(line) > MaxLine {
			return Report{}, errors.New("line too long")
		}
		for _, rule := range rules {
			if rule.Match(line) {
				if len(result.Findings) >= MaxFindings {
					return Report{}, errors.New("too many findings")
				}
				result.Findings = append(result.Findings, Finding{rule.ID(), n})
			}
		}
	}
	if s.Err() != nil {
		return Report{}, errors.New("input scan failed")
	}
	return result, nil
}
