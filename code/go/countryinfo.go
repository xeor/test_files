package main

import (
	"encoding/json"
	"fmt"
	"os"
	"sort"
	"strings"
)

type country struct {
	Population int64    `json:"population"`
	DataAge    string   `json:"data_age"`
	Languages  []string `json:"languages"`
}

func main() {
	path := "data/countryinfo.json"
	if len(os.Args) > 1 {
		path = os.Args[1]
	}
	raw, err := os.ReadFile(path)
	if err != nil {
		fmt.Fprintln(os.Stderr, err)
		os.Exit(1)
	}
	var data map[string]country
	if err := json.Unmarshal(raw, &data); err != nil {
		fmt.Fprintln(os.Stderr, err)
		os.Exit(1)
	}

	names := make([]string, 0, len(data))
	for name := range data {
		names = append(names, name)
	}
	sort.Slice(names, func(i, j int) bool { return data[names[i]].Population > data[names[j]].Population })

	var total int64
	for _, name := range names {
		c := data[name]
		total += c.Population
		fmt.Printf("%-10s %12d  %s\n", name, c.Population, strings.Join(c.Languages, ", "))
	}
	fmt.Printf("%-10s %12d\n", "total", total)
}
