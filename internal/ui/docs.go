package ui

import (
	"bytes"
	"embed"
	"fmt"
	"html/template"

	"github.com/yuin/goldmark"
	"github.com/yuin/goldmark/extension"
	"github.com/yuin/goldmark/renderer/html"
)

//go:embed docs/*.md
var helpDocs embed.FS

func renderHelpMarkdown(name string) (template.HTML, error) {
	raw, err := helpDocs.ReadFile("docs/" + name)
	if err != nil {
		return "", fmt.Errorf("help doc %q: %w", name, err)
	}
	// WithUnsafe: help markdown is our own embed (details/summary progressive disclosure).
	md := goldmark.New(
		goldmark.WithExtensions(extension.GFM),
		goldmark.WithRendererOptions(html.WithHardWraps(), html.WithUnsafe()),
	)
	var buf bytes.Buffer
	if err := md.Convert(raw, &buf); err != nil {
		return "", fmt.Errorf("render help doc %q: %w", name, err)
	}
	return template.HTML(buf.String()), nil
}
