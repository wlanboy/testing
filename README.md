# testing

GitHub Pages Site mit kleinen Browser-Experimenten in HTML, CSS und JavaScript. Es gibt keinen Build-Schritt und keine eigenen Abhängigkeiten. Nur der Markdown Converter lädt zwei Bibliotheken per CDN.

Die Domain läuft über einen A-Record und einen CAA-Record.

## Seiten

Jede Seite hat eine eigene Beschreibung im Ordner [docs/](docs/).

| Seite | Inhalt | Beschreibung |
|---|---|---|
| [index.html](index.html) | Übersicht mit Link zu jeder Seite | |
| [gol.html](gol.html) | Game of Life | [docs/gol.md](docs/gol.md) |
| [collatz.html](collatz.html) | Collatz-Folgen als Linienbild | [docs/collatz.md](docs/collatz.md) |
| [lorenz.html](lorenz.html) | Lorenz-Attraktor mit zwei Bahnen | [docs/lorenz.md](docs/lorenz.md) |
| [mandel.html](mandel.html) | Mandelbrot-Menge mit Zoom | [docs/mandel.md](docs/mandel.md) |
| [langton.html](langton.html) | Langton's Ant | [docs/langton.md](docs/langton.md) |
| [primes.html](primes.html) | Ulam-Spirale und Sieb des Eratosthenes | [docs/primes.md](docs/primes.md) |
| [fourier.html](fourier.html) | Fourier-Epizykel: Kreise zeichnen eine Kurve nach | [docs/fourier.md](docs/fourier.md) |
| [attractors.html](attractors.html) | Clifford-, De-Jong- und Rössler-Attraktor als Dichtebild | [docs/attractors.md](docs/attractors.md) |
| [phyllo.html](phyllo.html) | Sonnenblumenmuster im goldenen Winkel und Fibonacci-Spirale | [docs/phyllo.md](docs/phyllo.md) |
| [grayscott.html](grayscott.html) | Reaktions-Diffusion nach Gray-Scott | [docs/grayscott.md](docs/grayscott.md) |
| [md.html](md.html) | Markdown Converter mit HTML-Vorschau | [docs/md.md](docs/md.md) |

## Lokal starten

Die Seiten laufen direkt aus dem Dateisystem. Mit einem Server, zum Beispiel auf einem freien Port:

```bash
uv run --no-project python -I -m http.server 8765
```

Danach `http://localhost:8765/` öffnen.

## Lizenz

Siehe [LICENSE](LICENSE).
