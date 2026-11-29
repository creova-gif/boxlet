# Boxlet Brand Assets

Source of truth: Paper file "Boxlet — Brand Identity" (team CREOVA, file `01M8MC3CEVP9M2MM18X17DEVD3`).

## Mark — the Bracketed Cell `[■]`

Bracket (boundary/policy) + cell (workload). Square-native, ASCII-survivable.

| File | Use |
|---|---|
| `boxlet-mark.svg` | Ink + rust on light surfaces (paper `#FBF8F2`, bone `#F3EFE7`) |
| `boxlet-mark-dark.svg` | Bone + ember on dark surfaces (ink `#1A1611`) |
| `boxlet-favicon.svg` | Site/docs favicon (dark tile) |
| `boxlet-avatar.svg` | GitHub org avatar, social profile (512²) |
| `tokens.css` | All brand tokens as CSS custom properties; import as `@import "brand/tokens.css"` |

## Rules

- Tagline is locked: **"Execution, by design."** — IBM Plex Mono 500, `text-transform: uppercase` optional.
- Type: Space Grotesk 600/700 (display) · IBM Plex Sans 400/600 (text) · IBM Plex Mono 500 (code, kickers, wordmark).
- Accent is `rust` on light, `ember` on dark — never swap.
- Semantic colors only carry state: patina = verified, degraded = amber, violated = red, observed = blue.
- Never: stretch/rotate the mark, change the cell fill to a non-accent color, add gradients, or place the mark below 16px (use the bare cell glyph).
- License is **MIT**; V1 requires root on the main path (rootless via user namespaces, ADR-009). Do not state otherwise in branded copy.
- Benchmark figures on any surface must be measured or labeled ILLUSTRATIVE (see repo `AGENTS.md` §3).
