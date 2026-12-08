# Web Quality Audit Reference & Checklist (`web-quality-audit`)

## 1. Core Web Vitals Deep-Dive

- **Largest Contentful Paint (LCP):**
  - Goal: `<= 2.5s` at p75 across 28-day CrUX window.
  - Causes of degradation: Slow TTFB, render-blocking stylesheets, unoptimized hero banner images, late-discovered fonts.
  - Remedies: Use `<link rel="preload">` for LCP images and critical web fonts, employ modern image formats (AVIF/WebP), configure HTTP/2 or HTTP/3 server push/early hints.

- **Interaction to Next Paint (INP):**
  - Goal: `<= 200ms` at p75.
  - Causes of degradation: Monolithic JavaScript bundles blocking the main thread, excessive React re-renders on keystrokes, expensive recalculate styles.
  - Remedies: Yield to main thread with `scheduler.yield()` or `setTimeout(0)`, debounce inputs, virtualize long lists.

- **Cumulative Layout Shift (CLS):**
  - Goal: `<= 0.1` at p75.
  - Causes of degradation: Images without dimensions, dynamically injected ads, FOIT/FOUT on font loading.
  - Remedies: Always set explicit `width` and `height` (or CSS `aspect-ratio`), reserve layout space with skeletons, use `font-display: swap` with size-adjust.

## 2. Accessibility Verification (WCAG 2.1 AA)

- **Contrast:** Normal text (under 18pt) requires at least 4.5:1 contrast against background; large text (18pt+ or 14pt+ bold) requires 3:1.
- **Form Controls:** Every `<input>`, `<select>`, `<textarea>` must have an accessible name via associated `<label for="...">` or `aria-label`.
- **Images:** Every `<img>` must have an `alt` attribute. Informative images explain content; decorative images use `alt=""` and `aria-hidden="true"`.
- **Keyboard Traps:** Users must be able to Tab into and Shift-Tab out of all modals, dropdowns, and drawers.

## 3. Technical SEO & Security Headers

- **Viewport:** `<meta name="viewport" content="width=device-width, initial-scale=1">`.
- **HTML Doctype & Language:** `<!DOCTYPE html>` and `<html lang="pt-BR">` (or respective target locale).
- **HTTPS & Mixed Content:** Enforce strict HTTPS; zero HTTP resources allowed on production origin.
- **Security Headers:**
  - `Content-Security-Policy: default-src 'self' ...`
  - `X-Content-Type-Options: nosniff`
  - `X-Frame-Options: DENY`
  - `Referrer-Policy: strict-origin-when-cross-origin`
