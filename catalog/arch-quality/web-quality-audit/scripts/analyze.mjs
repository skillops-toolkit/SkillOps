#!/usr/bin/env node
/**
 * Cross-platform read-only HTML/JSX/TSX quality analyzer.
 * Zero external dependencies — runs natively on Node.js 20+.
 */
import fs from 'node:fs';
import path from 'node:path';

const MAX_FINDINGS = 100;
const MAX_PER_CATEGORY_PER_FILE = 20;

function fail(type, message, suggestion) {
  console.log(
    JSON.stringify({
      success: false,
      error: { type, message, retryable: false, suggestion },
    }, null, 2)
  );
  process.exit(1);
}

const target = process.argv[2];
if (!target) {
  fail('invalid_input', 'No target provided', 'Usage: node analyze.mjs <file_or_directory>');
}
if (!fs.existsSync(target)) {
  fail('invalid_input', `Target not found: ${target}`, 'Pass an existing file or directory path');
}

const issues = [];
const warnings = [];

function analyzeFile(filePath) {
  const rel = path.relative(process.cwd(), filePath).replace(/\\/g, '/');
  const content = fs.readFileSync(filePath, 'utf8');
  const lines = content.split(/\r?\n/);
  const isHtml = /\.(html|htm)$/i.test(filePath);

  if (isHtml) {
    if (!/<!doctype html>/i.test(content)) {
      issues.push(`${rel}:0: Missing HTML5 doctype`);
    }
    if (!/charset\s*=\s*["']?utf-8/i.test(content)) {
      warnings.push(`${rel}:0: Missing or non-UTF-8 charset`);
    }
    if (!/name=["']viewport["']/i.test(content)) {
      issues.push(`${rel}:0: Missing viewport meta tag`);
    }
    if (!/<html[^>]*\blang=/i.test(content)) {
      issues.push(`${rel}:0: Missing lang attribute on <html>`);
    }
    if (!/<title>/i.test(content)) {
      issues.push(`${rel}:0: Missing <title> tag`);
    }
  }

  let altCount = 0;
  let httpCount = 0;

  lines.forEach((line, idx) => {
    const ln = idx + 1;
    const imgMatches = line.match(/<img\b[^>]*>/gi) || [];
    for (const tag of imgMatches) {
      if (!/\balt\s*=/i.test(tag)) {
        if (altCount < MAX_PER_CATEGORY_PER_FILE) {
          warnings.push(`${rel}:${ln}: <img> without alt attribute`);
        } else if (altCount === MAX_PER_CATEGORY_PER_FILE) {
          warnings.push(`${rel}:0: <img>-without-alt findings truncated (>${MAX_PER_CATEGORY_PER_FILE} in this file)`);
        }
        altCount++;
      }
    }

    const httpMatches = line.match(/http:\/\/[^"'\s>`)]+/gi) || [];
    for (const url of httpMatches) {
      if (/http:\/\/(localhost|127\.0\.0\.1|www\.w3\.org|schemas\.|sitemaps\.org)/i.test(url)) continue;
      if (httpCount < MAX_PER_CATEGORY_PER_FILE) {
        warnings.push(`${rel}:${ln}: Non-HTTPS URL (${url})`);
      } else if (httpCount === MAX_PER_CATEGORY_PER_FILE) {
        warnings.push(`${rel}:0: Non-HTTPS URL findings truncated (>${MAX_PER_CATEGORY_PER_FILE} in this file)`);
      }
      httpCount++;
    }
  });
}

function walk(dirPath) {
  const entries = fs.readdirSync(dirPath, { withFileTypes: true });
  for (const entry of entries) {
    if (['node_modules', '.git', '.next', 'dist', 'build', '.isolated-cache'].includes(entry.name)) {
      continue;
    }
    const full = path.join(dirPath, entry.name);
    if (entry.isDirectory()) {
      walk(full);
    } else if (/\.(html|htm|jsx|tsx)$/i.test(entry.name)) {
      analyzeFile(full);
    }
  }
}

const fileStat = fs.statSync(target);
if (fileStat.isDirectory()) {
  walk(target);
} else if (fileStat.isFile()) {
  analyzeFile(target);
} else {
  fail('invalid_input', `Target is not a regular file or directory: ${target}`, 'Pass a valid file or directory');
}

console.error(`Scanned. ${issues.length} issues, ${warnings.length} warnings.`);
console.log(
  JSON.stringify(
    {
      success: true,
      issues: issues.slice(0, MAX_FINDINGS),
      warnings: warnings.slice(0, MAX_FINDINGS),
      issueCount: issues.length,
      warningCount: warnings.length,
      truncated: issues.length > MAX_FINDINGS || warnings.length > MAX_FINDINGS,
    },
    null,
    2
  )
);
