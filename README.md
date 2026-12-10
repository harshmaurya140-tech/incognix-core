# incognix-core

**A local-first JavaScript engine for finding and redacting sensitive data in text.**

Scan text, replace detected values with reversible placeholders, and restore them when needed. The library is designed for use cases such as AI prompts, logs, and application pipelines.

[Installation](#installation) · [Quick start](#quick-start) · [Development](#development) · [Limitations](#limitations)

## Installation

Requires Node.js 20 or newer.

```bash
npm install incognix-core
```

## Quick start

```js
import { redact, restore, createEngine } from "incognix-core";

const text = "Email harsh@example.com or call +91 9876543210";

// Replace detected values with placeholders and inspect the risk summary.
const { redactedText, tokens, risk } = redact(text);
console.log(redactedText);
console.log(risk);

// Restore values using the token mapping.
const original = restore(redactedText, tokens);
console.log(original === text);

// Configure an engine for your use case.
const engine = createEngine({ country: "IN" });
const findings = engine.scan("Call 9876543210", { detectors: { ip: false } });
console.log(findings);
```

The package also exports `scan` for inspecting text. Keep token mappings private: they can contain the original sensitive values.

## Development

```bash
git clone https://github.com/harshmaurya140-tech/incognix-core.git
cd incognix-core
npm install
npm test
```

The source lives in `src/` and tests in `test/`. The package uses JavaScript ES modules and `libphonenumber-js`.
## Limitations

**Detector configuration:** `createEngine` currently resets detector defaults on each call, so a detector disabled only in `createEngine` options may be enabled again. Pass disabled detectors explicitly to every `engine.scan()` or `engine.redact()` call, as shown above, or use the top-level `scan()` and `redact()` functions with options.

Detection can miss sensitive information or flag harmless text. Redaction and reversible placeholders are not encryption and do not guarantee anonymity or prevent all disclosure. Review results and assess suitability before using the library with real sensitive data.

## Related project

[Incognix](https://github.com/harshmaurya140-tech/HACKDAY) explores privacy-conscious prompting through a Chrome extension.

## License

[MIT](LICENSE)
