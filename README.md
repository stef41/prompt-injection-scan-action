# Prompt Injection Scanner Action

Scan prompt templates in your repository for potential injection vulnerabilities. Detects 15+ common attack patterns including instruction overrides, role reassignment, jailbreak references, and encoding-based obfuscation.

## Installation

```yaml
- uses: stef41/prompt-injection-scan-action@v1
```

## Usage

```yaml
name: Prompt Security Scan
on: [push, pull_request]

jobs:
  scan:
    runs-on: ubuntu-latest
    steps:
      - uses: actions/checkout@v4
      - uses: stef41/prompt-injection-scan-action@v1
        with:
          severity-threshold: 'medium'
          fail-on-finding: 'true'
```

### Inputs

| Input | Description | Default |
|-------|-------------|---------|
| `scan-path` | Path to scan | `.` |
| `extensions` | File extensions to scan | `.py,.js,.ts,.yaml,.yml,.json,.txt,.md,.prompt` |
| `severity-threshold` | Minimum severity (low/medium/high/critical) | `medium` |
| `fail-on-finding` | Fail workflow on findings | `true` |

### Outputs

| Output | Description |
|--------|-------------|
| `findings-count` | Number of vulnerabilities found |
| `findings-json` | JSON array of findings |

## Detection Patterns

- Direct instruction overrides ("ignore previous instructions")
- Role reassignment ("you are now...")
- Known jailbreak references (DAN)
- System prompt extraction attempts
- Privilege escalation keywords
- Encoding-based obfuscation (base64)
- Template injection patterns

## License

MIT
